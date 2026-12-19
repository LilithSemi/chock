//! Local accounts, and the identity a sign-in resolves to with the instance
//! role it carries.

const std = @import("std");
const quarry = @import("quarry");
const oauth = @import("oauth-core");

const state = @import("../state.zig");
const MemberRole = state.MemberRole;
const TeamRole = state.TeamRole;
const PrincipalKind = state.PrincipalKind;
const Effect = state.Effect;
const Capability = state.Capability;
const Identity = state.Identity;
const Project = state.Project;
const DirectoryPerson = state.DirectoryPerson;
const InstanceTeamExport = state.InstanceTeamExport;
const InstanceTeamMemberExport = state.InstanceTeamMemberExport;
const InstanceInvitationExport = state.InstanceInvitationExport;
const InstanceSessionMemberExport = state.InstanceSessionMemberExport;
const InstanceAclExport = state.InstanceAclExport;
const InstanceAccessExport = state.InstanceAccessExport;
const Database = state.Database;
const SessionPlacement = state.SessionPlacement;
const RoleDecision = state.RoleDecision;
const acl = @import("acl.zig");
const logins = @import("logins.zig");
const validWorkerSessionId = logins.validWorkerSessionId;
const aclManageCapability = acl.aclManageCapability;
const sql = @import("sql.zig");
const textParam = sql.textParam;
const nullableTextParam = sql.nullableTextParam;
const integerColumn = sql.integerColumn;
const randomUuid = sql.randomUuid;
const isUuid = sql.isUuid;
const validSessionToken = sql.validSessionToken;
const hexDigest = sql.hexDigest;

fn validLocalUsername(username: []const u8) bool {
    if (username.len < 3 or username.len > 64) return false;
    for (username) |byte| {
        if (!(std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-' or byte == '.')) return false;
    }
    return true;
}

fn localUsernameLower(
    gpa: std.mem.Allocator,
    username: []const u8,
) (std.mem.Allocator.Error || error{InvalidLocalAccount})![]u8 {
    const trimmed = std.mem.trim(u8, username, " \t\r\n");
    if (!validLocalUsername(trimmed)) return error.InvalidLocalAccount;
    const normalized = try gpa.alloc(u8, trimmed.len);
    for (trimmed, 0..) |byte, index| normalized[index] = std.ascii.toLower(byte);
    return normalized;
}

fn dummyPasswordDerivation(gpa: std.mem.Allocator, io: std.Io, password: []const u8) void {
    const salt = "chock-login-dummy-salt";
    var digest: [32]u8 = undefined;
    std.crypto.pwhash.argon2.kdf(
        gpa,
        &digest,
        password,
        salt,
        .owasp_2id,
        .argon2id,
        io,
    ) catch {};
    std.crypto.secureZero(u8, &digest);
}

/// Resolve a verified OIDC identity into this daemon's local identity.
/// Profile changes update attributes. The stored role changes only when
/// the configuration decides it, by a configured subject or an admin claim.
pub fn resolveIdentity(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    issuer: []const u8,
    verified: oauth.oidc.Verified,
    display_name: ?[]const u8,
    role: RoleDecision,
    now_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidIdentity, UnexpectedResult })!Identity {
    if (issuer.len == 0 or verified.subject.len == 0) return error.InvalidIdentity;

    var id = try randomUuid(io);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);

    const type_ids = [_]quarry.TypeId{
        self.text_type,
        self.text_type,
        self.text_type,
        self.text_type,
        self.text_type,
        self.int_type,
    };
    const statement = try connection.prepare(
        "INSERT INTO identities (id, issuer, subject, email, display_name, instance_role, created_ms) " ++
            "VALUES ($1, $2, $3, $4, $5, 'member', $6) " ++
            "ON CONFLICT (issuer, subject) DO UPDATE SET " ++
            "email = excluded.email, display_name = excluded.display_name " ++
            "RETURNING id, instance_role",
        &type_ids,
        null,
    );
    var timestamp: [24]u8 = undefined;
    const timestamp_text = std.fmt.bufPrint(&timestamp, "{d}", .{now_ms}) catch unreachable;
    const params = [_]quarry.Param{
        textParam(self.text_type, id[0..]),
        textParam(self.text_type, issuer),
        textParam(self.text_type, verified.subject),
        nullableTextParam(self.text_type, verified.email),
        nullableTextParam(self.text_type, display_name),
        .{ .type_id = self.int_type, .format = .text, .bytes = timestamp_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    const row = (try cursor.next()) orelse return error.UnexpectedResult;
    const stored_id = row.get(0) orelse return error.UnexpectedResult;
    const stored_role = try gpa.dupe(u8, row.get(1) orelse return error.UnexpectedResult);
    errdefer gpa.free(stored_role);
    if (stored_id.len != id.len or !isUuid(stored_id)) return error.UnexpectedResult;
    @memcpy(&id, stored_id);
    try cursor.finish();
    const target = switch (role) {
        .keep => return .{ .id = id, .instance_role = stored_role },
        .admin => "instance_admin",
        .member => "member",
    };
    if (!std.mem.eql(u8, stored_role, target)) {
        const role_types = [_]quarry.TypeId{ self.text_type, self.text_type };
        const update = try connection.prepare(
            "UPDATE identities SET instance_role = $1 WHERE id = $2",
            &role_types,
            null,
        );
        const role_params = [_]quarry.Param{
            textParam(self.text_type, target),
            textParam(self.text_type, &id),
        };
        var role_cursor = try connection.execute(update, &role_params, null);
        try role_cursor.finish();
    }
    const decided_role = try gpa.dupe(u8, target);
    gpa.free(stored_role);
    return .{ .id = id, .instance_role = decided_role };
}

/// Atomically create the first service-managed account and select local
/// authentication. This operation is deliberately first-run-only: later
/// accounts must be created through an authenticated administrative flow.
/// Passwords are encoded as PHC Argon2id strings before they enter SQL.
pub fn createInitialLocalAdmin(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    username_input: []const u8,
    password: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || std.crypto.pwhash.Error || std.mem.Allocator.Error || error{ InvalidLocalAccount, AlreadyInitialized, UnexpectedResult })!Identity {
    const username = try localUsernameLower(gpa, username_input);
    defer gpa.free(username);
    if (password.len < 12 or password.len > 1024) return error.InvalidLocalAccount;

    var encoded_hash: [256]u8 = undefined;
    const password_hash = try std.crypto.pwhash.argon2.strHash(password, .{
        .allocator = gpa,
        .params = .owasp_2id,
    }, &encoded_hash, io);
    const id = try randomUuid(io);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    var configured = try connection.exec("SELECT id FROM service_config WHERE id = 1", null);
    const already_configured = (try configured.next()) != null;
    try configured.finish();
    var identities = try connection.exec("SELECT id FROM identities LIMIT 1", null);
    const has_identity = (try identities.next()) != null;
    try identities.finish();
    if (already_configured or has_identity) return error.AlreadyInitialized;

    // The singleton insert is the race fence: two simultaneous setup
    // requests cannot both commit an initial administrator.
    var config_insert = try connection.exec("INSERT INTO service_config (id, auth_mode) VALUES (1, 'local')", null);
    try config_insert.finish();

    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const identity_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.int_type };
    const identity_statement = try connection.prepare(
        "INSERT INTO identities (id, issuer, subject, email, display_name, instance_role, created_ms) " ++
            "VALUES ($1, 'urn:chock:local-account', $1, NULL, $2, 'instance_admin', $3)",
        &identity_types,
        null,
    );
    const identity_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, username),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    try identity_cursor.finish();

    const account_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.int_type };
    const account_statement = try connection.prepare(
        "INSERT INTO local_auth_users (identity_id, username, password_hash, created_ms) VALUES ($1, $2, $3, $4)",
        &account_types,
        null,
    );
    const account_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, username),
        textParam(self.text_type, password_hash),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var account_cursor = try connection.execute(account_statement, &account_params, null);
    try account_cursor.finish();
    try connection.commit();
    return .{ .id = id, .instance_role = try gpa.dupe(u8, "instance_admin") };
}

/// Authenticate a local account. Unknown usernames perform a dummy
/// Argon2id derivation so account existence is not exposed by an instant
/// response. A null result covers unknown, disabled, and wrong-password
/// accounts alike.
pub fn authenticateLocalAccount(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    username_input: []const u8,
    password: []const u8,
) (quarry.Error || std.mem.Allocator.Error || error{UnexpectedResult})!?Identity {
    const username = localUsernameLower(gpa, username_input) catch {
        dummyPasswordDerivation(gpa, io, password);
        return null;
    };
    defer gpa.free(username);
    if (password.len > 1024) {
        dummyPasswordDerivation(gpa, io, "oversized-password");
        return null;
    }

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT i.id, i.instance_role, a.password_hash, a.disabled_ms " ++
            "FROM local_auth_users a JOIN identities i ON i.id = a.identity_id WHERE a.username = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, username)};
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    const row = (try cursor.next()) orelse {
        dummyPasswordDerivation(gpa, io, password);
        return null;
    };
    const stored_id = row.get(0) orelse return error.UnexpectedResult;
    const stored_role = row.get(1) orelse return error.UnexpectedResult;
    const encoded_hash = row.get(2) orelse return error.UnexpectedResult;
    if (row.get(3) != null) {
        dummyPasswordDerivation(gpa, io, password);
        return null;
    }
    if (password.len < 1) {
        dummyPasswordDerivation(gpa, io, password);
        return null;
    }
    std.crypto.pwhash.argon2.strVerify(encoded_hash, password, .{ .allocator = gpa }, io) catch return null;
    if (!isUuid(stored_id)) return error.UnexpectedResult;
    var id: [36]u8 = undefined;
    @memcpy(&id, stored_id);
    return .{ .id = id, .instance_role = try gpa.dupe(u8, stored_role) };
}

/// Create a member account managed by the service. Only an instance
/// administrator may do this, and the service must already have selected
/// local authentication during first-run setup.
pub fn createLocalAccount(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    actor_identity_id: []const u8,
    username_input: []const u8,
    password: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || std.crypto.pwhash.Error || error{ InvalidLocalAccount, NotInstanceAdmin, LocalAuthDisabled, AccountAlreadyExists, UnexpectedResult })![36]u8 {
    if (!isUuid(actor_identity_id)) return error.NotInstanceAdmin;
    if (password.len < 12 or password.len > 1024) return error.InvalidLocalAccount;
    const username = try localUsernameLower(gpa, username_input);
    defer gpa.free(username);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const actor_types = [_]quarry.TypeId{self.text_type};
    const actor_statement = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &actor_types,
        null,
    );
    const actor_params = [_]quarry.Param{textParam(self.text_type, actor_identity_id)};
    var actor_cursor = try connection.execute(actor_statement, &actor_params, null);
    const actor_row = (try actor_cursor.next()) orelse {
        try actor_cursor.finish();
        return error.NotInstanceAdmin;
    };
    const role = actor_row.get(0) orelse return error.UnexpectedResult;
    const is_admin = std.mem.eql(u8, role, "instance_admin");
    try actor_cursor.finish();
    if (!is_admin) return error.NotInstanceAdmin;

    var config = try connection.exec("SELECT auth_mode FROM service_config WHERE id = 1", null);
    const mode_row = (try config.next()) orelse {
        try config.finish();
        return error.LocalAuthDisabled;
    };
    const mode = mode_row.get(0) orelse return error.UnexpectedResult;
    const is_local = std.mem.eql(u8, mode, "local");
    try config.finish();
    if (!is_local) return error.LocalAuthDisabled;

    const username_types = [_]quarry.TypeId{self.text_type};
    const username_statement = try connection.prepare(
        "SELECT identity_id FROM local_auth_users WHERE username = $1",
        &username_types,
        null,
    );
    const username_params = [_]quarry.Param{textParam(self.text_type, username)};
    var username_cursor = try connection.execute(username_statement, &username_params, null);
    const username_exists = (try username_cursor.next()) != null;
    try username_cursor.finish();
    if (username_exists) return error.AccountAlreadyExists;

    var encoded_hash: [256]u8 = undefined;
    const password_hash = try std.crypto.pwhash.argon2.strHash(password, .{
        .allocator = gpa,
        .params = .owasp_2id,
    }, &encoded_hash, io);
    const id = try randomUuid(io);

    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const identity_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.int_type };
    const identity_statement = try connection.prepare(
        "INSERT INTO identities (id, issuer, subject, email, display_name, instance_role, created_ms) " ++
            "VALUES ($1, 'urn:chock:local-account', $1, NULL, $2, 'member', $3)",
        &identity_types,
        null,
    );
    const identity_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, username),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    try identity_cursor.finish();

    const account_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.int_type };
    const account_statement = try connection.prepare(
        "INSERT INTO local_auth_users (identity_id, username, password_hash, created_ms) VALUES ($1, $2, $3, $4)",
        &account_types,
        null,
    );
    const account_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, username),
        textParam(self.text_type, password_hash),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var account_cursor = try connection.execute(account_statement, &account_params, null);
    try account_cursor.finish();
    try connection.commit();
    return id;
}

/// Replace a local account's password. This is an administrator recovery
/// operation: changing the password and revoking every existing login
/// credential happen in the same transaction.
pub fn resetLocalAccountPassword(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    actor_identity_id: []const u8,
    target_identity_id: []const u8,
    password: []const u8,
) (quarry.Error || std.crypto.pwhash.Error || error{ InvalidLocalAccount, NotInstanceAdmin, LocalAuthDisabled, UnexpectedResult })!void {
    if (!isUuid(actor_identity_id) or !isUuid(target_identity_id) or password.len < 12 or password.len > 1024)
        return error.InvalidLocalAccount;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const actor_types = [_]quarry.TypeId{self.text_type};
    const actor_statement = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &actor_types,
        null,
    );
    const actor_params = [_]quarry.Param{textParam(self.text_type, actor_identity_id)};
    var actor_cursor = try connection.execute(actor_statement, &actor_params, null);
    const actor_row = (try actor_cursor.next()) orelse {
        try actor_cursor.finish();
        return error.NotInstanceAdmin;
    };
    const role = actor_row.get(0) orelse return error.UnexpectedResult;
    const is_admin = std.mem.eql(u8, role, "instance_admin");
    try actor_cursor.finish();
    if (!is_admin) return error.NotInstanceAdmin;

    var config = try connection.exec("SELECT auth_mode FROM service_config WHERE id = 1", null);
    const mode_row = (try config.next()) orelse {
        try config.finish();
        return error.LocalAuthDisabled;
    };
    const mode = mode_row.get(0) orelse return error.UnexpectedResult;
    const is_local = std.mem.eql(u8, mode, "local");
    try config.finish();
    if (!is_local) return error.LocalAuthDisabled;

    const target_types = [_]quarry.TypeId{self.text_type};
    const target_statement = try connection.prepare(
        "SELECT identity_id FROM local_auth_users WHERE identity_id = $1",
        &target_types,
        null,
    );
    const target_params = [_]quarry.Param{textParam(self.text_type, target_identity_id)};
    var target_cursor = try connection.execute(target_statement, &target_params, null);
    const target_row = (try target_cursor.next()) orelse {
        try target_cursor.finish();
        return error.InvalidLocalAccount;
    };
    _ = target_row.get(0) orelse return error.UnexpectedResult;
    try target_cursor.finish();

    var encoded_hash: [256]u8 = undefined;
    const password_hash = try std.crypto.pwhash.argon2.strHash(password, .{
        .allocator = gpa,
        .params = .owasp_2id,
    }, &encoded_hash, io);
    const update_statement = try connection.prepare(
        "UPDATE local_auth_users SET password_hash = $1 WHERE identity_id = $2",
        &.{ self.text_type, self.text_type },
        null,
    );
    const update_params = [_]quarry.Param{
        textParam(self.text_type, password_hash),
        textParam(self.text_type, target_identity_id),
    };
    var update_cursor = try connection.execute(update_statement, &update_params, null);
    try update_cursor.finish();

    const revoke_statement = try connection.prepare(
        "DELETE FROM auth_sessions WHERE identity_id = $1",
        &target_types,
        null,
    );
    var revoke_cursor = try connection.execute(revoke_statement, &target_params, null);
    try revoke_cursor.finish();
    try connection.commit();
}

/// Change the signed-in account's own password. The active browser
/// session is retained, while every other browser or worker credential is
/// revoked in the same transaction. A compare-and-swap update prevents
/// two simultaneous password changes from both succeeding with the same
/// old password.
pub fn changeLocalAccountPassword(
    self: *Database,
    gpa: std.mem.Allocator,
    io: std.Io,
    identity_id: []const u8,
    session_token: []const u8,
    current_password: []const u8,
    new_password: []const u8,
    now_ms: i64,
) (quarry.Error || std.crypto.pwhash.Error || error{ InvalidLocalAccount, InvalidCurrentPassword, InvalidSessionToken, LocalAuthDisabled, UnexpectedResult })!void {
    if (!isUuid(identity_id) or !validSessionToken(session_token) or
        current_password.len == 0 or current_password.len > 1024 or
        new_password.len < 12 or new_password.len > 1024)
        return error.InvalidLocalAccount;

    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(session_token, &digest, .{});
    const session_hash = hexDigest(digest);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    var config = try connection.exec("SELECT auth_mode FROM service_config WHERE id = 1", null);
    const mode_row = (try config.next()) orelse {
        try config.finish();
        return error.LocalAuthDisabled;
    };
    const mode = mode_row.get(0) orelse return error.UnexpectedResult;
    const is_local = std.mem.eql(u8, mode, "local");
    try config.finish();
    if (!is_local) return error.LocalAuthDisabled;

    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const active_session = try connection.prepare(
        "SELECT token_hash FROM auth_sessions WHERE token_hash = $1 AND identity_id = $2 " ++
            "AND expires_ms > $3 AND revoked_ms IS NULL AND worker_session_id IS NULL",
        &.{ self.text_type, self.text_type, self.int_type },
        null,
    );
    const active_params = [_]quarry.Param{
        textParam(self.text_type, &session_hash),
        textParam(self.text_type, identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var active_cursor = try connection.execute(active_session, &active_params, null);
    const active = (try active_cursor.next()) != null;
    try active_cursor.finish();
    if (!active) return error.InvalidSessionToken;

    const account_query = try connection.prepare(
        "SELECT password_hash, disabled_ms FROM local_auth_users WHERE identity_id = $1",
        &.{self.text_type},
        null,
    );
    const account_params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var account_cursor = try connection.execute(account_query, &account_params, null);
    const account_row = (try account_cursor.next()) orelse {
        try account_cursor.finish();
        return error.LocalAuthDisabled;
    };
    const old_hash = account_row.get(0) orelse return error.UnexpectedResult;
    const disabled = account_row.get(1) != null;
    const kept_old_hash = try self.gpa.dupe(u8, old_hash);
    try account_cursor.finish();
    defer self.gpa.free(kept_old_hash);
    if (disabled) return error.LocalAuthDisabled;
    std.crypto.pwhash.argon2.strVerify(kept_old_hash, current_password, .{ .allocator = gpa }, io) catch
        return error.InvalidCurrentPassword;

    var encoded_hash: [256]u8 = undefined;
    const new_hash = try std.crypto.pwhash.argon2.strHash(new_password, .{
        .allocator = gpa,
        .params = .owasp_2id,
    }, &encoded_hash, io);
    const update = try connection.prepare(
        "UPDATE local_auth_users SET password_hash = $1 WHERE identity_id = $2 AND password_hash = $3",
        &.{ self.text_type, self.text_type, self.text_type },
        null,
    );
    const update_params = [_]quarry.Param{
        textParam(self.text_type, new_hash),
        textParam(self.text_type, identity_id),
        textParam(self.text_type, kept_old_hash),
    };
    var update_cursor = try connection.execute(update, &update_params, null);
    try update_cursor.finish();
    if ((update_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidCurrentPassword;

    const revoke = try connection.prepare(
        "DELETE FROM auth_sessions WHERE identity_id = $1 AND token_hash <> $2",
        &.{ self.text_type, self.text_type },
        null,
    );
    const revoke_params = [_]quarry.Param{
        textParam(self.text_type, identity_id),
        textParam(self.text_type, &session_hash),
    };
    var revoke_cursor = try connection.execute(revoke, &revoke_params, null);
    try revoke_cursor.finish();
    try connection.commit();
}

/// Disable or re-enable a local account without deleting its identity or
/// collaboration history. Disabling revokes all active credentials and
/// cannot remove the final enabled local instance administrator.
pub fn setLocalAccountDisabled(
    self: *Database,
    actor_identity_id: []const u8,
    target_identity_id: []const u8,
    disabled: bool,
    now_ms: i64,
) (quarry.Error || error{ InvalidLocalAccount, NotInstanceAdmin, LocalAuthDisabled, LastLocalAdministrator, UnexpectedResult })!void {
    if (!isUuid(actor_identity_id) or !isUuid(target_identity_id)) return error.InvalidLocalAccount;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const actor_types = [_]quarry.TypeId{self.text_type};
    const actor_statement = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &actor_types,
        null,
    );
    const actor_params = [_]quarry.Param{textParam(self.text_type, actor_identity_id)};
    var actor_cursor = try connection.execute(actor_statement, &actor_params, null);
    const actor_row = (try actor_cursor.next()) orelse {
        try actor_cursor.finish();
        return error.NotInstanceAdmin;
    };
    const actor_role = actor_row.get(0) orelse return error.UnexpectedResult;
    const is_admin = std.mem.eql(u8, actor_role, "instance_admin");
    try actor_cursor.finish();
    if (!is_admin) return error.NotInstanceAdmin;

    var config = try connection.exec("SELECT auth_mode FROM service_config WHERE id = 1", null);
    const mode_row = (try config.next()) orelse {
        try config.finish();
        return error.LocalAuthDisabled;
    };
    const mode = mode_row.get(0) orelse return error.UnexpectedResult;
    const is_local = std.mem.eql(u8, mode, "local");
    try config.finish();
    if (!is_local) return error.LocalAuthDisabled;

    // Serialize status changes through the single service-config row so
    // two concurrent administrator requests cannot both disable the last
    // active local administrator based on a stale count.
    var service_lock = try connection.exec("UPDATE service_config SET auth_mode = auth_mode WHERE id = 1", null);
    try service_lock.finish();

    const target_types = [_]quarry.TypeId{self.text_type};
    const target_statement = try connection.prepare(
        "SELECT i.instance_role, a.disabled_ms FROM identities i " ++
            "JOIN local_auth_users a ON a.identity_id = i.id WHERE i.id = $1",
        &target_types,
        null,
    );
    const target_params = [_]quarry.Param{textParam(self.text_type, target_identity_id)};
    var target_cursor = try connection.execute(target_statement, &target_params, null);
    const target_row = (try target_cursor.next()) orelse {
        try target_cursor.finish();
        return error.InvalidLocalAccount;
    };
    const target_role = target_row.get(0) orelse return error.UnexpectedResult;
    const target_is_admin = std.mem.eql(u8, target_role, "instance_admin");
    const was_disabled = target_row.get(1) != null;
    try target_cursor.finish();

    if (disabled and !was_disabled and target_is_admin) {
        const remaining_admins = try connection.prepare(
            "SELECT COUNT(*) FROM identities i JOIN local_auth_users a ON a.identity_id = i.id " ++
                "WHERE i.instance_role = 'instance_admin' AND a.disabled_ms IS NULL AND i.id <> $1",
            &target_types,
            null,
        );
        var admins_cursor = try connection.execute(remaining_admins, &target_params, null);
        const admins_row = (try admins_cursor.next()) orelse return error.UnexpectedResult;
        const admins_count = integerColumn(admins_row, 0) orelse return error.UnexpectedResult;
        try admins_cursor.finish();
        if (admins_count == 0) return error.LastLocalAdministrator;
    }

    var timestamp_buffer: [24]u8 = undefined;
    const timestamp = std.fmt.bufPrint(&timestamp_buffer, "{d}", .{now_ms}) catch unreachable;
    if (disabled) {
        const update = try connection.prepare(
            "UPDATE local_auth_users SET disabled_ms = $1 WHERE identity_id = $2",
            &.{ self.int_type, self.text_type },
            null,
        );
        const params = [_]quarry.Param{
            .{ .type_id = self.int_type, .format = .text, .bytes = timestamp },
            textParam(self.text_type, target_identity_id),
        };
        var cursor = try connection.execute(update, &params, null);
        try cursor.finish();

        const revoke = try connection.prepare("DELETE FROM auth_sessions WHERE identity_id = $1", &target_types, null);
        var revoke_cursor = try connection.execute(revoke, &target_params, null);
        try revoke_cursor.finish();
    } else {
        const update = try connection.prepare(
            "UPDATE local_auth_users SET disabled_ms = NULL WHERE identity_id = $1",
            &target_types,
            null,
        );
        var cursor = try connection.execute(update, &target_params, null);
        try cursor.finish();
    }
    try connection.commit();
}

pub fn isInstanceAdmin(self: *Database, identity_id: []const u8) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare("SELECT instance_role FROM identities WHERE id = $1", &.{self.text_type}, null);
    const params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return false;
    };
    const role = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const admin = std.mem.eql(u8, role, "instance_admin");
    try cursor.finish();
    return admin;
}

/// Export authorization and sharing metadata only for an explicit
/// instance administrator. Bearers, token hashes, and live host leases are
/// intentionally absent from this backup representation.
pub fn exportInstanceAccess(
    self: *Database,
    arena: std.mem.Allocator,
    actor_identity_id: []const u8,
) (quarry.Error || std.mem.Allocator.Error || error{ InvalidIdentity, NotInstanceAdmin, UnexpectedResult })![]const u8 {
    if (!isUuid(actor_identity_id)) return error.InvalidIdentity;
    if (!try self.isInstanceAdmin(actor_identity_id)) return error.NotInstanceAdmin;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.repeatable_read);
    errdefer connection.rollback() catch {};

    var teams: std.ArrayList(InstanceTeamExport) = .empty;
    var team_cursor = try connection.exec(
        "SELECT id, name, created_by_identity_id, created_ms FROM teams ORDER BY created_ms, id",
        null,
    );
    defer team_cursor.finish() catch {};
    while (try team_cursor.next()) |row| {
        const id = row.get(0) orelse return error.UnexpectedResult;
        const creator = row.get(2) orelse return error.UnexpectedResult;
        if (!isUuid(id) or !isUuid(creator)) return error.UnexpectedResult;
        try teams.append(arena, .{
            .id = try arena.dupe(u8, id),
            .name = try arena.dupe(u8, row.get(1) orelse return error.UnexpectedResult),
            .created_by_identity_id = try arena.dupe(u8, creator),
            .created_ms = integerColumn(row, 3) orelse return error.UnexpectedResult,
        });
    }
    try team_cursor.finish();

    var team_members: std.ArrayList(InstanceTeamMemberExport) = .empty;
    var member_cursor = try connection.exec(
        "SELECT team_id, identity_id, role, added_ms FROM team_members ORDER BY team_id, identity_id",
        null,
    );
    defer member_cursor.finish() catch {};
    while (try member_cursor.next()) |row| {
        const team_id = row.get(0) orelse return error.UnexpectedResult;
        const identity_id = row.get(1) orelse return error.UnexpectedResult;
        const role = row.get(2) orelse return error.UnexpectedResult;
        if (!isUuid(team_id) or !isUuid(identity_id) or std.meta.stringToEnum(TeamRole, role) == null)
            return error.UnexpectedResult;
        try team_members.append(arena, .{
            .team_id = try arena.dupe(u8, team_id),
            .identity_id = try arena.dupe(u8, identity_id),
            .role = try arena.dupe(u8, role),
            .added_ms = integerColumn(row, 3) orelse return error.UnexpectedResult,
        });
    }
    try member_cursor.finish();

    var invitations: std.ArrayList(InstanceInvitationExport) = .empty;
    var invitation_cursor = try connection.exec(
        "SELECT id, team_id, role, created_by_identity_id, created_ms, expires_ms, revoked_ms, " ++
            "redeemed_by_identity_id, redeemed_ms FROM team_invitations ORDER BY created_ms, id",
        null,
    );
    defer invitation_cursor.finish() catch {};
    while (try invitation_cursor.next()) |row| {
        const id = row.get(0) orelse return error.UnexpectedResult;
        const team_id = row.get(1) orelse return error.UnexpectedResult;
        const role = row.get(2) orelse return error.UnexpectedResult;
        const creator = row.get(3) orelse return error.UnexpectedResult;
        const redeemer = if (row.get(7)) |value| try arena.dupe(u8, value) else null;
        if (!isUuid(id) or !isUuid(team_id) or !isUuid(creator) or
            (redeemer != null and !isUuid(redeemer.?)) or std.meta.stringToEnum(TeamRole, role) == null)
            return error.UnexpectedResult;
        try invitations.append(arena, .{
            .id = try arena.dupe(u8, id),
            .team_id = try arena.dupe(u8, team_id),
            .role = try arena.dupe(u8, role),
            .created_by_identity_id = try arena.dupe(u8, creator),
            .created_ms = integerColumn(row, 4) orelse return error.UnexpectedResult,
            .expires_ms = integerColumn(row, 5) orelse return error.UnexpectedResult,
            .revoked_ms = if (row.get(6) != null) integerColumn(row, 6) orelse return error.UnexpectedResult else null,
            .redeemed_by_identity_id = redeemer,
            .redeemed_ms = if (row.get(8) != null) integerColumn(row, 8) orelse return error.UnexpectedResult else null,
        });
    }
    try invitation_cursor.finish();

    var session_members: std.ArrayList(InstanceSessionMemberExport) = .empty;
    var session_member_cursor = try connection.exec(
        "SELECT session_id, identity_id, role, added_by_identity_id, added_ms FROM session_members " ++
            "ORDER BY session_id, identity_id",
        null,
    );
    defer session_member_cursor.finish() catch {};
    while (try session_member_cursor.next()) |row| {
        const session_id = row.get(0) orelse return error.UnexpectedResult;
        const identity_id = row.get(1) orelse return error.UnexpectedResult;
        const role = row.get(2) orelse return error.UnexpectedResult;
        const added_by = row.get(3) orelse return error.UnexpectedResult;
        if (!validWorkerSessionId(session_id) or !isUuid(identity_id) or !isUuid(added_by) or
            std.meta.stringToEnum(MemberRole, role) == null) return error.UnexpectedResult;
        try session_members.append(arena, .{
            .session_id = try arena.dupe(u8, session_id),
            .identity_id = try arena.dupe(u8, identity_id),
            .role = try arena.dupe(u8, role),
            .added_by_identity_id = try arena.dupe(u8, added_by),
            .added_ms = integerColumn(row, 4) orelse return error.UnexpectedResult,
        });
    }
    try session_member_cursor.finish();

    var acl_rules: std.ArrayList(InstanceAclExport) = .empty;
    var acl_cursor = try connection.exec(
        "SELECT id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, " ++
            "created_by_identity_id, created_ms FROM acl_rules ORDER BY resource_kind, resource_id, id",
        null,
    );
    defer acl_cursor.finish() catch {};
    while (try acl_cursor.next()) |row| {
        const id = row.get(0) orelse return error.UnexpectedResult;
        const kind = row.get(1) orelse return error.UnexpectedResult;
        const resource_id = row.get(2) orelse return error.UnexpectedResult;
        const principal_kind = row.get(3) orelse return error.UnexpectedResult;
        const principal_id = if (row.get(4)) |value| try arena.dupe(u8, value) else null;
        const capability = row.get(5) orelse return error.UnexpectedResult;
        const effect = row.get(6) orelse return error.UnexpectedResult;
        const creator = row.get(7) orelse return error.UnexpectedResult;
        if (!isUuid(id) or !isUuid(creator) or aclManageCapability(kind) == null or resource_id.len == 0 or
            std.meta.stringToEnum(PrincipalKind, principal_kind) == null or
            std.meta.stringToEnum(Capability, capability) == null or std.meta.stringToEnum(Effect, effect) == null or
            (std.mem.eql(u8, principal_kind, "identity") or std.mem.eql(u8, principal_kind, "team")) and
                (principal_id == null or !isUuid(principal_id.?)) or
            std.mem.eql(u8, principal_kind, "everyone") and principal_id != null)
            return error.UnexpectedResult;
        try acl_rules.append(arena, .{
            .id = try arena.dupe(u8, id),
            .resource_kind = try arena.dupe(u8, kind),
            .resource_id = try arena.dupe(u8, resource_id),
            .principal_kind = try arena.dupe(u8, principal_kind),
            .principal_id = principal_id,
            .capability = try arena.dupe(u8, capability),
            .effect = try arena.dupe(u8, effect),
            .created_by_identity_id = try arena.dupe(u8, creator),
            .created_ms = integerColumn(row, 8) orelse return error.UnexpectedResult,
        });
    }
    try acl_cursor.finish();

    const json = try std.json.Stringify.valueAlloc(arena, InstanceAccessExport{
        .teams = teams.items,
        .team_members = team_members.items,
        .invitations = invitations.items,
        .session_members = session_members.items,
        .acl_rules = acl_rules.items,
    }, .{});
    try connection.commit();
    return json;
}

/// The instance directory is deliberately administrator-only because it
/// contains profile email addresses from the configured identity server.
pub fn listPeople(
    self: *Database,
    arena: std.mem.Allocator,
    actor_identity_id: []const u8,
) (quarry.Error || error{ InvalidIdentity, NotInstanceAdmin, UnexpectedResult })![]const DirectoryPerson {
    if (!isUuid(actor_identity_id)) return error.InvalidIdentity;
    if (!try self.isInstanceAdmin(actor_identity_id)) return error.NotInstanceAdmin;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "SELECT id, display_name, email, instance_role, " ++
            "CASE WHEN EXISTS (SELECT 1 FROM local_auth_users a WHERE a.identity_id = identities.id) " ++
            "THEN 1 ELSE 0 END, " ++
            "CASE WHEN EXISTS (SELECT 1 FROM local_auth_users a WHERE a.identity_id = identities.id AND a.disabled_ms IS NOT NULL) " ++
            "THEN 1 ELSE 0 END " ++
            "FROM identities ORDER BY display_name, id",
        &.{},
        null,
    );
    var cursor = try connection.execute(statement, &.{}, null);
    defer cursor.finish() catch {};
    var people: std.ArrayList(DirectoryPerson) = .empty;
    while (try cursor.next()) |row| {
        const id = row.get(0) orelse return error.UnexpectedResult;
        const role = row.get(3) orelse return error.UnexpectedResult;
        const local_account = integerColumn(row, 4) orelse return error.UnexpectedResult;
        const local_account_disabled = integerColumn(row, 5) orelse return error.UnexpectedResult;
        if (!isUuid(id) or (!std.mem.eql(u8, role, "member") and !std.mem.eql(u8, role, "instance_admin")))
            return error.UnexpectedResult;
        try people.append(arena, .{
            .identity_id = try arena.dupe(u8, id),
            .display_name = try arena.dupe(u8, row.get(1) orelse ""),
            .email = try arena.dupe(u8, row.get(2) orelse ""),
            .instance_role = try arena.dupe(u8, role),
            .local_account = local_account != 0,
            .local_account_disabled = local_account_disabled != 0,
        });
    }
    try cursor.finish();
    return people.items;
}

/// Change an identity's instance-wide role. Serialize demotions through
/// the service configuration row so concurrent administrators cannot
/// remove the final administrator based on the same stale count.
pub fn setInstanceAdmin(
    self: *Database,
    actor_identity_id: []const u8,
    target_identity_id: []const u8,
    make_admin: bool,
) (quarry.Error || error{ InvalidIdentity, NotInstanceAdmin, LastInstanceAdministrator, UnexpectedResult })!void {
    if (!isUuid(actor_identity_id) or !isUuid(target_identity_id)) return error.InvalidIdentity;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    // Take the service-wide role lock before checking the actor, so a
    // request that waited behind another demotion cannot act on a stale
    // administrator role.
    var service_lock = try connection.exec("UPDATE service_config SET auth_mode = auth_mode WHERE id = 1", null);
    try service_lock.finish();

    const identity_types = [_]quarry.TypeId{self.text_type};
    const actor_query = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &identity_types,
        null,
    );
    const actor_params = [_]quarry.Param{textParam(self.text_type, actor_identity_id)};
    var actor_cursor = try connection.execute(actor_query, &actor_params, null);
    const actor_row = (try actor_cursor.next()) orelse {
        try actor_cursor.finish();
        return error.NotInstanceAdmin;
    };
    const actor_role = actor_row.get(0) orelse return error.UnexpectedResult;
    const actor_is_admin = std.mem.eql(u8, actor_role, "instance_admin");
    try actor_cursor.finish();
    if (!actor_is_admin) return error.NotInstanceAdmin;

    const target_query = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &identity_types,
        null,
    );
    const target_params = [_]quarry.Param{textParam(self.text_type, target_identity_id)};
    var target_cursor = try connection.execute(target_query, &target_params, null);
    const target_row = (try target_cursor.next()) orelse {
        try target_cursor.finish();
        return error.InvalidIdentity;
    };
    const target_role = target_row.get(0) orelse return error.UnexpectedResult;
    const target_is_admin = std.mem.eql(u8, target_role, "instance_admin");
    try target_cursor.finish();

    if (target_is_admin and !make_admin) {
        const count_query = try connection.prepare(
            "SELECT COUNT(*) FROM identities WHERE instance_role = 'instance_admin' AND id <> $1",
            &identity_types,
            null,
        );
        var count_cursor = try connection.execute(count_query, &target_params, null);
        const count_row = (try count_cursor.next()) orelse return error.UnexpectedResult;
        const remaining = integerColumn(count_row, 0) orelse return error.UnexpectedResult;
        try count_cursor.finish();
        if (remaining == 0) return error.LastInstanceAdministrator;
    }

    const role: []const u8 = if (make_admin) "instance_admin" else "member";
    const update = try connection.prepare(
        "UPDATE identities SET instance_role = $1 WHERE id = $2",
        &.{ self.text_type, self.text_type },
        null,
    );
    const update_params = [_]quarry.Param{
        textParam(self.text_type, role),
        textParam(self.text_type, target_identity_id),
    };
    var update_cursor = try connection.execute(update, &update_params, null);
    try update_cursor.finish();
    try connection.commit();
}

test "verified identity resolution uses UUIDs and preserves local roles" {
    const gpa = std.testing.allocator;
    var server = try quarry.sqlite.testing.Server.start(gpa, std.testing.io, .{});
    defer server.deinit();
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    var database = try Database.open(gpa, std.testing.io, server.url, &environ, 1, .{});
    defer database.close();
    const pool = database.pool;

    const first = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "old@example.test",
        .payload = "{}",
    }, "Old", .keep, 2);
    defer gpa.free(first.instance_role);
    try std.testing.expect(isUuid(&first.id));
    try std.testing.expectEqualStrings("member", first.instance_role);

    const second = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "new@example.test",
        .payload = "{}",
    }, "New", .keep, 3);
    defer gpa.free(second.instance_role);
    try std.testing.expectEqualStrings(&first.id, &second.id);
    try std.testing.expectEqualStrings("member", second.instance_role);

    const git_project_id = try database.registerGitProject(
        std.testing.io,
        &first.id,
        "Source-backed",
        "https://code.example/team/repository.git",
        "/daemon/projects/01JQ",
        3,
    );
    var project_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer project_arena_state.deinit();
    const listed_projects = try database.listProjects(project_arena_state.allocator());
    try std.testing.expectEqual(@as(usize, 1), listed_projects.len);
    try std.testing.expectEqualStrings(&git_project_id, &listed_projects[0].id);
    try std.testing.expectEqualStrings("/daemon/projects/01JQ", listed_projects[0].root);
    try std.testing.expectEqualStrings("git", listed_projects[0].source_kind);
    try std.testing.expectEqualStrings("https://code.example/team/repository.git", listed_projects[0].source_locator);
    try std.testing.expect(try database.projectAcceptsNewSessions("/daemon/projects/01JQ"));
    try database.registerSession(&first.id, "/daemon/projects/01JQ", "archive-retained-session", .daemon, 3);
    try database.setProjectArchived(&first.id, &git_project_id, true);
    try std.testing.expect(!try database.projectAcceptsNewSessions("/daemon/projects/01JQ"));
    try std.testing.expect(try database.authorizeSession(&first.id, "archive-retained-session", .session_view));
    try std.testing.expectError(error.InvalidSession, database.registerSession(
        &first.id,
        "/daemon/projects/01JQ",
        "archived-session",
        .daemon,
        4,
    ));
    const archived_projects = try database.listProjects(project_arena_state.allocator());
    try std.testing.expectEqualStrings("archived", archived_projects[0].status);
    try database.setProjectArchived(&first.id, &git_project_id, false);
    try std.testing.expect(try database.projectAcceptsNewSessions("/daemon/projects/01JQ"));

    const shared = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-2",
        .email = "shared@example.test",
        .payload = "{}",
    }, "Shared", .keep, 4);
    defer gpa.free(shared.instance_role);
    try std.testing.expectError(error.NotProjectManager, database.setProjectArchived(&shared.id, &git_project_id, true));
    const invited_identity = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-3",
        .email = "invited@example.test",
        .payload = "{}",
    }, "Invited", .keep, 4);
    defer gpa.free(invited_identity.instance_role);
    const outside_identity = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-4",
        .email = "outside@example.test",
        .payload = "{}",
    }, "Outside", .keep, 4);
    defer gpa.free(outside_identity.instance_role);
    const team_id = try database.createTeam(std.testing.io, &second.id, "Reviewers", 5);
    try std.testing.expect(isUuid(&team_id));
    var team_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer team_arena_state.deinit();
    const team_arena = team_arena_state.allocator();
    const owner_teams = try database.listTeams(team_arena, &second.id);
    if (owner_teams.len != 1) return error.OwnerTeamListingCountMismatch;
    try std.testing.expectEqualStrings("Reviewers", owner_teams[0].name);
    try std.testing.expectEqual(TeamRole.owner, owner_teams[0].role);
    try database.setTeamMember(&team_id, &second.id, &shared.id, .member, 6);
    try std.testing.expectError(error.InvalidInvitation, database.createTeamInvitation(
        std.testing.io,
        &second.id,
        &team_id,
        .manager,
        7,
        100,
    ));
    const invitation = try database.createTeamInvitation(
        std.testing.io,
        &second.id,
        &team_id,
        .member,
        7,
        100,
    );
    try std.testing.expectEqual(@as(usize, 43), invitation.token.len);
    const invitation_connection = try pool.acquire();
    var invitation_cursor = try invitation_connection.exec(
        "SELECT team_id, role, expires_ms FROM team_invitations",
        null,
    );
    const invitation_row = (try invitation_cursor.next()).?;
    try std.testing.expectEqualStrings(&team_id, invitation_row.get(0).?);
    try std.testing.expectEqualStrings("member", invitation_row.get(1).?);
    try std.testing.expectEqual(@as(i64, 100), integerColumn(invitation_row, 2).?);
    try invitation_cursor.finish();
    pool.release(invitation_connection);
    try database.redeemTeamInvitation(&invitation.token, &invited_identity.id, 8);
    try std.testing.expectError(
        error.InvitationUnavailable,
        database.redeemTeamInvitation(&invitation.token, &shared.id, 9),
    );
    var invited_teams_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer invited_teams_arena_state.deinit();
    const invited_teams = try database.listTeams(invited_teams_arena_state.allocator(), &invited_identity.id);
    if (invited_teams.len != 1) return error.InvitedTeamListingCountMismatch;
    try std.testing.expectEqual(TeamRole.member, invited_teams[0].role);

    const revoked_invitation = try database.createTeamInvitation(
        std.testing.io,
        &second.id,
        &team_id,
        .member,
        10,
        100,
    );
    try database.revokeTeamInvitation(&second.id, &team_id, &revoked_invitation.id, 11);
    try std.testing.expectError(
        error.InvitationUnavailable,
        database.redeemTeamInvitation(&revoked_invitation.token, &first.id, 12),
    );
    const user_provider_id = try database.createLlmProvider(
        std.testing.io,
        &second.id,
        "Personal",
        "openai",
        .user,
        &second.id,
        "{\"base_url\":\"https://api.openai.com/v1\"}",
        "secret://00000000-0000-4000-8000-000000000123",
        6,
    );
    try std.testing.expect(isUuid(&user_provider_id));
    try std.testing.expectError(error.InvalidProvider, database.createLlmProvider(
        std.testing.io,
        &second.id,
        "Leaky",
        "openai",
        .user,
        &second.id,
        "{\"base_url\":\"https://api.openai.com/v1\"}",
        "sk-live-plaintext-is-not-a-reference",
        6,
    ));
    try std.testing.expectError(error.InvalidProvider, database.createLlmProvider(
        std.testing.io,
        &second.id,
        "Leaky config",
        "openai",
        .user,
        &second.id,
        "{\"base_url\":\"https://api.openai.com/v1\",\"api_key\":\"sk-live-plaintext\"}",
        "env://CHOCK_PROVIDER_KEY",
        6,
    ));
    const team_provider_id = try database.createLlmProvider(
        std.testing.io,
        &second.id,
        "Shared team provider",
        "anthropic",
        .team,
        &team_id,
        "{\"base_url\":\"https://api.anthropic.com/v1\"}",
        "env://CHOCK_TEAM_ANTHROPIC_KEY",
        7,
    );
    var provider_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer provider_arena_state.deinit();
    const shared_providers = database.listLlmProviders(provider_arena_state.allocator(), &shared.id) catch return error.ProviderListingFailed;
    if (shared_providers.len != 1) return error.SharedProviderListingCountMismatch;
    try std.testing.expectEqualStrings(&team_provider_id, &shared_providers[0].id);
    try std.testing.expect(shared_providers[0].has_credential);
    try std.testing.expect(shared_providers[0].is_default);
    const shared_default = (database.defaultLlmProvider(provider_arena_state.allocator(), &shared.id) catch return error.SharedProviderDefaultFailed).?;
    try std.testing.expectEqualStrings(&team_provider_id, &shared_default.id);
    const owner_default = (database.defaultLlmProvider(provider_arena_state.allocator(), &second.id) catch return error.OwnerProviderDefaultFailed).?;
    try std.testing.expectEqualStrings(&user_provider_id, &owner_default.id);
    try std.testing.expectError(error.NotProviderManager, database.removeLlmProvider(&shared.id, &team_provider_id));
    try std.testing.expect(database.removeLlmProvider(&second.id, &team_provider_id) catch return error.TeamProviderRemovalFailed);
    const team_people = database.listTeamPeople(team_arena, &team_id, &second.id) catch return error.TeamPeopleListingFailed;
    try std.testing.expectEqual(@as(usize, 4), team_people.len);
    var saw_shared_team_person = false;
    var saw_outside_team_person = false;
    for (team_people) |person| {
        if (std.mem.eql(u8, person.identity_id, &shared.id)) {
            saw_shared_team_person = true;
            try std.testing.expectEqual(TeamRole.member, person.role.?);
        }
        if (std.mem.eql(u8, person.identity_id, &outside_identity.id)) {
            saw_outside_team_person = true;
            try std.testing.expect(person.role == null);
        }
    }
    try std.testing.expect(saw_shared_team_person);
    try std.testing.expect(saw_outside_team_person);
    try std.testing.expectEqual(TeamRole.member, (try database.listTeams(team_arena, &shared.id))[0].role);
    try std.testing.expectError(error.NotTeamOwner, database.setTeamMember(&team_id, &shared.id, &first.id, .member, 7));
    try std.testing.expectError(error.NotTeamOwner, database.removeTeamMember(&team_id, &shared.id, &second.id));
    try database.removeTeamMember(&team_id, &second.id, &shared.id);
    try database.removeTeamMember(&team_id, &second.id, &second.id);
    try std.testing.expectEqual(@as(usize, 0), (try database.listTeams(team_arena, &shared.id)).len);
    try database.setTeamMember(&team_id, &second.id, &shared.id, .member, 8);
    try std.testing.expectError(error.NotTeamOwner, database.listTeamPeople(team_arena, &team_id, &shared.id));

    const project_id = "00000000-0000-4000-8000-000000000001";
    const project_connection = try pool.acquire();
    var project_cursor = try project_connection.exec(
        "INSERT INTO daemon_projects (id, owner_identity_id, name, source_kind, source_locator, execution_root, status, created_ms) " ++
            "VALUES ('00000000-0000-4000-8000-000000000001', '" ++
            "00000000-0000-4000-8000-000000000001', 'Example', 'local', '/example', '/example', 'ready', 4)",
        null,
    );
    try project_cursor.finish();
    pool.release(project_connection);
    try database.registerSession(&second.id, "/example", "01JQSESSION0000000000000000", .daemon, 5);
    try database.registerSession(&second.id, "/example", "01JQSESSION0000000000000001", .client, 5);
    try database.registerSession(&second.id, "/example", "01JQ0000000000000000000002", .client, 5);
    try database.registerSession(&second.id, "/example", "01JQSESSION0000000000000003", .daemon, 5);
    try std.testing.expect(try database.unregisterSession(&second.id, "01JQSESSION0000000000000003"));
    try std.testing.expect(!(try database.unregisterSession(&second.id, "01JQSESSION0000000000000003")));
    try std.testing.expect(try database.sessionPlacement("01JQSESSION0000000000000003") == null);
    try database.registerSession(&second.id, "/example", "01JQSESSION0000000000000003", .daemon, 6);
    try std.testing.expectEqual(@as(?SessionPlacement, .daemon), try database.sessionPlacement("01JQSESSION0000000000000003"));
    try std.testing.expectEqual(@as(?SessionPlacement, .daemon), try database.sessionPlacement("01JQSESSION0000000000000000"));
    try std.testing.expectEqual(@as(?SessionPlacement, .client), try database.sessionPlacement("01JQSESSION0000000000000001"));
    try std.testing.expect(try database.isClientSessionOwner("01JQ0000000000000000000002", &second.id));
    try std.testing.expect(!try database.isClientSessionOwner("01JQ0000000000000000000002", &shared.id));
    try std.testing.expect(!try database.isClientSessionOwner("01JQSESSION0000000000000001", &second.id));
    try std.testing.expect(try database.beginClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(try database.clientTurnActive("01JQ0000000000000000000002"));
    try std.testing.expect(!try database.beginClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(try database.finishClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(!try database.clientTurnActive("01JQ0000000000000000000002"));
    try std.testing.expect(!try database.finishClientTurn("01JQ0000000000000000000002"));
    const client_first_lease = try database.claimSessionHost(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000010",
        100,
        1000,
    );
    try std.testing.expect(try database.beginClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(try database.clientTurnActive("01JQ0000000000000000000002"));
    const client_takeover_lease = try database.claimSessionHost(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000011",
        client_first_lease.expires_ms,
        1000,
    );
    try std.testing.expectEqual(client_first_lease.generation + 1, client_takeover_lease.generation);
    try std.testing.expect(!try database.sessionHostMatches(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000010",
        client_first_lease.generation,
        client_first_lease.expires_ms,
    ));
    try std.testing.expect(try database.sessionHostMatches(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000011",
        client_takeover_lease.generation,
        client_first_lease.expires_ms,
    ));
    try std.testing.expect(!try database.beginClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(try database.finishClientTurnAndFenceHost("01JQ0000000000000000000002"));
    try std.testing.expect(!try database.clientTurnActive("01JQ0000000000000000000002"));
    try std.testing.expect(!try database.sessionHostMatches(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000011",
        client_takeover_lease.generation,
        client_takeover_lease.expires_ms - 1,
    ));
    const next_client_lease = try database.claimSessionHost(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000011",
        1200,
        1000,
    );
    try std.testing.expectEqual(client_takeover_lease.generation + 1, next_client_lease.generation);
    try std.testing.expect(try database.sessionHostMatches(
        "01JQ0000000000000000000002",
        &second.id,
        .client,
        "00000000-0000-4000-8000-000000000011",
        next_client_lease.generation,
        1201,
    ));
    try std.testing.expect(try database.beginClientTurn("01JQ0000000000000000000002"));
    try std.testing.expect(try database.finishClientTurn("01JQ0000000000000000000002"));
    try std.testing.expectEqual(@as(?SessionPlacement, null), try database.sessionPlacement("01MISSING"));
    try std.testing.expect(try database.sessionBelongsToProject("01JQSESSION0000000000000000", "/example"));
    try std.testing.expect(!try database.sessionBelongsToProject("01JQSESSION0000000000000000", "/elsewhere"));
    const first_host = "00000000-0000-4000-8000-000000000010";
    const second_host = "00000000-0000-4000-8000-000000000011";
    const third_host = "00000000-0000-4000-8000-000000000012";
    const first_lease = try database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        first_host,
        100,
        1000,
    );
    try std.testing.expectEqual(@as(u64, 1), first_lease.generation);
    try std.testing.expectEqual(@as(i64, 1100), first_lease.expires_ms);
    try std.testing.expect(try database.sessionHostMatches(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        first_host,
        first_lease.generation,
        101,
    ));
    try std.testing.expect(!try database.sessionHostMatches(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        second_host,
        first_lease.generation,
        101,
    ));
    try std.testing.expect(!try database.sessionHostMatches(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        first_host,
        first_lease.generation,
        first_lease.expires_ms,
    ));
    try std.testing.expect(!try database.releaseSessionHost(
        "01JQSESSION0000000000000000",
        &shared.id,
        first_host,
        first_lease.generation,
        150,
    ));
    try std.testing.expectError(error.SessionLeaseHeld, database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        second_host,
        200,
        1000,
    ));
    const renewed_lease = try database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        first_host,
        300,
        1000,
    );
    try std.testing.expectEqual(first_lease.generation, renewed_lease.generation);
    try std.testing.expect(!try database.releaseSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        first_host,
        2,
        400,
    ));
    try std.testing.expect(try database.releaseSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        first_host,
        first_lease.generation,
        400,
    ));
    const takeover_lease = try database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        second_host,
        400,
        1000,
    );
    try std.testing.expectEqual(@as(u64, 2), takeover_lease.generation);
    try std.testing.expect(!try database.releaseSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        first_host,
        first_lease.generation,
        500,
    ));
    const expired_takeover = try database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .daemon,
        third_host,
        takeover_lease.expires_ms,
        1000,
    );
    try std.testing.expectEqual(@as(u64, 3), expired_takeover.generation);
    try std.testing.expectError(error.InvalidHostLease, database.claimSessionHost(
        "01JQSESSION0000000000000000",
        &second.id,
        .client,
        first_host,
        500,
        1000,
    ));
    var member_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer member_arena_state.deinit();
    const member_arena = member_arena_state.allocator();
    var members = try database.listSessionMembers(member_arena, "01JQSESSION0000000000000000");
    try std.testing.expectEqual(@as(usize, 1), members.len);
    try std.testing.expectEqualStrings(&second.id, members[0].identity_id);
    try std.testing.expectEqual(MemberRole.owner, members[0].role);
    try database.setSessionMember("01JQSESSION0000000000000000", &second.id, &shared.id, .editor, 6);
    members = try database.listSessionMembers(member_arena, "01JQSESSION0000000000000000");
    try std.testing.expectEqual(@as(usize, 2), members.len);
    const people = try database.listSessionPeople(member_arena, "01JQSESSION0000000000000000", &second.id);
    try std.testing.expectEqual(@as(usize, 4), people.len);
    var saw_shared_person = false;
    var saw_outside_person = false;
    for (people) |person| {
        if (std.mem.eql(u8, person.identity_id, &shared.id)) {
            saw_shared_person = true;
            try std.testing.expectEqualStrings("Shared", person.display_name);
            try std.testing.expectEqualStrings("shared@example.test", person.email);
            try std.testing.expectEqual(MemberRole.editor, person.role.?);
        }
        if (std.mem.eql(u8, person.identity_id, &outside_identity.id)) {
            saw_outside_person = true;
            try std.testing.expect(person.role == null);
        }
    }
    try std.testing.expect(saw_shared_person);
    try std.testing.expect(saw_outside_person);
    try std.testing.expectError(error.NotSessionOwner, database.listSessionPeople(
        member_arena,
        "01JQSESSION0000000000000000",
        &shared.id,
    ));
    try std.testing.expectError(error.NotSessionOwner, database.setSessionMember(
        "01JQSESSION0000000000000000",
        &shared.id,
        &first.id,
        .viewer,
        7,
    ));
    try std.testing.expectError(error.NotSessionOwner, database.removeSessionMember(
        "01JQSESSION0000000000000000",
        &shared.id,
        &second.id,
    ));
    const retained_acl_connection = try pool.acquire();
    const retained_acl_sql = try std.fmt.allocPrint(
        gpa,
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('session-member-removal-acl', 'session', '01JQSESSION0000000000000000', 'identity', '{s}', 'session_prompt', 'allow', 'test', 8)",
        .{&shared.id},
    );
    defer gpa.free(retained_acl_sql);
    var retained_acl_cursor = try retained_acl_connection.exec(retained_acl_sql, null);
    try retained_acl_cursor.finish();
    pool.release(retained_acl_connection);
    try database.removeSessionMember("01JQSESSION0000000000000000", &second.id, &shared.id);
    try database.removeSessionMember("01JQSESSION0000000000000000", &second.id, &second.id);
    members = try database.listSessionMembers(member_arena, "01JQSESSION0000000000000000");
    try std.testing.expectEqual(@as(usize, 1), members.len);
    try std.testing.expectEqualStrings(&second.id, members[0].identity_id);
    try std.testing.expect(try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_prompt));
    const clear_retained_acl_connection = try pool.acquire();
    var clear_retained_acl_cursor = try clear_retained_acl_connection.exec(
        "DELETE FROM acl_rules WHERE id = 'session-member-removal-acl'",
        null,
    );
    try clear_retained_acl_cursor.finish();
    pool.release(clear_retained_acl_connection);
    try std.testing.expect(!try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_prompt));
    try database.setSessionMember("01JQSESSION0000000000000000", &second.id, &shared.id, .editor, 8);

    const acl_project_id = try database.registerLocalProject(std.testing.io, &first.id, "ACL test", "/acl-test", 8);
    const acl_row_id = try database.setAclRule(&first.id, .{
        .resource_kind = "project",
        .resource_id = &acl_project_id,
        .principal_kind = .identity,
        .principal_id = &shared.id,
        .capability = .project_view,
        .effect = .allow,
    }, 9);
    try std.testing.expect(try database.authorize(&shared.id, "project", &acl_project_id, .project_view));
    const acl_rows = try database.listAclRules(member_arena, &first.id, "project", &acl_project_id);
    var found_acl = false;
    for (acl_rows) |acl_row| {
        if (!std.mem.eql(u8, &acl_row.id, &acl_row_id)) continue;
        found_acl = true;
        try std.testing.expectEqual(PrincipalKind.identity, acl_row.rule.principal_kind);
        try std.testing.expectEqual(Effect.allow, acl_row.rule.effect);
        try std.testing.expectEqualStrings(&shared.id, acl_row.rule.principal_id);
    }
    try std.testing.expect(found_acl);
    try std.testing.expectError(error.NotAclManager, database.removeAclRule(&shared.id, &acl_row_id));
    const deny_row_id = try database.setAclRule(&first.id, .{
        .resource_kind = "project",
        .resource_id = &acl_project_id,
        .principal_kind = .identity,
        .principal_id = &shared.id,
        .capability = .project_view,
        .effect = .deny,
    }, 10);
    try std.testing.expect(!try database.authorize(&shared.id, "project", &acl_project_id, .project_view));
    try std.testing.expectEqualStrings(&acl_row_id, &deny_row_id);
    try std.testing.expect(try database.removeAclRule(&first.id, &deny_row_id));
    try std.testing.expect(!try database.authorize(&shared.id, "project", &acl_project_id, .project_view));

    try std.testing.expect(try database.authorizeSession(&second.id, "01JQSESSION0000000000000000", .session_share));
    try std.testing.expect(try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_prompt));
    try std.testing.expect(!try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_share));
    try database.touchSessionPresence("01JQSESSION0000000000000000", &shared.id, 100_000);
    try database.touchSessionPresence("01JQSESSION0000000000000000", &second.id, 150_000);
    var presence = try database.listSessionPresence(
        member_arena,
        "01JQSESSION0000000000000000",
        &shared.id,
        160_000,
    );
    try std.testing.expectEqual(@as(usize, 1), presence.len);
    try std.testing.expectEqualStrings(&second.id, presence[0].identity_id);
    try std.testing.expectEqualStrings("New", presence[0].display_name);
    try database.touchSessionPresence("01JQSESSION0000000000000000", &shared.id, 160_000);
    presence = try database.listSessionPresence(
        member_arena,
        "01JQSESSION0000000000000000",
        &shared.id,
        170_000,
    );
    try std.testing.expectEqual(@as(usize, 2), presence.len);
    try std.testing.expectError(error.NotSessionViewer, database.touchSessionPresence(
        "01JQSESSION0000000000000000",
        &outside_identity.id,
        170_000,
    ));
    presence = try database.listSessionPresence(
        member_arena,
        "01JQSESSION0000000000000000",
        &shared.id,
        220_001,
    );
    try std.testing.expectEqual(@as(usize, 0), presence.len);
    const project_session_deny_connection = try pool.acquire();
    const project_session_deny_sql = try std.fmt.allocPrint(
        gpa,
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('project-session-deny', 'project', '{s}', 'identity', '{s}', 'session_prompt', 'deny', 'test', 8), " ++
            "('session-prompt-allow', 'session', '01JQSESSION0000000000000000', 'identity', '{s}', 'session_prompt', 'allow', 'test', 8), " ++
            "('project-session-view-allow', 'project', '{s}', 'everyone', NULL, 'session_view', 'allow', 'test', 8)",
        .{ project_id, &shared.id, &shared.id, project_id },
    );
    defer gpa.free(project_session_deny_sql);
    var project_session_deny_cursor = try project_session_deny_connection.exec(
        project_session_deny_sql,
        null,
    );
    try project_session_deny_cursor.finish();
    pool.release(project_session_deny_connection);
    try std.testing.expect(!try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_prompt));
    try std.testing.expect(try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_view));
    try std.testing.expect(try database.authorizeSession(&first.id, "01JQSESSION0000000000000000", .session_view));
    const session_deny_connection = try pool.acquire();
    var session_deny_cursor = try session_deny_connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('session-deny', 'session', '01JQSESSION0000000000000000', 'everyone', NULL, 'session_view', 'deny', 'test', 8)",
        null,
    );
    try session_deny_cursor.finish();
    pool.release(session_deny_connection);
    try std.testing.expect(!try database.authorize(&second.id, "session", "01JQSESSION0000000000000000", .session_view));
    try std.testing.expect(try logins.hasSessionDeny(&database, &second.id, "01JQSESSION0000000000000000", .session_view));
    try std.testing.expect(!try database.authorizeSession(&second.id, "01JQSESSION0000000000000000", .session_view));

    const wildcard_session_deny_connection = try pool.acquire();
    var wildcard_session_deny_cursor = try wildcard_session_deny_connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('session-deny-wildcard', 'session', '*', 'everyone', NULL, 'session_approve', 'deny', 'test', 8)",
        null,
    );
    try wildcard_session_deny_cursor.finish();
    pool.release(wildcard_session_deny_connection);
    try std.testing.expect(!try database.authorize(&shared.id, "session", "01JQSESSION0000000000000000", .session_approve));
    try std.testing.expect(try logins.hasSessionDeny(&database, &shared.id, "01JQSESSION0000000000000000", .session_approve));
    try std.testing.expect(!try database.authorizeSession(&shared.id, "01JQSESSION0000000000000000", .session_approve));
    const clear_wildcard_session_deny_connection = try pool.acquire();
    var clear_wildcard_session_deny_cursor = try clear_wildcard_session_deny_connection.exec(
        "DELETE FROM acl_rules WHERE id = 'session-deny-wildcard'",
        null,
    );
    try clear_wildcard_session_deny_cursor.finish();
    pool.release(clear_wildcard_session_deny_connection);

    const login = try database.createLoginSession(std.testing.io, &second.id, 10, 100);
    try std.testing.expect(validSessionToken(&login.token));
    try std.testing.expectEqual(@as(?bool, true), try database.authorizeLoginSession(
        gpa,
        &login.token,
        11,
        "session",
        "01JQSESSION0000000000000000",
        .session_share,
    ));
    const current_session = (try database.resolveLoginSession(gpa, &login.token, 11)).?;
    defer gpa.free(current_session.instance_role);
    try std.testing.expectEqualStrings(&second.id, &current_session.id);
    try std.testing.expectEqualStrings("member", current_session.instance_role);
    try std.testing.expect(current_session.workerScope() == null);
    try std.testing.expect((try database.resolveLoginSession(gpa, &login.token, 100)) == null);
    const worker_login = try database.createWorkerLoginSession(
        std.testing.io,
        &second.id,
        "01JQ0000000000000000000000",
        15,
        90,
    );
    const worker_session = (try database.resolveLoginSession(gpa, &worker_login.token, 16)).?;
    defer gpa.free(worker_session.instance_role);
    try std.testing.expectEqualStrings("01JQ0000000000000000000000", worker_session.workerScope().?);
    try std.testing.expectError(error.InvalidWorkerSession, database.createWorkerLoginSession(
        std.testing.io,
        &second.id,
        "not-a-session",
        15,
        90,
    ));
    const second_browser_login = try database.createLoginSession(std.testing.io, &second.id, 16, 100);
    try database.revokeLoginSession(&login.token, 12);
    try std.testing.expect((try database.resolveLoginSession(gpa, &login.token, 13)) == null);
    try std.testing.expectError(error.UnknownIdentity, database.createLoginSession(std.testing.io, "00000000-0000-4000-8000-000000000099", 14, 100));

    try std.testing.expect(!try database.authorize(&second.id, "project", project_id, .project_view));
    const acl_connection = try pool.acquire();
    var allow_cursor = try acl_connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('acl-allow', 'project', '00000000-0000-4000-8000-000000000001', 'everyone', NULL, 'project_view', 'allow', 'test', 4)",
        null,
    );
    try allow_cursor.finish();
    pool.release(acl_connection);
    const check_connection = try pool.acquire();
    var check_cursor = try check_connection.exec("SELECT effect FROM acl_rules", null);
    try std.testing.expect((try check_cursor.next()) != null);
    try check_cursor.finish();
    pool.release(check_connection);
    try std.testing.expect(try database.authorize(&second.id, "project", project_id, .project_view));
    const acl_login = try database.createLoginSession(std.testing.io, &second.id, 10, 100);
    try std.testing.expectEqual(@as(?bool, true), try database.authorizeLoginSession(
        gpa,
        &acl_login.token,
        11,
        "project",
        project_id,
        .project_view,
    ));

    const deny_connection = try pool.acquire();
    var deny_cursor = try deny_connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('acl-deny', 'project', '00000000-0000-4000-8000-000000000001', 'everyone', NULL, 'project_view', 'deny', 'test', 5)",
        null,
    );
    try deny_cursor.finish();
    pool.release(deny_connection);
    try std.testing.expect(!try database.authorize(&second.id, "project", project_id, .project_view));
    try std.testing.expectEqual(@as(?bool, false), try database.authorizeLoginSession(
        gpa,
        &acl_login.token,
        11,
        "project",
        project_id,
        .project_view,
    ));
    try database.revokeLoginSession(&acl_login.token, 12);
    try std.testing.expectEqual(@as(?bool, null), try database.authorizeLoginSession(
        gpa,
        &acl_login.token,
        13,
        "project",
        project_id,
        .project_view,
    ));

    const membership_connection = try pool.acquire();
    const membership_sql = try std.fmt.allocPrint(
        gpa,
        "INSERT INTO teams (id, name, created_by_identity_id, created_ms) " ++
            "VALUES ('00000000-0000-4000-8000-000000000001', 'Reviewers', '{s}', 6); " ++
            "INSERT INTO team_members (team_id, identity_id, role, added_ms) " ++
            "VALUES ('00000000-0000-4000-8000-000000000001', '{s}', 'member', 6); " ++
            "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('acl-team', 'project', 'project-2', 'team', '00000000-0000-4000-8000-000000000001', 'project_view', 'allow', '{s}', 6)",
        .{ &second.id, &second.id, &second.id },
    );
    defer gpa.free(membership_sql);
    var membership_cursor = try membership_connection.exec(membership_sql, null);
    try membership_cursor.finish();
    pool.release(membership_connection);
    try std.testing.expect(try database.authorize(&second.id, "project", "project-2", .project_view));

    const wildcard_connection = try pool.acquire();
    var wildcard_cursor = try wildcard_connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('acl-wildcard', 'project', '*', 'everyone', NULL, 'project_view', 'allow', 'test', 7)",
        null,
    );
    try wildcard_cursor.finish();
    pool.release(wildcard_connection);
    try std.testing.expect(try database.authorize(&second.id, "project", "project-3", .project_view));

    const promoted = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "new@example.test",
        .payload = "{}",
    }, "New", .admin, 8);
    defer gpa.free(promoted.instance_role);
    try std.testing.expectEqualStrings(&first.id, &promoted.id);
    try std.testing.expectEqualStrings("instance_admin", promoted.instance_role);
    var people_arena = std.heap.ArenaAllocator.init(gpa);
    defer people_arena.deinit();
    const directory = try database.listPeople(people_arena.allocator(), &first.id);
    try std.testing.expect(directory.len >= 1);
    var found_first = false;
    for (directory) |person| {
        if (!std.mem.eql(u8, person.identity_id, &first.id)) continue;
        found_first = true;
        try std.testing.expectEqualStrings("New", person.display_name);
        try std.testing.expectEqualStrings("new@example.test", person.email);
        try std.testing.expectEqualStrings("instance_admin", person.instance_role);
    }
    try std.testing.expect(found_first);
    const role_config_connection = try pool.acquire();
    var role_config_cursor = try role_config_connection.exec(
        "INSERT INTO service_config (id, auth_mode) VALUES (1, 'oidc')",
        null,
    );
    try role_config_cursor.finish();
    pool.release(role_config_connection);
    try database.setInstanceAdmin(&first.id, &shared.id, true);
    const promoted_second = try database.resolveIdentity(
        gpa,
        std.testing.io,
        "https://id.example",
        .{ .subject = "person-2", .email = "shared@example.test", .payload = "{}" },
        "Shared",
        .keep,
        10,
    );
    defer gpa.free(promoted_second.instance_role);
    try std.testing.expectEqualStrings("instance_admin", promoted_second.instance_role);
    try database.setInstanceAdmin(&first.id, &shared.id, false);
    try std.testing.expectError(error.NotInstanceAdmin, database.setInstanceAdmin(&shared.id, &outside_identity.id, true));
    try std.testing.expectError(error.LastInstanceAdministrator, database.setInstanceAdmin(&first.id, &first.id, false));
    try std.testing.expectError(error.NotInstanceAdmin, database.setInstanceAdmin(&outside_identity.id, &outside_identity.id, true));
    try std.testing.expectError(error.NotInstanceAdmin, database.listPeople(people_arena.allocator(), &outside_identity.id));
    const still_admin = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "new@example.test",
        .payload = "{}",
    }, "New", .keep, 9);
    defer gpa.free(still_admin.instance_role);
    try std.testing.expectEqualStrings("instance_admin", still_admin.instance_role);

    try std.testing.expectError(error.NotInstanceAdmin, database.revokeIdentitySessions(&outside_identity.id, &second.id, 17));
    try std.testing.expectEqual(@as(u64, 2), try database.revokeIdentitySessions(&first.id, &second.id, 17));
    try std.testing.expect((try database.resolveLoginSession(gpa, &worker_login.token, 18)) == null);
    try std.testing.expect((try database.resolveLoginSession(gpa, &second_browser_login.token, 18)) == null);
    try std.testing.expectError(error.UnknownIdentity, database.revokeIdentitySessions(
        &first.id,
        "00000000-0000-4000-8000-000000000099",
        18,
    ));

    // A claim that no longer grants admin lowers the stored role, and the next
    // login reads that role back.
    const lowered = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "new@example.test",
        .payload = "{}",
    }, "New", .member, 19);
    defer gpa.free(lowered.instance_role);
    try std.testing.expectEqualStrings("member", lowered.instance_role);
    const stays_member = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "person-1",
        .email = "new@example.test",
        .payload = "{}",
    }, "New", .keep, 20);
    defer gpa.free(stays_member.instance_role);
    try std.testing.expectEqualStrings("member", stays_member.instance_role);

    try std.testing.expectError(error.InvalidIdentity, database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "",
        .email = null,
        .payload = "{}",
    }, null, .keep, 4));
}

test "first local administrator uses Argon2id and setup is one-time" {
    const gpa = std.testing.allocator;
    var server = try quarry.sqlite.testing.Server.start(gpa, std.testing.io, .{});
    defer server.deinit();
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    var database = try Database.open(gpa, std.testing.io, server.url, &environ, 1, .{});
    defer database.close();

    const created = try database.createInitialLocalAdmin(
        gpa,
        std.testing.io,
        "  Admin.User  ",
        "correct horse battery staple",
        2,
    );
    defer gpa.free(created.instance_role);
    try std.testing.expect(isUuid(&created.id));
    try std.testing.expectEqualStrings("instance_admin", created.instance_role);

    const authenticated = (try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "ADMIN.USER",
        "correct horse battery staple",
    )).?;
    defer gpa.free(authenticated.instance_role);
    try std.testing.expectEqual(created.id, authenticated.id);
    try std.testing.expectEqualStrings("instance_admin", authenticated.instance_role);

    const member_id = try database.createLocalAccount(
        gpa,
        std.testing.io,
        &created.id,
        "team.member",
        "member password one",
        3,
    );
    try std.testing.expect(isUuid(&member_id));
    var local_directory_arena = std.heap.ArenaAllocator.init(gpa);
    defer local_directory_arena.deinit();
    const local_directory = try database.listPeople(local_directory_arena.allocator(), &created.id);
    var found_local_member = false;
    for (local_directory) |person| {
        if (std.mem.eql(u8, person.identity_id, &member_id)) {
            found_local_member = true;
            try std.testing.expect(person.local_account);
        }
    }
    try std.testing.expect(found_local_member);
    try std.testing.expectError(error.AccountAlreadyExists, database.createLocalAccount(
        gpa,
        std.testing.io,
        &created.id,
        "TEAM.MEMBER",
        "another member password",
        4,
    ));
    const member = (try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "member password one",
    )).?;
    defer gpa.free(member.instance_role);
    try std.testing.expectEqual(member_id, member.id);
    try std.testing.expectEqualStrings("member", member.instance_role);
    const member_login = try database.createLoginSession(std.testing.io, &member_id, 6, 1000);
    try database.resetLocalAccountPassword(
        gpa,
        std.testing.io,
        &created.id,
        &member_id,
        "temporary password two",
    );
    try std.testing.expect((try database.resolveLoginSession(gpa, &member_login.token, 7)) == null);
    try std.testing.expect((try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "member password one",
    )) == null);
    const reset_member = (try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "temporary password two",
    )).?;
    defer gpa.free(reset_member.instance_role);
    try std.testing.expectEqual(member_id, reset_member.id);
    const member_login_after_reset = try database.createLoginSession(std.testing.io, &member_id, 8, 1000);
    const member_login_other_device = try database.createLoginSession(std.testing.io, &member_id, 8, 1000);
    try database.changeLocalAccountPassword(
        gpa,
        std.testing.io,
        &member_id,
        &member_login_after_reset.token,
        "temporary password two",
        "member password three",
        9,
    );
    const still_signed_in = (try database.resolveLoginSession(gpa, &member_login_after_reset.token, 10)).?;
    defer gpa.free(still_signed_in.instance_role);
    try std.testing.expect((try database.resolveLoginSession(gpa, &member_login_other_device.token, 10)) == null);
    try std.testing.expectError(error.InvalidCurrentPassword, database.changeLocalAccountPassword(
        gpa,
        std.testing.io,
        &member_id,
        &member_login_after_reset.token,
        "temporary password two",
        "member password four",
        10,
    ));
    try std.testing.expect((try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "temporary password two",
    )) == null);
    const changed_member = (try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "member password three",
    )).?;
    defer gpa.free(changed_member.instance_role);
    try std.testing.expectEqual(member_id, changed_member.id);
    try database.setLocalAccountDisabled(&created.id, &member_id, true, 9);
    try std.testing.expect((try database.resolveLoginSession(gpa, &member_login_after_reset.token, 10)) == null);
    try std.testing.expect((try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "temporary password two",
    )) == null);
    const disabled_directory = try database.listPeople(local_directory_arena.allocator(), &created.id);
    for (disabled_directory) |person| if (std.mem.eql(u8, person.identity_id, &member_id)) {
        try std.testing.expect(person.local_account_disabled);
    };
    try std.testing.expectError(error.LastLocalAdministrator, database.setLocalAccountDisabled(
        &created.id,
        &created.id,
        true,
        10,
    ));
    try database.setLocalAccountDisabled(&created.id, &member_id, false, 11);
    const reenabled_member = (try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "team.member",
        "member password three",
    )).?;
    defer gpa.free(reenabled_member.instance_role);
    try std.testing.expectEqual(member_id, reenabled_member.id);

    try std.testing.expectError(error.NotInstanceAdmin, database.createLocalAccount(
        gpa,
        std.testing.io,
        &member_id,
        "not.allowed",
        "another valid password",
        5,
    ));
    try std.testing.expectError(error.NotInstanceAdmin, database.resetLocalAccountPassword(
        gpa,
        std.testing.io,
        &member_id,
        &created.id,
        "another temporary password",
    ));
    try std.testing.expectError(error.NotInstanceAdmin, database.setLocalAccountDisabled(
        &member_id,
        &member_id,
        true,
        12,
    ));

    try std.testing.expect((try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "admin.user",
        "not the password",
    )) == null);
    try std.testing.expect((try database.authenticateLocalAccount(
        gpa,
        std.testing.io,
        "missing-user",
        "not the password",
    )) == null);
    try std.testing.expectError(error.AlreadyInitialized, database.createInitialLocalAdmin(
        gpa,
        std.testing.io,
        "second.admin",
        "another correct password",
        3,
    ));
}
test "instance access export includes shared ACL state without invitation bearers" {
    var server = try quarry.sqlite.testing.Server.start(std.testing.allocator, std.testing.io, .{});
    defer server.deinit();
    var environ = std.process.Environ.Map.init(std.testing.allocator);
    defer environ.deinit();
    var database = try Database.open(std.testing.allocator, std.testing.io, server.url, &environ, 1, .{});
    defer database.close();

    const admin = try database.resolveIdentity(std.testing.allocator, std.testing.io, "https://id.example", .{
        .subject = "admin",
        .email = "admin@example.test",
        .payload = "{}",
    }, "Admin", .admin, 10);
    defer std.testing.allocator.free(admin.instance_role);
    const member = try database.resolveIdentity(std.testing.allocator, std.testing.io, "https://id.example", .{
        .subject = "member",
        .email = "member@example.test",
        .payload = "{}",
    }, "Member", .keep, 11);
    defer std.testing.allocator.free(member.instance_role);

    const team = try database.createTeam(std.testing.io, &admin.id, "Reviewers", 12);
    try database.setTeamMember(&team, &admin.id, &member.id, .member, 13);
    const invitation = try database.createTeamInvitation(std.testing.io, &admin.id, &team, .member, 14, 60_014);
    const project = try database.registerLocalProject(std.testing.io, &admin.id, "Project", "/tmp/chock-export", 15);
    const session = "01JQ0000000000000000000000";
    try database.registerSession(&admin.id, "/tmp/chock-export", session, .client, 16);
    try database.setSessionMember(session, &admin.id, &member.id, .viewer, 17);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const access_json = try database.exportInstanceAccess(arena.allocator(), &admin.id);
    for ([_][]const u8{
        "\"teams\":[",
        "\"team_members\":[",
        "\"invitations\":[",
        "\"session_members\":[",
        "\"acl_rules\":[",
        &team,
        &project,
        session,
    }) |expected| try std.testing.expect(std.mem.indexOf(u8, access_json, expected) != null);
    try std.testing.expect(std.mem.indexOf(u8, access_json, &invitation.token) == null);
    try std.testing.expect(std.mem.indexOf(u8, access_json, "token_hash") == null);
    try std.testing.expectError(error.NotInstanceAdmin, database.exportInstanceAccess(arena.allocator(), &member.id));
}
