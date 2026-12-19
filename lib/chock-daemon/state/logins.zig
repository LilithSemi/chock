//! Login sessions: the token a client carries, and what that token may reach.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const MemberRole = state.MemberRole;
const Capability = state.Capability;
const LoginSession = state.LoginSession;
const SessionIdentity = state.SessionIdentity;
const Project = state.Project;
const Database = state.Database;
const acl = @import("acl.zig");
const roleGrants = acl.roleGrants;
const projects = @import("projects.zig");
const sql = @import("sql.zig");
const textParam = sql.textParam;
const isUuid = sql.isUuid;
const validSessionToken = sql.validSessionToken;
const hexDigest = sql.hexDigest;

pub fn validWorkerSessionId(value: []const u8) bool {
    if (value.len != 26) return false;
    const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    for (value) |character| if (std.mem.indexOfScalar(u8, alphabet, character) == null) return false;
    return true;
}

/// Create an opaque browser session. The bearer is returned once and only
/// its SHA-256 digest is persisted.
pub fn createLoginSession(
    self: *Database,
    io: std.Io,
    identity_id: []const u8,
    now_ms: i64,
    expires_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidSessionLifetime, UnknownIdentity, UnexpectedResult })!LoginSession {
    return createLoginSessionForScope(self, io, identity_id, null, now_ms, expires_ms);
}

/// Create a bearer restricted to one registered client-hosted session.
/// The raw token is returned once; only its digest and scope are stored.
pub fn createWorkerLoginSession(
    self: *Database,
    io: std.Io,
    identity_id: []const u8,
    session_id: []const u8,
    now_ms: i64,
    expires_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidSessionLifetime, UnknownIdentity, UnexpectedResult, InvalidWorkerSession })!LoginSession {
    if (!validWorkerSessionId(session_id)) return error.InvalidWorkerSession;
    return createLoginSessionForScope(self, io, identity_id, session_id, now_ms, expires_ms);
}

fn createLoginSessionForScope(
    self: *Database,
    io: std.Io,
    identity_id: []const u8,
    worker_session_id: ?[]const u8,
    now_ms: i64,
    expires_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidSessionLifetime, UnknownIdentity, UnexpectedResult })!LoginSession {
    if (expires_ms <= now_ms) return error.InvalidSessionLifetime;
    var token: [43]u8 = undefined;
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    defer std.crypto.secureZero(u8, &raw);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&token, &raw);
    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(&token, &digest, .{});
    const hash = hexDigest(digest);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type, self.int_type, self.int_type, self.text_type };
    const statement = try connection.prepare(
        "INSERT INTO auth_sessions (token_hash, identity_id, created_ms, expires_ms, worker_session_id) " ++
            "SELECT $1, $2, $3, $4, $5 WHERE EXISTS (SELECT 1 FROM identities WHERE id = $2)",
        &types,
        null,
    );
    var now_buffer: [24]u8 = undefined;
    var expires_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const expires_text = std.fmt.bufPrint(&expires_buffer, "{d}", .{expires_ms}) catch unreachable;
    const params = [_]quarry.Param{
        textParam(self.text_type, &hash),
        textParam(self.text_type, identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        .{ .type_id = self.int_type, .format = .text, .bytes = expires_text },
        if (worker_session_id) |scope| textParam(self.text_type, scope) else .{ .type_id = self.text_type, .format = .text, .bytes = null },
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    const inserted = cursor.rowsAffected() orelse return error.UnexpectedResult;
    if (inserted != 1) return error.UnknownIdentity;
    return .{ .token = token, .expires_ms = expires_ms };
}

/// Resolve an untrusted cookie into local identity state. Expired,
/// revoked, malformed, and unknown tokens are indistinguishable.
pub fn resolveLoginSession(
    self: *Database,
    gpa: std.mem.Allocator,
    token: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidSessionToken, UnexpectedResult })!?SessionIdentity {
    if (!validSessionToken(token)) return null;
    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
    const hash = hexDigest(digest);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.int_type };
    const statement = try connection.prepare(
        "SELECT i.id, i.instance_role, s.worker_session_id FROM auth_sessions s " ++
            "JOIN identities i ON i.id = s.identity_id " ++
            "WHERE s.token_hash = $1 AND s.expires_ms > $2 AND s.revoked_ms IS NULL",
        &types,
        null,
    );
    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const params = [_]quarry.Param{
        textParam(self.text_type, &hash),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return null;
    };
    const id = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const role = row.get(1) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const worker_session = row.get(2);
    if (id.len != 36 or !isUuid(id)) {
        try cursor.finish();
        return error.UnexpectedResult;
    }
    var copied_id: [36]u8 = undefined;
    @memcpy(&copied_id, id);
    var copied_worker_session: [128]u8 = undefined;
    var copied_worker_session_len: u8 = 0;
    if (worker_session) |scope| {
        if (!validWorkerSessionId(scope) or scope.len > copied_worker_session.len) {
            try cursor.finish();
            return error.UnexpectedResult;
        }
        @memcpy(copied_worker_session[0..scope.len], scope);
        copied_worker_session_len = @intCast(scope.len);
    }
    const copied_role = try gpa.dupe(u8, role);
    errdefer gpa.free(copied_role);
    try cursor.finish();
    return .{
        .id = copied_id,
        .instance_role = copied_role,
        .worker_session = copied_worker_session,
        .worker_session_len = copied_worker_session_len,
    };
}

pub fn revokeLoginSession(
    self: *Database,
    token: []const u8,
    now_ms: i64,
) (quarry.Error || error{InvalidSessionToken})!void {
    if (!validSessionToken(token)) return error.InvalidSessionToken;
    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
    const hash = hexDigest(digest);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.int_type, self.text_type };
    const statement = try connection.prepare(
        "UPDATE auth_sessions SET revoked_ms = $1 WHERE token_hash = $2 AND revoked_ms IS NULL",
        &types,
        null,
    );
    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const params = [_]quarry.Param{
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        textParam(self.text_type, &hash),
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
}

/// Revoke all still-live browser and worker credentials for one identity.
/// The identity and all collaboration history remain intact for audit and
/// ownership; this is intended for OIDC offboarding after the auth server
/// has disabled the account.
pub fn revokeIdentitySessions(
    self: *Database,
    actor_identity_id: []const u8,
    target_identity_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidIdentity, NotInstanceAdmin, UnknownIdentity, UnexpectedResult })!u64 {
    if (!isUuid(actor_identity_id) or !isUuid(target_identity_id)) return error.InvalidIdentity;
    if (!try self.isInstanceAdmin(actor_identity_id)) return error.NotInstanceAdmin;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const identity_statement = try connection.prepare("SELECT id FROM identities WHERE id = $1", &.{self.text_type}, null);
    const identity_params = [_]quarry.Param{textParam(self.text_type, target_identity_id)};
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    if ((try identity_cursor.next()) == null) {
        try identity_cursor.finish();
        return error.UnknownIdentity;
    }
    try identity_cursor.finish();

    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const update_types = [_]quarry.TypeId{ self.int_type, self.text_type, self.int_type };
    const update = try connection.prepare(
        "UPDATE auth_sessions SET revoked_ms = $1 WHERE identity_id = $2 AND revoked_ms IS NULL AND expires_ms > $3",
        &update_types,
        null,
    );
    const update_params = [_]quarry.Param{
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        textParam(self.text_type, target_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var cursor = try connection.execute(update, &update_params, null);
    try cursor.finish();
    const count = cursor.rowsAffected() orelse return error.UnexpectedResult;
    try connection.commit();
    return count;
}

/// Resolve the cookie and evaluate its ACL in one daemon-owned operation.
/// A null result means the login session is invalid or expired.
pub fn authorizeLoginSession(
    self: *Database,
    gpa: std.mem.Allocator,
    token: []const u8,
    now_ms: i64,
    resource_kind: []const u8,
    resource_id: []const u8,
    capability: Capability,
) (quarry.Error || error{ InvalidSessionToken, UnexpectedResult, InvalidAclState })!?bool {
    const session = try self.resolveLoginSession(gpa, token, now_ms) orelse return null;
    defer gpa.free(session.instance_role);
    if (std.mem.eql(u8, session.instance_role, "instance_admin")) return true;
    if (std.mem.eql(u8, resource_kind, "session"))
        return try self.authorizeSession(&session.id, resource_id, capability);
    // A wildcard names every project and no directory, so it reaches the rules as it
    // stands. Only a real root is exchanged for the project it belongs to.
    if (std.mem.eql(u8, resource_kind, "project") and !isUuid(resource_id) and
        !std.mem.eql(u8, resource_id, "*"))
    {
        const project_id = try projects.projectIdForRoot(self, resource_id) orelse return false;
        return try self.authorize(&session.id, "project", &project_id, capability);
    }
    return try self.authorize(&session.id, resource_kind, resource_id, capability);
}

/// Session membership grants the role's baseline capabilities. Explicit
/// session ACL rules can add access, and any matching deny still wins.
pub fn authorizeSession(
    self: *Database,
    identity_id: []const u8,
    session_id: []const u8,
    capability: Capability,
) (quarry.Error || error{ InvalidAclState, UnexpectedResult })!bool {
    const connection = try self.pool.acquire();
    var acquired = true;
    defer if (acquired) self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT role FROM session_members WHERE session_id = $1 AND identity_id = $2",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    var member_role: ?MemberRole = null;
    if (try cursor.next()) |row| {
        const role_text = row.get(0) orelse {
            try cursor.finish();
            return error.InvalidAclState;
        };
        member_role = std.meta.stringToEnum(MemberRole, role_text) orelse {
            try cursor.finish();
            return error.InvalidAclState;
        };
    }
    try cursor.finish();
    self.pool.release(connection);
    acquired = false;

    if (try isInstanceAdministrator(self, identity_id)) return true;
    const project_id = try sessionProjectId(self, session_id) orelse return false;
    if (try hasSessionDeny(self, identity_id, session_id, capability)) return false;
    if (try hasSessionProjectDeny(self, identity_id, session_id, capability)) return false;
    if (try self.authorize(identity_id, "session", session_id, capability)) return true;
    if (try self.authorize(identity_id, "project", &project_id, capability)) return true;
    return if (member_role) |role| roleGrants(role, capability) else false;
}

fn sessionProjectId(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!?[36]u8 {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT project_id FROM daemon_sessions WHERE id = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return null;
    };
    const project_id = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    if (project_id.len != 36) {
        try cursor.finish();
        return error.UnexpectedResult;
    }
    const copy: [36]u8 = project_id[0..36].*;
    try cursor.finish();
    return copy;
}

fn isInstanceAdministrator(
    self: *Database,
    identity_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT id FROM identities WHERE id = $1 AND instance_role = 'instance_admin'",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var cursor = try connection.execute(statement, &params, null);
    const found = (try cursor.next()) != null;
    try cursor.finish();
    return found;
}

/// Project ACL denies constrain sessions inside that project too. Session
/// membership and a session-level allow may grant a capability, but neither
/// can override a matching deny at the containing project boundary.
fn hasSessionProjectDeny(
    self: *Database,
    identity_id: []const u8,
    session_id: []const u8,
    capability: Capability,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT ar.id FROM acl_rules ar JOIN daemon_sessions ds ON ds.id = $1 " ++
            "WHERE ar.resource_kind = 'project' AND (ar.resource_id = ds.project_id OR ar.resource_id = '*') " ++
            "AND ar.capability = $2 AND ar.effect = 'deny' AND (ar.principal_kind = 'everyone' " ++
            "OR (ar.principal_kind = 'identity' AND ar.principal_id = $3) " ++
            "OR (ar.principal_kind = 'team' AND EXISTS (SELECT 1 FROM team_members tm " ++
            "WHERE tm.team_id = ar.principal_id AND tm.identity_id = $3)))",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, @tagName(capability)),
        textParam(self.text_type, identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    const denied = (try cursor.next()) != null;
    try cursor.finish();
    return denied;
}

pub fn hasSessionDeny(
    self: *Database,
    identity_id: []const u8,
    session_id: []const u8,
    capability: Capability,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT id FROM acl_rules WHERE resource_kind = 'session' AND (resource_id = $1 OR resource_id = '*') " ++
            "AND capability = $2 AND principal_kind = 'everyone' AND effect = 'deny' " ++
            "UNION ALL SELECT id FROM acl_rules WHERE resource_kind = 'session' AND (resource_id = $1 OR resource_id = '*') " ++
            "AND capability = $2 AND principal_kind = 'identity' AND principal_id = $3 AND effect = 'deny' " ++
            "UNION ALL SELECT ar.id FROM acl_rules ar JOIN team_members tm ON tm.team_id = ar.principal_id " ++
            "WHERE ar.resource_kind = 'session' AND (ar.resource_id = $1 OR ar.resource_id = '*') AND ar.capability = $2 " ++
            "AND ar.principal_kind = 'team' AND tm.identity_id = $3 AND ar.effect = 'deny'",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, @tagName(capability)),
        textParam(self.text_type, identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    const denied = (try cursor.next()) != null;
    try cursor.finish();
    return denied;
}
