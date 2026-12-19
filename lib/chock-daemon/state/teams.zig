//! Teams, their invitations, and who belongs to one.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const TeamRole = state.TeamRole;
const Team = state.Team;
const TeamInvitation = state.TeamInvitation;
const CreatedTeamInvitation = state.CreatedTeamInvitation;
const TeamPerson = state.TeamPerson;
const Database = state.Database;
const acl = @import("acl.zig");
const aclRuleId = acl.aclRuleId;
const sql = @import("sql.zig");
const textParam = sql.textParam;
const integerColumn = sql.integerColumn;
const randomUuid = sql.randomUuid;
const isUuid = sql.isUuid;
const validSessionToken = sql.validSessionToken;
const hexDigest = sql.hexDigest;

/// Create a team with its creator as owner. The owner-only role check is
/// kept in SQL-backed membership state rather than inferred from email or
/// provider groups.
pub fn createTeam(
    self: *Database,
    io: std.Io,
    owner_identity_id: []const u8,
    name_input: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidTeam, UnexpectedResult })![36]u8 {
    const name = std.mem.trim(u8, name_input, " \t\r\n");
    if (!isUuid(owner_identity_id) or name.len == 0 or name.len > 96)
        return error.InvalidTeam;
    const id = try randomUuid(io);
    const acl_id = aclRuleId(.{
        .resource_kind = "team",
        .resource_id = &id,
        .principal_kind = .identity,
        .principal_id = owner_identity_id,
        .capability = .team_manage,
        .effect = .allow,
    });
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const team_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.int_type };
    const team_statement = try connection.prepare(
        "INSERT INTO teams (id, name, created_by_identity_id, created_ms) " ++
            "SELECT $1, $2, $3, $4 WHERE EXISTS (SELECT 1 FROM identities WHERE id = $3)",
        &team_types,
        null,
    );
    const team_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, name),
        textParam(self.text_type, owner_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var team_cursor = try connection.execute(team_statement, &team_params, null);
    try team_cursor.finish();
    if ((team_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidTeam;

    const member_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.int_type };
    const member_statement = try connection.prepare(
        "INSERT INTO team_members (team_id, identity_id, role, added_ms) VALUES ($1, $2, 'owner', $3)",
        &member_types,
        null,
    );
    const member_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, owner_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var member_cursor = try connection.execute(member_statement, &member_params, null);
    try member_cursor.finish();

    const acl_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type, self.int_type,
    };
    const acl_statement = try connection.prepare(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ($1, 'team', $2, 'identity', $3, 'team_manage', 'allow', $4, $5)",
        &acl_types,
        null,
    );
    const acl_params = [_]quarry.Param{
        textParam(self.text_type, &acl_id),
        textParam(self.text_type, &id),
        textParam(self.text_type, owner_identity_id),
        textParam(self.text_type, owner_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var acl_cursor = try connection.execute(acl_statement, &acl_params, null);
    try acl_cursor.finish();
    try connection.commit();
    return id;
}

/// Create an unbound, single-use invitation. The bearer is returned once;
/// only its SHA-256 digest is kept in Quarry. Redemption always requires a
/// currently authenticated OIDC identity.
pub fn createTeamInvitation(
    self: *Database,
    io: std.Io,
    actor_identity_id: []const u8,
    team_id: []const u8,
    role: TeamRole,
    created_ms: i64,
    expires_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidInvitation, NotTeamOwner, UnexpectedResult })!CreatedTeamInvitation {
    const lifetime_ms = std.math.sub(i64, expires_ms, created_ms) catch return error.InvalidInvitation;
    // Invitations are currently member-only. Granting manager through an
    // unbound bearer would let anyone who obtains the token elevate their
    // team role; manager invitations need an explicit identity-binding
    // policy before they can be enabled.
    if (!isUuid(actor_identity_id) or !isUuid(team_id) or role != .member or
        lifetime_ms <= 0 or lifetime_ms > 7 * 24 * 60 * 60 * 1000)
        return error.InvalidInvitation;

    var token: [43]u8 = undefined;
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    defer std.crypto.secureZero(u8, &raw);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&token, &raw);
    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(&token, &digest, .{});
    const token_hash = hexDigest(digest);
    const id = try randomUuid(io);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};
    try requireTeamOwner(connection, self.text_type, actor_identity_id, team_id);

    const types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.text_type, self.int_type,  self.int_type,
    };
    const statement = try connection.prepare(
        "INSERT INTO team_invitations (id, token_hash, team_id, role, created_by_identity_id, created_ms, expires_ms) " ++
            "VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &types,
        null,
    );
    var created_buffer: [24]u8 = undefined;
    var expires_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const expires_text = std.fmt.bufPrint(&expires_buffer, "{d}", .{expires_ms}) catch unreachable;
    const params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, &token_hash),
        textParam(self.text_type, team_id),
        textParam(self.text_type, @tagName(role)),
        textParam(self.text_type, actor_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
        .{ .type_id = self.int_type, .format = .text, .bytes = expires_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    if ((cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidInvitation;
    try connection.commit();
    return .{ .id = id, .token = token, .expires_ms = expires_ms };
}

/// Redeem the bearer and add the authenticated identity in one transaction.
/// Conditional consumption makes concurrent redemptions single-winner.
pub fn redeemTeamInvitation(
    self: *Database,
    token: []const u8,
    identity_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidInvitation, InvitationUnavailable, UnexpectedResult })!void {
    if (!validSessionToken(token) or !isUuid(identity_id)) return error.InvalidInvitation;
    var digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
    const token_hash = hexDigest(digest);

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const select_types = [_]quarry.TypeId{self.text_type};
    const select_statement = try connection.prepare(
        "SELECT team_id, role, expires_ms FROM team_invitations " ++
            "WHERE token_hash = $1 AND revoked_ms IS NULL AND redeemed_ms IS NULL",
        &select_types,
        null,
    );
    const select_params = [_]quarry.Param{textParam(self.text_type, &token_hash)};
    var select_cursor = try connection.execute(select_statement, &select_params, null);
    const row = (try select_cursor.next()) orelse {
        try select_cursor.finish();
        return error.InvitationUnavailable;
    };
    const stored_team_id = row.get(0) orelse {
        try select_cursor.finish();
        return error.UnexpectedResult;
    };
    if (!isUuid(stored_team_id)) {
        try select_cursor.finish();
        return error.UnexpectedResult;
    }
    var team_id: [36]u8 = undefined;
    @memcpy(&team_id, stored_team_id);
    const role_text = row.get(1) orelse {
        try select_cursor.finish();
        return error.UnexpectedResult;
    };
    const role = std.meta.stringToEnum(TeamRole, role_text) orelse {
        try select_cursor.finish();
        return error.UnexpectedResult;
    };
    const expires_ms = integerColumn(row, 2) orelse {
        try select_cursor.finish();
        return error.UnexpectedResult;
    };
    try select_cursor.finish();
    if (expires_ms <= now_ms or role == .owner) return error.InvitationUnavailable;

    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const update_types = [_]quarry.TypeId{ self.text_type, self.int_type, self.text_type, self.int_type };
    const update_statement = try connection.prepare(
        "UPDATE team_invitations SET redeemed_by_identity_id = $1, redeemed_ms = $2 " ++
            "WHERE token_hash = $3 AND revoked_ms IS NULL AND redeemed_ms IS NULL AND expires_ms > $4",
        &update_types,
        null,
    );
    const update_params = [_]quarry.Param{
        textParam(self.text_type, identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        textParam(self.text_type, &token_hash),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var update_cursor = try connection.execute(update_statement, &update_params, null);
    try update_cursor.finish();
    if ((update_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvitationUnavailable;

    const insert_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.int_type };
    const insert_statement = try connection.prepare(
        "INSERT INTO team_members (team_id, identity_id, role, added_ms) VALUES ($1, $2, $3, $4) " ++
            "ON CONFLICT (team_id, identity_id) DO NOTHING",
        &insert_types,
        null,
    );
    const insert_params = [_]quarry.Param{
        textParam(self.text_type, &team_id),
        textParam(self.text_type, identity_id),
        textParam(self.text_type, @tagName(role)),
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var insert_cursor = try connection.execute(insert_statement, &insert_params, null);
    try insert_cursor.finish();
    try connection.commit();
}

pub fn listTeamInvitations(
    self: *Database,
    arena: std.mem.Allocator,
    team_id: []const u8,
    actor_identity_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidInvitation, NotTeamOwner, UnexpectedResult })![]const TeamInvitation {
    if (!isUuid(team_id) or !isUuid(actor_identity_id)) return error.InvalidInvitation;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try requireTeamOwner(connection, self.text_type, actor_identity_id, team_id);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT id, role, created_ms, expires_ms, revoked_ms, redeemed_ms FROM team_invitations " ++
            "WHERE team_id = $1 AND created_by_identity_id = $2 ORDER BY created_ms DESC, id",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, actor_identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var invitations: std.ArrayList(TeamInvitation) = .empty;
    while (try cursor.next()) |row| {
        const id_text = row.get(0) orelse return error.UnexpectedResult;
        const role_text = row.get(1) orelse return error.UnexpectedResult;
        const role = std.meta.stringToEnum(TeamRole, role_text) orelse return error.UnexpectedResult;
        const created_ms = integerColumn(row, 2) orelse return error.UnexpectedResult;
        const expires_ms = integerColumn(row, 3) orelse return error.UnexpectedResult;
        if (!isUuid(id_text)) return error.UnexpectedResult;
        var id: [36]u8 = undefined;
        @memcpy(&id, id_text);
        try invitations.append(arena, .{
            .id = id,
            .role = role,
            .created_ms = created_ms,
            .expires_ms = expires_ms,
            .revoked = row.get(4) != null,
            .redeemed = row.get(5) != null,
            .expired = expires_ms <= now_ms,
        });
    }
    try cursor.finish();
    return invitations.items;
}

pub fn revokeTeamInvitation(
    self: *Database,
    actor_identity_id: []const u8,
    team_id: []const u8,
    invitation_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidInvitation, NotTeamOwner, UnexpectedResult })!void {
    if (!isUuid(team_id) or !isUuid(invitation_id) or !isUuid(actor_identity_id)) return error.InvalidInvitation;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try requireTeamOwner(connection, self.text_type, actor_identity_id, team_id);
    var now_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const types = [_]quarry.TypeId{ self.int_type, self.text_type, self.text_type, self.text_type };
    const statement = try connection.prepare(
        "UPDATE team_invitations SET revoked_ms = $1 WHERE id = $2 AND team_id = $3 " ++
            "AND created_by_identity_id = $4 AND revoked_ms IS NULL AND redeemed_ms IS NULL",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        textParam(self.text_type, invitation_id),
        textParam(self.text_type, team_id),
        textParam(self.text_type, actor_identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    if ((cursor.rowsAffected() orelse return error.UnexpectedResult) != 1) return error.InvalidInvitation;
}

/// Register a provider at instance, user, or team scope. The credential is
/// represented only by an opaque `secret://<UUID>` or `env://NAME` handle;
/// resolving it belongs to the daemon's trusted credential boundary.
pub fn canManageTeam(self: *Database, team_id: []const u8, identity_id: []const u8) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "SELECT role FROM team_members WHERE team_id = $1 AND identity_id = $2",
        &.{ self.text_type, self.text_type },
        null,
    );
    const params = [_]quarry.Param{ textParam(self.text_type, team_id), textParam(self.text_type, identity_id) };
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return false;
    };
    const role = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const manages = std.mem.eql(u8, role, "owner") or std.mem.eql(u8, role, "manager");
    try cursor.finish();
    return manages;
}

pub fn listTeams(
    self: *Database,
    arena: std.mem.Allocator,
    identity_id: []const u8,
) (quarry.Error || error{ InvalidTeam, UnexpectedResult })![]const Team {
    if (!isUuid(identity_id)) return error.InvalidTeam;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT t.id, t.name, tm.role FROM teams t JOIN team_members tm ON tm.team_id = t.id " ++
            "WHERE tm.identity_id = $1 ORDER BY t.name, t.id",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var teams: std.ArrayList(Team) = .empty;
    while (try cursor.next()) |row| {
        const id_text = row.get(0) orelse return error.UnexpectedResult;
        const name = row.get(1) orelse return error.UnexpectedResult;
        const role_text = row.get(2) orelse return error.UnexpectedResult;
        if (!isUuid(id_text)) return error.UnexpectedResult;
        const role = std.meta.stringToEnum(TeamRole, role_text) orelse return error.UnexpectedResult;
        var id: [36]u8 = undefined;
        @memcpy(&id, id_text);
        try teams.append(arena, .{ .id = id, .name = try arena.dupe(u8, name), .role = role });
    }
    try cursor.finish();
    return teams.items;
}

pub fn setTeamMember(
    self: *Database,
    team_id: []const u8,
    actor_identity_id: []const u8,
    identity_id: []const u8,
    role: TeamRole,
    added_ms: i64,
) (quarry.Error || error{ InvalidTeam, NotTeamOwner, UnexpectedResult })!void {
    if (!isUuid(team_id) or !isUuid(actor_identity_id) or !isUuid(identity_id) or role == .owner)
        return error.InvalidTeam;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const owner_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM team_members WHERE team_id = $1 AND identity_id = $2",
        &owner_types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotTeamOwner;
    };
    const owner_role = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const is_owner = std.mem.eql(u8, owner_role, "owner");
    try owner_cursor.finish();
    if (!is_owner) return error.NotTeamOwner;

    const identity_types = [_]quarry.TypeId{self.text_type};
    const identity_statement = try connection.prepare("SELECT id FROM identities WHERE id = $1", &identity_types, null);
    const identity_params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    if ((try identity_cursor.next()) == null) {
        try identity_cursor.finish();
        return error.InvalidTeam;
    }
    try identity_cursor.finish();

    var added_buffer: [24]u8 = undefined;
    const added_text = std.fmt.bufPrint(&added_buffer, "{d}", .{added_ms}) catch unreachable;
    const member_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.int_type,
    };
    const member_statement = try connection.prepare(
        "INSERT INTO team_members (team_id, identity_id, role, added_ms) VALUES ($1, $2, $3, $4) " ++
            "ON CONFLICT (team_id, identity_id) DO UPDATE SET role = $3, added_ms = $4 " ++
            "WHERE team_members.role <> 'owner'",
        &member_types,
        null,
    );
    const member_params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, identity_id),
        textParam(self.text_type, @tagName(role)),
        .{ .type_id = self.int_type, .format = .text, .bytes = added_text },
    };
    var member_cursor = try connection.execute(member_statement, &member_params, null);
    try member_cursor.finish();
    if ((member_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidTeam;
    try connection.commit();
}

/// Remove a non-owner's team membership. Team-derived access disappears,
/// while independent identity ACL rules remain untouched.
pub fn removeTeamMember(
    self: *Database,
    team_id: []const u8,
    actor_identity_id: []const u8,
    identity_id: []const u8,
) (quarry.Error || error{ InvalidTeam, NotTeamOwner, UnexpectedResult })!void {
    if (!isUuid(team_id) or !isUuid(actor_identity_id) or !isUuid(identity_id)) return error.InvalidTeam;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM team_members WHERE team_id = $1 AND identity_id = $2",
        &types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotTeamOwner;
    };
    const owner_role = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const is_owner = std.mem.eql(u8, owner_role, "owner");
    try owner_cursor.finish();
    if (!is_owner) return error.NotTeamOwner;

    const remove_statement = try connection.prepare(
        "DELETE FROM team_members WHERE team_id = $1 AND identity_id = $2 AND role <> 'owner'",
        &types,
        null,
    );
    const remove_params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, identity_id),
    };
    var removed = try connection.execute(remove_statement, &remove_params, null);
    try removed.finish();
    try connection.commit();
}

pub fn listTeamPeople(
    self: *Database,
    arena: std.mem.Allocator,
    team_id: []const u8,
    actor_identity_id: []const u8,
) (quarry.Error || error{ InvalidTeam, NotTeamOwner, UnexpectedResult })![]const TeamPerson {
    if (!isUuid(team_id) or !isUuid(actor_identity_id)) return error.InvalidTeam;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const owner_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM team_members WHERE team_id = $1 AND identity_id = $2",
        &owner_types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, team_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotTeamOwner;
    };
    const role_text = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const is_owner = std.mem.eql(u8, role_text, "owner");
    try owner_cursor.finish();
    if (!is_owner) return error.NotTeamOwner;

    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT i.id, i.display_name, i.email, tm.role FROM identities i " ++
            "LEFT JOIN team_members tm ON tm.identity_id = i.id AND tm.team_id = $1 " ++
            "ORDER BY i.display_name, i.id",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, team_id)};
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var people: std.ArrayList(TeamPerson) = .empty;
    while (try cursor.next()) |row| {
        const id = row.get(0) orelse return error.UnexpectedResult;
        const role_text_opt = row.get(3);
        const role = if (role_text_opt) |text|
            std.meta.stringToEnum(TeamRole, text) orelse return error.UnexpectedResult
        else
            null;
        try people.append(arena, .{
            .identity_id = try arena.dupe(u8, id),
            .display_name = try arena.dupe(u8, row.get(1) orelse ""),
            .email = try arena.dupe(u8, row.get(2) orelse ""),
            .role = role,
        });
    }
    try cursor.finish();
    return people.items;
}

fn requireTeamOwner(
    connection: *quarry.Connection,
    text_type: quarry.TypeId,
    actor_identity_id: []const u8,
    team_id: []const u8,
) (quarry.Error || error{ NotTeamOwner, UnexpectedResult })!void {
    const types = [_]quarry.TypeId{ text_type, text_type };
    const statement = try connection.prepare(
        "SELECT role FROM team_members WHERE team_id = $1 AND identity_id = $2",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(text_type, team_id),
        textParam(text_type, actor_identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return error.NotTeamOwner;
    };
    const role = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const owner = std.mem.eql(u8, role, "owner");
    try cursor.finish();
    if (!owner) return error.NotTeamOwner;
}
