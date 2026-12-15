//! The access control list. It is deny by default, and a matching deny always wins.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const MemberRole = state.MemberRole;
const PrincipalKind = state.PrincipalKind;
const Effect = state.Effect;
const Capability = state.Capability;
const Rule = state.Rule;
const AclRecord = state.AclRecord;
const Actor = state.Actor;
const Team = state.Team;
const Database = state.Database;
const sql = @import("sql.zig");
const textParam = sql.textParam;
const uuidText = sql.uuidText;
const isUuid = sql.isUuid;

/// ACLs are deny by default. A matching deny beats every matching allow;
/// instance administrators are the only bypass and are assigned explicitly.
pub fn authorized(
    actor: Actor,
    rules: []const Rule,
    resource_kind: []const u8,
    resource_id: []const u8,
    capability: Capability,
) bool {
    if (actor.instance_admin) return true;
    var allowed = false;
    for (rules) |rule| {
        if (!std.mem.eql(u8, rule.resource_kind, resource_kind) or
            !std.mem.eql(u8, rule.resource_id, resource_id) or
            rule.capability != capability or
            !matchesPrincipal(rule, actor)) continue;
        if (rule.effect == .deny) return false;
        allowed = true;
    }
    return allowed;
}

fn matchesPrincipal(rule: Rule, actor: Actor) bool {
    return switch (rule.principal_kind) {
        .everyone => true,
        .identity => std.mem.eql(u8, rule.principal_id, actor.identity_id),
        .team => for (actor.team_ids) |team_id| {
            if (std.mem.eql(u8, rule.principal_id, team_id)) break true;
        } else false,
    };
}

pub fn aclManageCapability(resource_kind: []const u8) ?Capability {
    if (std.mem.eql(u8, resource_kind, "team")) return .team_manage;
    if (std.mem.eql(u8, resource_kind, "project")) return .project_manage;
    if (std.mem.eql(u8, resource_kind, "session")) return .session_share;
    if (std.mem.eql(u8, resource_kind, "provider")) return .provider_manage;
    return null;
}

fn validCapabilityForResource(resource_kind: []const u8, capability: Capability) bool {
    if (std.mem.eql(u8, resource_kind, "team")) return capability == .team_manage;
    if (std.mem.eql(u8, resource_kind, "project")) return capability == .project_view or capability == .project_manage or capability == .session_view or capability == .session_prompt or capability == .session_approve or capability == .session_share;
    if (std.mem.eql(u8, resource_kind, "session")) return capability == .session_view or capability == .session_prompt or capability == .session_approve or capability == .session_share;
    if (std.mem.eql(u8, resource_kind, "provider")) return capability == .provider_use or capability == .provider_manage;
    return false;
}

pub fn roleGrants(role: MemberRole, capability: Capability) bool {
    return switch (role) {
        .owner => capability == .session_view or capability == .session_prompt or
            capability == .session_approve or capability == .session_share,
        .editor => capability == .session_view or capability == .session_prompt or
            capability == .session_approve,
        .viewer => capability == .session_view,
    };
}

/// The database belongs to the daemon process and closes after its connection
/// threads have stopped. Keeping Quarry behind this type prevents command code
/// Evaluate the persisted ACL set for a resource. Team membership is read
/// from daemon state, not accepted from an untrusted request. A principal
/// with an unknown identity is always denied.
pub fn authorize(
    self: *Database,
    identity_id: []const u8,
    resource_kind: []const u8,
    resource_id: []const u8,
    capability: Capability,
) (quarry.Error || error{InvalidAclState})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);

    const text_type = self.text_type;
    const identity_types = [_]quarry.TypeId{text_type};
    const identity_statement = try connection.prepare(
        "SELECT instance_role FROM identities WHERE id = $1",
        &identity_types,
        null,
    );
    const identity_params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    const identity_row = (try identity_cursor.next()) orelse {
        try identity_cursor.finish();
        return false;
    };
    const role = identity_row.get(0) orelse {
        try identity_cursor.finish();
        return error.InvalidAclState;
    };
    const is_admin = std.mem.eql(u8, role, "instance_admin");
    try identity_cursor.finish();
    if (is_admin) return true;

    const types = [_]quarry.TypeId{ text_type, text_type, text_type, text_type, text_type };
    const statement = try connection.prepare(
        "SELECT effect FROM acl_rules WHERE resource_kind = $1 AND (resource_id = $2 OR resource_id = '*') " ++
            "AND capability = $3 AND principal_kind = 'everyone' " ++
            "UNION ALL SELECT effect FROM acl_rules WHERE resource_kind = $1 " ++
            "AND (resource_id = $2 OR resource_id = '*') AND capability = $3 AND principal_kind = 'identity' " ++
            "AND principal_id = $4 UNION ALL SELECT ar.effect FROM acl_rules ar " ++
            "JOIN team_members tm ON tm.team_id = ar.principal_id " ++
            "WHERE ar.resource_kind = $1 AND (ar.resource_id = $2 OR ar.resource_id = '*') " ++
            "AND ar.capability = $3 AND ar.principal_kind = 'team' " ++
            "AND tm.identity_id = $5",
        &types,
        null,
    );
    const parameters = [_]quarry.Param{
        textParam(self.text_type, resource_kind),
        textParam(self.text_type, resource_id),
        textParam(self.text_type, @tagName(capability)),
        textParam(self.text_type, identity_id),
        textParam(self.text_type, identity_id),
    };
    var cursor = try connection.execute(statement, &parameters, null);
    var allowed = false;
    while (try cursor.next()) |row| {
        const effect = row.get(0) orelse {
            try cursor.finish();
            return error.InvalidAclState;
        };
        if (std.mem.eql(u8, effect, "deny")) {
            try cursor.finish();
            return false;
        }
        if (std.mem.eql(u8, effect, "allow")) {
            allowed = true;
        } else {
            try cursor.finish();
            return error.InvalidAclState;
        }
    }
    try cursor.finish();
    return allowed;
}

/// Return the ACL rows for one resource only to a principal that can
/// administer that resource. A listing is itself privileged state.
pub fn listAclRules(
    self: *Database,
    arena: std.mem.Allocator,
    actor_identity_id: []const u8,
    resource_kind: []const u8,
    resource_id: []const u8,
) (quarry.Error || error{ InvalidAclRule, InvalidAclState, NotAclManager, UnexpectedResult })![]const AclRecord {
    const manage = aclManageCapability(resource_kind) orelse return error.InvalidAclRule;
    if (!try self.authorize(actor_identity_id, resource_kind, resource_id, manage))
        return error.NotAclManager;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT id, principal_kind, principal_id, capability, effect FROM acl_rules " ++
            "WHERE resource_kind = $1 AND resource_id = $2 ORDER BY principal_kind, principal_id, capability",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, resource_kind),
        textParam(self.text_type, resource_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var rows: std.ArrayList(AclRecord) = .empty;
    while (try cursor.next()) |row| {
        const id_text = row.get(0) orelse return error.UnexpectedResult;
        const principal_kind_text = row.get(1) orelse return error.UnexpectedResult;
        const principal_id = row.get(2) orelse "";
        const capability_text = row.get(3) orelse return error.UnexpectedResult;
        const effect_text = row.get(4) orelse return error.UnexpectedResult;
        if (!isUuid(id_text)) return error.UnexpectedResult;
        var id: [36]u8 = undefined;
        @memcpy(&id, id_text);
        try rows.append(arena, .{ .id = id, .rule = .{
            .resource_kind = try arena.dupe(u8, resource_kind),
            .resource_id = try arena.dupe(u8, resource_id),
            .principal_kind = std.meta.stringToEnum(PrincipalKind, principal_kind_text) orelse return error.UnexpectedResult,
            .principal_id = try arena.dupe(u8, principal_id),
            .capability = std.meta.stringToEnum(Capability, capability_text) orelse return error.UnexpectedResult,
            .effect = std.meta.stringToEnum(Effect, effect_text) orelse return error.UnexpectedResult,
        } });
    }
    try cursor.finish();
    return rows.items;
}

/// Replace the one rule for a resource/principal/capability tuple. The
/// caller must already manage the resource; arbitrary identity UUIDs and
/// provider group claims are never accepted as principals.
pub fn setAclRule(
    self: *Database,
    actor_identity_id: []const u8,
    rule: Rule,
    created_ms: i64,
) (quarry.Error || error{ InvalidAclRule, InvalidAclState, NotAclManager, UnexpectedResult })![36]u8 {
    const manage = aclManageCapability(rule.resource_kind) orelse return error.InvalidAclRule;
    if (rule.resource_id.len == 0 or rule.resource_id.len > 128 or
        !validCapabilityForResource(rule.resource_kind, rule.capability)) return error.InvalidAclRule;
    if (rule.principal_kind == .everyone) {
        if (rule.principal_id.len != 0) return error.InvalidAclRule;
    } else if (!isUuid(rule.principal_id)) return error.InvalidAclRule;
    if (!try self.authorize(actor_identity_id, rule.resource_kind, rule.resource_id, manage))
        return error.NotAclManager;
    if (!try aclResourceExists(self, rule.resource_kind, rule.resource_id) or
        !try aclPrincipalExists(self, rule.principal_kind, rule.principal_id)) return error.InvalidAclRule;

    const id = aclRuleId(rule);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};
    const remove_old = try connection.prepare(
        "DELETE FROM acl_rules WHERE resource_kind = $1 AND resource_id = $2 AND principal_kind = $3 " ++
            "AND COALESCE(principal_id, '') = $4 AND capability = $5 AND id <> $6",
        &.{ self.text_type, self.text_type, self.text_type, self.text_type, self.text_type, self.text_type },
        null,
    );
    const key_params = [_]quarry.Param{
        textParam(self.text_type, rule.resource_kind),
        textParam(self.text_type, rule.resource_id),
        textParam(self.text_type, @tagName(rule.principal_kind)),
        textParam(self.text_type, rule.principal_id),
        textParam(self.text_type, @tagName(rule.capability)),
        textParam(self.text_type, &id),
    };
    var remove_cursor = try connection.execute(remove_old, &key_params, null);
    try remove_cursor.finish();

    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const insert_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.int_type,
    };
    const insert = try connection.prepare(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) " ++
            "ON CONFLICT (id) DO UPDATE SET effect = excluded.effect, " ++
            "created_by_identity_id = excluded.created_by_identity_id, created_ms = excluded.created_ms",
        &insert_types,
        null,
    );
    const insert_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, rule.resource_kind),
        textParam(self.text_type, rule.resource_id),
        textParam(self.text_type, @tagName(rule.principal_kind)),
        if (rule.principal_kind == .everyone) .{ .type_id = self.text_type, .format = .text, .bytes = null } else textParam(self.text_type, rule.principal_id),
        textParam(self.text_type, @tagName(rule.capability)),
        textParam(self.text_type, @tagName(rule.effect)),
        textParam(self.text_type, actor_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var insert_cursor = try connection.execute(insert, &insert_params, null);
    try insert_cursor.finish();
    try connection.commit();
    return id;
}

pub fn removeAclRule(
    self: *Database,
    actor_identity_id: []const u8,
    rule_id: []const u8,
) (quarry.Error || error{ InvalidAclRule, InvalidAclState, NotAclManager, UnexpectedResult })!bool {
    if (!isUuid(rule_id)) return error.InvalidAclRule;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT resource_kind, resource_id, capability FROM acl_rules WHERE id = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, rule_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return false;
    };
    const kind = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const resource_id = row.get(1) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const capability_text = row.get(2) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const manage = aclManageCapability(kind) orelse {
        try cursor.finish();
        return error.InvalidAclRule;
    };
    const copied_kind = try self.gpa.dupe(u8, kind);
    defer self.gpa.free(copied_kind);
    const copied_resource = try self.gpa.dupe(u8, resource_id);
    defer self.gpa.free(copied_resource);
    _ = std.meta.stringToEnum(Capability, capability_text) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    try cursor.finish();
    if (!try self.authorize(actor_identity_id, copied_kind, copied_resource, manage)) return error.NotAclManager;
    const deletion = try connection.prepare("DELETE FROM acl_rules WHERE id = $1", &types, null);
    var deleted = try connection.execute(deletion, &params, null);
    try deleted.finish();
    return (deleted.rowsAffected() orelse return error.UnexpectedResult) == 1;
}

fn aclResourceExists(self: *Database, resource_kind: []const u8, resource_id: []const u8) (quarry.Error || error{UnexpectedResult})!bool {
    if (std.mem.eql(u8, resource_id, "*") and std.mem.eql(u8, resource_kind, "provider")) return true;
    const table = if (std.mem.eql(u8, resource_kind, "project")) "daemon_projects" else if (std.mem.eql(u8, resource_kind, "team")) "teams" else if (std.mem.eql(u8, resource_kind, "session")) "daemon_sessions" else if (std.mem.eql(u8, resource_kind, "provider")) "llm_providers" else return false;
    const query = try std.fmt.allocPrint(self.gpa, "SELECT id FROM {s} WHERE id = $1", .{table});
    defer self.gpa.free(query);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(query, &[_]quarry.TypeId{self.text_type}, null);
    const params = [_]quarry.Param{textParam(self.text_type, resource_id)};
    var cursor = try connection.execute(statement, &params, null);
    const found = (try cursor.next()) != null;
    try cursor.finish();
    return found;
}

fn aclPrincipalExists(self: *Database, kind: PrincipalKind, principal_id: []const u8) (quarry.Error || error{UnexpectedResult})!bool {
    if (kind == .everyone) return principal_id.len == 0;
    if (!isUuid(principal_id)) return false;
    const table = if (kind == .identity) "identities" else "teams";
    const query = try std.fmt.allocPrint(self.gpa, "SELECT id FROM {s} WHERE id = $1", .{table});
    defer self.gpa.free(query);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(query, &[_]quarry.TypeId{self.text_type}, null);
    const params = [_]quarry.Param{textParam(self.text_type, principal_id)};
    var cursor = try connection.execute(statement, &params, null);
    const found = (try cursor.next()) != null;
    try cursor.finish();
    return found;
}

/// A stable RFC 9562 version-8 UUID names an ACL slot, so replacing a rule is
/// one primary-key upsert even when two database connections race.
pub fn aclRuleId(rule: Rule) [36]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for ([_][]const u8{
        rule.resource_kind,
        rule.resource_id,
        @tagName(rule.principal_kind),
        rule.principal_id,
        @tagName(rule.capability),
    }) |part| {
        hasher.update(part);
        hasher.update(&.{0});
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var bytes: [16]u8 = digest[0..16].*;
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    return uuidText(bytes);
}

test "a wildcard project is not a directory, and an administrator is never denied one" {
    const gpa = std.testing.allocator;
    var server = try quarry.sqlite.testing.Server.start(gpa, std.testing.io, .{});
    defer server.deinit();
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    var database = try Database.open(gpa, std.testing.io, server.url, &environ, 1, .{});
    defer database.close();

    const admin = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "admin",
        .email = "admin@example.test",
        .payload = "{}",
    }, "Admin", .admin, 1);
    defer gpa.free(admin.instance_role);
    const member = try database.resolveIdentity(gpa, std.testing.io, "https://id.example", .{
        .subject = "member",
        .email = "member@example.test",
        .payload = "{}",
    }, "Member", .keep, 2);
    defer gpa.free(member.instance_role);
    const admin_login = try database.createLoginSession(std.testing.io, &admin.id, 3, 1000);
    const member_login = try database.createLoginSession(std.testing.io, &member.id, 3, 1000);

    // The first page a browser asks for names every project and no directory, and the
    // directory this was started for can name no project at all.
    try std.testing.expectEqual(@as(?bool, true), try database.authorizeLoginSession(
        gpa,
        &admin_login.token,
        4,
        "project",
        "*",
        .project_view,
    ));
    try std.testing.expectEqual(@as(?bool, true), try database.authorizeLoginSession(
        gpa,
        &admin_login.token,
        4,
        "project",
        "/home/nobody/work",
        .project_view,
    ));
    try std.testing.expectEqual(@as(?bool, false), try database.authorizeLoginSession(
        gpa,
        &member_login.token,
        4,
        "project",
        "*",
        .project_view,
    ));

    const connection = try database.pool.acquire();
    var cursor = try connection.exec(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ('every-project-view', 'project', '*', 'everyone', NULL, 'project_view', 'allow', 'test', 5)",
        null,
    );
    try cursor.finish();
    database.pool.release(connection);
    try std.testing.expectEqual(@as(?bool, true), try database.authorizeLoginSession(
        gpa,
        &member_login.token,
        6,
        "project",
        "*",
        .project_view,
    ));
}

test "ACL is deny by default and a matching deny wins" {
    const actor: Actor = .{ .identity_id = "person-1", .team_ids = &.{"team-1"} };
    try std.testing.expect(!authorized(actor, &.{}, "provider", "provider-1", .provider_use));
    try std.testing.expect(authorized(actor, &.{.{
        .resource_kind = "provider",
        .resource_id = "provider-1",
        .principal_kind = .team,
        .principal_id = "team-1",
        .capability = .provider_use,
        .effect = .allow,
    }}, "provider", "provider-1", .provider_use));
    try std.testing.expect(!authorized(actor, &.{
        .{
            .resource_kind = "provider",
            .resource_id = "provider-1",
            .principal_kind = .everyone,
            .capability = .provider_use,
            .effect = .allow,
        },
        .{
            .resource_kind = "provider",
            .resource_id = "provider-1",
            .principal_kind = .identity,
            .principal_id = "person-1",
            .capability = .provider_use,
            .effect = .deny,
        },
    }, "provider", "provider-1", .provider_use));
    try std.testing.expect(authorized(.{ .identity_id = "admin", .instance_admin = true }, &.{}, "provider", "provider-1", .provider_manage));
}
