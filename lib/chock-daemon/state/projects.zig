//! The projects a daemon knows, local and cloned.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const Project = state.Project;
const Database = state.Database;
const acl = @import("acl.zig");
const aclRuleId = acl.aclRuleId;
const sql = @import("sql.zig");
const textParam = sql.textParam;
const randomUuid = sql.randomUuid;
const isUuid = sql.isUuid;

/// Register an existing local directory under a daemon-owned UUID. The
/// caller verifies and canonicalizes the directory before reaching here.
/// The creator receives project access but no rights to unrelated projects.
pub fn registerLocalProject(
    self: *Database,
    io: std.Io,
    owner_identity_id: []const u8,
    name: []const u8,
    root: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{InvalidProject})![36]u8 {
    return registerProjectSource(self, io, owner_identity_id, name, "local", root, root, created_ms);
}

fn registerProjectSource(
    self: *Database,
    io: std.Io,
    owner_identity_id: []const u8,
    name: []const u8,
    source_kind: []const u8,
    source_locator: []const u8,
    execution_root: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{InvalidProject})![36]u8 {
    if (!isUuid(owner_identity_id) or name.len == 0 or name.len > 128 or
        (!std.mem.eql(u8, source_kind, "local") and !std.mem.eql(u8, source_kind, "git")) or
        source_locator.len == 0 or source_locator.len > 2048 or
        !std.fs.path.isAbsolute(execution_root) or execution_root.len == 0) return error.InvalidProject;
    var id = try randomUuid(io);
    var acl_ids: [6][36]u8 = undefined;
    const capabilities = .{ .project_view, .project_manage, .session_view, .session_prompt, .session_approve, .session_share };
    inline for (capabilities, 0..) |capability, index| {
        acl_ids[index] = aclRuleId(.{
            .resource_kind = "project",
            .resource_id = &id,
            .principal_kind = .identity,
            .principal_id = owner_identity_id,
            .capability = capability,
            .effect = .allow,
        });
    }
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const project_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type, self.text_type, self.text_type, self.int_type,
    };
    const project_insert = try connection.prepare(
        "INSERT INTO daemon_projects (id, owner_identity_id, name, source_kind, source_locator, execution_root, status, created_ms) " ++
            "VALUES ($1, $2, $3, $4, $5, $6, 'ready', $7)",
        &project_types,
        null,
    );
    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const project_params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, owner_identity_id),
        textParam(self.text_type, name),
        textParam(self.text_type, source_kind),
        textParam(self.text_type, source_locator),
        textParam(self.text_type, execution_root),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var project_cursor = try connection.execute(project_insert, &project_params, null);
    try project_cursor.finish();

    const acl_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.text_type, self.int_type,
    };
    const acl_insert = try connection.prepare(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ($1, 'project', $2, 'identity', $3, $4, 'allow', $5, $6)",
        &acl_types,
        null,
    );
    inline for (capabilities, 0..) |capability, index| {
        const acl_params = [_]quarry.Param{
            textParam(self.text_type, &acl_ids[index]),
            textParam(self.text_type, &id),
            textParam(self.text_type, owner_identity_id),
            textParam(self.text_type, @tagName(capability)),
            textParam(self.text_type, owner_identity_id),
            .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
        };
        var acl_cursor = try connection.execute(acl_insert, &acl_params, null);
        try acl_cursor.finish();
    }
    try connection.commit();
    return id;
}

pub fn registerGitProject(
    self: *Database,
    io: std.Io,
    owner_identity_id: []const u8,
    name: []const u8,
    repository_url: []const u8,
    execution_root: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{InvalidProject})![36]u8 {
    if (repository_url.len == 0 or repository_url.len > 2048 or
        !std.fs.path.isAbsolute(execution_root)) return error.InvalidProject;
    return registerProjectSource(self, io, owner_identity_id, name, "git", repository_url, execution_root, created_ms);
}

pub fn listProjects(
    self: *Database,
    arena: std.mem.Allocator,
) (quarry.Error || error{UnexpectedResult})![]const Project {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "SELECT id, name, execution_root, source_kind, source_locator, status FROM daemon_projects ORDER BY created_ms, id",
        &.{},
        null,
    );
    var cursor = try connection.execute(statement, &.{}, null);
    defer cursor.finish() catch {};
    var projects: std.ArrayList(Project) = .empty;
    while (try cursor.next()) |row| {
        const id_text = row.get(0) orelse return error.UnexpectedResult;
        const name = row.get(1) orelse return error.UnexpectedResult;
        const root = row.get(2) orelse return error.UnexpectedResult;
        const source_kind = row.get(3) orelse return error.UnexpectedResult;
        const source_locator = row.get(4) orelse return error.UnexpectedResult;
        const status = row.get(5) orelse return error.UnexpectedResult;
        if (!isUuid(id_text)) return error.UnexpectedResult;
        var id: [36]u8 = undefined;
        @memcpy(&id, id_text);
        try projects.append(arena, .{
            .id = id,
            .name = try arena.dupe(u8, name),
            .root = try arena.dupe(u8, root),
            .source_kind = try arena.dupe(u8, source_kind),
            .source_locator = try arena.dupe(u8, source_locator),
            .status = try arena.dupe(u8, status),
        });
    }
    try cursor.finish();
    return projects.items;
}

/// Reversibly archive or restore a project. Archiving leaves workspace
/// files, sessions, and ACL history untouched; it only prevents new
/// service-managed sessions from being created from that project.
pub fn setProjectArchived(
    self: *Database,
    actor_identity_id: []const u8,
    project_id: []const u8,
    archived: bool,
) (quarry.Error || error{ InvalidProject, InvalidAclState, NotProjectManager, UnexpectedResult })!void {
    if (!isUuid(project_id)) return error.InvalidProject;
    if (!try self.authorize(actor_identity_id, "project", project_id, .project_manage))
        return error.NotProjectManager;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "UPDATE daemon_projects SET status = $1 WHERE id = $2 AND status IN ('ready', 'archived')",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, if (archived) "archived" else "ready"),
        textParam(self.text_type, project_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    if ((cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidProject;
}

/// Only registered projects in the ready state accept new service-managed
/// sessions. Existing transcripts and sessions remain available after
/// their project is archived.
pub fn projectAcceptsNewSessions(
    self: *Database,
    execution_root: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "SELECT status FROM daemon_projects WHERE execution_root = $1",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, execution_root)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return false;
    };
    const status = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const ready = std.mem.eql(u8, status, "ready");
    try cursor.finish();
    return ready;
}

pub fn projectIdForRoot(self: *Database, root: []const u8) (quarry.Error || error{UnexpectedResult})!?[36]u8 {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT id FROM daemon_projects WHERE execution_root = $1 ORDER BY id LIMIT 1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, root)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return null;
    };
    const id_text = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    if (!isUuid(id_text)) {
        try cursor.finish();
        return error.UnexpectedResult;
    }
    var id: [36]u8 = undefined;
    @memcpy(&id, id_text);
    try cursor.finish();
    return id;
}
