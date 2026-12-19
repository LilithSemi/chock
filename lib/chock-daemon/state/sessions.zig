//! Session records: who owns one, which machine runs it, and who may watch.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const MemberRole = state.MemberRole;
const SessionMember = state.SessionMember;
const SessionPerson = state.SessionPerson;
const SessionPresence = state.SessionPresence;
const session_presence_ttl_ms = state.session_presence_ttl_ms;
const Database = state.Database;
const SessionPlacement = state.SessionPlacement;
const SessionHostLease = state.SessionHostLease;
const logins = @import("logins.zig");
const validWorkerSessionId = logins.validWorkerSessionId;
const projects = @import("projects.zig");
const sql = @import("sql.zig");
const textParam = sql.textParam;
const integerColumn = sql.integerColumn;
const isUuid = sql.isUuid;

/// Persist the daemon's session-to-project mapping and its creator's owner
/// membership. The transcript keeps its existing session identifier; the
/// project relationship always uses the daemon's UUID.
pub fn registerSession(
    self: *Database,
    owner_identity_id: []const u8,
    project_root: []const u8,
    session_id: []const u8,
    placement: SessionPlacement,
    created_ms: i64,
) (quarry.Error || error{ InvalidSession, UnexpectedResult })!void {
    var stage: []const u8 = "input validation";
    registerSessionInner(self, owner_identity_id, project_root, session_id, placement, created_ms, &stage) catch |err| {
        if (err == error.ServerError)
            std.log.err("session registration failed during {s}", .{stage});
        return err;
    };
}

fn registerSessionInner(
    self: *Database,
    owner_identity_id: []const u8,
    project_root: []const u8,
    session_id: []const u8,
    placement: SessionPlacement,
    created_ms: i64,
    stage: *[]const u8,
) (quarry.Error || error{ InvalidSession, UnexpectedResult })!void {
    if (!isUuid(owner_identity_id) or
        session_id.len == 0 or session_id.len > 128) return error.InvalidSession;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    stage.* = "begin";
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    // Serialize session registration with archive/restore updates. The
    // matched no-op update acquires the project row's write lock on
    // PostgreSQL and the database write lock on SQLite, keeping the
    // status check and session insert in one ordering boundary.
    stage.* = "project gate";
    const project_gate = try connection.prepare(
        "UPDATE daemon_projects SET status = 'ready' WHERE execution_root = $1 AND status = 'ready'",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    const project_gate_params = [_]quarry.Param{textParam(self.text_type, project_root)};
    var project_gate_cursor = try connection.execute(project_gate, &project_gate_params, null);
    try project_gate_cursor.finish();
    if ((project_gate_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidSession;

    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const session_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type, self.int_type,
    };
    stage.* = "session row insert";
    const session_insert = try connection.prepare(
        "INSERT INTO daemon_sessions (id, owner_identity_id, placement, project_id, created_ms) " ++
            "SELECT $1, $2, $3, id, $5 FROM daemon_projects " ++
            "WHERE execution_root = $4 AND status = 'ready'",
        &session_types,
        null,
    );
    const session_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, owner_identity_id),
        textParam(self.text_type, @tagName(placement)),
        textParam(self.text_type, project_root),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var session_cursor = try connection.execute(session_insert, &session_params, null);
    try session_cursor.finish();
    if ((session_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.InvalidSession;

    const member_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.int_type,
    };
    stage.* = "owner membership insert";
    const member_insert = try connection.prepare(
        "INSERT INTO session_members (session_id, identity_id, role, added_by_identity_id, added_ms) " ++
            "VALUES ($1, $2, 'owner', $3, $4)",
        &member_types,
        null,
    );
    const member_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, owner_identity_id),
        textParam(self.text_type, owner_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var member_cursor = try connection.execute(member_insert, &member_params, null);
    try member_cursor.finish();
    stage.* = "commit";
    try connection.commit();
}

/// Compensate a failed filesystem session creation. This removes only the
/// registry row and dependent access state created for that session; it
/// never touches transcript files.
pub fn unregisterSession(
    self: *Database,
    owner_identity_id: []const u8,
    session_id: []const u8,
) (quarry.Error || error{ InvalidSession, UnexpectedResult })!bool {
    if (!isUuid(owner_identity_id) or session_id.len == 0 or session_id.len > 128)
        return error.InvalidSession;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const check_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const check = try connection.prepare(
        "SELECT id FROM daemon_sessions WHERE id = $1 AND owner_identity_id = $2",
        &check_types,
        null,
    );
    const check_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, owner_identity_id),
    };
    var check_cursor = try connection.execute(check, &check_params, null);
    const found = (try check_cursor.next()) != null;
    try check_cursor.finish();
    if (!found) {
        try connection.commit();
        return false;
    }

    const child_types = [_]quarry.TypeId{self.text_type};
    for ([_][]const u8{
        "DELETE FROM session_hosts WHERE session_id = $1",
        "DELETE FROM session_members WHERE session_id = $1",
        "DELETE FROM acl_rules WHERE resource_kind = 'session' AND resource_id = $1",
    }) |statement| {
        const child = try connection.prepare(statement, &child_types, null);
        const child_params = [_]quarry.Param{textParam(self.text_type, session_id)};
        var child_cursor = try connection.execute(child, &child_params, null);
        try child_cursor.finish();
    }
    const delete = try connection.prepare(
        "DELETE FROM daemon_sessions WHERE id = $1 AND owner_identity_id = $2",
        &check_types,
        null,
    );
    var delete_cursor = try connection.execute(delete, &check_params, null);
    try delete_cursor.finish();
    const removed = (delete_cursor.rowsAffected() orelse return error.UnexpectedResult) == 1;
    try connection.commit();
    return removed;
}

/// Verify the caller's project locator is the project bound to a registered
/// session. The session ID alone is not a project authorization boundary.
pub fn sessionBelongsToProject(
    self: *Database,
    session_id: []const u8,
    project_root: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    const project_id = try projects.projectIdForRoot(self, project_root) orelse return false;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT id FROM daemon_sessions WHERE id = $1 AND project_id = $2",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, &project_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    const found = (try cursor.next()) != null;
    try cursor.finish();
    return found;
}

/// Return the execution placement recorded when this session was created.
/// Callers must not infer placement from the currently connected host.
pub fn sessionPlacement(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!?SessionPlacement {
    if (session_id.len == 0 or session_id.len > 128) return null;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT placement FROM daemon_sessions WHERE id = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return null;
    };
    const text = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const placement = if (std.mem.eql(u8, text, "client_busy"))
        SessionPlacement.client
    else
        std.meta.stringToEnum(SessionPlacement, text) orelse {
            try cursor.finish();
            return error.UnexpectedResult;
        };
    try cursor.finish();
    return placement;
}

/// Only the owner of a client-placed session may provision a worker
/// credential for it. Membership can grant collaboration, not execution
/// host ownership.
pub fn isClientSessionOwner(
    self: *Database,
    session_id: []const u8,
    identity_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    if (!validWorkerSessionId(session_id) or !isUuid(identity_id)) return false;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const statement = try connection.prepare(
        "SELECT id FROM daemon_sessions WHERE id = $1 AND owner_identity_id = $2 AND placement IN ('client', 'client_busy')",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    const found = (try cursor.next()) != null;
    try cursor.finish();
    return found;
}

/// Admit one client-hosted turn at a time. This keeps a prompt appended
/// while its worker is running from being ordered ahead of that turn's
/// assistant output in the canonical event log.
pub fn beginClientTurn(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    if (session_id.len == 0 or session_id.len > 128) return false;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "UPDATE daemon_sessions SET placement = 'client_busy' WHERE id = $1 AND placement = 'client'",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    return (cursor.rowsAffected() orelse return error.UnexpectedResult) == 1;
}

/// The worker calls this only after its terminal turn event is durably
/// appended. A worker restart can continue the busy turn from the log.
pub fn finishClientTurn(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    if (session_id.len == 0 or session_id.len > 128) return false;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const statement = try connection.prepare(
        "UPDATE daemon_sessions SET placement = 'client' WHERE id = $1 AND placement = 'client_busy'",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    return (cursor.rowsAffected() orelse return error.UnexpectedResult) == 1;
}

/// Complete a client turn and fence every request carrying the generation
/// that ran it. A host may claim the next generation after it observes the
/// terminal event, but delayed writes from the completed turn cannot land
/// after a later prompt opens a new busy window.
pub fn finishClientTurnAndFenceHost(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};
    const types = [_]quarry.TypeId{self.text_type};
    const finish_statement = try connection.prepare(
        "UPDATE daemon_sessions SET placement = 'client' WHERE id = $1 AND placement = 'client_busy'",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var finish_cursor = try connection.execute(finish_statement, &params, null);
    try finish_cursor.finish();
    if ((finish_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1) {
        try connection.commit();
        return false;
    }
    const fence_statement = try connection.prepare(
        "UPDATE session_hosts SET lease_generation = lease_generation + 1 WHERE session_id = $1 AND placement = 'client'",
        &types,
        null,
    );
    var fence_cursor = try connection.execute(fence_statement, &params, null);
    try fence_cursor.finish();
    if ((fence_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.UnexpectedResult;
    try connection.commit();
    return true;
}

/// Check the serialization marker while holding the session log lock.
/// Worker event ingress uses this immediately before appending so a
/// terminal event can close the turn before another event acquires the log.
pub fn clientTurnActive(
    self: *Database,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!bool {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT id FROM daemon_sessions WHERE id = $1 AND placement = 'client_busy'",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    const active = (try cursor.next()) != null;
    try cursor.finish();
    return active;
}

/// Resolve the daemon-side execution root only after the session UUID has
/// been looked up through its registered project relationship.
pub fn projectRootForSession(
    self: *Database,
    arena: std.mem.Allocator,
    session_id: []const u8,
) (quarry.Error || error{UnexpectedResult})!?[]const u8 {
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT p.execution_root FROM daemon_sessions ds JOIN daemon_projects p ON p.id = ds.project_id WHERE ds.id = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse {
        try cursor.finish();
        return null;
    };
    const root = row.get(0) orelse {
        try cursor.finish();
        return error.UnexpectedResult;
    };
    const copy = try arena.dupe(u8, root);
    try cursor.finish();
    return copy;
}

/// Assign the single executor for a registered session. Only its owner
/// may assign a host. An active lease cannot be stolen; an expired lease
/// is taken over with a strictly larger generation.
pub fn claimSessionHost(
    self: *Database,
    session_id: []const u8,
    actor_identity_id: []const u8,
    placement: SessionPlacement,
    host_id: []const u8,
    now_ms: i64,
    lease_ms: i64,
) (quarry.Error || error{ InvalidHostLease, NotSessionOwner, SessionLeaseHeld, UnexpectedResult })!SessionHostLease {
    if (session_id.len == 0 or session_id.len > 128 or !isUuid(actor_identity_id) or
        !isUuid(host_id) or lease_ms <= 0 or lease_ms > 5 * 60 * std.time.ms_per_min)
        return error.InvalidHostLease;
    const expires_ms = std.math.add(i64, now_ms, lease_ms) catch return error.InvalidHostLease;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const pair_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM session_members WHERE session_id = $1 AND identity_id = $2",
        &pair_types,
        null,
    );
    const pair_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &pair_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotSessionOwner;
    };
    const role = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const is_owner = std.mem.eql(u8, role, "owner");
    try owner_cursor.finish();
    if (!is_owner) return error.NotSessionOwner;

    const session_statement = try connection.prepare(
        "SELECT placement FROM daemon_sessions WHERE id = $1",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    const session_params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var session_cursor = try connection.execute(session_statement, &session_params, null);
    const session_row = (try session_cursor.next()) orelse {
        try session_cursor.finish();
        return error.InvalidHostLease;
    };
    const session_placement = session_row.get(0) orelse {
        try session_cursor.finish();
        return error.UnexpectedResult;
    };
    const placement_matches = std.mem.eql(u8, session_placement, @tagName(placement)) or
        (placement == .client and std.mem.eql(u8, session_placement, "client_busy"));
    try session_cursor.finish();
    if (!placement_matches) return error.InvalidHostLease;

    var generation: u64 = 1;
    const host_statement = try connection.prepare(
        "SELECT placement, host_id, CAST(lease_generation AS TEXT), CAST(lease_expires_ms AS TEXT) " ++
            "FROM session_hosts WHERE session_id = $1",
        &[_]quarry.TypeId{self.text_type},
        null,
    );
    var host_cursor = try connection.execute(host_statement, &session_params, null);
    if (try host_cursor.next()) |host_row| {
        const had_placement = host_row.get(0) orelse {
            try host_cursor.finish();
            return error.UnexpectedResult;
        };
        const host_placement_matches = std.mem.eql(u8, had_placement, @tagName(placement));
        const had_host = host_row.get(1) orelse {
            try host_cursor.finish();
            return error.UnexpectedResult;
        };
        const same_host = std.mem.eql(u8, had_host, host_id);
        const generation_text = host_row.get(2) orelse {
            try host_cursor.finish();
            return error.UnexpectedResult;
        };
        const had_generation = std.fmt.parseInt(u64, generation_text, 10) catch {
            try host_cursor.finish();
            return error.UnexpectedResult;
        };
        const expiration = if (host_row.get(3)) |text|
            std.fmt.parseInt(i64, text, 10) catch {
                try host_cursor.finish();
                return error.UnexpectedResult;
            }
        else
            0;
        if (!host_placement_matches) {
            try host_cursor.finish();
            return error.InvalidHostLease;
        }
        if (expiration > now_ms and !same_host) {
            try host_cursor.finish();
            return error.SessionLeaseHeld;
        }
        generation = if (expiration > now_ms) had_generation else std.math.add(u64, had_generation, 1) catch {
            try host_cursor.finish();
            return error.InvalidHostLease;
        };
    }
    try host_cursor.finish();

    var expires_buffer: [24]u8 = undefined;
    var generation_buffer: [24]u8 = undefined;
    var now_buffer: [24]u8 = undefined;
    const expires_text = std.fmt.bufPrint(&expires_buffer, "{d}", .{expires_ms}) catch unreachable;
    const generation_text = std.fmt.bufPrint(&generation_buffer, "{d}", .{generation}) catch unreachable;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const upsert_types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.int_type, self.int_type, self.int_type };
    const upsert = try connection.prepare(
        "INSERT INTO session_hosts (session_id, placement, host_id, lease_generation, lease_expires_ms) " ++
            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (session_id) DO UPDATE SET " ++
            "placement = $2, host_id = $3, lease_generation = $4, lease_expires_ms = $5 " ++
            "WHERE session_hosts.host_id = $3 OR session_hosts.lease_expires_ms <= $6",
        &upsert_types,
        null,
    );
    const upsert_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, @tagName(placement)),
        textParam(self.text_type, host_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = generation_text },
        .{ .type_id = self.int_type, .format = .text, .bytes = expires_text },
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var upsert_cursor = try connection.execute(upsert, &upsert_params, null);
    try upsert_cursor.finish();
    if ((upsert_cursor.rowsAffected() orelse return error.UnexpectedResult) != 1)
        return error.SessionLeaseHeld;
    try connection.commit();
    return .{ .generation = generation, .expires_ms = expires_ms };
}

/// Release only the lease still held by this host generation. A stale host
/// cannot release a replacement's lease.
pub fn releaseSessionHost(
    self: *Database,
    session_id: []const u8,
    actor_identity_id: []const u8,
    host_id: []const u8,
    generation: u64,
    now_ms: i64,
) (quarry.Error || error{UnexpectedResult})!bool {
    if (session_id.len == 0 or session_id.len > 128 or !isUuid(actor_identity_id) or !isUuid(host_id)) return false;
    var now_buffer: [24]u8 = undefined;
    var generation_buffer: [24]u8 = undefined;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const generation_text = std.fmt.bufPrint(&generation_buffer, "{d}", .{generation}) catch unreachable;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.int_type, self.text_type, self.text_type, self.int_type, self.text_type };
    const statement = try connection.prepare(
        "UPDATE session_hosts SET lease_expires_ms = $1 WHERE session_id = $2 AND host_id = $3 " ++
            "AND lease_generation = $4 AND lease_expires_ms > $1 AND EXISTS (" ++
            "SELECT 1 FROM session_members WHERE session_id = $2 AND identity_id = $5 AND role = 'owner')",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
        textParam(self.text_type, session_id),
        textParam(self.text_type, host_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = generation_text },
        textParam(self.text_type, actor_identity_id),
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
    return (cursor.rowsAffected() orelse return error.UnexpectedResult) == 1;
}

/// Check the fencing token on every worker request. A claimed UUID alone
/// is not proof of ownership: replacement workers carry a larger
/// generation, and expired generations stop authorizing writes.
pub fn sessionHostMatches(
    self: *Database,
    session_id: []const u8,
    actor_identity_id: []const u8,
    placement: SessionPlacement,
    host_id: []const u8,
    generation: u64,
    now_ms: i64,
) (quarry.Error || error{UnexpectedResult})!bool {
    if (session_id.len == 0 or session_id.len > 128 or
        !isUuid(actor_identity_id) or !isUuid(host_id) or generation == 0) return false;
    var generation_buffer: [24]u8 = undefined;
    var now_buffer: [24]u8 = undefined;
    const generation_text = std.fmt.bufPrint(&generation_buffer, "{d}", .{generation}) catch unreachable;
    const now_text = std.fmt.bufPrint(&now_buffer, "{d}", .{now_ms}) catch unreachable;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type, self.text_type, self.text_type, self.int_type, self.int_type };
    const statement = try connection.prepare(
        "SELECT sh.session_id FROM session_hosts sh " ++
            "JOIN daemon_sessions ds ON ds.id = sh.session_id " ++
            "JOIN session_members sm ON sm.session_id = sh.session_id " ++
            "WHERE sh.session_id = $1 AND sm.identity_id = $2 AND sm.role = 'owner' " ++
            "AND sh.placement = $3 AND (ds.placement = $3 OR (ds.placement = 'client_busy' AND $3 = 'client')) AND sh.host_id = $4 " ++
            "AND sh.lease_generation = $5 AND sh.lease_expires_ms > $6",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, actor_identity_id),
        textParam(self.text_type, @tagName(placement)),
        textParam(self.text_type, host_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = generation_text },
        .{ .type_id = self.int_type, .format = .text, .bytes = now_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    const matched = (try cursor.next()) != null;
    try cursor.finish();
    return matched;
}

/// Share a registered session with another authenticated identity. Only
/// an owner can add or change a member; an existing owner cannot be
/// replaced or downgraded by this operation.
pub fn setSessionMember(
    self: *Database,
    session_id: []const u8,
    actor_identity_id: []const u8,
    identity_id: []const u8,
    role: MemberRole,
    added_ms: i64,
) (quarry.Error || error{ InvalidSession, NotSessionOwner, UnexpectedResult })!void {
    if (session_id.len == 0 or session_id.len > 128 or
        !isUuid(actor_identity_id) or !isUuid(identity_id) or role == .owner)
        return error.InvalidSession;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const owner_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM session_members WHERE session_id = $1 AND identity_id = $2",
        &owner_types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotSessionOwner;
    };
    const actor_role = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const actor_is_owner = std.mem.eql(u8, actor_role, "owner");
    try owner_cursor.finish();
    if (!actor_is_owner) return error.NotSessionOwner;

    const identity_types = [_]quarry.TypeId{self.text_type};
    const identity_statement = try connection.prepare(
        "SELECT id FROM identities WHERE id = $1",
        &identity_types,
        null,
    );
    const identity_params = [_]quarry.Param{textParam(self.text_type, identity_id)};
    var identity_cursor = try connection.execute(identity_statement, &identity_params, null);
    if ((try identity_cursor.next()) == null) {
        try identity_cursor.finish();
        return error.InvalidSession;
    }
    try identity_cursor.finish();

    const member_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type, self.int_type,
    };
    const member_statement = try connection.prepare(
        "INSERT INTO session_members (session_id, identity_id, role, added_by_identity_id, added_ms) " ++
            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (session_id, identity_id) DO UPDATE SET " ++
            "role = $3, added_by_identity_id = $4, added_ms = $5 " ++
            "WHERE session_members.role <> 'owner'",
        &member_types,
        null,
    );
    var added_buffer: [24]u8 = undefined;
    const added_text = std.fmt.bufPrint(&added_buffer, "{d}", .{added_ms}) catch unreachable;
    const member_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, identity_id),
        textParam(self.text_type, @tagName(role)),
        textParam(self.text_type, actor_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = added_text },
    };
    var member_cursor = try connection.execute(member_statement, &member_params, null);
    try member_cursor.finish();
    const affected = member_cursor.rowsAffected() orelse return error.UnexpectedResult;
    if (affected != 1) return error.InvalidSession;
    try connection.commit();
}

/// Revoke a session role without changing independent ACL rules. The
/// owner membership is immutable, and only an owner may remove members.
pub fn removeSessionMember(
    self: *Database,
    session_id: []const u8,
    actor_identity_id: []const u8,
    identity_id: []const u8,
) (quarry.Error || error{ InvalidSession, NotSessionOwner, UnexpectedResult })!void {
    if (session_id.len == 0 or session_id.len > 128 or
        !isUuid(actor_identity_id) or !isUuid(identity_id)) return error.InvalidSession;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};

    const owner_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM session_members WHERE session_id = $1 AND identity_id = $2",
        &owner_types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotSessionOwner;
    };
    const actor_role = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const actor_is_owner = std.mem.eql(u8, actor_role, "owner");
    try owner_cursor.finish();
    if (!actor_is_owner) return error.NotSessionOwner;

    const remove_statement = try connection.prepare(
        "DELETE FROM session_members WHERE session_id = $1 AND identity_id = $2 AND role <> 'owner'",
        &owner_types,
        null,
    );
    const remove_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, identity_id),
    };
    var removed = try connection.execute(remove_statement, &remove_params, null);
    try removed.finish();
    try connection.commit();
}

pub fn listSessionMembers(
    self: *Database,
    arena: std.mem.Allocator,
    session_id: []const u8,
) (quarry.Error || error{ InvalidSession, UnexpectedResult })![]const SessionMember {
    if (session_id.len == 0 or session_id.len > 128) return error.InvalidSession;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT identity_id, role FROM session_members WHERE session_id = $1 ORDER BY added_ms, identity_id",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var members: std.ArrayList(SessionMember) = .empty;
    while (try cursor.next()) |row| {
        const identity_id = row.get(0) orelse return error.UnexpectedResult;
        const role_text = row.get(1) orelse return error.UnexpectedResult;
        const role = std.meta.stringToEnum(MemberRole, role_text) orelse return error.UnexpectedResult;
        try members.append(arena, .{ .identity_id = try arena.dupe(u8, identity_id), .role = role });
    }
    try cursor.finish();
    return members.items;
}

/// Return the people directory only to a session owner. It includes the
/// current role (if any) so a UI can offer add/change actions without
/// exposing the daemon-wide identity directory to unrelated users.
pub fn listSessionPeople(
    self: *Database,
    arena: std.mem.Allocator,
    session_id: []const u8,
    actor_identity_id: []const u8,
) (quarry.Error || error{ InvalidSession, NotSessionOwner, UnexpectedResult })![]const SessionPerson {
    if (session_id.len == 0 or session_id.len > 128 or !isUuid(actor_identity_id))
        return error.InvalidSession;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const owner_types = [_]quarry.TypeId{ self.text_type, self.text_type };
    const owner_statement = try connection.prepare(
        "SELECT role FROM session_members WHERE session_id = $1 AND identity_id = $2",
        &owner_types,
        null,
    );
    const owner_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, actor_identity_id),
    };
    var owner_cursor = try connection.execute(owner_statement, &owner_params, null);
    const owner_row = (try owner_cursor.next()) orelse {
        try owner_cursor.finish();
        return error.NotSessionOwner;
    };
    const role_text = owner_row.get(0) orelse {
        try owner_cursor.finish();
        return error.UnexpectedResult;
    };
    const is_owner = std.mem.eql(u8, role_text, "owner");
    try owner_cursor.finish();
    if (!is_owner) return error.NotSessionOwner;

    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT i.id, i.display_name, i.email, sm.role FROM identities i " ++
            "LEFT JOIN session_members sm ON sm.identity_id = i.id AND sm.session_id = $1 " ++
            "ORDER BY i.display_name, i.id",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, session_id)};
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var people: std.ArrayList(SessionPerson) = .empty;
    while (try cursor.next()) |row| {
        const identity_id = row.get(0) orelse return error.UnexpectedResult;
        const role_text_opt = row.get(3);
        const role = if (role_text_opt) |text|
            std.meta.stringToEnum(MemberRole, text) orelse return error.UnexpectedResult
        else
            null;
        try people.append(arena, .{
            .identity_id = try arena.dupe(u8, identity_id),
            .display_name = try arena.dupe(u8, row.get(1) orelse ""),
            .email = try arena.dupe(u8, row.get(2) orelse ""),
            .role = role,
        });
    }
    try cursor.finish();
    return people.items;
}

/// Refresh a viewer's short-lived presence lease. Presence is ephemeral
/// coordination metadata, not part of the durable transcript or audit log.
pub fn touchSessionPresence(
    self: *Database,
    session_id: []const u8,
    identity_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidAclState, InvalidSession, NotSessionViewer, UnexpectedResult })!void {
    if (session_id.len == 0 or session_id.len > 128 or !isUuid(identity_id)) return error.InvalidSession;
    if (!try self.authorizeSession(identity_id, session_id, .session_view)) return error.NotSessionViewer;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{ self.text_type, self.text_type, self.int_type };
    const statement = try connection.prepare(
        "INSERT INTO session_presence (session_id, identity_id, last_seen_ms) VALUES ($1, $2, $3) " ++
            "ON CONFLICT (session_id, identity_id) DO UPDATE SET last_seen_ms = excluded.last_seen_ms",
        &types,
        null,
    );
    var timestamp: [24]u8 = undefined;
    const timestamp_text = std.fmt.bufPrint(&timestamp, "{d}", .{now_ms}) catch unreachable;
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        textParam(self.text_type, identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = timestamp_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    try cursor.finish();
}

/// List active collaborators only to people who can view the session. A
/// lazy prune bounds stale rows without turning presence into retained
/// history.
pub fn listSessionPresence(
    self: *Database,
    arena: std.mem.Allocator,
    session_id: []const u8,
    actor_identity_id: []const u8,
    now_ms: i64,
) (quarry.Error || error{ InvalidAclState, InvalidSession, NotSessionViewer, UnexpectedResult })![]const SessionPresence {
    if (session_id.len == 0 or session_id.len > 128 or !isUuid(actor_identity_id)) return error.InvalidSession;
    if (!try self.authorizeSession(actor_identity_id, session_id, .session_view)) return error.NotSessionViewer;
    const cutoff = if (now_ms < std.math.minInt(i64) + session_presence_ttl_ms)
        std.math.minInt(i64)
    else
        now_ms - session_presence_ttl_ms;

    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const delete = try connection.prepare(
        "DELETE FROM session_presence WHERE session_id = $1 AND last_seen_ms <= $2",
        &.{ self.text_type, self.int_type },
        null,
    );
    var cutoff_buffer: [24]u8 = undefined;
    const cutoff_text = std.fmt.bufPrint(&cutoff_buffer, "{d}", .{cutoff}) catch unreachable;
    const delete_params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = cutoff_text },
    };
    var delete_cursor = try connection.execute(delete, &delete_params, null);
    try delete_cursor.finish();

    const statement = try connection.prepare(
        "SELECT p.identity_id, i.display_name, p.last_seen_ms FROM session_presence p " ++
            "JOIN identities i ON i.id = p.identity_id WHERE p.session_id = $1 AND p.last_seen_ms > $2 " ++
            "ORDER BY i.display_name, p.identity_id",
        &.{ self.text_type, self.int_type },
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, session_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = cutoff_text },
    };
    var cursor = try connection.execute(statement, &params, null);
    defer cursor.finish() catch {};
    var people: std.ArrayList(SessionPresence) = .empty;
    while (try cursor.next()) |row| {
        try people.append(arena, .{
            .identity_id = try arena.dupe(u8, row.get(0) orelse return error.UnexpectedResult),
            .display_name = try arena.dupe(u8, row.get(1) orelse ""),
            .last_seen_ms = integerColumn(row, 2) orelse return error.UnexpectedResult,
        });
    }
    try cursor.finish();
    return people.items;
}
