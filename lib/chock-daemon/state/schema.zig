//! The base schema and its migrations, portable across SQLite and PostgreSQL.

const std = @import("std");
const quarry = @import("quarry");

/// The base schema is intentionally portable across SQLite and PostgreSQL. A
/// personal daemon defaults to an embedded SQLite URL; a hosted deployment can
/// use PostgreSQL without changing repository code or its parameter binding.
pub const schema_v1 = [_][]const u8{
    \\CREATE TABLE IF NOT EXISTS chock_schema (
    \\  version BIGINT NOT NULL PRIMARY KEY,
    \\  applied_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS identities (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  issuer TEXT NOT NULL,
    \\  subject TEXT NOT NULL,
    \\  email TEXT,
    \\  display_name TEXT,
    \\  instance_role TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL,
    \\  UNIQUE (issuer, subject)
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS auth_sessions (
    \\  token_hash TEXT NOT NULL PRIMARY KEY,
    \\  identity_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL,
    \\  expires_ms BIGINT NOT NULL,
    \\  revoked_ms BIGINT
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS service_config (
    \\  id BIGINT NOT NULL PRIMARY KEY,
    \\  auth_mode TEXT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS local_auth_users (
    \\  identity_id TEXT NOT NULL PRIMARY KEY,
    \\  username TEXT NOT NULL UNIQUE,
    \\  password_hash TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL,
    \\  disabled_ms BIGINT
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS teams (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  name TEXT NOT NULL,
    \\  created_by_identity_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS team_members (
    \\  team_id TEXT NOT NULL,
    \\  identity_id TEXT NOT NULL,
    \\  role TEXT NOT NULL,
    \\  added_ms BIGINT NOT NULL,
    \\  PRIMARY KEY (team_id, identity_id)
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS team_invitations (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  token_hash TEXT NOT NULL UNIQUE,
    \\  team_id TEXT NOT NULL,
    \\  role TEXT NOT NULL,
    \\  created_by_identity_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL,
    \\  expires_ms BIGINT NOT NULL,
    \\  revoked_ms BIGINT,
    \\  redeemed_by_identity_id TEXT,
    \\  redeemed_ms BIGINT
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS daemon_projects (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  owner_identity_id TEXT NOT NULL,
    \\  name TEXT NOT NULL,
    \\  source_kind TEXT NOT NULL,
    \\  source_locator TEXT NOT NULL,
    \\  status TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE UNIQUE INDEX IF NOT EXISTS daemon_projects_locator
    \\  ON daemon_projects(source_kind, source_locator)
    ,
    \\CREATE TABLE IF NOT EXISTS llm_providers (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  name TEXT NOT NULL,
    \\  provider_kind TEXT NOT NULL,
    \\  scope_kind TEXT NOT NULL,
    \\  scope_id TEXT,
    \\  configuration TEXT NOT NULL,
    \\  credential_ref TEXT NOT NULL,
    \\  created_by_identity_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS acl_rules (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  resource_kind TEXT NOT NULL,
    \\  resource_id TEXT NOT NULL,
    \\  principal_kind TEXT NOT NULL,
    \\  principal_id TEXT,
    \\  capability TEXT NOT NULL,
    \\  effect TEXT NOT NULL,
    \\  created_by_identity_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS daemon_sessions (
    \\  id TEXT NOT NULL PRIMARY KEY,
    \\  owner_identity_id TEXT NOT NULL,
    \\  placement TEXT NOT NULL,
    \\  project_id TEXT NOT NULL,
    \\  created_ms BIGINT NOT NULL
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS session_members (
    \\  session_id TEXT NOT NULL,
    \\  identity_id TEXT NOT NULL,
    \\  role TEXT NOT NULL,
    \\  added_by_identity_id TEXT NOT NULL,
    \\  added_ms BIGINT NOT NULL,
    \\  PRIMARY KEY (session_id, identity_id)
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS session_presence (
    \\  session_id TEXT NOT NULL,
    \\  identity_id TEXT NOT NULL,
    \\  last_seen_ms BIGINT NOT NULL,
    \\  PRIMARY KEY (session_id, identity_id)
    \\)
    ,
    \\CREATE TABLE IF NOT EXISTS session_hosts (
    \\  session_id TEXT NOT NULL PRIMARY KEY,
    \\  placement TEXT NOT NULL,
    \\  host_id TEXT NOT NULL,
    \\  lease_generation BIGINT NOT NULL,
    \\  lease_expires_ms BIGINT
    \\)
    ,
    \\CREATE INDEX IF NOT EXISTS session_members_identity
    \\  ON session_members(identity_id, session_id)
    ,
    \\CREATE INDEX IF NOT EXISTS session_presence_expiry
    \\  ON session_presence(last_seen_ms)
    ,
    \\CREATE INDEX IF NOT EXISTS team_members_identity
    \\  ON team_members(identity_id, team_id)
    ,
    \\CREATE INDEX IF NOT EXISTS llm_providers_scope
    \\  ON llm_providers(scope_kind, scope_id)
    ,
    \\CREATE INDEX IF NOT EXISTS acl_rules_resource
    \\  ON acl_rules(resource_kind, resource_id, capability)
    ,
};

pub fn initialize(conn: *quarry.Connection, applied_ms: i64) quarry.Error!void {
    try conn.begin(.read_committed);
    errdefer conn.rollback() catch {};
    for (schema_v1) |statement| {
        var cursor = try conn.exec(statement, null);
        try cursor.finish();
    }
    var version_cursor = try conn.exec("SELECT version FROM chock_schema WHERE version = 2", null);
    const migration_needed = (try version_cursor.next()) == null;
    try version_cursor.finish();
    if (migration_needed) {
        var alter = try conn.exec("ALTER TABLE daemon_projects ADD COLUMN execution_root TEXT NOT NULL DEFAULT ''", null);
        try alter.finish();
        var backfill = try conn.exec("UPDATE daemon_projects SET execution_root = source_locator WHERE execution_root = ''", null);
        try backfill.finish();
        var applied_v2_buffer: [256]u8 = undefined;
        const insert_v2_sql = std.fmt.bufPrint(
            &applied_v2_buffer,
            "INSERT INTO chock_schema(version, applied_ms) SELECT 2, {d} WHERE NOT EXISTS (SELECT 1 FROM chock_schema WHERE version = 2)",
            .{applied_ms},
        ) catch unreachable;
        var insert_v2 = try conn.exec(insert_v2_sql, null);
        try insert_v2.finish();
    }
    var worker_scope_cursor = try conn.exec("SELECT version FROM chock_schema WHERE version = 3", null);
    const worker_scope_migration_needed = (try worker_scope_cursor.next()) == null;
    try worker_scope_cursor.finish();
    if (worker_scope_migration_needed) {
        var alter_sessions = try conn.exec("ALTER TABLE auth_sessions ADD COLUMN worker_session_id TEXT", null);
        try alter_sessions.finish();
        var applied_v3_buffer: [256]u8 = undefined;
        const insert_v3_sql = std.fmt.bufPrint(
            &applied_v3_buffer,
            "INSERT INTO chock_schema(version, applied_ms) SELECT 3, {d} WHERE NOT EXISTS (SELECT 1 FROM chock_schema WHERE version = 3)",
            .{applied_ms},
        ) catch unreachable;
        var insert_v3 = try conn.exec(insert_v3_sql, null);
        try insert_v3.finish();
    }
    var invitation_cursor = try conn.exec("SELECT version FROM chock_schema WHERE version = 4", null);
    const invitation_migration_needed = (try invitation_cursor.next()) == null;
    try invitation_cursor.finish();
    if (invitation_migration_needed) {
        var applied_v4_buffer: [256]u8 = undefined;
        const insert_v4_sql = std.fmt.bufPrint(
            &applied_v4_buffer,
            "INSERT INTO chock_schema(version, applied_ms) SELECT 4, {d} WHERE NOT EXISTS (SELECT 1 FROM chock_schema WHERE version = 4)",
            .{applied_ms},
        ) catch unreachable;
        var insert_v4 = try conn.exec(insert_v4_sql, null);
        try insert_v4.finish();
    }
    var local_accounts_cursor = try conn.exec("SELECT version FROM chock_schema WHERE version = 5", null);
    const local_accounts_migration_needed = (try local_accounts_cursor.next()) == null;
    try local_accounts_cursor.finish();
    if (local_accounts_migration_needed) {
        var applied_v5_buffer: [256]u8 = undefined;
        const insert_v5_sql = std.fmt.bufPrint(
            &applied_v5_buffer,
            "INSERT INTO chock_schema(version, applied_ms) SELECT 5, {d} WHERE NOT EXISTS (SELECT 1 FROM chock_schema WHERE version = 5)",
            .{applied_ms},
        ) catch unreachable;
        var insert_v5 = try conn.exec(insert_v5_sql, null);
        try insert_v5.finish();
    }
    // Type identifiers belong to a driver (a PostgreSQL OID is not a SQLite
    // type number), while this one migration value is generated here and is
    // not input. Formatting it keeps the DDL driver-neutral without putting a
    // caller-controlled value into SQL.
    var insert_buffer: [256]u8 = undefined;
    const insert_sql = std.fmt.bufPrint(
        &insert_buffer,
        "INSERT INTO chock_schema(version, applied_ms) " ++
            "SELECT 1, {d} WHERE NOT EXISTS (SELECT 1 FROM chock_schema WHERE version = 1)",
        .{applied_ms},
    ) catch unreachable;
    var cursor = try conn.exec(insert_sql, null);
    try cursor.finish();
    try conn.commit();
}
test "daemon schema initializes idempotently in embedded SQLite" {
    var server = try quarry.sqlite.testing.Server.start(std.testing.allocator, std.testing.io, .{});
    defer server.deinit();
    var conn = try quarry.open(std.testing.allocator, std.testing.io, server.url, .{});
    defer conn.close();
    var page_size = try conn.exec("PRAGMA page_size = 8192", null);
    try page_size.finish();
    try initialize(conn, 42);
    try initialize(conn, 43);
    var cursor = try conn.exec("SELECT version, applied_ms FROM chock_schema ORDER BY version", null);
    const v1 = (try cursor.next()).?;
    try std.testing.expectEqual(@as(i64, 1), std.mem.readInt(i64, v1.get(0).?[0..8], .big));
    const v2 = (try cursor.next()).?;
    try std.testing.expectEqual(@as(i64, 2), std.mem.readInt(i64, v2.get(0).?[0..8], .big));
    const v3 = (try cursor.next()).?;
    try std.testing.expectEqual(@as(i64, 3), std.mem.readInt(i64, v3.get(0).?[0..8], .big));
    const v4 = (try cursor.next()).?;
    try std.testing.expectEqual(@as(i64, 4), std.mem.readInt(i64, v4.get(0).?[0..8], .big));
    const v5 = (try cursor.next()).?;
    try std.testing.expectEqual(@as(i64, 5), std.mem.readInt(i64, v5.get(0).?[0..8], .big));
    try std.testing.expect((try cursor.next()) == null);
    try cursor.finish();
}

test "schema migration preserves existing project roots as execution roots" {
    const gpa = std.testing.allocator;
    var server = try quarry.sqlite.testing.Server.start(gpa, std.testing.io, .{});
    defer server.deinit();
    var conn = try quarry.open(gpa, std.testing.io, server.url, .{});
    defer conn.close();
    var schema_cursor = try conn.exec(
        "CREATE TABLE chock_schema (version BIGINT NOT NULL PRIMARY KEY, applied_ms BIGINT NOT NULL)",
        null,
    );
    try schema_cursor.finish();
    var projects_cursor = try conn.exec(
        "CREATE TABLE daemon_projects (id TEXT NOT NULL PRIMARY KEY, owner_identity_id TEXT NOT NULL, name TEXT NOT NULL, source_kind TEXT NOT NULL, source_locator TEXT NOT NULL, status TEXT NOT NULL, created_ms BIGINT NOT NULL)",
        null,
    );
    try projects_cursor.finish();
    var version_cursor = try conn.exec("INSERT INTO chock_schema(version, applied_ms) VALUES (1, 10)", null);
    try version_cursor.finish();
    var old_project = try conn.exec(
        "INSERT INTO daemon_projects (id, owner_identity_id, name, source_kind, source_locator, status, created_ms) " ++
            "VALUES ('00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002', 'Old', 'local', '/old/project', 'ready', 9)",
        null,
    );
    try old_project.finish();

    var page_size = try conn.exec("PRAGMA page_size = 8192", null);
    try page_size.finish();
    try initialize(conn, 20);
    var migrated = try conn.exec(
        "SELECT execution_root FROM daemon_projects WHERE id = '00000000-0000-4000-8000-000000000001'",
        null,
    );
    const row = (try migrated.next()).?;
    try std.testing.expectEqualStrings("/old/project", row.get(0).?);
    try migrated.finish();
}
