//! Registers objects the phase store already exposes through read-only mounts
//! or that the offline evaluator wrote into the store.

const builtin = @import("builtin");
const std = @import("std");
const nix = @import("nix");

pub const host_inside = "/nix/.chock-host-registration";
pub const eval_inside = "/nix/.chock-eval-registration";
const database = "/nix/var/nix/db/db.sqlite";
const max_registration_bytes = 10 * 1024 * 1024;

const Db = opaque {};
const Statement = opaque {};
extern "sqlite3" fn sqlite3_open_v2([*:0]const u8, *?*Db, c_int, ?[*:0]const u8) c_int;
extern "sqlite3" fn sqlite3_close(*Db) c_int;
extern "sqlite3" fn sqlite3_busy_timeout(*Db, c_int) c_int;
extern "sqlite3" fn sqlite3_exec(*Db, [*:0]const u8, ?*const anyopaque, ?*anyopaque, ?*?[*:0]u8) c_int;
extern "sqlite3" fn sqlite3_prepare_v2(*Db, [*:0]const u8, c_int, *?*Statement, ?*?[*:0]const u8) c_int;
extern "sqlite3" fn sqlite3_finalize(*Statement) c_int;
extern "sqlite3" fn sqlite3_reset(*Statement) c_int;
extern "sqlite3" fn sqlite3_bind_text(*Statement, c_int, [*]const u8, c_int, ?*const anyopaque) c_int;
extern "sqlite3" fn sqlite3_bind_int64(*Statement, c_int, i64) c_int;
extern "sqlite3" fn sqlite3_step(*Statement) c_int;
extern "sqlite3" fn sqlite3_changes(*Db) c_int;

const Record = struct {
    path: []const u8,
    hash: [71]u8,
    size: i64,
    deriver: []const u8,
    references: []const []const u8,
};

/// The daemon opens and migrates the phase database before this runs. SQLite
/// serializes this transaction with the session daemon and rolls back a
/// partial registration on error or process termination.
pub fn applyPending(arena: std.mem.Allocator, io: std.Io) !void {
    if (builtin.os.tag != .linux or builtin.abi == .android) return error.RegistrationUnsupported;
    var records: std.ArrayList(Record) = .empty;
    for ([_][]const u8{ host_inside, eval_inside }) |path| {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_registration_bytes)) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        try parse(arena, &records, bytes);
    }
    if (records.items.len == 0) return;

    var handle: ?*Db = null;
    const opened = sqlite3_open_v2(database, &handle, 2, null); // READWRITE
    defer if (handle) |db| {
        _ = sqlite3_close(db);
    };
    try check(opened);
    const db = handle orelse return error.SessionDatabaseUnavailable;
    try check(sqlite3_busy_timeout(db, 3000));
    try exec(db, "PRAGMA foreign_keys=ON");
    try exec(db, "BEGIN IMMEDIATE");
    errdefer exec(db, "ROLLBACK") catch {};

    const path_stmt = try prepare(db,
        \\INSERT INTO ValidPaths(path, hash, narSize, deriver, registrationTime)
        \\VALUES(?1, ?2, ?3, NULLIF(?4, ''), CAST(strftime('%s', 'now') AS INTEGER))
        \\ON CONFLICT(path) DO UPDATE SET path=excluded.path
        \\WHERE ValidPaths.hash=excluded.hash AND COALESCE(ValidPaths.narSize, 0)=excluded.narSize
    );
    defer _ = sqlite3_finalize(path_stmt);
    const ref_stmt = try prepare(db,
        \\INSERT INTO Refs(referrer, reference)
        \\VALUES((SELECT id FROM ValidPaths WHERE path=?1), (SELECT id FROM ValidPaths WHERE path=?2))
        \\ON CONFLICT(referrer, reference) DO NOTHING
    );
    defer _ = sqlite3_finalize(ref_stmt);
    const output_stmt = try prepare(db,
        \\INSERT INTO DerivationOutputs(drv, id, path)
        \\VALUES((SELECT id FROM ValidPaths WHERE path=?1), ?2, ?3)
        \\ON CONFLICT(drv, id) DO NOTHING
    );
    defer _ = sqlite3_finalize(output_stmt);

    for (records.items) |*one| {
        _ = try std.Io.Dir.cwd().statFile(io, one.path, .{ .follow_symlinks = false });
        try bind(path_stmt, 1, one.path);
        try bind(path_stmt, 2, &one.hash);
        try check(sqlite3_bind_int64(path_stmt, 3, one.size));
        try bind(path_stmt, 4, one.deriver);
        try step(path_stmt);
        if (sqlite3_changes(db) != 1) return error.ConflictingStoreRegistration;
    }
    for (records.items) |one| {
        for (one.references) |reference| {
            try bind(ref_stmt, 1, one.path);
            try bind(ref_stmt, 2, reference);
            try step(ref_stmt);
        }
        if (!std.mem.endsWith(u8, one.path, ".drv")) continue;
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, one.path, arena, .limited(max_registration_bytes));
        defer arena.free(bytes);
        var drv = try nix.derivation.parse(arena, "/nix/store", bytes, .{});
        defer drv.deinit();
        for (drv.outputs) |output| {
            const output_path = output.path orelse continue;
            try bind(output_stmt, 1, one.path);
            try bind(output_stmt, 2, output.name);
            try bind(output_stmt, 3, output_path);
            try step(output_stmt);
        }
    }
    try exec(db, "COMMIT");
}

fn parse(arena: std.mem.Allocator, records: *std.ArrayList(Record), bytes: []const u8) !void {
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |path| {
        if (path.len == 0 and lines.peek() == null) return;
        _ = try nix.store.Path.parse("/nix/store", path);
        const hex = lines.next() orelse return error.InvalidRegistration;
        const size = try std.fmt.parseInt(i64, lines.next() orelse return error.InvalidRegistration, 10);
        const deriver = lines.next() orelse return error.InvalidRegistration;
        if (deriver.len != 0) _ = try nix.store.Path.parse("/nix/store", deriver);
        const count = try std.fmt.parseInt(usize, lines.next() orelse return error.InvalidRegistration, 10);
        if (size < 0 or hex.len != 64 or count > bytes.len / 45) return error.InvalidRegistration;
        var hash: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&hash, hex);
        const refs = try arena.alloc([]const u8, count);
        for (refs) |*ref| {
            ref.* = lines.next() orelse return error.InvalidRegistration;
            _ = try nix.store.Path.parse("/nix/store", ref.*);
        }
        var full_hash: [71]u8 = undefined;
        @memcpy(full_hash[0..7], "sha256:");
        full_hash[7..71].* = std.fmt.bytesToHex(hash, .lower);
        try records.append(arena, .{ .path = path, .hash = full_hash, .size = size, .deriver = deriver, .references = refs });
    }
}

fn check(code: c_int) error{SessionDatabaseUnavailable}!void {
    if (code != 0) return error.SessionDatabaseUnavailable;
}

fn exec(db: *Db, sql: [*:0]const u8) !void {
    try check(sqlite3_exec(db, sql, null, null, null));
}

fn prepare(db: *Db, sql: [*:0]const u8) !*Statement {
    var stmt: ?*Statement = null;
    try check(sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    return stmt orelse error.SessionDatabaseUnavailable;
}

fn bind(stmt: *Statement, index: c_int, text: []const u8) !void {
    try check(sqlite3_bind_text(stmt, index, text.ptr, @intCast(text.len), null));
}

fn step(stmt: *Statement) !void {
    if (sqlite3_step(stmt) != 101) return error.SessionDatabaseUnavailable; // DONE
    try check(sqlite3_reset(stmt));
}
