//! The store a session owns. Inside the sandbox this directory is `/nix`, so
//! nix runs against it with its default settings and never sees the host's.

const std = @import("std");

const provision = @import("provision.zig");
const FakeRunner = @import("testing.zig").FakeRunner;

const testing = std.testing;

pub const CreateError = error{SessionGone} || std.Io.Dir.CreateDirPathError;

/// Every directory nix opens, named once so no caller joins these by hand.
pub const Layout = struct {
    session: []const u8,
    root: []const u8,
    store: []const u8,
    state: []const u8,
    db: []const u8,

    pub fn create(self: Layout, io: std.Io) CreateError!void {
        const cwd = std.Io.Dir.cwd();
        // Every directory below is made with its parents, so a session
        // directory that is gone would come back as an empty one that holds a
        // store no session owns.
        const session = cwd.statFile(io, self.session, .{}) catch return error.SessionGone;
        if (session.kind != .directory) return error.SessionGone;

        // Nix chowns a store directory it made itself, and that fails with
        // EINVAL where only one uid is mapped, so Chock makes them first.
        for ([_][]const u8{ self.root, self.store, self.state, self.db }) |one| try cwd.createDirPath(io, one);
    }
};

pub fn layoutFor(arena: std.mem.Allocator, session_dir: []const u8) std.mem.Allocator.Error!Layout {
    const root = try std.fs.path.join(arena, &.{ session_dir, "nix" });
    return .{
        .session = try arena.dupe(u8, session_dir),
        .root = root,
        .store = try std.fs.path.join(arena, &.{ root, "store" }),
        .state = try std.fs.path.join(arena, &.{ root, "var", "nix" }),
        .db = try std.fs.path.join(arena, &.{ root, "var", "nix", "db" }),
    };
}

pub const TransferError = error{RegistrationRefused} || provision.Error;

pub fn dumpArgv(
    arena: std.mem.Allocator,
    paths: []const []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, paths.len + 1);
    argv[0] = "--dump-db";
    @memcpy(argv[1..], paths);
    return argv;
}

pub fn loadArgv(arena: std.mem.Allocator) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, 1);
    argv[0] = "--load-db";
    return argv;
}

/// Copies the registration of exactly `paths` into the session's database. It
/// reads the host's own database file and asks the host daemon for nothing.
pub fn transferRegistration(
    arena: std.mem.Allocator,
    io: std.Io,
    runner: provision.Runner,
    layout: Layout,
    paths: []const []const u8,
) TransferError!void {
    if (paths.len == 0) return;

    var dumped = try runner.runInvocation(arena, io, .{
        .program = .nix_store,
        .args = try dumpArgv(arena, paths),
    });
    defer dumped.deinit(arena);
    if (!dumped.succeeded()) return error.RegistrationRefused;

    var loaded = try runner.runInvocation(arena, io, .{
        .program = .nix_store,
        .args = try loadArgv(arena),
        .pins = &.{.{ .name = "NIX_STATE_DIR", .value = layout.state }},
        .stdin = dumped.stdout,
    });
    defer loaded.deinit(arena);
    if (!loaded.succeeded()) return error.RegistrationRefused;
}

test "the layout names every directory nix needs, under the session" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try testing.expectEqualStrings("/sessions/01ABC.work/nix", layout.root);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/store", layout.store);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/var/nix", layout.state);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/var/nix/db", layout.db);
}

test "create makes every directory under the session" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);

    const layout = try layoutFor(arena, buffer[0..len]);
    try layout.create(io);

    for ([_][]const u8{ layout.root, layout.store, layout.state, layout.db }) |one| {
        const stat = try std.Io.Dir.cwd().statFile(io, one, .{});
        try testing.expectEqual(std.Io.File.Kind.directory, stat.kind);
    }
}

test "create refuses a session directory that is gone or is a file" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const session = buffer[0..len];

    const gone = try layoutFor(arena, try std.fs.path.join(arena, &.{ session, "vanished" }));
    try testing.expectError(error.SessionGone, gone.create(io));

    try tmp.dir.writeFile(io, .{ .sub_path = "occupied", .data = "" });
    const occupied = try layoutFor(arena, try std.fs.path.join(arena, &.{ session, "occupied" }));
    try testing.expectError(error.SessionGone, occupied.create(io));
}

test "create gives the real cause when a store directory cannot be made" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);

    // A file where `nix` belongs, so the fault is in the tree and not in the
    // session. The caller reports this errno, which one flat error would hide.
    try tmp.dir.writeFile(io, .{ .sub_path = "nix", .data = "" });
    const layout = try layoutFor(arena, buffer[0..len]);
    try testing.expectError(error.NotDir, layout.create(io));
}

test "the dump names exactly the closure, and the load is fed by stdin" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const paths = [_][]const u8{ "/nix/store/aaa-one", "/nix/store/bbb-two" };
    const dump = try dumpArgv(arena, &paths);
    try testing.expectEqualStrings("--dump-db", dump[0]);
    try testing.expectEqualStrings("/nix/store/aaa-one", dump[1]);
    try testing.expectEqualStrings("/nix/store/bbb-two", dump[2]);
    try testing.expectEqual(@as(usize, 3), dump.len);

    var fake = FakeRunner{ .gpa = gpa, .answers = &.{
        .{ .stdout = "the database dump" },
        .{},
    } };
    defer fake.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try transferRegistration(arena, io, fake.runner(), layout, &paths);

    try testing.expectEqual(@as(usize, 2), fake.seen.items.len);
    // Both halves run nix-store and neither runs nix, because the database
    // commands live only on that name.
    try testing.expectEqual(provision.Program.nix_store, fake.seen.items[0].program);
    try testing.expectEqual(provision.Program.nix_store, fake.seen.items[1].program);
    try testing.expectEqualStrings("", fake.seen.items[0].stdin);
    try testing.expectEqualStrings("the database dump", fake.seen.items[1].stdin);
    try testing.expectEqualStrings("--load-db", fake.seen.items[1].args[0]);
    try testing.expectEqual(@as(usize, 1), fake.seen.items[1].pins);
}

test "a dump the host refuses is a refusal and never an empty database" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var refusing = FakeRunner{ .gpa = gpa, .answers = &.{
        .{ .code = 1, .stderr = "error: path '/nix/store/aaa-one' is not valid" },
    } };
    defer refusing.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try testing.expectError(
        error.RegistrationRefused,
        transferRegistration(arena, io, refusing.runner(), layout, &.{"/nix/store/aaa-one"}),
    );
    // The load never ran, so nothing wrote a database that holds nothing.
    try testing.expectEqual(@as(usize, 1), refusing.calls);
}

test "an empty closure transfers nothing and runs no program" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var idle = FakeRunner{ .gpa = gpa, .answers = &.{} };
    defer idle.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try transferRegistration(arena, io, idle.runner(), layout, &.{});
    try testing.expectEqual(@as(usize, 0), idle.calls);
}
