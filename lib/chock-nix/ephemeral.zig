//! The store a session owns. Inside the sandbox this directory is `/nix`, so
//! nix runs against it with its default settings and never sees the host's.

const std = @import("std");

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
