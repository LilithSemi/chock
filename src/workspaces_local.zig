//! The workspaces this machine already holds sessions for.

const std = @import("std");
const chock_ui = @import("chock-ui");

const session = @import("session.zig");

const Workspaces = chock_ui.workspaces.Workspaces;
const Workspace = chock_ui.workspaces.Workspace;
const testing = std.testing;

/// Newest first, which is the order a person wants and the reverse of the
/// identifier order.
fn lessByNewest(_: void, a: Workspace, b: Workspace) bool {
    return a.last > b.last;
}

/// An identifier sorts by the time it was made, so its bytes order the list
/// without parsing a date out of them.
fn orderOf(newest: []const u8) i64 {
    var total: i64 = 0;
    for (newest[0..@min(newest.len, 8)]) |one| total = total * 128 + @as(i64, one);
    return total;
}

fn mapProjects(arena: std.mem.Allocator, projects: []const session.Project) ![]Workspace {
    const out = try arena.alloc(Workspace, projects.len);
    var kept: usize = 0;
    for (projects) |one| {
        // A directory that predates the marker file has no root, so it has
        // nothing a caller could open.
        if (one.root.len == 0) continue;
        out[kept] = .{
            .name = try arena.dupe(u8, one.name),
            .sessions = one.sessions,
            .last = orderOf(&one.newest),
            .id = try arena.dupe(u8, one.root),
        };
        kept += 1;
    }
    std.mem.sort(Workspace, out[0..kept], {}, lessByNewest);
    return out[0..kept];
}

test "the local source maps a project list and orders it newest first" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();

    const projects = [_]session.Project{
        .{ .dir = "/s/aaa", .root = "/home/x/old", .name = "old", .sessions = 1, .newest = @splat('1') },
        .{ .dir = "/s/bbb", .root = "/home/x/new", .name = "new", .sessions = 3, .newest = @splat('9') },
        .{ .dir = "/s/ccc", .root = "", .name = "ccc", .sessions = 2, .newest = @splat('5') },
    };
    const listed = try mapProjects(arena.allocator(), &projects);

    try testing.expectEqual(@as(usize, 2), listed.len);
    try testing.expectEqualStrings("new", listed[0].name);
    try testing.expectEqualStrings("/home/x/new", listed[0].id);
    try testing.expectEqual(@as(usize, 3), listed[0].sessions);
    try testing.expectEqualStrings("old", listed[1].name);
    for (listed) |one| try testing.expect(one.id.len != 0);
}

pub const Local = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) Local {
        return .{ .gpa = gpa, .io = io, .env = env };
    }

    fn listFn(ptr: *anyopaque, arena: std.mem.Allocator) Workspaces.Error![]const Workspace {
        const self: *Local = @ptrCast(@alignCast(ptr));
        var scratch: std.heap.ArenaAllocator = .init(self.gpa);
        defer scratch.deinit();
        const projects = session.listProjects(scratch.allocator(), self.io, self.env) catch
            return error.SourceFailed;
        return mapProjects(arena, projects) catch return error.OutOfMemory;
    }

    fn openPathFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        path: []const u8,
    ) Workspaces.Error!Workspace {
        const self: *Local = @ptrCast(@alignCast(ptr));
        var dir = std.Io.Dir.cwd().openDir(self.io, path, .{}) catch return error.SourceFailed;
        defer dir.close(self.io);
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const length = dir.realPath(self.io, &buffer) catch return error.SourceFailed;
        const real = try arena.dupe(u8, buffer[0..length]);
        return .{ .name = std.fs.path.basename(real), .id = real };
    }

    // No `clone`: a person at this machine clones it themselves and opens the
    // path, so chock does not grow a second way to fetch a repository.
    const vtable = Workspaces.VTable{ .list = listFn, .openPath = openPathFn };

    pub fn workspaces(self: *Local) Workspaces {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

test "the local source takes a path and answers its real path and base name" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(testing.io, &buffer);

    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();
    var local: Local = .init(testing.allocator, testing.io, &env);
    const source = local.workspaces();

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const made = try source.openPath(arena.allocator(), buffer[0..length]);
    try testing.expectEqualStrings(buffer[0..length], made.id);

    // A path nobody can open is a fault and never an empty workspace.
    try testing.expectError(error.SourceFailed, source.openPath(arena.allocator(), "/nope/nowhere"));
    // This machine's own source always offers a path and never a clone.
    try testing.expect(source.canOpenPath());
    try testing.expect(!source.canClone());
}

test "the local source lists a real state directory without leaking" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(testing.io, &buffer);

    try tmp.dir.createDirPath(testing.io, "chock/sessions/proj");
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = "chock/sessions/proj/01ARZ3NDEKTSV4RRFFQ69G5FAV.jsonl",
        .data = "",
    });
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = "chock/sessions/proj/" ++ session.project_marker,
        .data = "/home/x/planted\n",
    });

    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();
    try env.put("XDG_STATE_HOME", buffer[0..length]);
    var local: Local = .init(testing.allocator, testing.io, &env);

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const listed = try local.workspaces().list(arena.allocator());
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqualStrings("planted", listed[0].name);
    try testing.expectEqualStrings("/home/x/planted", listed[0].id);
}
