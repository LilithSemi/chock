//! The workspaces a daemon holds, as a browser sees them.

const std = @import("std");
const chock_ui = @import("chock-ui");

const Workspaces = chock_ui.workspaces.Workspaces;
const Workspace = chock_ui.workspaces.Workspace;
const testing = std.testing;

/// One project as the daemon's `ProjectRow` writes it. The row carries no
/// time, so `last` stays 0 from this source.
const Row = struct {
    id: []const u8 = "",
    name: []const u8,
    sessions: usize = 0,
};

fn workspaceOf(one: Row) Workspace {
    return .{ .name = one.name, .sessions = one.sessions, .id = one.id };
}

fn parse(comptime T: type, arena: std.mem.Allocator, body: []const u8) Workspaces.Error!T {
    return std.json.parseFromSliceLeaky(T, arena, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SourceFailed,
    };
}

// The daemon answers a project list as a bare array. The row has no time,
// so this keeps the daemon's own order and the sort below orders nothing.
fn lessByNewest(_: void, a: Workspace, b: Workspace) bool {
    return a.last > b.last;
}

fn rowsIn(arena: std.mem.Allocator, body: []const u8) Workspaces.Error![]Workspace {
    const read = try parse([]const Row, arena, body);
    const out = try arena.alloc(Workspace, read.len);
    var kept: usize = 0;
    for (read) |one| {
        // A project the daemon has not registered has no id to start a session by.
        if (one.id.len == 0) continue;
        out[kept] = workspaceOf(one);
        kept += 1;
    }
    std.sort.block(Workspace, out[0..kept], {}, lessByNewest);
    return out[0..kept];
}

/// Mirrors `validRepositoryUrl` in `src/serve.zig`. Change both together.
fn validRepositoryUrl(url: []const u8) bool {
    if (url.len < 13 or url.len > 2048 or !std.mem.startsWith(u8, url, "https://")) return false;
    if (std.mem.indexOfAny(u8, url, "\t\r\n\x00 \\?#") != null) return false;
    const authority_end = std.mem.indexOfScalarPos(u8, url, 8, '/') orelse url.len;
    const authority = url[8..authority_end];
    return authority.len != 0 and std.mem.indexOfScalar(u8, authority, '@') == null;
}

/// The last path segment without a trailing `.git`, or null where none is left.
fn nameOf(url: []const u8) ?[]const u8 {
    const authority_end = std.mem.indexOfScalarPos(u8, url, 8, '/') orelse return null;
    const path = std.mem.trimEnd(u8, url[authority_end..], "/");
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return null;
    var last = path[slash + 1 ..];
    if (std.mem.endsWith(u8, last, ".git")) last = last[0 .. last.len - ".git".len];
    if (last.len == 0 or last.len > 128) return null;
    return last;
}

const CreateBody = struct {
    action: []const u8 = "create",
    name: []const u8,
    repository_url: []const u8,
};

pub const Daemon = struct {
    /// What a request answers. The transport is the caller's, because this
    /// file decides what a row means and not how a socket is opened.
    fetch: *const fn (ctx: *anyopaque, arena: std.mem.Allocator) Workspaces.Error![]const u8,
    /// Sends a JSON body to the create route and returns the reply body.
    post: *const fn (ctx: *anyopaque, arena: std.mem.Allocator, body: []const u8) Workspaces.Error![]const u8,
    ctx: *anyopaque,

    fn listFn(ptr: *anyopaque, arena: std.mem.Allocator) Workspaces.Error![]const Workspace {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        return rowsIn(arena, try self.fetch(self.ctx, arena));
    }

    fn cloneFn(ptr: *anyopaque, arena: std.mem.Allocator, url: []const u8) Workspaces.Error!Workspace {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        if (!validRepositoryUrl(url)) return error.SourceFailed;
        const name = nameOf(url) orelse return error.SourceFailed;
        const body = std.json.Stringify.valueAlloc(arena, CreateBody{ .name = name, .repository_url = url }, .{}) catch return error.OutOfMemory;
        const made = try parse(Row, arena, try self.post(self.ctx, arena, body));
        if (made.id.len == 0) return error.SourceFailed;
        return workspaceOf(made);
    }

    // No `openPath`: a browser names no path on the daemon's host, and the
    // missing function is what says so.
    const vtable = Workspaces.VTable{ .list = listFn, .clone = cloneFn };

    pub fn workspaces(self: *Daemon) Workspaces {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

test "the daemon source maps a project row from a bare array" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const body =
        \\[
        \\{"id":"a1","name":"old","sessions":1,"root":"/srv/a","status":"ready","can_manage":true},
        \\{"id":"","name":"legacy"},
        \\{"id":"b2","name":"new","sessions":3}
        \\]
    ;
    const listed = try rowsIn(arena.allocator(), body);
    try testing.expectEqual(@as(usize, 2), listed.len);
    try testing.expectEqualStrings("old", listed[0].name);
    try testing.expectEqualStrings("b2", listed[1].id);
    try testing.expectEqual(@as(usize, 3), listed[1].sessions);
}

test "a daemon answer that is not a project list is a fault" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.SourceFailed, rowsIn(arena.allocator(), "<html>502</html>"));
    try testing.expectError(error.SourceFailed, rowsIn(arena.allocator(), ""));
    try testing.expectError(error.SourceFailed, rowsIn(arena.allocator(), "{\"projects\":[]}"));
    try testing.expectError(error.SourceFailed, rowsIn(arena.allocator(), "[{\"name\":1}]"));
}

test "the clone name is the last path segment without .git" {
    try testing.expectEqualStrings("fresh", nameOf("https://git.example/fresh").?);
    try testing.expectEqualStrings("repo", nameOf("https://git.example/org/repo.git").?);
    try testing.expectEqualStrings("repo", nameOf("https://git.example/org/repo/").?);
    try testing.expectEqualStrings("repo", nameOf("https://git.example/org/repo.git/").?);
    try testing.expect(nameOf("https://git.example") == null);
    try testing.expect(nameOf("https://git.example/") == null);
    try testing.expect(nameOf("https://git.example/org/.git") == null);
    const long = "https://git.example/" ++ @as([129]u8, @splat('a'));
    try testing.expect(nameOf(long) == null);
}

test "a browser's source lists and clones, and has no way to name a path" {
    const Canned = struct {
        var sent: []const u8 = "";
        fn fetch(_: *anyopaque, _: std.mem.Allocator) Workspaces.Error![]const u8 {
            return "[{\"id\":\"7f3e\",\"name\":\"chock\"}]";
        }
        fn post(_: *anyopaque, arena: std.mem.Allocator, body: []const u8) Workspaces.Error![]const u8 {
            sent = arena.dupe(u8, body) catch return error.OutOfMemory;
            return "{\"id\":\"new1\",\"root\":\"\",\"source_kind\":\"git\",\"name\":\"fresh\",\"sessions\":0,\"status\":\"ready\",\"can_manage\":true}";
        }
    };
    var nothing: u8 = 0;
    var daemon: Daemon = .{ .fetch = Canned.fetch, .post = Canned.post, .ctx = &nothing };
    const source = daemon.workspaces();

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const listed = try source.list(arena.allocator());
    try testing.expectEqualStrings("chock", listed[0].name);

    try testing.expect(source.canClone());
    const made = try source.clone(arena.allocator(), "https://git.example/org/fresh.git");
    try testing.expectEqualStrings("fresh", made.name);
    try testing.expectEqualStrings("new1", made.id);
    try testing.expectEqualStrings(
        "{\"action\":\"create\",\"name\":\"fresh\",\"repository_url\":\"https://git.example/org/fresh.git\"}",
        Canned.sent,
    );

    try testing.expect(!source.canOpenPath());
    try testing.expectEqual(@as(?*const anyopaque, null), @as(?*const anyopaque, source.vtable.openPath));
    try testing.expectError(error.NotOffered, source.openPath(arena.allocator(), "/etc/shadow"));
}

test "a clone never reaches the daemon with a url the server would refuse" {
    const Counting = struct {
        var posts: usize = 0;
        fn fetch(_: *anyopaque, _: std.mem.Allocator) Workspaces.Error![]const u8 {
            return error.SourceFailed;
        }
        fn post(_: *anyopaque, _: std.mem.Allocator, _: []const u8) Workspaces.Error![]const u8 {
            posts += 1;
            return "{\"id\":\"\",\"name\":\"x\"}";
        }
    };
    var nothing: u8 = 0;
    var daemon: Daemon = .{ .fetch = Counting.fetch, .post = Counting.post, .ctx = &nothing };
    const source = daemon.workspaces();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const bad = [_][]const u8{
        "file:///etc",       "FILE:///etc",      "file:/etc",          "/etc",
        "",                  " /etc",            "\tfile:///x",        "../x",
        "~/x",               "repo",             "//host/x",           "http://git.example/x",
        "https://u@host/x",  "https://host/x y", "https://host/x?a=1", "https://host/x#f",
        "https://host/a\\b", "https://",         "https://host",       "https://host/",
        "https://host/.git",
    };
    for (bad) |url| {
        try testing.expectError(error.SourceFailed, source.clone(arena.allocator(), url));
    }
    try testing.expectEqual(@as(usize, 0), Counting.posts);
    // A reply with no id is a fault and never an empty workspace.
    try testing.expectError(error.SourceFailed, source.clone(arena.allocator(), "https://git.example/x"));
    try testing.expectEqual(@as(usize, 1), Counting.posts);
    try testing.expectError(error.SourceFailed, source.list(arena.allocator()));
}
