//! Where a workspace comes from.
//!
//! The first screen never learns whether it is reading this machine's state
//! directory or a daemon across a socket. The same decision `Host` makes.

const std = @import("std");

const testing = std.testing;

const Failure = error{ OutOfMemory, NotOffered, SourceFailed };

/// One workspace a person can start a session in.
pub const Workspace = struct {
    name: []const u8,
    branch: []const u8 = "",
    sessions: usize = 0,
    /// Orders the list, newest first. Opaque to the screen.
    last: i64 = 0,
    /// What the caller takes back to start a session here.
    id: []const u8,
};

pub const Workspaces = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const Error = Failure;

    pub const VTable = struct {
        list: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) Error![]const Workspace,
        /// Null where a caller may not name a path, which is every browser.
        openPath: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, path: []const u8) Error!Workspace = null,
        /// Null where there is nothing to clone into, which is every local one.
        clone: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, url: []const u8) Error!Workspace = null,
    };

    pub fn list(self: Workspaces, arena: std.mem.Allocator) Error![]const Workspace {
        return self.vtable.list(self.ptr, arena);
    }

    pub fn canOpenPath(self: Workspaces) bool {
        return self.vtable.openPath != null;
    }

    pub fn canClone(self: Workspaces) bool {
        return self.vtable.clone != null;
    }

    pub fn openPath(self: Workspaces, arena: std.mem.Allocator, path: []const u8) Error!Workspace {
        const one = self.vtable.openPath orelse return error.NotOffered;
        return one(self.ptr, arena, path);
    }

    pub fn clone(self: Workspaces, arena: std.mem.Allocator, url: []const u8) Error!Workspace {
        const one = self.vtable.clone orelse return error.NotOffered;
        return one(self.ptr, arena, url);
    }
};

/// A source held in memory, so a screen is tested with no daemon and no files.
pub const Fake = struct {
    items: []const Workspace = &.{},
    opened: []const u8 = "",
    cloned: []const u8 = "",
    offers_path: bool = false,
    offers_clone: bool = false,

    fn listFn(ptr: *anyopaque, arena: std.mem.Allocator) Workspaces.Error![]const Workspace {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        return arena.dupe(Workspace, self.items);
    }

    fn openPathFn(ptr: *anyopaque, arena: std.mem.Allocator, path: []const u8) Workspaces.Error!Workspace {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        self.opened = path;
        return .{ .name = path, .id = try arena.dupe(u8, path) };
    }

    fn cloneFn(ptr: *anyopaque, arena: std.mem.Allocator, url: []const u8) Workspaces.Error!Workspace {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        self.cloned = url;
        return .{ .name = url, .id = try arena.dupe(u8, url) };
    }

    const list_only = Workspaces.VTable{ .list = listFn };
    const with_path = Workspaces.VTable{ .list = listFn, .openPath = openPathFn };
    const with_clone = Workspaces.VTable{ .list = listFn, .clone = cloneFn };
    const with_both = Workspaces.VTable{ .list = listFn, .openPath = openPathFn, .clone = cloneFn };

    pub fn workspaces(self: *Fake) Workspaces {
        if (self.offers_path and self.offers_clone) return .{ .ptr = self, .vtable = &with_both };
        if (self.offers_path) return .{ .ptr = self, .vtable = &with_path };
        if (self.offers_clone) return .{ .ptr = self, .vtable = &with_clone };
        return .{ .ptr = self, .vtable = &list_only };
    }
};

test "a source that cannot take a path says so by having no function for it" {
    var fake: Fake = .{ .items = &.{
        .{ .name = "chock", .branch = "master", .sessions = 2, .last = 20, .id = "/home/x/chock" },
    } };
    const source = fake.workspaces();

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const listed = try source.list(arena.allocator());
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqualStrings("chock", listed[0].name);

    // The browser's source leaves these null, so a screen greys them out and
    // no branch anywhere decides whether a path may be named.
    try testing.expect(!source.canOpenPath());
    try testing.expect(!source.canClone());
    try testing.expectError(error.NotOffered, source.openPath(arena.allocator(), "/etc"));
}

test "a source that takes a path offers it, and records what it was given" {
    var fake: Fake = .{ .offers_path = true };
    const source = fake.workspaces();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try testing.expect(source.canOpenPath());
    const made = try source.openPath(arena.allocator(), "/home/x/new");
    try testing.expectEqualStrings("/home/x/new", made.id);
    try testing.expectEqualStrings("/home/x/new", fake.opened);
    // Taking a path and cloning a url are separate offers.
    try testing.expect(!source.canClone());
}

test "a source that clones offers that and not a path" {
    var fake: Fake = .{ .offers_clone = true };
    const source = fake.workspaces();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try testing.expect(source.canClone());
    const made = try source.clone(arena.allocator(), "https://git.example/x");
    try testing.expectEqualStrings("https://git.example/x", fake.cloned);
    try testing.expectEqualStrings("https://git.example/x", made.id);
    try testing.expectError(error.NotOffered, source.openPath(arena.allocator(), "/etc"));
}
