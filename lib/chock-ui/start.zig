//! The screen bare `chock` opens: where you are, and where else you could be.

const std = @import("std");

const model = @import("model.zig");
const workspaces_mod = @import("workspaces.zig");

const Workspaces = workspaces_mod.Workspaces;
const Fake = workspaces_mod.Fake;
const testing = std.testing;

pub const Row = struct {
    kind: Kind,
    text: []const u8,
    /// The workspace this session was started in, which needs no choosing.
    current: bool = false,
    /// What a caller takes back to start a session here. Empty for an action.
    id: []const u8 = "",
    sessions: usize = 0,

    pub const Kind = enum { workspace, open_path, clone };
};

pub const Screen = struct {
    pub fn rows(
        arena: std.mem.Allocator,
        source: Workspaces,
        facts: model.Facts,
    ) Workspaces.Error![]Row {
        const listed = try source.list(arena);

        var out: std.ArrayList(Row) = .empty;
        for (listed) |one| {
            try out.append(arena, .{
                .kind = .workspace,
                .text = one.name,
                .current = std.mem.eql(u8, one.id, facts.project),
                .id = one.id,
                .sessions = one.sessions,
            });
        }
        if (source.canOpenPath()) try out.append(arena, .{ .kind = .open_path, .text = "open a path..." });
        if (source.canClone()) try out.append(arena, .{ .kind = .clone, .text = "clone from a git url..." });
        return out.toOwnedSlice(arena);
    }
};

test "the screen lists workspaces newest first, with where you are current" {
    var fake: Fake = .{ .offers_path = true, .items = &.{
        .{ .name = "chock", .sessions = 2, .last = 90, .id = "/home/x/chock" },
        .{ .name = "prism", .sessions = 1, .last = 10, .id = "/home/x/prism" },
    } };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const rows = try Screen.rows(arena.allocator(), fake.workspaces(), .{
        .project = "/home/x/prism",
        .model = "claude-opus-5",
    });

    try testing.expectEqual(@as(usize, 3), rows.len);
    try testing.expectEqualStrings("chock", rows[0].text);
    try testing.expect(!rows[0].current);
    // The workspace this was started in is the one already chosen, wherever it
    // sits in the list.
    try testing.expectEqualStrings("prism", rows[1].text);
    try testing.expect(rows[1].current);
    // The last row takes a path, because this source offers one.
    try testing.expectEqual(Row.Kind.open_path, rows[2].kind);
}

test "a browser's screen offers a clone and never a path" {
    var fake: Fake = .{ .offers_clone = true, .items = &.{
        .{ .name = "chock", .last = 1, .id = "p-1" },
    } };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const rows = try Screen.rows(arena.allocator(), fake.workspaces(), .{});
    try testing.expectEqual(@as(usize, 2), rows.len);
    try testing.expectEqual(Row.Kind.clone, rows[1].kind);
    for (rows) |one| try testing.expect(one.kind != .open_path);
}

test "a screen with no workspaces still offers the way to make one" {
    var fake: Fake = .{ .offers_path = true };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const rows = try Screen.rows(arena.allocator(), fake.workspaces(), .{});
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqual(Row.Kind.open_path, rows[0].kind);
}
