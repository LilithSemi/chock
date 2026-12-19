//! Tests for the first screen's state on `Ui`. They sit beside that file
//! rather than inside it, to keep its own tests about a running session.

const std = @import("std");

const host_mod = @import("host.zig");
const start = @import("start.zig");
const Fake = @import("workspaces.zig").Fake;
const Ui = @import("Ui.zig").Ui;

fn testRows(arena: std.mem.Allocator, offers_path: bool, offers_clone: bool) ![]start.Row {
    var fake: Fake = .{ .offers_path = offers_path, .offers_clone = offers_clone, .items = &.{
        .{ .name = "chock", .last = 2, .id = "/a/chock" },
        .{ .name = "prism", .last = 1, .id = "/a/prism" },
    } };
    return start.Screen.rows(arena, fake.workspaces(), .{});
}

test "the first screen's selection stops at both ends" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const rows = try testRows(arena.allocator(), true, false);
    const ui = try Ui.init(std.testing.allocator, std.testing.io, host_mod.quiet);
    defer ui.deinit();
    ui.openFirstScreen(rows);

    _ = Ui.onFirstKey(ui, .{ .keysym = .up });
    try std.testing.expectEqual(@as(usize, 0), ui.first_picked);
    for (0..10) |_| _ = Ui.onFirstKey(ui, .{ .keysym = .down });
    try std.testing.expectEqual(rows.len - 1, ui.first_picked);
}

test "enter chooses the row under the cursor and the choice is taken once" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const rows = try testRows(arena.allocator(), true, false);
    const ui = try Ui.init(std.testing.allocator, std.testing.io, host_mod.quiet);
    defer ui.deinit();
    ui.openFirstScreen(rows);

    _ = Ui.onFirstKey(ui, .{ .keysym = .down });
    _ = Ui.onFirstKey(ui, .{ .keysym = .enter });
    try std.testing.expectEqual(@as(?usize, 1), ui.takeFirstChoice());
    try std.testing.expectEqual(@as(?usize, null), ui.takeFirstChoice());
}

test "escape leaves the first screen with nothing chosen" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const rows = try testRows(arena.allocator(), true, false);
    const ui = try Ui.init(std.testing.allocator, std.testing.io, host_mod.quiet);
    defer ui.deinit();
    ui.openFirstScreen(rows);

    _ = Ui.onFirstKey(ui, .{ .keysym = .escape });
    try std.testing.expect(ui.first_left);
    try std.testing.expectEqual(@as(?usize, null), ui.takeFirstChoice());
}

test "the first screen has a path row only when the source offers one" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const with = try testRows(arena.allocator(), true, false);
    const without = try testRows(arena.allocator(), false, true);

    var found = false;
    for (with) |one| found = found or one.kind == .open_path;
    try std.testing.expect(found);
    for (without) |one| try std.testing.expect(one.kind != .open_path);
}

test "the first screen draws its rows and the edge line" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const rows = try testRows(arena.allocator(), true, false);
    const ui = try Ui.init(std.testing.allocator, std.testing.io, host_mod.quiet);
    defer ui.deinit();
    ui.describe(.{ .project = "/a/chock", .model = "claude-opus-5" });
    ui.openFirstScreen(rows);
    try std.testing.expect(ui.first_rows != null);
    try std.testing.expect(!ui.first_left);
}

test "an empty first screen can still be left" {
    const ui = try Ui.init(std.testing.allocator, std.testing.io, host_mod.quiet);
    defer ui.deinit();
    ui.openFirstScreen(&.{});

    try std.testing.expect(Ui.onFirstKey(ui, .{ .keysym = .escape }));
    try std.testing.expect(ui.first_left);
    try std.testing.expect(ui.first_chosen == null);
}
