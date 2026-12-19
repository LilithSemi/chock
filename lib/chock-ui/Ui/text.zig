//! Turning what somebody said into rows that fit. A row is cut by columns, so
//! a wide glyph is never cut in half, and a byte that is not UTF-8 is made safe
//! before anything is measured.

const std = @import("std");
const phantom = @import("phantom");

const layout = @import("../layout.zig");
const model = @import("../model.zig");
const Mark = @import("../Ui.zig").Mark;

pub fn safeText(
    arena: std.mem.Allocator,
    raw: []const u8,
) std.mem.Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < raw.len) {
        const one = layout.drawnAt(raw, index);
        if (one.whole) {
            try out.appendSlice(arena, raw[index..][0..one.length]);
        } else {
            try out.append(arena, @intCast(one.point));
        }
        index += one.length;
    }
    return out.items;
}

pub fn escapeLength(text: []const u8) usize {
    if (text.len < 2) return text.len;
    switch (text[1]) {
        '[' => {
            var at: usize = 2;
            while (at < text.len) : (at += 1) {
                if (text[at] >= 0x40 and text[at] <= 0x7e) return at + 1;
            }
            return text.len;
        },
        ']' => {
            var at: usize = 2;
            while (at < text.len) : (at += 1) {
                if (text[at] == 0x07) return at + 1;
                if (text[at] == 0x1b and at + 1 < text.len and text[at + 1] == '\\') return at + 2;
            }
            return text.len;
        },
        else => return 2,
    }
}

pub fn completions(line: []const u8, into: []model.Command) []const model.Command {
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    if (trimmed.len == 0 or trimmed[0] != '/') return into[0..0];
    if (std.mem.indexOfScalar(u8, trimmed, ' ') != null) return into[0..0];

    var found: usize = 0;
    for (model.Command.all) |one| {
        if (found == into.len) break;
        if (!std.mem.startsWith(u8, one.typed(), trimmed)) continue;
        into[found] = one;
        found += 1;
    }
    return into[0..found];
}

pub fn countLines(text: []const u8) usize {
    return 1 + std.mem.count(u8, text, "\n");
}

pub fn keepText(gpa: std.mem.Allocator, into: *std.ArrayList(u8), text: []const u8) void {
    var at: usize = 0;
    while (at < text.len) {
        // A whole escape sequence goes, and never its first byte alone: keeping the rest turns a colour code into a literal [0m.
        if (text[at] == 0x1b) {
            at += escapeLength(text[at..]);
            continue;
        }
        const length = std.unicode.utf8ByteSequenceLength(text[at]) catch {
            at += 1;
            continue;
        };
        if (at + length > text.len) return;
        const scalar = text[at..][0..length];
        _ = std.unicode.utf8Decode(scalar) catch {
            at += 1;
            continue;
        };
        at += length;
        if (length == 1) {
            const byte = scalar[0];
            if (byte < 0x20 and byte != '\n' and byte != '\t') continue;
            if (byte == 0x7f) continue;
        }
        into.appendSlice(gpa, scalar) catch return;
    }
}

pub fn markFor(point: u21) ?Mark {
    return switch (point) {
        '\u{2713}' => .{ .id = .check, .label = "ok" },
        '\u{2717}' => .{ .id = .cross, .label = "not ok" },
        '\u{2502}' => .{ .id = .rule_vertical, .label = null },
        '\u{2500}' => .{ .id = .rule_horizontal, .label = null },
        '\u{25b8}' => .{ .id = .chevron_right, .label = null },
        '\u{25be}' => .{ .id = .chevron_down, .label = null },
        '\u{22ef}' => .{ .id = .ellipsis, .label = "running" },
        else => null,
    };
}

pub const readable_columns: u16 = 80;

pub fn wrapText(
    arena: std.mem.Allocator,
    raw: []const u8,
    room: layout.Room,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (!(room.width > 0)) {
        try out.append(arena, "");
        return out.items;
    }

    const safe = try safeText(arena, raw);
    const broken = phantom.text.layout.layoutParagraph(
        arena,
        room.measure.font,
        safe,
        room.measure.size,
        room.measure.logicalMetrics(),
        room.width,
    ) catch {
        try out.append(arena, safe);
        return out.items;
    };

    for (broken.lines) |line| {
        var words: std.ArrayList(u8) = .empty;
        for (line.glyphs) |one| {
            var bytes: [4]u8 = undefined;
            const length = std.unicode.utf8Encode(one.cp, &bytes) catch continue;
            try words.appendSlice(arena, bytes[0..length]);
        }
        try out.append(arena, words.items);
    }
    if (out.items.len == 0) try out.append(arena, "");
    return out.items;
}

pub const Rows = struct {
    into: std.ArrayList(phantom.Widget) = .empty,
    left: u16,

    pub fn add(self: *Rows, arena: std.mem.Allocator, one: phantom.Widget) void {
        if (self.left == 0) return;
        self.left -= 1;
        self.into.append(arena, one) catch {};
    }

    pub fn items(self: Rows) []const phantom.Widget {
        return self.into.items;
    }
};

/// What `markdown.wrapSpans` needs to fit one logical line.
///
/// Every style measures the same in a terminal and not in a window, where a
/// bold face is wider, so the measure is asked for per style rather than taken
/// once. Row zero is narrower wherever something is pinned to its right.
pub const SpanRoom = struct {
    measure: layout.Measure,
    rest: f32,
    first: f32,

    pub fn wrap(self: *const SpanRoom) phantom.text.markdown.Wrap {
        return .{ .ctx = @constCast(self), .measure_for = measureFor, .width_of = widthOf };
    }

    pub fn measureFor(ctx: ?*anyopaque, _: phantom.text.markdown.Style) phantom.text.fit.Measure {
        const self: *const SpanRoom = @ptrCast(@alignCast(ctx.?));
        return .{
            .font = self.measure.font,
            .size = self.measure.size,
            .metrics = self.measure.logicalMetrics(),
        };
    }

    pub fn widthOf(ctx: ?*anyopaque, at: usize) f32 {
        const self: *const SpanRoom = @ptrCast(@alignCast(ctx.?));
        return if (at == 0) self.first else self.rest;
    }
};

pub const Shown = struct {
    voice: model.Voice,
    text: []const u8,
    /// The runs this row is made of. Empty for a row that carries no style,
    /// which is drawn as plain text.
    spans: []const phantom.text.markdown.Span = &.{},
    pinned: []const u8 = "",
    fold_at: ?usize = null,
    open: bool = false,
    gap: bool = false,
    fork_at: ?u64 = null,
    show_fork: bool = false,
};
