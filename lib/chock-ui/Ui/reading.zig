//! What the drawn tree says back: the regions a frame divides into, and the rows and spans a reader finds in them.
//!
//! These are methods of `Ui`, in `lib/chock-ui/Ui.zig`, so each one takes the
//! `Ui` and reaches its fields. The struct keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");
const chock_core = @import("chock-core");

const layout = @import("../layout.zig");
const model = @import("../model.zig");

const ui_mod = @import("../Ui.zig");
const Ui = ui_mod.Ui;
const onReviewOpen = Ui.onReviewOpen;
const elsewhereText = ui_mod.elsewhereText;
const onMessageKey = Ui.onMessageKey;
const question_unanswerable = ui_mod.question_unanswerable;
const answer_prompt = ui_mod.answer_prompt;
const approvalKeys = ui_mod.approvalKeys;
const bandHeight = Ui.bandHeight;
const onMessageTap = Ui.onMessageTap;
const onTyped = Ui.onTyped;
const composer_focus_id = Ui.composer_focus_id;
const countdownText = ui_mod.countdownText;
const max_message_taps = Ui.max_message_taps;
const onPickerTap = Ui.onPickerTap;
const onTranscriptFocus = Ui.onTranscriptFocus;
const Mark = ui_mod.Mark;
const Rows = ui_mod.Rows;
const Shown = ui_mod.Shown;
const band = Ui.band;
const countLines = ui_mod.countLines;
const markFor = ui_mod.markFor;
const max_picker_taps = Ui.max_picker_taps;
const navigation_width = Ui.navigation_width;
const onMessageSubmit = Ui.onMessageSubmit;
const onShareSession = Ui.onShareSession;
const onTranscriptKey = Ui.onTranscriptKey;
const readable_columns = ui_mod.readable_columns;

pub fn questionRows(self: *const Ui) u16 {
    const one = self.question orelse return 0;
    var wanted: usize = 3 + countLines(one.text) + one.options.len;
    if (one.options.len != 0) wanted += 1; // the blank row before the list
    const half: u16 = @max(question_rows_min, self.rows / 2);
    const asked: u16 = @intCast(@min(wanted, std.math.maxInt(u16)));
    return @min(@max(question_rows_min, asked), half);
}

const question_rows_min: u16 = 4;

pub fn panelRows(self: *const Ui) u16 {
    if (self.approval != null) return self.approvalRows();
    return self.questionRows();
}

pub fn approvalRows(self: *const Ui) u16 {
    const one = self.approval orelse return 0;
    return switch (one.view) {
        .question => question_rows,
        .diff, .why => @max(question_rows, self.rows / 2),
    };
}

const question_rows: u16 = 6;

pub fn screenRoom(self: *const Ui) layout.Room {
    return .{ .measure = self.measure, .width = self.width };
}

pub fn transcriptRoom(self: *const Ui) layout.Room {
    return self.transcriptBandRoom().upTo(@as(f32, readable_columns) * self.measure.step());
}

pub fn sidebarWidth(self: *const Ui) f32 {
    if (self.sidebar == .none) return 0;
    if (!self.fitsSidebar()) return 0;
    return @as(f32, self.sidebar.columns()) * self.measure.step();
}

pub fn fitsSidebar(self: *const Ui) bool {
    return self.width >= @as(f32, model.sidebar_needs_columns) * self.measure.step();
}

pub fn transcriptBandRoom(self: *const Ui) layout.Room {
    return self.screenRoom();
}

pub fn sidebarRoom(self: *const Ui) layout.Room {
    return .{ .measure = self.measure, .width = navigation_width - 24 };
}

pub fn roomFor(self: *const Ui, voice: model.Voice) layout.Room {
    return self.transcriptRoom().less(voice.prefix());
}

pub fn agentRoom(self: *const Ui) layout.Room {
    return self.roomFor(.agent);
}

pub fn middleRegions(
    self: *Ui,
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    rows: u16,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const focused = ctx.new(phantom.Focus{
        .child = self.transcriptBand(ctx, measure, rows, colors),
        .on_key = onTranscriptKey,
        .on_focus_change = onTranscriptFocus,
        .ctx = self,
    }).widget();

    return ctx.new(phantom.SizedBox{
        .height = bandHeight(measure, rows),
        .child = focused,
    }).widget();
}

pub fn sessionRow(
    self: *Ui,
    ctx: *phantom.BuildContext,
    one: model.Resumable,
    at: usize,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const chosen = at == self.picked;
    const said = std.fmt.allocPrint(ctx.arena, "{s} {s}", .{
        if (chosen) "\u{25b8}" else " ",
        one.words,
    }) catch one.words;

    const drawn = row(
        ctx,
        self.measure,
        layout.visibleLine(ctx.arena, said, self.sidebarRoom()) catch "",
        if (one.refusal.len != 0)
            colors.fg_muted
        else if (chosen)
            colors.blue_light
        else
            colors.fg,
    );

    if (one.refusal.len != 0 or at >= max_picker_taps) return drawn;
    self.picker_taps[at] = .{ .ui = self, .index = at };
    return ctx.new(phantom.GestureDetector{
        .child = drawn,
        .on_tap = onPickerTap,
        .ctx = &self.picker_taps[at],
    }).widget();
}

pub fn transcriptBand(
    self: *Ui,
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    rows: u16,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const under = band(
        ctx,
        measure,
        rows,
        colors.bg,
        self.transcriptRows(ctx, measure, rows, colors),
    );
    const over = self.paneOver(ctx, rows, colors) orelse return under;
    return ctx.new(phantom.Stack{
        .children = ctx.newSlice(phantom.Widget, &.{ under, over }),
    }).widget();
}

pub fn paneOver(
    self: *Ui,
    ctx: *phantom.BuildContext,
    rows: u16,
    colors: phantom.ColorScheme,
) ?phantom.Widget {
    if (self.pane == null) return null;
    const contents = self.paneRows(ctx, rows, colors);
    const inside = ctx.new(phantom.Column(.{ .children = contents })).widget();
    const painted = ctx.new(phantom.DecoratedBox{
        .color = colors.bg_medium,
        .child = inside,
    }).widget();
    return ctx.new(phantom.Positioned{
        .top = 0,
        .right = 0,
        .bottom = 0,
        .left = 0,
        .child = painted,
    }).widget();
}

pub fn headerRows(
    self: *Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
) []const phantom.Widget {
    var said: std.ArrayList(model.HeaderPiece) = .empty;
    model.headerPieces(ctx.arena, self.facts, self.screenRoom(), &said) catch {};

    var pieces: std.ArrayList(phantom.Widget) = .empty;
    for (said.items) |one| {
        pieces.append(ctx.arena, row(ctx, self.measure, one.text, switch (one.tone) {
            .name => colors.fg,
            .context => colors.fg_muted,
            .on => colors.green,
            .off => colors.red,
        })) catch {};
    }
    if (self.current_session.len != 0) pieces.append(ctx.arena, ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(8, 4),
        .on_tap = onShareSession,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Share" }).widget(),
    }).widget()) catch {};

    const line = ctx.new(phantom.Row(.{ .children = pieces.items })).widget();
    return ctx.newSlice(phantom.Widget, &.{line});
}

pub fn approvalRegion(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    rows: u16,
    colors: phantom.ColorScheme,
) []const phantom.Widget {
    const one = self.approval orelse return &.{};
    var lines = Rows{ .left = rows };

    if (rows == 0) return &.{};
    var room = rows - 1;

    if (room != 0) {
        room -= 1;
        const left = countdownText(ctx.arena, one.left_ms) catch "";
        lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
            ctx.arena,
            " APPROVAL  {s}   {s}",
            .{ one.action, left },
        ) catch " APPROVAL", colors.blue_light));
    }
    switch (one.view) {
        .question => {
            const middle = [_][]const u8{
                std.fmt.allocPrint(ctx.arena, " {s}  depth {d}", .{
                    one.chain,
                    one.depth,
                }) catch " ",
                std.fmt.allocPrint(ctx.arena, "   \"{s}\"", .{one.reason}) catch " ",
                std.fmt.allocPrint(ctx.arena, "   {s}", .{one.summary}) catch " ",
                if (one.review.len != 0)
                    std.fmt.allocPrint(ctx.arena, "   review: {s}", .{one.review}) catch " "
                else
                    std.fmt.allocPrint(ctx.arena, "   {d} bytes of effect. [d] shows them.", .{
                        one.detail.len,
                    }) catch " ",
            };
            const tones = [middle.len]phantom.Color{
                colors.fg_muted,
                colors.fg,
                colors.fg,
                colors.fg_muted,
            };
            for (middle, tones) |text, tone| {
                if (room == 0) break;
                room -= 1;
                lines.add(ctx.arena, self.regionRow(ctx, text, tone));
            }
        },
        .diff => {
            var rest = one.detail;
            while (room > 0) : (room -= 1) {
                const at = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
                lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
                    ctx.arena,
                    "   {s}",
                    .{rest[0..at]},
                ) catch " ", colors.fg));
                if (at == rest.len) break;
                rest = rest[at + 1 ..];
            }
        },
        .why => {
            const middle = [_][]const u8{
                std.fmt.allocPrint(ctx.arena, " {s}  depth {d}", .{
                    one.chain,
                    one.depth,
                }) catch " ",
                std.fmt.allocPrint(ctx.arena, "   \"{s}\"", .{one.reason}) catch " ",
            };
            for (middle) |text| {
                if (room == 0) break;
                room -= 1;
                lines.add(ctx.arena, self.regionRow(ctx, text, colors.fg));
            }
        },
    }

    while (lines.left > 1) {
        lines.add(ctx.arena, plainRow(ctx, "", colors.fg));
    }
    lines.add(ctx.arena, self.regionRow(
        ctx,
        if (self.host.answersKeys())
            approvalKeys(self.screenRoom())
        else
            elsewhereText(ctx.arena, self.current_session, self.screenRoom()),
        colors.blue_light,
    ));
    return lines.items();
}

pub fn questionRegion(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    rows: u16,
    colors: phantom.ColorScheme,
) []const phantom.Widget {
    const one = self.question orelse return &.{};
    var lines = Rows{ .left = rows };

    if (rows == 0) return &.{};
    if (rows < 3) return &.{};
    var room = rows - 3;

    const left = countdownText(ctx.arena, one.left_ms) catch "";
    lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
        ctx.arena,
        " QUESTION from {s}   {s}",
        .{ if (one.agent_kind.len == 0) "the agent" else one.agent_kind, left },
    ) catch " QUESTION", colors.blue_light));

    var body = std.mem.splitScalar(u8, one.text, '\n');
    while (body.next()) |line| {
        if (room == 0) break;
        room -= 1;
        lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
            ctx.arena,
            chock_core.ask.question_marker ++ "{s}",
            .{line},
        ) catch chock_core.ask.question_marker, colors.fg));
    }

    if (one.options.len != 0 and room != 0) {
        room -= 1;
        lines.add(ctx.arena, plainRow(ctx, "", colors.fg));
        for (one.options, 1..) |option, number| {
            if (room == 0) break;
            room -= 1;
            lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
                ctx.arena,
                chock_core.ask.question_marker ++ "{d}) {s}",
                .{ number, option },
            ) catch chock_core.ask.question_marker, colors.fg_muted));
        }
    }

    while (lines.left > 2) {
        lines.add(ctx.arena, plainRow(ctx, "", colors.fg));
    }

    const shown: []const u8 = switch (one.echo) {
        .on => self.question_typed[0..self.question_filled],
        .masked => marks: {
            const cells = ctx.arena.alloc(u8, self.question_filled) catch break :marks "";
            @memset(cells, '*');
            break :marks cells;
        },
    };
    // The caret is ASCII because the bundled faces have no block, and a
    // window draws it as a replacement box.
    lines.add(ctx.arena, self.regionRow(ctx, std.fmt.allocPrint(
        ctx.arena,
        answer_prompt ++ "{s}_",
        .{shown},
    ) catch answer_prompt, colors.fg));

    lines.add(ctx.arena, self.regionRow(
        ctx,
        if (self.host.answersKeys())
            model.questionKeys(self.screenRoom(), one.options.len != 0)
        else
            question_unanswerable,
        colors.blue_light,
    ));
    return lines.items();
}

pub fn regionRow(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    text: []const u8,
    color: phantom.Color,
) phantom.Widget {
    return row(
        ctx,
        self.measure,
        layout.visibleLine(ctx.arena, text, self.screenRoom()) catch "",
        color,
    );
}

/// The first picker row to draw, so the chosen one stays in view and the
/// heading it sits under fits beside it.
///
/// Walks back from the chosen row, paying for a heading wherever the project
/// changes, until the seats run out.
pub fn pickerFirst(self: *const Ui, seats: u16) usize {
    const offered = self.picker orelse return 0;
    if (offered.len == 0 or seats == 0) return 0;

    const chosen = @min(self.picked, offered.len - 1);
    var at = chosen;
    var used: u16 = 0;
    while (true) {
        const cost: u16 = if (self.opensGroup(at)) 2 else 1;
        if (used + cost > seats) {
            at += 1;
            break;
        }
        used += cost;
        if (at == 0) break;
        at -= 1;
    }
    return @min(at, chosen);
}

/// How many picker rows fit from `first`, counting the headings they need.
pub fn pickerCount(self: *const Ui, first: usize, seats: u16) usize {
    const offered = self.picker orelse return 0;
    var at = first;
    var used: u16 = 0;
    while (at < offered.len) : (at += 1) {
        const cost: u16 = if (self.opensGroup(at)) 2 else 1;
        if (used + cost > seats) break;
        used += cost;
    }
    return at - first;
}

/// Whether this row starts a run of rows from one project. The first row
/// always does, and after that only a row whose project differs from the
/// one above it.
pub fn opensGroup(self: *const Ui, at: usize) bool {
    const offered = self.picker orelse return false;
    if (at >= offered.len) return false;
    if (offered[at].group.len == 0) return false;
    if (at == 0) return true;
    return !std.mem.eql(u8, offered[at].group, offered[at - 1].group);
}

pub fn groupRow(
    self: *Ui,
    ctx: *phantom.BuildContext,
    said: []const u8,
    colors: phantom.ColorScheme,
) phantom.Widget {
    return self.bandRow(ctx, said, colors.fg_dim);
}

pub fn pickerRow(
    self: *Ui,
    ctx: *phantom.BuildContext,
    one: model.Resumable,
    index: usize,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const chosen = index == self.picked;
    const words = if (one.refusal.len == 0)
        std.fmt.allocPrint(ctx.arena, "{s} {s}", .{
            if (chosen) "\u{25b8}" else " ",
            one.words,
        }) catch one.words
    else
        std.fmt.allocPrint(ctx.arena, "{s} {s}  {s}", .{
            if (chosen) "\u{25b8}" else " ",
            one.words,
            one.refusal,
        }) catch one.words;

    const drawn = self.bandRow(ctx, words, if (one.refusal.len != 0)
        colors.red
    else if (chosen)
        colors.blue_light
    else
        colors.fg_muted);

    // A row a refusal covers cannot be taken up, so it does not answer a
    // tap either. A gesture and not a `Button`: a button paints a filled
    // shape sized to its own text, which turns a list into ragged blocks.
    if (one.refusal.len != 0 or index >= max_picker_taps) return drawn;
    self.picker_taps[index] = .{ .ui = self, .index = index };
    return ctx.new(phantom.GestureDetector{
        .child = drawn,
        .on_tap = onPickerTap,
        .ctx = &self.picker_taps[index],
    }).widget();
}

pub fn ruleRow(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const words = std.fmt.allocPrint(
        ctx.arena,
        "\u{2500}\u{2500} {d} rows above. The log keeps them. \u{2500}\u{2500}",
        .{self.scroll_back},
    ) catch "\u{2500}\u{2500}";
    return self.bandRow(ctx, words, if (self.transcript_focused)
        colors.blue_light
    else
        colors.fg_dim);
}

pub fn inputRows(
    self: *Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
) []const phantom.Widget {
    var pieces: std.ArrayList(phantom.Widget) = .empty;

    if (self.phase == .message) {
        pieces.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(8, 8),
            .on_tap = onMessageSubmit,
            .ctx = self,
            .child = ctx.new(phantom.Text{
                .text = ">",
                .color = if (self.transcript_focused) colors.fg_dim else colors.blue_light,
            }).widget(),
        }).widget()) catch {};
        const field = ctx.new(phantom.TextField{
            .id = composer_focus_id,
            .color = colors.fg,
            .caret_color = colors.blue_light,
            .on_change = onTyped,
            .on_key = onMessageKey,
            .controller = &self.composer,
            .ctx = self,
        });
        pieces.append(ctx.arena, ctx.new(phantom.Expanded(.{
            .child = field.widget(),
        })).widget()) catch {};
        pieces.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(12, 8),
            .on_tap = onReviewOpen,
            .ctx = self,
            .child = ctx.new(phantom.Text{
                .text = "Review",
                .color = colors.fg_muted,
            }).widget(),
        }).widget()) catch {};
    }

    const line = ctx.new(phantom.Row(.{ .children = pieces.items })).widget();
    return ctx.newSlice(phantom.Widget, &.{line});
}

/// The words of a row, for the parts of the interface that read text rather
/// than draw it.
pub fn joinSpans(
    arena: std.mem.Allocator,
    spans: []const phantom.text.markdown.Span,
) std.mem.Allocator.Error![]const u8 {
    if (spans.len == 1) return spans[0].text;
    var out: std.ArrayList(u8) = .empty;
    for (spans) |one| try out.appendSlice(arena, one.text);
    return out.items;
}

pub fn voicedRow(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    line: Shown,
    colors: phantom.ColorScheme,
) phantom.Widget {
    if (line.gap) return plainRow(ctx, "", colors.fg);

    const focused = line.fold_at != null and
        self.transcript_focused and
        self.cursor != null and
        self.cursor.? == line.fold_at.?;
    const marker = if (line.fold_at == null) "" else model.markerText(line.open, focused);
    const right = if (marker.len != 0) marker else line.pinned;

    const tone = switch (line.voice) {
        .chock => colors.blue_light,
        .agent => colors.fg,
    };

    if (isStyled(line)) {
        // Row zero already gave up the room beside `right` when it wrapped,
        // so nothing is cut back off here.
        const rich = self.voicedText(ctx, measure, line, tone);
        if (right.len == 0) return rich;
        return pinnedRow(ctx, measure, self.transcriptRoom().width, rich, row(ctx, measure, right, tone));
    }

    const words = layout.spread(ctx.arena, line.text, right, self.roomFor(line.voice)) catch "";
    const cut = std.mem.trimEnd(u8, words, " ");
    const pinned = right.len != 0 and std.mem.endsWith(u8, cut, right);
    const left = if (!pinned)
        cut
    else
        std.mem.trimEnd(u8, cut[0 .. cut.len - right.len], " ");

    const said = self.voicedText(ctx, measure, .{
        .voice = line.voice,
        .text = left,
    }, tone);
    if (!pinned) return said;
    return pinnedRow(
        ctx,
        measure,
        self.transcriptRoom().width,
        said,
        row(ctx, measure, right, tone),
    );
}

pub fn messageRow(
    self: *Ui,
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    line: Shown,
    index: usize,
    colors: phantom.ColorScheme,
) phantom.Widget {
    var reserved = line;
    // Give wrapping the button's cells without drawing a second copy of
    // its label underneath the real Phantom button.
    if (line.show_fork) reserved.pinned = "      ";
    const drawn = self.voicedRow(ctx, measure, reserved, colors);
    const at = line.fork_at orelse return drawn;
    if (index >= max_message_taps) return drawn;
    self.message_taps[index] = .{ .ui = self, .at = at };
    if (!line.show_fork) return drawn;

    const button = ctx.new(phantom.Button{
        .variant = .secondary,
        .on_tap = onMessageTap,
        .ctx = &self.message_taps[index],
        .child = row(ctx, measure, " fork ", colors.fg_muted),
    }).widget();
    return pinnedRow(ctx, measure, self.transcriptRoom().width, drawn, button);
}

pub fn voicedText(
    self: *const Ui,
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    line: Shown,
    tone: phantom.Color,
) phantom.Widget {
    _ = self;
    // Nothing styled, so this is the plain path: one text widget, the same
    // one every row used before any of this could carry a style.
    if (!isStyled(line)) {
        return switch (line.voice) {
            .chock => row(ctx, measure, std.fmt.allocPrint(ctx.arena, "{s}{s}", .{
                model.Voice.chock.prefix(),
                line.text,
            }) catch model.Voice.chock.prefix(), tone),
            .agent => ctx.new(phantom.Padding{
                .insets = .{ .left = measure.widthOf(model.Voice.agent.prefix()) },
                .child = row(ctx, measure, line.text, tone),
            }).widget(),
        };
    }

    const said = styledRow(ctx, measure, line, tone);
    return ctx.new(phantom.Padding{
        .insets = .{ .left = measure.widthOf(line.voice.prefix()) },
        .child = said,
    }).widget();
}

/// Whether any run carries emphasis. Most lines carry none, and those keep
/// the plain path, cut back by `spread` at draw the way they always were.
pub fn anyStyled(spans: []const phantom.text.markdown.Span) bool {
    for (spans) |one| {
        if (one.style.strong or one.style.em or one.style.code) return true;
    }
    return false;
}

pub fn isStyled(line: Shown) bool {
    return anyStyled(line.spans);
}

/// One row of words, with the emphasis the agent wrote still on it.
pub fn styledRow(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    line: Shown,
    tone: phantom.Color,
) phantom.Widget {
    const out = ctx.arena.alloc(phantom.RichText.Span, line.spans.len) catch
        return row(ctx, measure, line.text, tone);
    for (line.spans, out) |one, *into| {
        into.* = .{
            .text = one.text,
            .style = .{ .strong = one.style.strong, .em = one.style.em, .code = one.style.code },
            .color = tone,
        };
    }
    return ctx.new(phantom.RichText{
        .spans = out,
        .size = measure.size,
        // Already wrapped into rows, so this draws exactly what it is given.
        .wrap = false,
    }).widget();
}

pub fn pinnedRow(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    across: f32,
    left: phantom.Widget,
    right: phantom.Widget,
) phantom.Widget {
    const both = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Align{ .alignment = .top_left, .child = left }).widget(),
        ctx.new(phantom.Align{ .alignment = .top_right, .child = right }).widget(),
    });
    return ctx.new(phantom.SizedBox{
        .width = across,
        .height = measure.height(),
        .child = ctx.new(phantom.Stack{ .children = both }).widget(),
    }).widget();
}

pub fn row(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    text: []const u8,
    color: phantom.Color,
) phantom.Widget {
    if (marked(ctx, measure, text, color)) |made| return made;
    return plainRow(ctx, text, color);
}

pub fn plainRow(
    ctx: *phantom.BuildContext,
    text: []const u8,
    color: phantom.Color,
) phantom.Widget {
    return ctx.new(phantom.Text{
        .text = text,
        .color = color,
    }).widget();
}

pub fn marked(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    text: []const u8,
    color: phantom.Color,
) ?phantom.Widget {
    var pieces: std.ArrayList(phantom.Widget) = .empty;
    var index: usize = 0;
    var kept: usize = 0;
    while (index < text.len) {
        const one = layout.drawnAt(text, index);
        const mark = if (one.whole) markFor(one.point) else null;
        const width = if (mark == null) 0 else measure.advanceOf(one.point);
        if (mark == null or !(width > 0)) {
            index += one.length;
            continue;
        }
        if (index > kept) pieces.append(ctx.arena, plainRow(
            ctx,
            text[kept..index],
            color,
        )) catch return null;
        pieces.append(
            ctx.arena,
            markBox(ctx, measure, mark.?, width, color),
        ) catch return null;
        index += one.length;
        kept = index;
    }
    if (pieces.items.len == 0) return null;
    if (kept < text.len) pieces.append(ctx.arena, plainRow(
        ctx,
        text[kept..],
        color,
    )) catch return null;
    return ctx.new(phantom.SizedBox{
        .width = measure.widthOf(text),
        .height = measure.height(),
        .child = ctx.new(phantom.Row(.{ .children = pieces.items })).widget(),
    }).widget();
}

pub fn markBox(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    mark: Mark,
    across: f32,
    color: phantom.Color,
) phantom.Widget {
    const icon = ctx.new(phantom.Icon{
        .id = mark.id,
        .size = across,
        .fit = if (isRule(mark.id)) .fill else .square,
        .color = color,
        .label = mark.label,
    }).widget();
    return ctx.new(phantom.SizedBox{
        .width = across,
        .height = measure.height(),
        .child = if (isRule(mark.id)) icon else ctx.new(phantom.Align{
            .alignment = .center,
            .child = icon,
        }).widget(),
    }).widget();
}

pub fn isRule(id: phantom.icon.Id) bool {
    const cell = phantom.icon.cellMarkFor(id) orelse return false;
    return cell.tile;
}
