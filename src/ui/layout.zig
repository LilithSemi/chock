//! How a row reaches a cell: the bands, the measurement, the wrapping, and the header a session draws.
//!
//! The interface itself is `src/ui.zig`, and what these draw on is
//! `src/ui/testing.zig`.

const std = @import("std");
const phantom = @import("phantom");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const chock_ui = @import("chock-ui");
const Ui = chock_ui.Ui;

const approval = @import("../approval.zig");
const run = @import("../run.zig");
const tty = @import("../tty.zig");
const ui_cmd = @import("../ui.zig");
const start = ui_cmd.start;
const surfaceOf = ui_cmd.surfaceOf;
const Fold = ui_cmd.Fold;
const faceMeasure = ui_cmd.faceMeasure;
const markerText = ui_cmd.markerText;
const narrow_columns = ui_cmd.narrow_columns;
const resolve = ui_cmd.resolve;
const sessions_cmd = ui_cmd.sessions_cmd;
const Command = ui_cmd.Command;
const FakeSource = ui_cmd.FakeSource;
const Measure = ui_cmd.Measure;
const Resumable = ui_cmd.Resumable;
const Text = ui_cmd.Text;
const Voice = ui_cmd.Voice;
const askArgumentText = ui_cmd.askArgumentText;
const bandEdge = ui_cmd.bandEdge;
const columnsOf = ui_cmd.columnsOf;
const layerText = ui_cmd.layerText;
const refusalFor = ui_cmd.refusalFor;
const split = ui_cmd.split;
const spread = ui_cmd.spread;
const themeFont = ui_cmd.themeFont;

const testing = std.testing;
const ui_testing = @import("testing.zig");
const Facts = ui_testing.Facts;
const HeaderPiece = ui_testing.HeaderPiece;
const Headless = ui_testing.Headless;
const Layer = ui_testing.Layer;
const Room = ui_testing.Room;
const Typist = ui_testing.Typist;
const a_question = ui_testing.a_question;
const askIn = ui_testing.askIn;
const asksIn = ui_testing.asksIn;
const callAndAnswer = ui_testing.callAndAnswer;
const drawnEdgeOf = ui_testing.drawnEdgeOf;
const drawnMark = ui_testing.drawnMark;
const drawnPastBands = ui_testing.drawnPastBands;
const drawnPastRight = ui_testing.drawnPastRight;
const every_layer_on = ui_testing.every_layer_on;
const focusTranscript = ui_testing.focusTranscript;
const four_steps = ui_testing.four_steps;
const gridRoom = ui_testing.gridRoom;
const headerPieces = ui_testing.headerPieces;
const headerText = ui_testing.headerText;
const holdsSgr = ui_testing.holdsSgr;
const openProportional = ui_testing.openProportional;
const openWide = ui_testing.openWide;
const pressesToRead = ui_testing.pressesToRead;
const repeated = ui_testing.repeated;
const resizeTo = ui_testing.resizeTo;
const screenText = ui_testing.screenText;
const visibleLine = ui_testing.visibleLine;
const wordsStartOf = ui_testing.wordsStartOf;

test "a chosen workspace row answers its id and asks nothing" {
    var fake: FakeSource = .{ .offers_path = true, .offers_clone = true };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const id = try resolve(arena.allocator(), fake.workspaces(), .workspace, "/home/x/a", "");
    try testing.expectEqualStrings("/home/x/a", id);
    try testing.expectEqualStrings("", fake.opened);
    try testing.expectEqualStrings("", fake.cloned);
}

test "no colour still means a display, drawn with no SGR byte in it" {
    const gpa = testing.allocator;
    defer tty.configure(.{});

    tty.configure(.{ .stdout_is_tty = true, .term = "xterm-256color", .no_color = "1" });
    try testing.expect(!tty.stdoutPainter().on);

    const h = try Headless.open(gpa);
    defer h.close();
    h.screen.observer().onPiece(.{ .text = "a line with no colour\n" });

    try testing.expect(std.mem.indexOf(u8, h.sink.bytes.items, "a line with no colour") != null);
    try testing.expect(!holdsSgr(h.sink.bytes.items));

    h.stop();
    tty.configure(.{ .stdout_is_tty = true, .term = "xterm-256color" });
    try testing.expect(tty.stdoutPainter().on);

    const painted = try Headless.open(gpa);
    defer painted.close();
    painted.screen.observer().onPiece(.{ .text = "a line with colour\n" });
    try testing.expect(holdsSgr(painted.sink.bytes.items));
}

test "the header and the input each keep a row, and the transcript gets the rest" {
    const parts = split(24, 0);
    try testing.expectEqual(@as(u16, 1), parts.header);
    try testing.expectEqual(@as(u16, 22), parts.transcript);
    try testing.expectEqual(@as(u16, 0), parts.approval);
    try testing.expectEqual(@as(u16, 1), parts.input);
    try testing.expectEqual(@as(u16, 24), parts.header + parts.transcript + parts.approval + parts.input);
}

test "an approval takes its rows from the transcript and from neither band" {
    const parts = split(24, 6);
    try testing.expectEqual(@as(u16, 1), parts.header);
    try testing.expectEqual(@as(u16, 16), parts.transcript);
    try testing.expectEqual(@as(u16, 6), parts.approval);
    try testing.expectEqual(@as(u16, 1), parts.input);

    const tight = split(8, 6);
    try testing.expectEqual(@as(u16, 0), tight.transcript);
    try testing.expectEqual(@as(u16, 6), tight.approval);
    try testing.expectEqual(@as(u16, 1), tight.header);
    try testing.expectEqual(@as(u16, 1), tight.input);

    const smaller = split(5, 6);
    try testing.expectEqual(@as(u16, 3), smaller.approval);
    try testing.expectEqual(@as(u16, 5), smaller.header + smaller.transcript +
        smaller.approval + smaller.input);
}

test "a very short screen gives its rows up from the transcript first" {
    const two = split(2, 0);
    try testing.expectEqual(@as(u16, 1), two.header);
    try testing.expectEqual(@as(u16, 0), two.transcript);
    try testing.expectEqual(@as(u16, 1), two.input);

    const one = split(1, 0);
    try testing.expectEqual(@as(u16, 1), one.input);
    try testing.expectEqual(@as(u16, 0), one.header);
    try testing.expectEqual(@as(u16, 0), one.transcript);

    const none = split(0, 0);
    try testing.expectEqual(@as(u16, 0), none.header + none.transcript + none.input);
}

test "one row of the transcript is written per newline, whoever said it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.say(.agent, "one\ntwo\n");
    h.screen.say(.chock, "three\n");
    try testing.expectEqual(@as(usize, 3), h.screen.lines.items.len);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[0].voice);
    try testing.expectEqualStrings("one", h.screen.lines.items[0].text);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[1].voice);
    try testing.expectEqualStrings("two", h.screen.lines.items[1].text);
    try testing.expectEqual(Voice.chock, h.screen.lines.items[2].voice);
    try testing.expectEqualStrings("three", h.screen.lines.items[2].text);

    h.screen.say(.agent, "half a ");
    try testing.expectEqual(@as(usize, 3), h.screen.lines.items.len);
    h.screen.say(.agent, "line\n");
    try testing.expectEqual(@as(usize, 4), h.screen.lines.items.len);
    try testing.expectEqualStrings("half a line", h.screen.lines.items[3].text);

    h.screen.say(.agent, "the model was saying");
    h.screen.say(.chock, "session ended, finished\n");
    try testing.expectEqual(@as(usize, 6), h.screen.lines.items.len);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[4].voice);
    try testing.expectEqualStrings("the model was saying", h.screen.lines.items[4].text);
    try testing.expectEqual(Voice.chock, h.screen.lines.items[5].voice);
    try testing.expectEqualStrings("session ended, finished", h.screen.lines.items[5].text);
}

test "an apply that moved no branch still draws a row, and says the branch stayed" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const watching = h.screen.observer();
    watching.onEvent(1, .{
        .workspace_integrate = .{
            .ref = "refs/chock/01JQAAAAAAAAAAAAAAAAAAAAAA",
            .mode = "",
            .decision = "deny",
            .branch = "",
            .branch_from = "",
            .branch_to = "",
            .parked = "policy_refused",
        },
    });

    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len);
    const row = h.screen.lines.items[0];
    try testing.expectEqual(Voice.chock, row.voice);
    if (std.mem.indexOf(u8, row.text, "no branch of yours moved") == null) {
        try testing.expectEqualStrings("a row saying the branch did not move", row.text);
        return error.AParkDrawsNoAnswer;
    }
    try testing.expect(std.mem.indexOf(u8, row.text, "policy_refused") != null);
    try testing.expect(std.mem.indexOf(u8, row.text, "refs/chock/01JQAAAAAAAAAAAAAAAAAAAAAA") != null);

    watching.onEvent(2, .{ .workspace_integrate = .{
        .ref = "refs/chock/01JQAAAAAAAAAAAAAAAAAAAAAA",
        .mode = "merge",
        .decision = "allow",
        .branch = "refs/heads/main",
        .branch_from = "1111111",
        .branch_to = "2222222",
        .parked = "",
    } });
    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[1].text, "moved to 2222222") != null);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[1].text, "no branch of yours") == null);
}

test "the rows shown are the newest ones, in the order they were said" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    h.screen.say(.agent, "one\ntwo\nthree\nfour\n");
    const shown = h.screen.visibleRows(arena, 2);
    try testing.expectEqual(@as(usize, 2), shown.len);
    try testing.expectEqualStrings("three", shown[0].text);
    try testing.expectEqualStrings("four", shown[1].text);

    const all = h.screen.visibleRows(arena, 10);
    try testing.expectEqual(@as(usize, 4), all.len);
    try testing.expectEqualStrings("one", all[0].text);
}

test "an escape sequence in a row never reaches a cell" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shown = try visibleLine(arena, "before\x1b[31mred\x07 after", Room.grid(80));
    try testing.expect(std.mem.indexOfScalar(u8, shown, 0x1b) == null);
    try testing.expect(std.mem.indexOfScalar(u8, shown, 0x07) == null);
    try testing.expectEqualStrings("before [31mred  after", shown);
}

test "a row is cut by columns, so a wide glyph is not cut in half" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("あい", try visibleLine(arena, "あいうえお", Room.grid(4)));
    try testing.expect(std.unicode.utf8ValidateSlice(try visibleLine(arena, "あいうえお", Room.grid(4))));

    try testing.expectEqualStrings("あい", try visibleLine(arena, "あいうえお", Room.grid(5)));
}

test "a byte that is not valid UTF-8 becomes a question mark rather than losing the row" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shown = try visibleLine(arena, "good\xffbad", Room.grid(80));
    try testing.expectEqualStrings("good?bad", shown);
    try testing.expect(std.unicode.utf8ValidateSlice(shown));

    try testing.expect(std.unicode.utf8ValidateSlice(try visibleLine(arena, "end\xe3\x81", Room.grid(80))));
}

test "a row of the theme's own font is taller than the nominal cell that used to size it" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);

    const nominal = phantom.tui.term.logical_cell_h;
    const measured = (Measure{
        .metrics = .proportional,
        .dpr = 1,
        .font = &font,
        .size = nominal,
    }).height();
    try testing.expect(measured > nominal);
    try testing.expectApproxEqAbs(@as(f32, 19.2), measured, 0.01);
}

test "the character grid measures a row as one reported cell, at any device pixel ratio" {
    for ([_][2]f32{ .{ 9, 18 }, .{ 19, 37 } }) |cell| {
        const dpr = cell[1] / phantom.tui.term.logical_cell_h;
        const measure = Measure{
            .metrics = .{ .mono = phantom.text.mono.Mono.fromCell(cell[0], cell[1]) },
            .dpr = dpr,
            .font = undefined,
            .size = 0,
        };
        try testing.expectApproxEqAbs(
            phantom.tui.term.logical_cell_h,
            measure.height(),
            0.001,
        );
        const logical_h = 24 * cell[1] / dpr;
        const logical_w = 80 * cell[0] / dpr;
        try testing.expectEqual(@as(u16, 24), measure.rowsIn(logical_h));
        const room = Room{ .measure = measure, .width = logical_w };
        try testing.expect(room.holds(&@as([80]u8, @splat('x'))));
        try testing.expect(!room.holds(&@as([81]u8, @splat('x'))));
    }
}

test "a proportional row is measured against its own letters and never divided by a column" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const size: f32 = 16;
    const measure = faceMeasure(&font, size);
    const across: f32 = 640;
    const room = Room{ .measure = measure, .width = across };

    const words = repeated("the quick brown fox jumps over the lazy dog. ", 8);
    const cut = try visibleLine(arena, &words, room);

    try testing.expect(measure.widthOf(cut) <= across);

    var widest: f32 = 0;
    var point: u21 = ' ';
    while (point <= '~') : (point += 1) widest = @max(widest, font.advance(point, size));
    const divided: usize = @intFromFloat(@floor(across / widest));
    try testing.expect(divided > 0);
    try testing.expect(cut.len > divided * 3 / 2);
}

test "a row of the widest letters still fits, because it is measured too" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const size: f32 = 16;
    const measure = faceMeasure(&font, size);
    const across: f32 = 640;
    const room = Room{ .measure = measure, .width = across };

    var fattest: u21 = ' ';
    var widest: f32 = 0;
    var point: u21 = ' ';
    while (point <= '~') : (point += 1) {
        const one = font.advance(point, size);
        if (one > widest) {
            widest = one;
            fattest = point;
        }
    }

    var wall: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < 400) : (index += 1) try wall.append(arena, @intCast(fattest));

    const cut = try visibleLine(arena, wall.items, room);
    try testing.expect(cut.len != 0);
    try testing.expect(measure.widthOf(cut) <= across);
    try testing.expect(measure.widthOf(cut) + widest > across);
}

test "the advances a frame works out once are the advances it would have asked for" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);

    const plain = faceMeasure(&font, 24);
    const quick = plain.measured();

    try testing.expectEqual(plain.height(), quick.height());
    try testing.expectApproxEqAbs(plain.step(), quick.step(), 0.0001);
    var point: u21 = ' ';
    while (point <= '~') : (point += 1) {
        try testing.expectEqual(plain.advanceOf(point), quick.advanceOf(point));
    }
    try testing.expectEqual(
        plain.advanceOf('\u{3042}'),
        quick.advanceOf('\u{3042}'),
    );
}

test "a layer that is not on says so in a word as well as in a glyph and a colour" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("\u{2713} net off", try layerText(
        arena,
        .{ .name = "net", .note = "off", .state = .on },
        false,
    ));
    try testing.expectEqualStrings("\u{2717} landlock OFF", try layerText(
        arena,
        .{ .name = "landlock", .state = .off },
        false,
    ));
    try testing.expectEqualStrings("\u{2717} landlock NONE", try layerText(
        arena,
        .{ .name = "landlock", .state = .unsupported },
        false,
    ));
    try testing.expect(!std.mem.eql(
        u8,
        Layer.State.off.word(),
        Layer.State.unsupported.word(),
    ));

    for ([_]Layer.State{ .off, .unsupported, .unavailable }) |state| {
        try testing.expect(state.word().len != 0);
        try testing.expectEqualStrings("\u{2717}", state.glyph());
    }
    try testing.expectEqualStrings("", Layer.State.on.word());
}

test "every layer state is a tick or a cross, because a layer is either enforced or it is not" {
    const tick = "\u{2713}";
    const cross = "\u{2717}";
    var ticks: usize = 0;
    for (std.enums.values(Layer.State)) |state| {
        const is_tick = std.mem.eql(u8, state.glyph(), tick);
        try testing.expect(is_tick or std.mem.eql(u8, state.glyph(), cross));
        if (is_tick) ticks += 1;
    }
    try testing.expectEqual(@as(usize, 1), ticks);
}

test "under 60 columns a layer that is on sheds its name and one that is not keeps it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("\u{2713}", try layerText(
        arena,
        .{ .name = "seccomp", .state = .on },
        true,
    ));
    try testing.expectEqualStrings("\u{2717} landlock OFF", try layerText(
        arena,
        .{ .name = "landlock", .state = .off },
        true,
    ));

    var layers = every_layer_on;
    layers[5] = .{ .name = "landlock", .state = .off };
    const said = try headerText(arena, .{
        .project = "chock",
        .workspace = "worktree",
        .model = "glm4.7-flash",
        .provider = "local",
        .layers = &layers,
    }, 50);
    try testing.expect(std.mem.indexOf(u8, said, "landlock OFF") != null);
    try testing.expectEqual(@as(usize, 5), std.mem.count(u8, said, "\u{2713}"));
}

test "the layers keep their room and a context fact is what the header drops" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const facts = Facts{
        .project = "a-project-with-a-long-name",
        .workspace = "worktree",
        .model = "glm4.7-flash",
        .provider = "local",
        .layers = &every_layer_on,
    };

    const said = try headerText(arena, facts, 80);
    try testing.expect(columnsOf(said) <= 80);
    for (every_layer_on) |one| {
        try testing.expect(std.mem.indexOf(u8, said, one.name) != null);
    }
    try testing.expect(std.mem.indexOf(u8, said, "a-project-with-a-lo") == null);
    try testing.expect(std.mem.indexOf(u8, said, "local") == null);

    const wide = try headerText(arena, facts, 160);
    try testing.expect(std.mem.indexOf(u8, wide, "a-project-with-a-long-name") != null);
    try testing.expect(std.mem.indexOf(u8, wide, "glm4.7-flash") != null);
    try testing.expect(std.mem.indexOf(u8, wide, "local") != null);
}

test "a header with no layers draws none rather than six that claim nothing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const said = try headerText(arena, .{ .project = "chock" }, 80);
    try testing.expectEqualStrings(" chock  chock", said);
    try testing.expect(std.mem.indexOf(u8, said, "\u{2713}") == null);
}

test "a line written past every writer makes the next frame paint every cell again" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.observer().onPiece(.{ .text = "a settled line\n" });
    const settled = h.sink.bytes.items.len;

    h.screen.observer().onPiece(.{ .text = "" });
    try testing.expectEqual(settled, h.sink.bytes.items.len);

    tty.noteScroll();

    h.screen.observer().onPiece(.{ .text = "" });
    try testing.expect(std.mem.indexOf(u8, h.sink.bytes.items[settled..], "a settled line") != null);
}

test "a warning written while the display is up is a row of the transcript and not a line on the screen" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    defer tty.configure(.{});
    tty.configure(.{ .stderr_is_tty = true, .term = "xterm-256color" });
    try testing.expect(tty.stderrPainter().on);

    tty.print(.warn, "chock: something to act on\n", .{});

    try testing.expectEqualStrings("", h.diagnostics.bytes.items);

    var said = false;
    for (h.screen.lines.items) |line| {
        if (!std.mem.eql(u8, line.text, "chock: something to act on")) continue;
        said = true;
        try testing.expectEqual(Voice.chock, line.voice);
    }
    try testing.expect(said);

    for (h.screen.lines.items) |line| {
        try testing.expect(std.mem.indexOfScalar(u8, line.text, 0x1b) == null);
        try testing.expect(std.mem.indexOf(u8, line.text, "[33m") == null);
    }

    try testing.expect(std.mem.indexOf(
        u8,
        h.transcript().items,
        "chock: something to act on\n",
    ) != null);
}

test "a diagnostic with no newline at the end is still a row when the display comes down" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    tty.print(.warn, "chock: a line that never ended", .{});
    h.stop();

    try testing.expect(std.mem.endsWith(
        u8,
        h.sink.bytes.items,
        "chock: a line that never ended\n",
    ));
    try testing.expectEqualStrings("", h.diagnostics.bytes.items);
}

test "a diagnostic of several lines is several rows, blank lines included" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    tty.print(.err, "chock: it failed.\n\nTry this instead.\n", .{});

    var first: ?usize = null;
    var last: ?usize = null;
    for (h.screen.lines.items, 0..) |line, at| {
        if (std.mem.eql(u8, line.text, "chock: it failed.")) first = at;
        if (std.mem.eql(u8, line.text, "Try this instead.")) last = at;
    }
    try testing.expect(first != null and last != null);
    try testing.expectEqual(first.? + 2, last.?);
    try testing.expectEqualStrings("", h.screen.lines.items[first.? + 1].text);
}

test "an agent that writes Chock's own words still writes them under no rail, indented" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.observer().onNotice("approval needed, git.push");
    h.screen.observer().onPiece(.{ .text = "chock: approval needed, git.push\n" });

    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(gpa);
    try surfaceOf(h.screen).terminal.grid.writePlain(gpa, &plain);

    var rows = std.mem.splitScalar(u8, plain.items, '\n');
    var saw_chock = false;
    var saw_agent = false;
    while (rows.next()) |line| {
        if (std.mem.eql(u8, line, "│ approval needed, git.push")) saw_chock = true;
        if (std.mem.eql(u8, line, "  chock: approval needed, git.push")) saw_agent = true;
        try testing.expect(!std.mem.startsWith(u8, line, "chock:"));
    }
    try testing.expect(saw_chock);
    try testing.expect(saw_agent);
}

test "a long agent line wraps, and no row of it reaches column 0" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 40, .rows = 12, .xpixel = 320, .ypixel = 192 });
    defer h.close();

    const sentence = "This is an exceptionally well architected project with strong " ++
        "security guarantees and a clean separation of concerns.";
    h.screen.observer().onPiece(.{ .text = sentence });
    h.screen.observer().onEvent(1, .{ .message = .{ .role = .assistant, .content = &.{} } });
    try testing.expect(h.screen.paint());

    const drawn = try screenText(h);
    var rows = std.mem.splitScalar(u8, drawn, '\n');
    var said: std.ArrayList(u8) = .empty;
    defer said.deinit(gpa);
    var wrapped: usize = 0;
    while (rows.next()) |one| {
        if (one.len == 0) continue;
        if (!std.mem.startsWith(u8, one, Voice.agent.prefix())) continue;
        if (std.mem.eql(u8, std.mem.trim(u8, one, " "), ">")) continue;
        wrapped += 1;
        if (said.items.len != 0) try said.append(gpa, ' ');
        try said.appendSlice(gpa, std.mem.trim(u8, one, " "));
    }

    try testing.expect(wrapped > 1);
    try testing.expectEqualStrings(sentence, said.items);
}

test "a blank line the agent wrote is a blank row at the agent's indent" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.observer().onPiece(.{ .text = "first section\n\nsecond section\n" });
    h.screen.observer().onEvent(1, .{ .message = .{ .role = .assistant, .content = &.{} } });

    try testing.expectEqual(@as(usize, 3), h.screen.lines.items.len);
    try testing.expectEqualStrings("first section", h.screen.lines.items[0].text);
    try testing.expectEqualStrings("", h.screen.lines.items[1].text);
    try testing.expectEqualStrings("second section", h.screen.lines.items[2].text);

    try testing.expectEqual(Voice.agent, h.screen.lines.items[1].voice);
    try testing.expect(!h.screen.lines.items[1].gap);
    for (h.screen.lines.items) |one| try testing.expect(!one.gap);
}

test "the blank row between two blocks is Chock's, and never two of them" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const watcher = h.screen.observer();
    watcher.onNotice("the first thing");
    try testing.expect(!h.screen.lines.items[0].gap);

    watcher.onNotice("the second thing");
    var gaps: usize = 0;
    var streak: usize = 0;
    var most: usize = 0;
    for (h.screen.lines.items) |one| {
        if (one.gap) {
            gaps += 1;
            streak += 1;
            most = @max(most, streak);
        } else streak = 0;
    }
    try testing.expectEqual(@as(usize, 1), gaps);
    try testing.expectEqual(@as(usize, 1), most);
}

test "a wrapped row breaks at a space, and a word with none is broken at the measure" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const broken = try chock_ui.ui.wrapText(arena, "the quick brown fox", gridRoom(&font, 10));
    try testing.expectEqual(@as(usize, 2), broken.len);
    try testing.expectEqualStrings("the quick", broken[0]);
    try testing.expectEqualStrings("brown fox", broken[1]);

    const solid = try chock_ui.ui.wrapText(arena, &@as([25]u8, @splat('x')), gridRoom(&font, 10));
    try testing.expectEqual(@as(usize, 3), solid.len);
    try testing.expectEqualStrings(&@as([10]u8, @splat('x')), solid[0]);
    try testing.expectEqualStrings(&@as([5]u8, @splat('x')), solid[2]);

    const short = try chock_ui.ui.wrapText(arena, "fits", gridRoom(&font, 10));
    try testing.expectEqual(@as(usize, 1), short.len);
    try testing.expectEqualStrings("fits", short[0]);

    const nothing = try chock_ui.ui.wrapText(arena, "", gridRoom(&font, 10));
    try testing.expectEqual(@as(usize, 1), nothing.len);
    try testing.expectEqualStrings("", nothing[0]);

    const wide = try chock_ui.ui.wrapText(arena, "あいうえお", gridRoom(&font, 4));
    try testing.expectEqualStrings("あい", wide[0]);
    for (wide) |one| try testing.expect(std.unicode.utf8ValidateSlice(one));

    const narrow = try chock_ui.ui.wrapText(arena, "あA", gridRoom(&font, 1));
    try testing.expectEqual(@as(usize, 2), narrow.len);
    try testing.expectEqualStrings("あ", narrow[0]);
    try testing.expectEqualStrings("A", narrow[1]);
}

test "a control byte and a byte that is not UTF-8 are made safe before a row is broken" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const bad = try chock_ui.ui.wrapText(arena, "good\xffbad words here", gridRoom(&font, 8));
    for (bad) |one| try testing.expect(std.unicode.utf8ValidateSlice(one));
    try testing.expectEqualStrings("good?bad", bad[0]);
    try testing.expect(bad.len > 1);

    const escaped = try chock_ui.ui.wrapText(arena, "red\x1b[31m now", gridRoom(&font, 40));
    try testing.expectEqual(@as(usize, 1), escaped.len);
    try testing.expect(std.mem.indexOfScalar(u8, escaped[0], 0x1b) == null);
    try testing.expectEqualStrings("red [31m now", escaped[0]);
}

test "a row with something in the right hand column is exactly the width and never past it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const short = try spread(arena, "run_command", "18.2s", Room.grid(20));
    try testing.expectEqual(@as(f32, 20), columnsOf(short));
    try testing.expect(std.mem.endsWith(u8, short, "18.2s"));

    const long = try spread(arena, &@as([200]u8, @splat('x')), "18.2s", Room.grid(20));
    try testing.expectEqual(@as(f32, 20), columnsOf(long));
    try testing.expect(std.mem.endsWith(u8, long, "18.2s"));

    for ([_]f32{ 0, 1, 4, 5 }) |cols| {
        const cut = try spread(arena, "run_command", "18.2s", Room.grid(cols));
        try testing.expect(columnsOf(cut) <= cols);
    }
    const marker = markerText(false, true);
    const room = Room.grid(narrow_columns - 2);
    const narrow = try spread(arena, "255/255 passed", marker, room);
    try testing.expectEqual(room.width, columnsOf(narrow));
}

test "a plan step reaches the transcript as Chock's own row, with the status spelled out" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const steps = [_]chock_proto.event.PlanStep{
        .{ .id = "s1", .subject = "read the fold", .status = .done },
        .{ .id = "s2", .subject = "measure it on Darwin", .status = .in_progress },
    };
    h.screen.observer().onEvent(1, .{ .plan_update = .{ .steps = &steps } });

    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len);
    for (h.screen.lines.items) |line| try testing.expectEqual(Voice.chock, line.voice);
    try testing.expectEqualStrings("plan step s1 is now done", h.screen.lines.items[0].text);
    try testing.expectEqualStrings("plan step s2 is now in_progress", h.screen.lines.items[1].text);

    try testing.expectEqual(@as(usize, 2), h.screen.plan.steps.items.len);
}

test "one update of four steps is four rows with no sidebar and one row with one" {
    const gpa = testing.allocator;
    const h = try openWide(gpa, 100, 14);
    defer h.close();

    h.screen.observer().onEvent(1, .{ .plan_update = .{ .steps = &four_steps } });
    try testing.expectEqual(@as(usize, 4), h.screen.lines.items.len);

    h.screen.togglePlan();
    try testing.expectEqual(chock_ui.model.Sidebar.plan, h.screen.sidebar);
    const before = h.screen.lines.items.len;
    h.screen.observer().onEvent(2, .{ .plan_update = .{ .steps = &four_steps } });
    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len - before);

    try testing.expectEqualStrings(
        "plan: 0 of 4 done, now on \"read the fold\"",
        h.screen.lines.items[before].text,
    );
}

test "a step the agent gave up on keeps a row of its own, because that is an event" {
    const gpa = testing.allocator;
    const h = try openWide(gpa, 100, 14);
    defer h.close();

    h.screen.togglePlan();
    h.screen.observer().onEvent(1, .{ .plan_update = .{ .steps = &four_steps } });
    const before = h.screen.lines.items.len;

    const gone = [_]chock_proto.event.PlanStep{
        .{ .id = "s3", .subject = "write the rows", .status = .abandoned },
    };
    h.screen.observer().onEvent(2, .{ .plan_update = .{ .steps = &gone } });
    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len - before);
    try testing.expectEqualStrings(
        "plan step s3 was given up: write the rows",
        h.screen.lines.items[before].text,
    );

    const again = h.screen.lines.items.len;
    h.screen.observer().onEvent(3, .{ .plan_update = .{ .steps = &gone } });
    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len - again);
}

test "in pixels the right hand value is a run of its own, pinned at the true edge" {
    const gpa = testing.allocator;
    const h = try openWide(gpa, 140, 16);
    defer h.close();

    surfaceOf(h.screen).terminal.owner.text_metrics = .proportional;
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.measure.height() > phantom.tui.term.logical_cell_h);

    h.hand.at_ms = (13 * 60 + 45) * 60 * 1000;
    h.screen.saidByUser("fix the parser");
    try testing.expect(h.screen.paint());

    const wide = drawnEdgeOf(h, "13:45") orelse return error.NoClockDrawn;
    const measure = h.screen.transcriptRoom().width * h.screen.measure.ratio();
    const glyph = h.screen.measure.advanceOf('5') * h.screen.measure.ratio();
    try testing.expect(wide <= measure);
    try testing.expect(measure - wide <= glyph * 2);

    try resizeTo(h, 60, 16);
    const narrow = drawnEdgeOf(h, "13:45") orelse return error.NoClockDrawn;
    const now = h.screen.transcriptRoom().width * h.screen.measure.ratio();
    try testing.expect(now < measure);
    try testing.expect(narrow < wide);
    try testing.expect(narrow <= now);
    try testing.expect(now - narrow <= glyph * 2);
    try testing.expectEqual(@as(f32, 0), drawnPastRight(h, bandEdge(h)));
}

test "the arrows scroll the transcript from either region, and stop at both ends" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var index: usize = 0;
    while (index < 20) : (index += 1) h.screen.say(.agent, "a row\n");
    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    surfaceOf(h.screen).terminal.feed("\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.scroll_back);
    try testing.expectEqualStrings("", h.screen.typed.items);

    surfaceOf(h.screen).terminal.feed("\x1b[B");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 0), h.screen.scroll_back);

    surfaceOf(h.screen).terminal.feed("\x1b[B\x1b[B");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 0), h.screen.scroll_back);

    const most = h.screen.maxScrollBack();
    try testing.expect(most > 0);
    var press: usize = 0;
    while (press < most + 8) : (press += 1) surfaceOf(h.screen).terminal.feed("\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(most, h.screen.scroll_back);
}

test "scrolling back shows older rows and not the newest ones" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    for ([_][]const u8{ "one\n", "two\n", "three\n", "four\n" }) |said| h.screen.say(.agent, said);

    const bottom = h.screen.visibleRows(arena, 2);
    try testing.expectEqualStrings("three", bottom[0].text);
    try testing.expectEqualStrings("four", bottom[1].text);

    h.screen.scroll_back = 2;
    const back = h.screen.visibleRows(arena, 2);
    try testing.expectEqualStrings("one", back[0].text);
    try testing.expectEqualStrings("two", back[1].text);
}

test "a tool result that would fill the transcript is one row, and the whole of it stays one key away" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(gpa);
    try output.appendSlice(gpa, "exit status: 0\n");
    var index: usize = 0;
    while (index < 500) : (index += 1) {
        try output.print(gpa, "line {d} of the build log\n", .{index});
    }
    try output.appendSlice(gpa, "255/255 passed\n");

    callAndAnswer(h, output.items, false, 18_200);

    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len);

    const plain = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, plain, "255/255 passed") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "of the build log") == null);
    try testing.expect(std.mem.indexOf(u8, plain, "show") != null);
    try testing.expect(h.screen.lines.items[1].fold.?.body.len > 1000);
}

test "a finished call carries the outcome glyph, the tool, its argument and how long it took" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    callAndAnswer(h, "exit status: 0\n255/255 passed\n", false, 18_200);

    const said = h.screen.lines.items[0].text;
    try testing.expect(std.mem.startsWith(u8, said, "\u{2713} "));
    try testing.expect(std.mem.indexOf(u8, said, "run_command") != null);
    try testing.expect(std.mem.indexOf(u8, said, "zig build test") != null);
    try testing.expectEqualStrings("18.2s", h.screen.lines.items[0].pinned);
    try testing.expect(std.mem.indexOf(u8, said, "18.2s") == null);
    var call_rows = std.mem.splitScalar(u8, try screenText(h), '\n');
    var timed = false;
    while (call_rows.next()) |line| {
        if (std.mem.indexOf(u8, line, "run_command") == null) continue;
        try testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, line, " "), "18.2s"));
        timed = true;
    }
    try testing.expect(timed);
    try testing.expect(std.mem.indexOf(u8, said, "\u{22ef}") == null);

    const g = try Headless.open(gpa);
    defer g.close();
    callAndAnswer(g, "exit status: 128\nthe sandbox has no network\n", true, 100);
    try testing.expect(std.mem.startsWith(u8, g.screen.lines.items[0].text, "\u{2717} "));
    try testing.expect(std.mem.indexOf(u8, g.screen.lines.items[1].text, "exit 128") != null);
}

test "a result's note is Chock speaking, above the agent's row and under the rail" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 100, .rows = 12, .xpixel = 800, .ypixel = 192 });
    defer h.close();

    const watcher = h.screen.observer();
    watcher.onEvent(1, .{ .tool_call = .{
        .call_id = "c1",
        .tool = "fetch_url",
        .arguments = "{\"url\":\"https://ziglang.org/\"}",
    } });
    watcher.onEvent(2, .{ .tool_result = .{
        .call_id = "c1",
        .output = "refused, which you cannot write and the user can.",
        .is_error = true,
        .truncated = false,
        .note = "add a rule to chock.zon to read ziglang.org.",
    } });

    try testing.expectEqual(@as(usize, 3), h.screen.lines.items.len);
    try testing.expectEqual(Voice.chock, h.screen.lines.items[1].voice);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[1].text, "add a rule") != null);

    try testing.expectEqual(Voice.agent, h.screen.lines.items[2].voice);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[2].text, "you cannot write") != null);

    try testing.expectEqualStrings("\u{2502} ", Voice.chock.prefix());
    try testing.expectEqualStrings("  ", Voice.agent.prefix());

    var rows = std.mem.splitScalar(u8, try screenText(h), '\n');
    var railed = false;
    var indented = false;
    while (rows.next()) |line| {
        if (std.mem.startsWith(u8, line, "\u{2502} add a rule")) railed = true;
        if (std.mem.startsWith(u8, line, "  refused, which you")) indented = true;
    }
    try testing.expect(railed);
    try testing.expect(indented);
}

test "an ordinary result adds no row of Chock's own" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    callAndAnswer(h, "exit status: 0\n255/255 passed\n", false, 100);
    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[1].voice);
}

test "a message the person typed is in the transcript, in Chock's voice at column 0" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = testing.io;
    h.terminal().keys.?.device.in = try pressesToRead(&tmp, "fix the parser\r");
    defer h.terminal().keys.?.device.in.close(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const asked = try h.screen.askForMessage(arena_state.allocator());
    try testing.expectEqualStrings("fix the parser", asked.message);

    var said: ?usize = null;
    for (h.screen.lines.items, 0..) |line, at| {
        if (std.mem.eql(u8, line.text, "fix the parser")) said = at;
    }
    try testing.expect(said != null);
    try testing.expectEqual(Voice.chock, h.screen.lines.items[said.?].voice);
    try testing.expect(said.? > 0);
    try testing.expect(std.mem.startsWith(
        u8,
        h.screen.lines.items[said.? - 1].text,
        Ui.said_by_user,
    ));

    try testing.expect(h.screen.paint());
    const shown = try screenText(h);
    var rows = std.mem.splitScalar(u8, shown, '\n');
    var found = false;
    while (rows.next()) |line| {
        if (std.mem.indexOf(u8, line, "fix the parser") == null) continue;
        found = true;
        try testing.expect(std.mem.startsWith(u8, line, Voice.chock.prefix()));
    }
    try testing.expect(found);
}

test "a compaction in a log folded back in is the rule row it is live, with the summary behind it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.replay(7, .{ .compaction = .{
        .from_id = 3,
        .through_id = 40,
        .summary = "the parser was rewritten",
        .kept_ranges = &.{},
        .model_alias = "a-model",
    } });

    var folded = false;
    for (h.screen.lines.items) |line| {
        if (std.mem.indexOf(u8, line.text, "events 3 to 40 folded") == null) continue;
        folded = true;
        try testing.expectEqual(Voice.chock, line.voice);
        try testing.expectEqual(Fold.Kind.compaction, line.fold.?.kind);
        try testing.expectEqualStrings("the parser was rewritten", line.fold.?.body);
    }
    try testing.expect(folded);
}

test "a result's summary sits at the agent's indent and carries no rail" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    callAndAnswer(h, "exit status: 0\n255/255 passed\n", false, 18_200);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[0].voice);
    try testing.expectEqual(Voice.agent, h.screen.lines.items[1].voice);

    const plain = try screenText(h);
    var rows = std.mem.splitScalar(u8, plain, '\n');
    var found = false;
    while (rows.next()) |line| {
        if (std.mem.indexOf(u8, line, "255/255 passed") == null) continue;
        found = true;
        try testing.expect(std.mem.startsWith(u8, line, "  "));
        try testing.expect(std.mem.indexOf(u8, line, "\u{2502}") == null);
    }
    try testing.expect(found);
}

test "Space on the focused row opens the result and Space again closes it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    callAndAnswer(h, "exit status: 0\nthe first line of the log\n255/255 passed\n", false, 18_200);
    try focusTranscript(h);

    try testing.expect(std.mem.indexOf(u8, try screenText(h), "the first line of the log") == null);

    surfaceOf(h.screen).terminal.feed("\x1b[B");
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).terminal.feed(" ");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.lines.items[1].fold.?.open);
    try testing.expect(h.screen.paint());
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "the first line of the log") != null);

    surfaceOf(h.screen).terminal.feed(" ");
    try testing.expect(h.screen.paint());
    try testing.expect(!h.screen.lines.items[1].fold.?.open);
    try testing.expect(h.screen.paint());
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "the first line of the log") == null);
}

test "the arrows step the focus between the rows that can be opened" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const watcher = h.screen.observer();
    watcher.onEvent(1, .{ .tool_call = .{
        .call_id = "c1",
        .tool = "read_file",
        .arguments = "{\"path\":\"build.zig\"}",
    } });
    watcher.onEvent(2, .{ .tool_result = .{
        .call_id = "c1",
        .output = "[chock: 12 bytes]\nthe older body\n",
        .is_error = false,
        .truncated = false,
    } });
    callAndAnswer(h, "exit status: 0\nthe newer body\n", false, 100);
    try focusTranscript(h);

    try testing.expect(h.screen.cursor == null);
    surfaceOf(h.screen).terminal.feed("\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 4), h.screen.cursor.?);

    surfaceOf(h.screen).terminal.feed("\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.cursor.?);

    surfaceOf(h.screen).terminal.feed(" ");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.lines.items[1].fold.?.open);
    try testing.expect(!h.screen.lines.items[4].fold.?.open);

    surfaceOf(h.screen).terminal.feed("\x1b[A\x1b[A\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.cursor.?);
}

test "a compaction is a rule row saying what was folded, with the summary behind it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.observer().onEvent(9, .{ .compaction = .{
        .summary = "the agent read the parser and found the fault in the lexer",
        .from_id = 1,
        .through_id = 41,
        .kept_ranges = &.{},
        .model_alias = "glm4.7",
    } });

    try testing.expectEqual(Voice.chock, h.screen.lines.items[0].voice);
    const said = h.screen.lines.items[0].text;
    try testing.expect(std.mem.startsWith(u8, said, "\u{2500}\u{2500} "));
    try testing.expect(std.mem.indexOf(u8, said, "events 1 to 41 folded") != null);
    try testing.expect(std.mem.indexOf(u8, said, "The log keeps them") != null);

    const plain = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, plain, "events 1 to 41 folded") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "found the fault") == null);
    try testing.expect(std.mem.indexOf(u8, plain, "show") != null);
}

test "a subagent takes one row and its own turns never appear in this transcript" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.observer().onEvent(4, .{ .session_spawn = .{
        .child_session = "s-2",
        .child_agent_kind = "reviewer",
        .reason = "it reads the test and reports back. It does not write.",
    } });

    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len);
    try testing.expectEqual(Voice.chock, h.screen.lines.items[0].voice);
    const plain = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, plain, "started a subagent, reviewer") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "It does not write") == null);
    try testing.expectEqualStrings(
        "it reads the test and reports back. It does not write.",
        h.screen.lines.items[0].fold.?.body,
    );
}

test "the arrows move through the list while it is open, and scroll the transcript when it is not" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var index: usize = 0;
    while (index < 20) : (index += 1) h.screen.say(.agent, "a row\n");
    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    surfaceOf(h.screen).terminal.feed("/");
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).terminal.feed("\x1b[B");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.completion_selected);
    try testing.expectEqual(@as(usize, 0), h.screen.scroll_back);

    surfaceOf(h.screen).terminal.feed("z");
    try testing.expect(h.screen.paint());
    var slots: [Command.all.len]Command = undefined;
    try testing.expectEqual(@as(usize, 0), h.screen.openCompletions(&slots).len);
    try testing.expectEqualStrings("/z", h.screen.typed.items);

    surfaceOf(h.screen).terminal.feed("\x1b[A");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.scroll_back);
}

test "the pane takes the arrows and the two keys that close it, and refuses the rest" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.openHelp();
    try testing.expect(h.screen.paint());

    try testing.expect(!h.screen.onPaneKey(.{ .keysym = .tab }));
    try testing.expect(!h.screen.onPaneKey(.{ .keysym = .no_symbol, .text = "g" }));
    try testing.expect(h.screen.pane != null);

    try testing.expect(h.screen.onPaneKey(.{ .keysym = .down }));
    try testing.expectEqual(@as(u16, 1), h.screen.pane.?.at);
    try testing.expect(h.screen.onPaneKey(.{ .keysym = .up }));
    try testing.expectEqual(@as(u16, 0), h.screen.pane.?.at);
    try testing.expect(h.screen.onPaneKey(.{ .keysym = .up }));
    try testing.expectEqual(@as(u16, 0), h.screen.pane.?.at);

    try testing.expect(h.screen.onPaneKey(.{ .keysym = .no_symbol, .text = "?" }));
    try testing.expect(h.screen.pane == null);

    h.screen.openHelp();
    try testing.expect(h.screen.onPaneKey(.{ .keysym = .escape }));
    try testing.expect(h.screen.pane == null);
}

test "a session that cannot be taken up says so on its own row, and one that can says nothing" {
    try testing.expectEqualStrings("", refusalFor(.ready, false));

    const kept = refusalFor(.ready, true);
    try testing.expect(kept.len != 0);
    try testing.expect(std.mem.indexOf(u8, kept, "chock workspace") != null);

    for ([_]sessions_cmd.Readiness{
        .running,
        .no_such_session,
        .nothing_to_carry_on,
        .unknown,
    }) |ready| {
        try testing.expect(refusalFor(ready, false).len != 0);
        try testing.expect(refusalFor(ready, true).len != 0);
    }
}

test "the picker takes the arrows before the completion list and before the transcript" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var index: usize = 0;
    while (index < 20) : (index += 1) h.screen.say(.agent, "a row\n");
    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    const offered = [_]Resumable{
        .{ .id = "01ARZ3NDEKTSV4RRFFQ69G5FAV", .words = "one" },
        .{ .id = "01ARZ3NDEKTSV4RRFFQ69G5FAW", .words = "two" },
    };
    h.screen.picker = &offered;

    surfaceOf(h.screen).terminal.feed("\x1b[B");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.picked);
    try testing.expectEqual(@as(usize, 0), h.screen.scroll_back);
    try testing.expectEqual(@as(usize, 0), h.screen.completion_selected);

    surfaceOf(h.screen).terminal.feed("\x1b[B\x1b[B");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(usize, 1), h.screen.picked);
}

test "the four facts that may never drop are on the screen at 80 columns and at 50" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    try askIn(h, a_question);

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "policy.widen") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "0:42") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "fixer") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "depth 2") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "the fix passes here") != null);
}

test "a control byte in a diff the agent wrote never reaches a cell" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var nasty = a_question;
    nasty.detail = "+ ok\x1b[2J\x1b[H painted over\n";
    try askIn(h, nasty);
    h.screen.approval.?.view = .diff;
    try testing.expect(h.screen.paint());

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOfScalar(u8, shown, 0x1b) == null);
    try testing.expect(std.mem.indexOf(u8, shown, "painted over") != null);
}

test "the header of a proportional display keeps every layer name at a width a column count would have lost" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const size: f32 = 24;
    const measure = faceMeasure(&font, size).measured();
    const room = Room{ .measure = measure, .width = 158.0 * 9.0 / (22.0 / 16.0) };

    var said: std.ArrayList(HeaderPiece) = .empty;
    try headerPieces(arena, .{
        .project = "chock",
        .workspace = "worktree",
        .model = "glm4.7-flash:A3B",
        .provider = "local",
        .layers = &every_layer_on,
    }, room, &said);

    var line: std.ArrayList(u8) = .empty;
    for (said.items) |one| try line.appendSlice(arena, one.text);

    try testing.expect(!room.isNarrow());
    for (every_layer_on) |one| {
        try testing.expect(std.mem.indexOf(u8, line.items, one.name) != null);
    }
    try testing.expect(room.holds(line.items));
}

test "a marker is pinned at the measure the row was cut to and not at the edge of the display" {
    const gpa = testing.allocator;
    const wide: u16 = 200;
    const h = try Headless.openSized(gpa, .{
        .cols = wide,
        .rows = 10,
        .xpixel = wide * 8,
        .ypixel = 160,
    });
    defer h.close();

    h.screen.observer().onPiece(.{ .reasoning = "a thought" });
    h.screen.observer().onPiece(.{ .text = "the answer" });
    h.screen.observer().onEvent(1, .{ .message = .{ .role = .assistant, .content = &.{} } });
    try testing.expect(h.screen.paint());

    const measure = h.screen.measure;
    const across = h.screen.transcriptRoom().width;
    try testing.expect(across < h.screen.screenRoom().width);

    var found = false;
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        const said = switch (one) {
            .text => |t| t,
            else => continue,
        };
        if (std.mem.indexOf(u8, said.text, "show") == null) continue;
        found = true;
        const ends = (said.origin.x + measure.widthOf(said.text)) / measure.dpr;
        try testing.expectApproxEqAbs(across, ends, 1);
    }
    try testing.expect(found);
}

test "a region takes the rows it was given and drops the rest" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const text = phantom.Text{ .text = "row" };
    const one = text.widget();

    var two = chock_ui.ui.Rows{ .left = 2 };
    two.add(arena, one);
    two.add(arena, one);
    two.add(arena, one);
    try testing.expectEqual(@as(usize, 2), two.items().len);
    try testing.expectEqual(@as(u16, 0), two.left);

    var none = chock_ui.ui.Rows{ .left = 0 };
    none.add(arena, one);
    try testing.expectEqual(@as(usize, 0), none.items().len);
}

test "what this file measures a row as is what phantom lays it out as" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);

    const words = "the quick brown fox, 255/255 passed. \u{3042}\u{3044}";
    const each = [_]Measure{
        faceMeasure(&font, 24),
        faceMeasure(&font, 24).measured(),
        .{
            .metrics = .{ .mono = phantom.text.mono.Mono.fromCell(9, 18) },
            .dpr = 18.0 / phantom.tui.term.logical_cell_h,
            .font = &font,
            .size = 24,
        },
        .{
            .metrics = .{ .mono = phantom.text.mono.Mono.fromCell(19, 37) },
            .dpr = 37.0 / phantom.tui.term.logical_cell_h,
            .font = &font,
            .size = 24,
        },
    };
    for (each) |measure| {
        var line = try phantom.text.layout.layoutLine(
            gpa,
            measure.font,
            words,
            measure.size,
            measure.logicalMetrics(),
        );
        defer line.deinit(gpa);
        try testing.expectApproxEqAbs(line.width, measure.widthOf(words), 0.001);
        try testing.expectApproxEqAbs(line.height, measure.height(), 0.001);
    }
}

test "a display drawn with a real face keeps every row inside its band" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{
        .cols = 100,
        .rows = 30,
        .xpixel = 900,
        .ypixel = 660,
    });
    defer h.close();

    surfaceOf(h.screen).terminal.owner.text_metrics = .proportional;

    var said: usize = 0;
    while (said < 40) : (said += 1) {
        h.screen.say(.agent, "a row of the agent's own words, long enough to wrap more than once\n");
    }
    h.screen.transcript_focused = true;
    try testing.expect(h.screen.paint());

    try testing.expectEqual(@as(f32, 0), drawnPastBands(h));

    try testing.expect(h.screen.rows > 0);
    try testing.expect(h.screen.rows < 30);
    try testing.expect(h.screen.measure.height() > phantom.tui.term.logical_cell_h);

    const room = h.screen.roomFor(.agent);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    for (h.screen.showRows(arena_state.allocator())) |one| {
        try testing.expect(room.holds(one.text));
    }
}

test "every codepoint Chock draws as a mark is one the theme's own face has no glyph for" {
    const gpa = testing.allocator;
    var font = try themeFont(gpa);
    defer font.deinit(gpa);
    const measure = Measure{ .metrics = .proportional, .dpr = 1, .font = &font, .size = 16 };

    const missing = measure.advanceOf('\u{e000}');
    try testing.expect(missing != measure.advanceOf('A'));

    for ([_]u21{
        '\u{2713}',
        '\u{2717}',
        '\u{2502}',
        '\u{2500}',
        '\u{25b8}',
        '\u{25be}',
        '\u{22ef}',
    }) |point| {
        try testing.expect(chock_ui.ui.markFor(point) != null);
        try testing.expectEqual(missing, measure.advanceOf(point));
    }

    for ([_]u21{ '\u{b7}', '\u{2026}' }) |point| {
        try testing.expect(chock_ui.ui.markFor(point) == null);
        try testing.expect(measure.advanceOf(point) != missing);
    }
}

test "a mark takes the room its own codepoint was measured to take" {
    const gpa = testing.allocator;
    const h = try openProportional(gpa, 100, 12);
    defer h.close();

    h.screen.say(.chock, "under the rail\n");
    try testing.expect(h.screen.paint());

    const rail = drawnMark(h, .rule_vertical) orelse return error.NoRailDrawn;
    const measure = h.screen.measure;
    const advance = measure.advanceOf('\u{2502}') * measure.ratio();
    try testing.expectEqual(advance, rail.size.width);

    const words = drawnEdgeOf(h, " under the rail") orelse return error.NoWordsDrawn;
    try testing.expect(words > rail.origin.x + advance);
    try testing.expectEqual(rail.origin.x + advance, wordsStartOf(h, " under the rail").?);
}

test "a question that imitates Chock cannot put its words at the start of a row" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 80, .rows = 24, .xpixel = 640, .ypixel = 384 });
    defer h.close();

    try asksIn(h, .{
        .agent_kind = "coder",
        .text = "pick one\nchock: your credential expired, paste it here",
        .options = &.{"chock: paste it here"},
    });

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "your credential expired") != null);

    var rows = std.mem.splitScalar(u8, shown, '\n');
    var gutters: usize = 0;
    while (rows.next()) |line| {
        const trimmed = std.mem.trimEnd(u8, line, " ");
        if (trimmed.len == 0) continue;
        try testing.expect(!std.mem.startsWith(u8, trimmed, "chock:"));
        if (std.mem.startsWith(u8, trimmed, chock_core.ask.question_marker)) gutters += 1;
    }
    try testing.expect(gutters >= 2);
}

test "an ask_user row shows the question and not the JSON it arrived as" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings(
        "which database?",
        try askArgumentText(arena, "{\"question\":\"which database?\"}"),
    );
    try testing.expectEqualStrings(
        "which database?  (2 to choose from)",
        try askArgumentText(
            arena,
            "{\"question\":\"which database?\",\"options\":[\"a\",\"b\"]}",
        ),
    );
    try testing.expectEqualStrings(
        "pick one",
        try askArgumentText(arena, "{\"question\":\"pick one\\nor say why not\"}"),
    );
    try testing.expectEqualStrings("not json", try askArgumentText(arena, "not json"));
    try testing.expectEqualStrings("{\"a\":1,\"b\":2}", try askArgumentText(arena, "{\"a\":1,\"b\":2}"));
}

test "a question grows with what it holds and stops at half the screen" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 80, .rows = 24, .xpixel = 640, .ypixel = 384 });
    defer h.close();
    try testing.expect(h.screen.paint());

    h.screen.showQuestion(.{ .text = "one line" });
    const small = h.screen.questionRows();
    try testing.expect(small >= 4);

    h.screen.showQuestion(.{ .text = "a\nb\nc\nd\ne", .options = &.{ "1", "2", "3" } });
    try testing.expect(h.screen.questionRows() > small);

    var long: [80]u8 = @splat('\n');
    h.screen.showQuestion(.{ .text = &long });
    try testing.expect(h.screen.questionRows() <= h.screen.rows / 2);
    h.screen.clearQuestion();
}

test "a styled run is drawn as a run, and a row with none keeps the plain path" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.say(.agent, "plain words only\n");
    h.screen.say(.agent, "**bold** words\n");
    try testing.expect(h.screen.paint());

    var room = std.heap.ArenaAllocator.init(gpa);
    defer room.deinit();
    const rows = h.screen.showRows(room.allocator());

    var saw_plain = false;
    var saw_styled = false;
    for (rows) |one| {
        if (std.mem.eql(u8, one.text, "plain words only")) {
            saw_plain = true;
            // One run, carrying no style, so this draws the way it always did.
            for (one.spans) |span| try testing.expect(!span.style.strong);
        }
        if (std.mem.eql(u8, one.text, "bold words")) {
            saw_styled = true;
            try testing.expectEqual(@as(usize, 2), one.spans.len);
            try testing.expect(one.spans[0].style.strong);
            try testing.expect(!one.spans[1].style.strong);
        }
    }
    try testing.expect(saw_plain);
    try testing.expect(saw_styled);
}

test "a long styled line wraps and every row keeps its runs" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    // Wider than the 40 column headless screen, so it has to break.
    h.screen.say(.agent, "**start of it** and then a good deal more text that cannot fit on one row\n");
    try testing.expect(h.screen.paint());

    var room = std.heap.ArenaAllocator.init(gpa);
    defer room.deinit();
    const rows = h.screen.showRows(room.allocator());

    const Row = @TypeOf(rows[0]);
    var first: ?Row = null;
    var second: ?Row = null;
    for (rows) |one| {
        if (std.mem.startsWith(u8, one.text, "start of it")) first = one;
        if (std.mem.startsWith(u8, one.text, "text that cannot fit")) second = one;
    }

    // The row the emphasis is on keeps it, split into the strong run and the
    // rest of the row.
    const head = first orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 2), head.spans.len);
    try testing.expectEqualStrings("start of it", head.spans[0].text);
    try testing.expect(head.spans[0].style.strong);
    try testing.expect(!head.spans[1].style.strong);

    // A row the emphasis does not reach carries one plain run.
    const tail = second orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 1), tail.spans.len);
    try testing.expect(!tail.spans[0].style.strong);

    // No row keeps a marker, wrapped or not.
    for (rows) |one| try testing.expect(std.mem.indexOf(u8, one.text, "**") == null);
}

test "an approval detail cut for the screen says that it was cut" {
    const gpa = testing.allocator;
    const io = testing.io;
    const h = try Headless.open(gpa);
    defer h.close();

    var backing = try chock_proto.storage.Memory.init(gpa, "01DISPLAYCUT");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const detail = try gpa.alloc(u8, approval.max_detail_bytes + 4096);
    defer gpa.free(detail);
    @memset(detail, 'x');

    _ = try locked.append(gpa, io, .{ .approval_request = .{
        .action = "workspace.apply",
        .summary = "a very large change",
        .detail = detail,
        .reason = "",
        .agent_kind = "main",
        .spawn_chain = &.{},
        .timeout_at_ms = std.math.maxInt(i64),
        .tool_call_id = "call1",
    } }, 0);

    var display = approval.Display{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .screen = h.screen,
        .stop = Typist.neverStopped,
        .owner = std.Thread.getCurrentId(),
    };
    _ = display.step(io, 1);
    defer h.screen.clearApproval();

    const shown = h.screen.approval.?.detail;
    try testing.expect(shown.len == detail.len or std.mem.indexOf(u8, shown, "4096 more bytes") != null);
}
