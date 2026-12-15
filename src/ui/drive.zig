//! Driving the interface: a real session with no terminal, the composer, the scaffold, and the plan beside it.
//!
//! The interface itself is `src/ui.zig`, and what these draw on is
//! `src/ui/testing.zig`.

const std = @import("std");
const phantom = @import("phantom");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const chock_ui = @import("chock-ui");
const Ui = chock_ui.Ui;

const approval = @import("../approval.zig");
const interrupt = @import("../interrupt.zig");
const run = @import("../run.zig");
const tty = @import("../tty.zig");
const ui_cmd = @import("../ui.zig");
const start = ui_cmd.start;
const startUi = ui_cmd.startUi;
const surfaceOf = ui_cmd.surfaceOf;
const screenEdge = ui_cmd.screenEdge;
const PlanLine = ui_cmd.PlanLine;
const decide = ui_cmd.decide;
const narrow_columns = ui_cmd.narrow_columns;
const windowPossible = ui_cmd.windowPossible;
const Answered = ui_cmd.Answered;
const Command = ui_cmd.Command;
const Compositor = ui_cmd.Compositor;
const Frames = ui_cmd.Frames;
const Plan = ui_cmd.Plan;
const Resumable = ui_cmd.Resumable;
const Text = ui_cmd.Text;
const Voice = ui_cmd.Voice;
const argumentText = ui_cmd.argumentText;
const columnsOf = ui_cmd.columnsOf;
const commandOf = ui_cmd.commandOf;
const ctrlCPresses = ui_cmd.ctrlCPresses;
const namesADisplay = ui_cmd.namesADisplay;
const planRows = ui_cmd.planRows;
const pressKeys = ui_cmd.pressKeys;
const quietOf = ui_cmd.quietOf;
const saysKeymapFailed = ui_cmd.saysKeymapFailed;
const sizeMoved = ui_cmd.sizeMoved;
const split = ui_cmd.split;
const summaryText = ui_cmd.summaryText;
const windowOptions = ui_cmd.windowOptions;

const testing = std.testing;
const ui_testing = @import("testing.zig");
const Approval = ui_testing.Approval;
const FakeTaskRunner = ui_testing.FakeTaskRunner;
const Headless = ui_testing.Headless;
const Look = ui_testing.Look;
const Question = ui_testing.Question;
const Raises = ui_testing.Raises;
const Room = ui_testing.Room;
const Settings = ui_testing.Settings;
const Sink = ui_testing.Sink;
const Typist = ui_testing.Typist;
const a_question = ui_testing.a_question;
const a_test_command = ui_testing.a_test_command;
const askIn = ui_testing.askIn;
const asksIn = ui_testing.asksIn;
const callAndAnswer = ui_testing.callAndAnswer;
const drawnMark = ui_testing.drawnMark;
const drawnPastBands = ui_testing.drawnPastBands;
const drawnPastRight = ui_testing.drawnPastRight;
const droveDisplay = ui_testing.droveDisplay;
const everyMarkSession = ui_testing.everyMarkSession;
const four_steps = ui_testing.four_steps;
const holdsTerminal = ui_testing.holdsTerminal;
const openProportional = ui_testing.openProportional;
const openWide = ui_testing.openWide;
const paneRowAsDrawn = ui_testing.paneRowAsDrawn;
const pressesToRead = ui_testing.pressesToRead;
const repeated = ui_testing.repeated;
const screenText = ui_testing.screenText;
const settleOut = ui_testing.settleOut;

test "a window phantom offers is drawn, and the terminal has no say in it" {
    try testing.expectEqual(Plan.window, decide(.gpu, true));
    try testing.expectEqual(Plan.window, decide(.gpu, false));
}

test "a desktop is named from the environment alone, and an empty value is not one" {
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();

    try testing.expect(!namesADisplay(&env));

    try env.put("WAYLAND_DISPLAY", "");
    try testing.expect(!namesADisplay(&env));

    try env.put("WAYLAND_DISPLAY", "wayland-0");
    try testing.expect(namesADisplay(&env));

    var x_only: std.process.Environ.Map = .init(testing.allocator);
    defer x_only.deinit();
    try x_only.put("DISPLAY", ":0");
    try testing.expect(namesADisplay(&x_only));
}

test "a device that cannot draw ends it, and the compositor is never asked" {
    var asked: u32 = 0;
    const Fake = struct {
        asked: *u32,
        answer: Compositor.Answer,

        pub fn look(self: @This()) Compositor.Answer {
            self.asked.* += 1;
            return self.answer;
        }
    };

    try testing.expectEqual(Compositor.Answer.none, windowPossible(false, Fake{ .asked = &asked, .answer = .ready }));
    try testing.expectEqual(@as(u32, 0), asked);

    try testing.expectEqual(Compositor.Answer.none, windowPossible(true, Fake{ .asked = &asked, .answer = .none }));
    try testing.expectEqual(@as(u32, 1), asked);
    try testing.expectEqual(Compositor.Answer.ready, windowPossible(true, Fake{ .asked = &asked, .answer = .ready }));
    try testing.expectEqual(@as(u32, 2), asked);
}

test "a keyboard that spells nothing loses the window, and the terminal keeps it" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("WAYLAND_DISPLAY", "wayland-0");

    const Fake = struct {
        answer: Compositor.Answer,

        pub fn look(self: @This()) Compositor.Answer {
            return self.answer;
        }
    };

    const mute = windowPossible(true, Fake{ .answer = .no_keys });
    try testing.expectEqual(Compositor.Answer.no_keys, mute);
    try testing.expectEqual(
        Plan.terminal,
        decide(phantom.app.selectBackend(&env, mute == .ready, true), true),
    );

    try testing.expectEqual(
        Plan.usage,
        decide(phantom.app.selectBackend(&env, mute == .ready, false), false),
    );

    const ready = windowPossible(true, Fake{ .answer = .ready });
    try testing.expectEqual(
        Plan.window,
        decide(phantom.app.selectBackend(&env, ready == .ready, true), true),
    );
}

test "the one line lattice writes about a keymap is the one this listens for" {
    try testing.expect(saysKeymapFailed(
        .warn,
        "lattice: compositor keymap did not parse, keeping the previous one",
    ));

    try testing.expect(saysKeymapFailed(.err, "keymap"));
    try testing.expect(!saysKeymapFailed(.info, "lattice: keymap loaded"));
    try testing.expect(!saysKeymapFailed(.warn, "lattice: no pointer on this seat"));
}

test "a screen with no way to draw on it leaves the terminal display standing" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("WAYLAND_DISPLAY", "wayland-0");

    const Fake = struct {
        answer: Compositor.Answer,

        pub fn look(self: @This()) Compositor.Answer {
            return self.answer;
        }
    };

    const no_frame = windowPossible(false, Fake{ .answer = .ready });
    try testing.expectEqual(
        Plan.terminal,
        decide(phantom.app.selectBackend(&env, no_frame == .ready, true), true),
    );
    try testing.expectEqual(
        Plan.usage,
        decide(phantom.app.selectBackend(&env, no_frame == .ready, false), false),
    );

    const frame = windowPossible(true, Fake{ .answer = .ready });
    try testing.expectEqual(
        Plan.window,
        decide(phantom.app.selectBackend(&env, frame == .ready, true), true),
    );
}

test "nothing to draw on is the usage page, which is what bare chock always printed" {
    try testing.expectEqual(Plan.usage, decide(.none, false));
    try testing.expectEqual(Plan.usage, decide(.none, true));

    try testing.expectEqual(Plan.usage, decide(.tui, false));

    try testing.expectEqual(Plan.terminal, decide(.tui, true));
}

test "a terminal that says dumb, or says nothing, cannot be drawn on" {
    try testing.expect(!tty.terminalCanDraw(null));
    try testing.expect(!tty.terminalCanDraw(""));
    try testing.expect(!tty.terminalCanDraw("dumb"));
    try testing.expect(tty.terminalCanDraw("xterm-256color"));
    try testing.expect(tty.terminalCanDraw("screen"));
}

test "a window waits for nothing during a turn, and for a tenth of a second at the field" {
    try testing.expectEqual(@as(?u32, 0), windowOptions(.{}).poll_ms);
    try testing.expectEqual(@as(u32, @intCast(chock_core.idle.slice_ms)), Ui.look_ms);
}

test "a look waits for the shorter of its budget and one look" {
    try testing.expectEqual(@as(u32, 0), Ui.lookWait(0));
    try testing.expectEqual(@as(u32, 7), Ui.lookWait(7));
    try testing.expectEqual(Ui.look_ms, Ui.lookWait(Ui.look_ms));
    try testing.expectEqual(Ui.look_ms, Ui.lookWait(60_000));
}

test "a terminal look draws exactly as it did, whatever wait it is given" {
    const gpa = testing.allocator;
    defer tty.configure(.{});
    tty.configure(.{ .stdout_is_tty = true, .term = "xterm-256color" });

    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.say(.chock, "a line drawn while waiting");
    h.screen.endLine();

    const before = h.sink.bytes.items.len;
    try testing.expect(h.screen.paintWaiting(Ui.look_ms));
    try testing.expect(h.sink.bytes.items.len > before);
    try testing.expect(std.mem.indexOf(u8, h.sink.bytes.items, "a line drawn while waiting") != null);
}

test "a whole run drives a real session with no terminal, and every frame goes through the standard output writer" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expect(std.mem.indexOf(u8, h.sink.bytes.items, "\x1b[?1049h") != null);

    const steps = [_]chock_proto.event.PlanStep{
        .{ .id = "s1", .subject = "read the fold", .status = .done },
        .{ .id = "s2", .subject = "measure it on Darwin", .status = .in_progress },
    };
    const watcher = h.screen.observer();
    watcher.onPiece(.{ .text = "the parser is where it fails\n" });
    watcher.onNotice("waiting out a rate limit");
    watcher.onEvent(1, .{ .plan_update = .{ .steps = &steps } });

    try testing.expectEqual(@as(usize, 1), h.recorder.pieces);
    try testing.expectEqual(@as(usize, 1), h.recorder.notices);
    try testing.expectEqual(@as(usize, 1), h.recorder.events);

    try testing.expectEqual(@as(usize, 2), h.screen.plan.steps.items.len);

    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(gpa);
    try surfaceOf(h.screen).terminal.grid.writePlain(gpa, &plain);
    try testing.expect(std.mem.indexOf(u8, plain.items, "the parser is where it fails") != null);
    try testing.expect(std.mem.indexOf(u8, plain.items, "plan step s2 is now in_progress") != null);
    try testing.expect(std.mem.indexOf(u8, plain.items, "waiting out a rate limit") != null);
}

test "the message is typed into the display, and Enter is what says it is the message" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    h.screen.phase = .message;

    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    surfaceOf(h.screen).terminal.feed("fix the parser");
    try testing.expect(h.screen.paint());
    try testing.expectEqualStrings("fix the parser", h.screen.typed.items);
    try testing.expect(!h.screen.submitted);

    try testing.expect(h.screen.paint());
    try testing.expect(std.mem.indexOf(u8, h.sink.bytes.items, "fix the parser") != null);

    surfaceOf(h.screen).terminal.feed("\r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
}

test "a task finished while the field is up is shown once, and not again when the turn drains it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPath(testing.io, &path_buffer);
    const dir = try std.fmt.allocPrint(gpa, "{s}/tasks", .{path_buffer[0..path_len]});
    defer gpa.free(dir);
    try std.Io.Dir.createDirAbsolute(testing.io, dir, .default_dir);

    var fake = FakeTaskRunner{};
    var table = chock_core.tasks.Table{ .gpa = gpa, .dir = dir, .runner = fake.runner() };
    defer table.deinit();

    h.screen.tasks = &table;

    const argv = [_][]const u8{"make"};
    _ = try table.start(testing.io, .{
        .call = .{ .config = .{ .root = "/root", .mounts = &.{}, .rules = &.{}, .cwd = "/project", .env = &.{} } },
        .argv = &argv,
    });
    table.waitAll();

    h.screen.pollFinishedTasks();
    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[0].text, "the background task task-01 finished") != null);
    try testing.expectEqual(@as(usize, 1), h.screen.tasks_shown_early);

    h.screen.pollFinishedTasks();
    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len);

    h.screen.observer().onEvent(2, .{ .task_complete = .{
        .task_id = "task-01",
        .command = "make",
        .status = .exited,
        .code = 0,
        .output_path = "/run/chock/tasks/task-01.out",
        .output_bytes = 17,
        .truncated = false,
    } });
    try testing.expectEqual(@as(usize, 1), h.screen.lines.items.len);
    try testing.expectEqual(@as(usize, 0), h.screen.tasks_shown_early);

    h.screen.observer().onEvent(3, .{ .task_complete = .{
        .task_id = "task-02",
        .command = "make check",
        .status = .exited,
        .code = 0,
        .output_path = "/run/chock/tasks/task-02.out",
        .output_bytes = 3,
        .truncated = false,
    } });
    try testing.expectEqual(@as(usize, 2), h.screen.lines.items.len);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[1].text, "task-02 finished") != null);
}

test "a second turn gets a field of its own, and carries nothing of the first one into it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    surfaceOf(h.screen).terminal.feed("first\r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
    try testing.expectEqualStrings("first", h.screen.typed.items);

    h.screen.endInput();
    try testing.expectEqual(Ui.Phase.session, h.screen.phase);
    h.screen.observer().onPiece(.{ .text = "the parser is where it fails\n" });

    h.screen.beginInput();
    try testing.expectEqual(Ui.Phase.message, h.screen.phase);
    try testing.expectEqualStrings("", h.screen.typed.items);
    try testing.expect(!h.screen.submitted);

    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    surfaceOf(h.screen).terminal.feed("second");
    try testing.expect(h.screen.paint());
    try testing.expectEqualStrings("second", h.screen.typed.items);
    try testing.expect(!h.screen.submitted);

    surfaceOf(h.screen).terminal.feed("\r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);

    h.screen.endInput();
    try testing.expectEqualStrings("the parser is where it fails\n", h.transcript().items);
}

test "an empty composer submission ends the conversation" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    surfaceOf(h.screen).terminal.feed("   \r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
    try testing.expect(std.mem.trim(u8, h.screen.typed.items, " \t\r\n").len == 0);

    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    surfaceOf(h.screen).terminal.feed("  \t \r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
    try testing.expectEqual(chock_ui.ui.Answer.nothing, chock_ui.ui.answerFor(h.screen.typed.items));

    try testing.expect(!h.terminal().keys.?.raw);
}

test "the transcript is written back to the real screen, byte for byte, after the display goes" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const words = "one\ntwo\nthree\n";
    h.screen.observer().onPiece(.{ .text = words });
    try testing.expectEqualStrings(words, h.transcript().items);

    h.stop();

    try testing.expect(std.mem.endsWith(u8, h.sink.bytes.items, words));

    const left = std.mem.lastIndexOf(u8, h.sink.bytes.items, "\x1b[?1049l").?;
    const replayed = h.sink.bytes.items.len - words.len;
    try testing.expect(left < replayed);
}

test "a diagnostic reaches the real terminal before the display takes it and after it gives it back" {
    const gpa = testing.allocator;
    const io = testing.io;

    var frames: Sink = .{ .gpa = gpa };
    defer frames.deinit();
    var frames_tap = frames.tap();
    var real: Sink = .{ .gpa = gpa };
    defer real.deinit();
    var real_tap = real.tap();

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const device = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{});
    defer device.close(io);

    defer tty.useStreams(io, null, null);
    tty.useStreams(io, &frames_tap.writer, &real_tap.writer);
    defer tty.configure(.{});
    tty.configure(.{});

    tty.print(.warn, "chock: before the display\n", .{});
    try testing.expectEqualStrings("chock: before the display\n", real.bytes.items);

    const screen = try startUi(gpa, io, &env, .{ .terminal = .{
        .in = device,
        .out = device,
        .size = Headless.size,
    } });

    tty.print(.warn, "chock: while the display is up\n", .{});
    try testing.expectEqualStrings("chock: before the display\n", real.bytes.items);

    screen.deinit();

    tty.print(.warn, "chock: after the display\n", .{});
    try testing.expectEqualStrings(
        "chock: before the display\nchock: after the display\n",
        real.bytes.items,
    );
}

test "the sequences a second Ctrl-C writes cover everything a real session writes on the way out" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expectEqual(@as(usize, 0), h.transcript().items.len);
    const mark = h.sink.bytes.items.len;
    h.stop();
    const teardown = h.sink.bytes.items[mark..];

    try testing.expect(teardown.len != 0);
    try testing.expect(std.mem.indexOf(u8, interrupt.restore_bytes, teardown) != null);
}

test "a second Ctrl-C writes the restore bytes only while a display is up" {
    const gpa = testing.allocator;
    try testing.expect(interrupt.restoreBytesIfArmed() == null);

    const h = try Headless.open(gpa);
    defer h.close();
    try testing.expectEqualStrings(
        interrupt.restore_bytes,
        interrupt.restoreBytesIfArmed().?,
    );

    h.stop();
    try testing.expect(interrupt.restoreBytesIfArmed() == null);
}

test "the compact scaffold makes sessions the landing page" {
    const gpa = testing.allocator;
    const h = try Headless.openScaffold(gpa);
    defer h.close();

    const offered = [_]Resumable{
        .{ .id = "01ONE", .words = "Humanize docs and comments", .group = "Chock" },
        .{ .id = "01TWO", .words = "Repair Android navigation", .group = "Chock" },
    };
    h.screen.current_session = "";
    h.screen.picker = &offered;
    h.screen.sessions_open = true;
    h.screen.sidebar = .sessions;
    try testing.expect(h.screen.paint());

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "Sessions") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "New session") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "Humanize docs") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "Repair Android") != null);
    try testing.expect(std.mem.indexOf(u8, shown, " > ") == null);
}

test "a new-session request is consumed exactly once" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expect(!h.screen.takeNewSessionRequest());
    h.screen.requestNewSession();
    try testing.expect(h.screen.takeNewSessionRequest());
    try testing.expect(!h.screen.takeNewSessionRequest());
}

test "a client-hosted session request retains its explicit placement" {
    const h = try Headless.open(testing.allocator);
    defer h.close();

    try testing.expectEqual(@as(?chock_ui.source.Placement, null), h.screen.takeNewSessionPlacement());
    h.screen.requestClientSession();
    try testing.expectEqual(@as(?chock_ui.source.Placement, .client), h.screen.takeNewSessionPlacement());
    try testing.expectEqual(@as(?chock_ui.source.Placement, null), h.screen.takeNewSessionPlacement());
    h.screen.requestNewSession();
    try testing.expectEqual(@as(?chock_ui.source.Placement, .daemon), h.screen.takeNewSessionPlacement());
}

test "the compact session landing explains a failed load and offers retry" {
    const gpa = testing.allocator;
    const h = try Headless.openScaffold(gpa);
    defer h.close();

    h.screen.current_session = "";
    h.screen.picker = null;
    h.screen.sessions_failed = true;
    h.screen.sessions_open = true;
    h.screen.sidebar = .sessions;
    try testing.expect(h.screen.paint());

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "could not be loaded") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "Retry") != null);
}

test "the wide scaffold keeps plan navigation outside the transcript" {
    const gpa = testing.allocator;
    const h = try Headless.openScaffoldSized(gpa, .{
        .cols = 120,
        .rows = 24,
        .xpixel = 120 * 8,
        .ypixel = 24 * 16,
    });
    defer h.close();

    h.screen.current_session = "01CURRENT";
    h.screen.togglePlan();
    h.screen.observer().onEvent(1, .{ .plan_update = .{ .steps = &four_steps } });
    try testing.expect(h.screen.paint());

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "New client-hosted session") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "0/4 done") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "read the fold") != null);
    try testing.expectEqual(h.screen.width, h.screen.transcriptBandRoom().width);
}

test "the scaffold focuses the composer by identity instead of tree order" {
    const gpa = testing.allocator;
    const h = try Headless.openScaffold(gpa);
    defer h.close();

    h.screen.current_session = "01CURRENT";
    const offered = [_]Resumable{
        .{ .id = "01OTHER", .words = "Another session", .group = "Chock" },
    };
    h.screen.picker = &offered;
    h.screen.sessions_open = true;
    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    try testing.expectEqualStrings(
        Ui.composer_focus_id,
        surfaceOf(h.screen).terminal.focus_mgr.focusedId().?,
    );

    surfaceOf(h.screen).terminal.feed("hello");
    try testing.expect(h.screen.paint());
    try testing.expectEqualStrings("hello", h.screen.typed.items);

    surfaceOf(h.screen).terminal.feed("\r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
    try testing.expect(h.screen.taken == null);

    h.screen.beginInput();
    try testing.expectEqualStrings("", h.screen.composer.text());
    surfaceOf(h.screen).terminal.feed("again");
    try testing.expect(h.screen.paint());
    try testing.expect(surfaceOf(h.screen).terminal.focus_mgr.dispatchTextInput(.{ .action = .done }));
    try testing.expect(h.screen.submitted);
    try testing.expectEqualStrings("again", h.screen.typed.items);
}

test "the display follows the window, and asks the device for nothing it was told" {
    const gpa = testing.allocator;
    const h = try openWide(gpa, 100, 14);
    defer h.close();

    try testing.expect(h.screen.fixed_size);
    const before = h.screen.width;
    try testing.expect(h.screen.paint());
    try testing.expectEqual(before, h.screen.width);

    const at: phantom.tui.term.Size = .{
        .cols = 100,
        .rows = 14,
        .xpixel = 800,
        .ypixel = 224,
    };
    try testing.expect(!sizeMoved(at, at.viewport(), at.dpr()));

    for ([_]phantom.tui.term.Size{
        .{ .cols = 70, .rows = 14, .xpixel = 560, .ypixel = 224 },
        .{ .cols = 150, .rows = 14, .xpixel = 1200, .ypixel = 224 },
        .{ .cols = 100, .rows = 14, .xpixel = 1600, .ypixel = 448 },
    }) |moved| {
        try testing.expect(sizeMoved(moved, at.viewport(), at.dpr()));
    }
}

test "a plan longer than the sidebar shows the work that is left and counts what is not there" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var plan = chock_proto.state.Plan{};
    var ids: [20][8]u8 = undefined;
    var subjects: [20][16]u8 = undefined;
    var steps: [20]chock_proto.event.PlanStep = undefined;
    for (&steps, &ids, &subjects, 0..) |*one, *id, *subject, at| {
        one.* = .{
            .id = std.fmt.bufPrint(id, "s{d}", .{at}) catch "s",
            .subject = std.fmt.bufPrint(subject, "step {d}", .{at}) catch "step",
            .status = if (at < 12) .done else if (at == 12) .in_progress else .pending,
        };
    }
    try plan.apply(arena, .{ .steps = &steps });

    const said = try planRows(arena, plan, 6);
    try testing.expectEqual(@as(usize, 6), said.len);
    try testing.expectEqualStrings(" plan   12/20 done", said[0].text);
    try testing.expectEqualStrings(" now     step 12", said[1].text);
    try testing.expectEqual(PlanLine.Tone.now, said[1].tone);
    try testing.expectEqualStrings(" next    step 13", said[2].text);
    try testing.expectEqualStrings(" 12 above, 4 below", said[5].text);
    try testing.expectEqual(PlanLine.Tone.aside, said[5].tone);

    for (0..8) |rows| {
        const few = try planRows(arena, plan, @intCast(rows));
        try testing.expect(few.len <= rows);
    }
    try testing.expectEqual(@as(usize, 0), (try planRows(arena, plan, 0)).len);
    try testing.expectEqualStrings(" plan   12/20 done", (try planRows(arena, plan, 1))[0].text);

    const none = try planRows(arena, .{}, 4);
    try testing.expectEqual(@as(usize, 1), none.len);
    try testing.expectEqualStrings(" plan   nothing yet", none[0].text);

    const h = try openWide(gpa, 100, 8);
    defer h.close();
    h.screen.togglePlan();
    h.screen.observer().onEvent(1, .{ .plan_update = .{ .steps = &steps } });
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(f32, 0), drawnPastBands(h));
    try testing.expectEqual(@as(f32, 0), drawnPastRight(h, screenEdge(h)));
}

test "a tool call's argument is written the way a person reads it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("zig build test", try argumentText(arena, a_test_command));
    try testing.expectEqualStrings("build.zig", try argumentText(arena, "{\"path\":\"build.zig\"}"));
    try testing.expectEqualStrings("TODO src", try argumentText(
        arena,
        "{\"path\":\"src\",\"pattern\":\"TODO\"}",
    ));
    try testing.expectEqualStrings("src/main.zig", try argumentText(
        arena,
        "{\"path\":\"src/main.zig\",\"content\":\"one\\ntwo\\nthree\"}",
    ));
    try testing.expectEqualStrings("not json at all", try argumentText(arena, "not json at all"));
    try testing.expectEqualStrings("{\"a\":1,\"b\":2}", try argumentText(arena, "{\"a\":1,\"b\":2}"));
}

test "the one line of a result leads with the exit status and never with the program's own words" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("exit 128 · the sandbox has no network", try summaryText(
        arena,
        "exit status: 128\nthe sandbox has no network\n",
        true,
        false,
    ));
    try testing.expectEqualStrings("255/255 passed", try summaryText(
        arena,
        "exit status: 0\nBuild Summary: 104/104 steps succeeded\n255/255 passed\n",
        false,
        false,
    ));
    try testing.expectEqualStrings("62144 bytes, file_hash b6336a843ada84a7", try summaryText(
        arena,
        "[chock: 62144 bytes, file_hash b6336a843ada84a7]\nconst std = @import(\"std\");\n",
        false,
        false,
    ));
    const cut = try summaryText(arena, "exit status: 0\nfound 4000 matches\n", false, true);
    try testing.expect(std.mem.indexOf(u8, cut, "truncated") != null);
    try testing.expectEqualStrings("no output", try summaryText(arena, "", false, false));
}

test "a message that arrived on standard input is in the transcript too" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    h.screen.phase = .message;
    h.screen.prime("read the log and tell me what broke");

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const asked = try h.screen.askForMessage(arena_state.allocator());
    try testing.expectEqualStrings("read the log and tell me what broke", asked.message);

    var found = false;
    for (h.screen.lines.items) |line| {
        if (!std.mem.eql(u8, line.text, "read the log and tell me what broke")) continue;
        found = true;
        try testing.expectEqual(Voice.chock, line.voice);
    }
    try testing.expect(found);

    try testing.expect(!h.terminal().keys.?.raw);
    try testing.expectEqual(Ui.Phase.session, h.screen.phase);
}

test "a log folded back in puts the words of a finished turn on the screen, and the observer sees none of it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.describe(.{ .model = "a-model", .provider = "local" });
    const before = h.recorder.events;

    h.screen.replay(1, .{ .message = .{
        .role = .user,
        .content = &.{.{ .text = "fix the parser" }},
    } });
    h.screen.replay(2, .{ .message = .{
        .role = .assistant,
        .content = &.{.{ .text = "the parser is where it fails" }},
    } });

    var said_by_person = false;
    var said_by_model = false;
    for (h.screen.lines.items) |line| {
        if (std.mem.eql(u8, line.text, "fix the parser")) {
            said_by_person = true;
            try testing.expectEqual(Voice.chock, line.voice);
        }
        if (std.mem.eql(u8, line.text, "the parser is where it fails")) {
            said_by_model = true;
            try testing.expectEqual(Voice.agent, line.voice);
        }
    }
    try testing.expect(said_by_person);
    try testing.expect(said_by_model);

    try testing.expectEqual(before, h.recorder.events);
}

test "a log with more turns than the display keeps leaves the newest of them" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const turns = Ui.kept_lines + 50;
    for (0..turns) |at| {
        var buffer: [64]u8 = undefined;
        const said = try std.fmt.bufPrint(&buffer, "turn {d}", .{at});
        h.screen.replay(@intCast(at + 1), .{ .message = .{
            .role = .assistant,
            .content = &.{.{ .text = said }},
        } });
    }

    try testing.expect(h.screen.lines.items.len <= Ui.kept_lines);

    var has_newest = false;
    var has_oldest = false;
    for (h.screen.lines.items) |line| {
        if (std.mem.eql(u8, line.text, "turn 0")) has_oldest = true;
        if (std.mem.eql(u8, line.text, "turn 561")) has_newest = true;
    }
    try testing.expect(has_newest);
    try testing.expect(!has_oldest);
}

test "a fold of the log draws no frame, and the first frame after it shows what it wrote" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const quiet = h.sink.bytes.items.len;
    for (0..20) |at| {
        h.screen.replay(@intCast(at * 2 + 1), .{ .message = .{
            .role = .user,
            .content = &.{.{ .text = "a question that came before" }},
        } });
        h.screen.replay(@intCast(at * 2 + 2), .{ .message = .{
            .role = .assistant,
            .content = &.{.{ .text = "a turn that came before" }},
        } });
    }
    try testing.expectEqual(quiet, h.sink.bytes.items.len);

    try testing.expect(h.screen.lines.items.len != 0);

    h.screen.observer().onPiece(.{ .text = "" });
    try testing.expect(std.mem.indexOf(
        u8,
        h.sink.bytes.items[quiet..],
        "a turn that came before",
    ) != null);
}

test "a device that is not a terminal is never asked for raw mode" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expect(!(h.device.isTty(testing.io) catch true));
    try testing.expect(!h.terminal().keys.?.raw);
    try testing.expect(h.terminal().keys.?.was == null);
    try testing.expect(h.terminal().keys.?.held == null);
    try testing.expect(h.screen.paint());
}

test "a flush of a frame reaches the descriptor and does not stop at the standard output buffer" {
    const gpa = testing.allocator;
    var sink = Sink{ .gpa = gpa };
    defer sink.deinit();

    var buffer: [4096]u8 = undefined;
    var held = sink.tapWith(&buffer);

    const io = testing.io;

    tty.useStreams(io, &held.writer, null);
    defer tty.useStreams(io, null, null);

    var frames = Frames{};
    try frames.writer.writeAll("\x1b[c");
    try testing.expectEqual(@as(usize, 0), sink.bytes.items.len);

    try frames.writer.flush();
    try testing.expectEqualStrings("\x1b[c", sink.bytes.items);
}

test "the model's reasoning is folded to its size and is never dropped" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const watcher = h.screen.observer();
    watcher.onPiece(.{ .reasoning = &repeated("the build file names a test step. ", 64) });
    watcher.onPiece(.{ .text = "I will run it.\n" });

    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[0].text, "of reasoning") != null);
    try testing.expect(std.mem.indexOf(u8, h.screen.lines.items[0].text, "KB") != null);
    try testing.expectEqualStrings("I will run it.", h.screen.lines.items[1].text);

    const plain = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, plain, "of reasoning") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "names a test step") == null);
    try testing.expect(h.screen.lines.items[0].fold.?.body.len > 1000);
}

test "a line whose first word is not a command exactly is a message, paths included" {
    for ([_][]const u8{
        "/home/ross/chock/src/main.zig is broken",
        "/usr/bin/zig is the wrong version",
        "/etc/nix/nix.conf needs a setting",
        "/tmp is full",
        "/planning the release",
        "/help me understand this",
        "/plan the release with me",
        "look at /plan for the list",
        "",
        "no slash at all",
    }) |line| try testing.expect(commandOf(line) == null);

    try testing.expectEqual(Command.plan, commandOf("/plan").?);
    try testing.expectEqual(Command.plan, commandOf("  /plan  ").?);
    try testing.expectEqual(Command.help, commandOf("/help").?);
    try testing.expectEqual(Command.fork, commandOf("/fork").?);
    try testing.expectEqual(Command.usage, commandOf("/usage").?);
}

test "the completion list opens on a prefix and closes the moment the line stops being one" {
    var slots: [Command.all.len]Command = undefined;

    try testing.expectEqual(@as(usize, Command.all.len), chock_ui.ui.completions("/", &slots).len);
    try testing.expectEqual(@as(usize, 1), chock_ui.ui.completions("/h", &slots).len);
    try testing.expectEqual(Command.help, chock_ui.ui.completions("/h", &slots)[0]);
    try testing.expectEqual(@as(usize, 1), chock_ui.ui.completions("/pl", &slots).len);

    try testing.expectEqual(@as(usize, 0), chock_ui.ui.completions("/ho", &slots).len);
    try testing.expectEqual(@as(usize, 0), chock_ui.ui.completions("/home/ross", &slots).len);
    try testing.expectEqual(@as(usize, 0), chock_ui.ui.completions("fix the parser", &slots).len);
    try testing.expectEqual(@as(usize, 0), chock_ui.ui.completions("", &slots).len);

    try testing.expectEqual(@as(usize, 0), chock_ui.ui.completions("/plan now", &slots).len);
}

test "a slash command is answered in the transcript and never becomes a message" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    surfaceOf(h.screen).terminal.feed("/plan\r");
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.submitted);
    try testing.expectEqualStrings("/plan", h.screen.typed.items);
    try testing.expect(commandOf(h.screen.typed.items) != null);

    h.screen.runCommand(.plan);
    try testing.expectEqual(chock_ui.model.Sidebar.plan, h.screen.sidebar);
    try testing.expectEqual(@as(usize, 0), h.screen.lines.items.len);
}

test "Enter on an open list runs what is chosen, not the letters that were typed" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.beginInput();
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();

    surfaceOf(h.screen).terminal.feed("/pl");
    try testing.expect(h.screen.paint());
    var slots: [Command.all.len]Command = undefined;
    try testing.expectEqual(@as(usize, 1), h.screen.openCompletions(&slots).len);

    surfaceOf(h.screen).terminal.feed("\r");
    try testing.expect(h.screen.paint());
    try testing.expectEqualStrings("/plan", h.screen.typed.items);
    try testing.expectEqual(Command.plan, commandOf(h.screen.typed.items).?);
}

test "the pane can be read in full on a screen far too short for it" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const all = try Ui.helpRows(arena_state.allocator());
    try testing.expect(all.len > 8);

    h.screen.openHelp();
    try testing.expect(h.screen.paint());

    var seen: std.ArrayList(u8) = .empty;
    defer seen.deinit(gpa);
    var presses: usize = 0;
    while (presses < all.len * 2) : (presses += 1) {
        try seen.appendSlice(gpa, try screenText(h));
        const before = h.screen.pane.?.at;
        try testing.expect(h.screen.onPaneKey(.{ .keysym = .down }));
        if (h.screen.pane.?.at == before) break;
        try testing.expect(h.screen.paint());
    }

    for (all) |one| {
        if (one.len == 0) continue;
        const drawn = try paneRowAsDrawn(arena_state.allocator(), h, one);
        try testing.expect(std.mem.indexOf(u8, seen.items, drawn) != null);
    }

    const last = try paneRowAsDrawn(arena_state.allocator(), h, all[all.len - 1]);
    try testing.expect(std.mem.indexOf(u8, try screenText(h), last) != null);
}

test "a command is never read as a message, and a message that looks like one still is" {
    try testing.expectEqual(Command.plan, chock_ui.ui.answerFor("/plan").command);
    try testing.expectEqual(Command.fork, chock_ui.ui.answerFor("/fork").command);
    try testing.expectEqual(Command.help, chock_ui.ui.answerFor("  /help  ").command);
    try testing.expectEqual(Command.usage, chock_ui.ui.answerFor("/usage").command);

    for ([_][]const u8{
        "/home/ross/chock/src/main.zig is broken",
        "/help me understand this",
        "/plan the release with me",
        "fix the parser",
        "look at /plan",
    }) |line| {
        try testing.expectEqualStrings(
            std.mem.trim(u8, line, " \t\r\n"),
            chock_ui.ui.answerFor(line).message,
        );
    }

    try testing.expectEqual(chock_ui.ui.Answer.nothing, chock_ui.ui.answerFor(""));
    try testing.expectEqual(chock_ui.ui.Answer.nothing, chock_ui.ui.answerFor("   \t "));
}

test "the picker takes only a session that can be taken, and stays open on one that cannot" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const offered = [_]Resumable{
        .{ .id = "01ARZ3NDEKTSV4RRFFQ69G5FAV", .words = "one", .refusal = "another process is running it" },
        .{ .id = "01ARZ3NDEKTSV4RRFFQ69G5FAW", .words = "two" },
    };
    h.screen.picker = &offered;
    h.screen.picked = 0;

    h.screen.takePicked();
    try testing.expect(h.screen.taken == null);
    try testing.expect(h.screen.picker != null);
    try testing.expect(!h.screen.submitted);
    try testing.expect(std.mem.indexOf(
        u8,
        h.screen.lines.items[h.screen.lines.items.len - 1].text,
        "another process is running it",
    ) != null);

    h.screen.picked = 1;
    h.screen.takePicked();
    try testing.expectEqualStrings("01ARZ3NDEKTSV4RRFFQ69G5FAW", h.screen.taken.?);
    try testing.expect(h.screen.picker == null);
    try testing.expect(h.screen.submitted);
}

test "the approval region is absent until a question arrives, and it takes the keyboard when it does" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expectEqual(@as(u16, 0), h.screen.approvalRows());
    try testing.expectEqual(@as(u16, 0), split(h.screen.rows, h.screen.approvalRows()).approval);
    try testing.expect(!h.screen.approval_focused);

    try askIn(h, a_question);
    try testing.expect(h.screen.approvalRows() != 0);
    try testing.expect(h.screen.approval_focused);

    h.screen.clearApproval();
    try testing.expectEqual(@as(u16, 0), h.screen.approvalRows());
    try testing.expect(!h.screen.approval_focused);
}

test "y approves and n refuses, and only after the region has settled" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    try askIn(h, a_question);

    surfaceOf(h.screen).terminal.feed("y");
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(?Answered, null), h.screen.approval_answer);

    try settleOut(h);
    try pressKeys(h, "y");
    try testing.expectEqual(Answered.approved, h.screen.approval_answer.?);
    try testing.expectEqual(Look{ .answered = .approved }, h.screen.awaitAnswer(50));
    try testing.expectEqual(@as(?Answered, null), h.screen.approval_answer);

    h.screen.clearApproval();
    try askIn(h, a_question);
    try settleOut(h);
    try pressKeys(h, "n");
    try testing.expectEqual(Look{ .answered = .refused }, h.screen.awaitAnswer(50));
}

test "Enter and Esc answer nothing, and neither does a letter that is not one of the four" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    try askIn(h, a_question);
    try settleOut(h);

    for ([_][]const u8{ "\r", "\n", "\x1b", "q", "Y", "N", " ", "s", "S" }) |key| {
        surfaceOf(h.screen).terminal.feed(key);
        try testing.expect(h.screen.paint());
        try testing.expectEqual(@as(?Answered, null), h.screen.approval_answer);
        try testing.expect(h.screen.approval != null);
    }

    try testing.expectEqual(Look.waiting, h.screen.awaitAnswer(50));
    try testing.expect(h.screen.approval_focused);
    try pressKeys(h, "y");
    try testing.expectEqual(Answered.approved, h.screen.approval_answer.?);
}

test "d opens the effect at length and w opens the chain, and answering stays available in both" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    try askIn(h, a_question);

    const question_high = h.screen.approvalRows();
    try pressKeys(h, "d");
    try testing.expectEqual(Approval.View.diff, h.screen.approval.?.view);
    try testing.expect(h.screen.approvalRows() >= question_high);
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "test/slow.zig 12") != null);

    try pressKeys(h, "d");
    try testing.expectEqual(Approval.View.question, h.screen.approval.?.view);

    try pressKeys(h, "w");
    try testing.expectEqual(Approval.View.why, h.screen.approval.?.view);
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "fixer") != null);

    try settleOut(h);
    try pressKeys(h, "y");
    try testing.expectEqual(Answered.approved, h.screen.approval_answer.?);
}

test "the region writes its own keys, so nobody has to remember them under a deadline" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    try askIn(h, a_question);

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, chock_ui.ui.approvalKeys(h.screen.screenRoom())) != null);

    for ([_][]const u8{ chock_ui.ui.approval_keys, chock_ui.ui.approval_keys_narrow }) |named| {
        for ([_][]const u8{ "[y]", "[n]", "[d]", "[w]" }) |key| {
            try testing.expect(std.mem.indexOf(u8, named, key) != null);
        }
        try testing.expect(columnsOf(named) <= narrow_columns);
    }
    try testing.expectEqualStrings(chock_ui.ui.approval_keys, chock_ui.ui.approvalKeys(Room.grid(80)));
    try testing.expectEqualStrings(chock_ui.ui.approval_keys_narrow, chock_ui.ui.approvalKeys(Room.grid(50)));

    h.screen.approval.?.view = .diff;
    try testing.expect(h.screen.paint());
    try testing.expect(std.mem.indexOf(
        u8,
        try screenText(h),
        chock_ui.ui.approvalKeys(h.screen.screenRoom()),
    ) != null);
}

test "a display that cannot take a key says which command answers, and shows no key that does nothing" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();
    h.screen.resumable("/tmp/sessions", "01ARZ3NDEKTSV4RRFFQ69G5FAV");

    try testing.expect(h.screen.paint());
    h.screen.showApproval(a_question);
    try testing.expect(!h.screen.host.answersKeys());
    try testing.expect(h.screen.paint());

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "chock approve") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "[y]") == null);
    try testing.expect(std.mem.indexOf(u8, shown, "policy.widen") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "0:42") != null);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const wide = chock_ui.ui.elsewhereText(arena, id, Room.grid(80));
    try testing.expect(std.mem.endsWith(u8, wide, id));
    try testing.expect(columnsOf(wide) <= 80);
    const narrow = chock_ui.ui.elsewhereText(arena, id, Room.grid(40));
    try testing.expect(std.mem.indexOf(u8, narrow, id) == null);
    try testing.expect(std.mem.endsWith(u8, narrow, "chock approve"));
    try testing.expect(columnsOf(narrow) <= 40);
}

test "the countdown is minutes and seconds, and it never reads as time that is left when none is" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("0:42", try chock_ui.ui.countdownText(arena, 42 * std.time.ms_per_s));
    try testing.expectEqualStrings("5:00", try chock_ui.ui.countdownText(arena, 5 * std.time.ms_per_min));
    try testing.expectEqualStrings("0:06", try chock_ui.ui.countdownText(arena, 5_200));
    try testing.expectEqualStrings("0:01", try chock_ui.ui.countdownText(arena, 900));
    try testing.expectEqualStrings("0:00", try chock_ui.ui.countdownText(arena, 0));
    try testing.expectEqualStrings("0:00", try chock_ui.ui.countdownText(arena, -4000));
}

test "a turn runs with the echo off, and with the signal key given back" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    h.screen.endInput();

    try testing.expectEqual(@as(usize, 1), Settings.only.count);
    try testing.expect(!Settings.now().lflag.ECHO);
    try testing.expect(!Settings.now().lflag.ECHONL);
    try testing.expect(Settings.now().lflag.ISIG);
    try testing.expect(Settings.now().lflag.ICANON);
    try testing.expect(!h.terminal().keys.?.raw);

    h.screen.host.takeKeys(.flush);
    try testing.expectEqual(@as(usize, 2), Settings.only.count);
    try testing.expect(!Settings.now().lflag.ECHO);
    try testing.expect(!Settings.now().lflag.ISIG);
    try testing.expect(h.terminal().keys.?.raw);
}

test "the terminal is given back exactly as it was found, and only when the display goes" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    h.screen.endInput();
    try testing.expect(!Settings.now().lflag.ECHO);

    h.stop();
    try testing.expect(Settings.now().lflag.ECHO);
    try testing.expect(Settings.now().lflag.ECHONL);
    try testing.expect(Settings.now().lflag.ISIG);
    try testing.expect(Settings.now().lflag.ICANON);
}

test "only the two bits that echo are taken out of a terminal's own settings" {
    var was = std.mem.zeroes(std.posix.termios);
    was.lflag.ECHO = true;
    was.lflag.ECHONL = true;
    was.lflag.ICANON = true;
    was.lflag.ISIG = true;
    was.lflag.IEXTEN = true;
    was.oflag.OPOST = true;

    const quiet = quietOf(was);
    try testing.expect(!quiet.lflag.ECHO);
    try testing.expect(!quiet.lflag.ECHONL);
    try testing.expect(quiet.lflag.ICANON);
    try testing.expect(quiet.lflag.ISIG);
    try testing.expect(quiet.lflag.IEXTEN);
    try testing.expect(quiet.oflag.OPOST);

    var quiet_terminal = was;
    quiet_terminal.lflag.ISIG = false;
    try testing.expect(!quietOf(quiet_terminal).lflag.ISIG);
}

test "a Ctrl-C at a question puts the device back first, and then raises the signal once per press" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    Raises.only = .{ .terminal = h.terminal() };
    h.terminal().raise = Raises.raise;
    interrupt.forgetForTest();
    defer interrupt.forgetForTest();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try askIn(h, a_question);
    const io = testing.io;
    h.terminal().keys.?.device.in = try pressesToRead(&tmp, "\x03\x03");
    defer h.terminal().keys.?.device.in.close(io);

    try testing.expectEqual(Look.canceled, h.screen.awaitAnswer(50));
    try testing.expect(!h.terminal().keys.?.raw);
    try testing.expect(!Raises.only.raw_at_raise);
    try testing.expectEqual(@as(usize, 2), Raises.only.count);
    try testing.expectEqual(std.posix.SIG.INT, Raises.only.signals[0]);
    try testing.expectEqual(std.posix.SIG.INT, Raises.only.signals[1]);
    try testing.expectEqual(@as(?Answered, null), h.screen.approval_answer);
}

test "a Ctrl-C in an open question is counted as a press and not as a letter" {
    try testing.expectEqual(@as(usize, 0), ctrlCPresses("ynd"));
    try testing.expectEqual(@as(usize, 1), ctrlCPresses("\x03"));
    try testing.expectEqual(@as(usize, 1), ctrlCPresses("y\x03n"));
    try testing.expectEqual(@as(usize, 2), ctrlCPresses("\x03\x03"));
    try testing.expectEqual(@as(usize, 0), ctrlCPresses("\x1b[A\x1b[B\x1b[1;5D"));
}

test "a real broker's question is shown in the region, answered with one key, and the answer reaches the log" {
    const gpa = testing.allocator;
    const io = testing.io;
    const h = try Headless.open(gpa);
    defer h.close();

    var drove = try droveDisplay(gpa, io, h, "y");
    defer drove.deinit();

    try testing.expectEqual(chock_broker.Broker.Outcome.approved_by_user, drove.outcome.?);
    try testing.expect(drove.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), drove.questions);
    try testing.expectEqual(@as(usize, 1), drove.answers.len);
    try testing.expectEqual(
        std.meta.Tag(chock_proto.event.ApprovalDecision).approved_by_user,
        drove.answers[0],
    );
    try testing.expectEqualStrings(approval.display_responder, drove.responders[0]);
    try testing.expect(!std.mem.eql(u8, approval.responder, approval.display_responder));

    try testing.expectEqual(@as(?Approval, null), h.screen.approval);
    try testing.expectEqual(@as(u16, 0), h.screen.approvalRows());
    try testing.expect(!h.terminal().keys.?.raw);
}

test "n in the region is a refusal in the log, and the act does not happen" {
    const gpa = testing.allocator;
    const io = testing.io;
    const h = try Headless.open(gpa);
    defer h.close();

    var drove = try droveDisplay(gpa, io, h, "n");
    defer drove.deinit();

    try testing.expectEqual(chock_broker.Broker.Outcome.refused_by_user, drove.outcome.?);
    try testing.expect(!drove.outcome.?.permits());
    try testing.expectEqual(
        std.meta.Tag(chock_proto.event.ApprovalDecision).refused_by_user,
        drove.answers[0],
    );
}

test "an approval a helper thread logged goes up on the thread that owns the display" {
    const gpa = testing.allocator;
    const io = testing.io;
    const h = try Headless.open(gpa);
    defer h.close();

    var backing = try chock_proto.storage.Memory.init(gpa, "01DISPLAYONETHREAD");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    _ = try locked.append(gpa, io, .{ .approval_request = .{
        .action = "net.connect.io.crates.index.443",
        .summary = "reach index.crates.io on port 443",
        .detail = "reach index.crates.io on port 443",
        .reason = "",
        .agent_kind = "main",
        .spawn_chain = &.{},
        .timeout_at_ms = std.math.maxInt(i64),
        .tool_call_id = "call1",
        .source = "the sandbox",
    } }, 0);

    var display = approval.Display{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .screen = h.screen,
        .stop = Typist.neverStopped,
        .owner = std.Thread.getCurrentId(),
    };

    const Elsewhere = struct {
        fn step(one: *approval.Display, machine: std.Io) void {
            _ = one.step(machine, 1);
        }
    };
    var thread = try std.Thread.spawn(.{}, Elsewhere.step, .{ &display, io });
    thread.join();
    try testing.expectEqual(@as(?u64, null), display.shown);
    try testing.expect(h.screen.approval == null);

    _ = display.step(io, 1);
    try testing.expect(display.shown != null);
    try testing.expect(h.screen.approval != null);
    h.screen.clearApproval();
}

test "the chain a person reads begins with them and ends with the agent that asked" {
    const gpa = testing.allocator;
    const said = try approval.chainText(gpa, .{
        .action = "git.push",
        .summary = "",
        .detail = "",
        .reason = "",
        .agent_kind = "fixer",
        .spawn_chain = &.{
            .{ .agent_kind = "glm4.7-flash", .reason = "the fix needs a test" },
            .{ .agent_kind = "reviewer", .reason = "read the test" },
        },
        .timeout_at_ms = 0,
        .tool_call_id = "",
    });
    defer gpa.free(said);
    try testing.expectEqualStrings(
        "you \u{25b8} glm4.7-flash \u{25b8} reviewer \u{25b8} fixer",
        said,
    );

    const alone = try approval.chainText(gpa, .{
        .action = "git.push",
        .summary = "",
        .detail = "",
        .reason = "",
        .agent_kind = "main",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "",
    });
    defer gpa.free(alone);
    try testing.expectEqualStrings("you \u{25b8} main", alone);
}

test "the name a reader hears is not the character a terminal paints" {
    const gpa = testing.allocator;
    const h = try openProportional(gpa, 100, 32);
    defer h.close();

    try everyMarkSession(h);

    const tick = drawnMark(h, .check) orelse return error.NoTickDrawn;
    try testing.expectEqualStrings("ok", tick.label.?);
    try testing.expectEqual(@as(u21, '\u{2713}'), phantom.icon.cellMarkFor(.check).?.cp);

    const rail = drawnMark(h, .rule_vertical) orelse return error.NoRailDrawn;
    try testing.expect(rail.label == null);
    try testing.expectEqual(@as(u21, '\u{2502}'), phantom.icon.cellMarkFor(.rule_vertical).?.cp);

    const going = drawnMark(h, .ellipsis) orelse return error.NoRunningMarkDrawn;
    try testing.expectEqualStrings("running", going.label orelse "");
    try testing.expectEqual(@as(u21, '\u{22ef}'), phantom.icon.cellMarkFor(.ellipsis).?.cp);

    for ([_]phantom.icon.Id{ .chevron_right, .chevron_down }) |id| {
        const one = drawnMark(h, id) orelse return error.NoChevronDrawn;
        try testing.expect(one.label == null);
    }
}

test "messages become forkable at their completed turn and keep that exact boundary" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.saidByUser("first question");
    const watching = h.screen.observer();
    watching.onPiece(.{ .text = "first answer" });
    watching.onEvent(40, .{ .message = .{ .role = .assistant, .content = &.{} } });

    for (h.screen.lines.items) |line| {
        if (line.message) try testing.expect(line.fork_at == null);
    }

    watching.onEvent(41, .{ .session_end = .{ .reason = .finished, .detail = "" } });
    var first_messages: usize = 0;
    for (h.screen.lines.items) |line| {
        if (!line.message) continue;
        first_messages += 1;
        try testing.expectEqual(@as(u64, 41), line.fork_at.?);
    }
    try testing.expect(first_messages >= 2);

    h.screen.saidByUser("second question");
    watching.onPiece(.{ .text = "second answer" });
    watching.onEvent(50, .{ .message = .{ .role = .assistant, .content = &.{} } });
    watching.onEvent(51, .{ .session_end = .{ .reason = .finished, .detail = "" } });

    var at_first: usize = 0;
    var at_second: usize = 0;
    for (h.screen.lines.items) |line| {
        if (!line.message) continue;
        if (line.fork_at.? == 41) at_first += 1;
        if (line.fork_at.? == 51) at_second += 1;
    }
    try testing.expect(at_first >= 2);
    try testing.expect(at_second >= 2);

    try testing.expect(h.screen.paint());
    var fork_buttons: usize = 0;
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |primitive| {
        if (primitive != .rrect) continue;
        if (primitive.rrect.hover_color != null and primitive.rrect.active_color != null)
            fork_buttons += 1;
    }
    try testing.expect(fork_buttons >= 2);
}

test "the display reads a key and repaints while the session is waiting for something else" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    for (0..8) |_| callAndAnswer(h, "exit status: 0\n255/255 passed\n", false, 1200);
    try testing.expect(h.screen.paint());
    try testing.expectEqual(@as(u16, 0), h.screen.scroll_back);

    surfaceOf(h.screen).terminal.feed("\x1b[A");
    h.screen.pumpStep();
    h.screen.pumpStep();

    try testing.expect(h.screen.scroll_back != 0);
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "rows above") != null);
}

test "the pump gives the signal key back between two looks, so Ctrl-C stays the kernel's to deliver" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    try testing.expect(h.terminal().keys.?.raw);

    h.screen.pumpStep();
    try testing.expect(!h.terminal().keys.?.raw);
    try testing.expect(Settings.now().lflag.ISIG);
    try testing.expect(!Settings.now().lflag.ECHO);

    h.screen.pumpStep();
    try testing.expectEqual(@as(usize, 3), Settings.only.count);
    try testing.expect(!Settings.only.written[1].lflag.ISIG);
    try testing.expect(Settings.only.written[2].lflag.ISIG);
    try testing.expect(!h.terminal().keys.?.raw);
}

test "the pump takes no key while a question is open, because the question is already reading one" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    try askIn(h, a_question);
    const held = Settings.only.count;
    h.screen.pumpStep();
    try testing.expectEqual(held, Settings.only.count);
    h.screen.clearApproval();

    holdsTerminal(h);
    h.screen.showQuestion(.{ .text = "which database?" });
    const open = Settings.only.count;
    h.screen.pumpStep();
    try testing.expectEqual(open, Settings.only.count);
    h.screen.clearQuestion();
}

test "a Ctrl-C read by the pump puts the device back first, and then raises the signal" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    Raises.only = .{ .terminal = h.terminal() };
    h.terminal().raise = Raises.raise;
    interrupt.forgetForTest();
    defer interrupt.forgetForTest();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    holdsTerminal(h);
    const io = testing.io;
    h.terminal().keys.?.device.in = try pressesToRead(&tmp, "\x03\x03");
    defer h.terminal().keys.?.device.in.close(io);

    h.screen.pumpStep();
    try testing.expect(!h.terminal().keys.?.raw);
    try testing.expect(!Raises.only.raw_at_raise);
    try testing.expectEqual(@as(usize, 2), Raises.only.count);
    try testing.expectEqual(std.posix.SIG.INT, Raises.only.signals[0]);
}

test "a question from the agent reaches the person, and the typed answer comes back" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 80, .rows = 16, .xpixel = 640, .ypixel = 256 });
    defer h.close();

    try asksIn(h, .{
        .agent_kind = "coder",
        .text = "which database does staging use?",
        .left_ms = 90 * std.time.ms_per_s,
    });

    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "QUESTION from coder") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "which database does staging use?") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "allows nothing") != null or
        std.mem.indexOf(u8, shown, "Allows nothing") != null);

    h.screen.question_settle = 0;
    try pressKeys(h, "postgres");
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "postgres") != null);
    try testing.expectEqual(Text.waiting, h.screen.awaitText(50));

    try pressKeys(h, "\x7f");
    try testing.expectEqualStrings("postgre", h.screen.question_typed[0..h.screen.question_filled]);

    try pressKeys(h, "s\r");
    switch (h.screen.awaitText(50)) {
        .answered => |said| try testing.expectEqualStrings("postgres", said),
        else => return error.NothingCameBack,
    }
}

test "Enter with nothing typed is a deliberate no answer, and not nobody being there" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try asksIn(h, .{ .text = "which one?" });
    h.screen.question_settle = 0;
    try pressKeys(h, "\r");
    try testing.expectEqual(Text.declined, h.screen.awaitText(50));
}

test "a digit chooses from the list, and only while the answer line is empty" {
    const gpa = testing.allocator;
    const h = try Headless.openSized(gpa, .{ .cols = 80, .rows = 16, .xpixel = 640, .ypixel = 256 });
    defer h.close();

    try asksIn(h, .{ .text = "which one?", .options = &.{ "postgres", "sqlite" } });
    h.screen.question_settle = 0;
    try pressKeys(h, "2");
    switch (h.screen.awaitText(50)) {
        .answered => |said| try testing.expectEqualStrings("sqlite", said),
        else => return error.NothingCameBack,
    }
    h.screen.clearQuestion();

    try asksIn(h, .{ .text = "which one?", .options = &.{ "postgres", "sqlite" } });
    h.screen.question_settle = 0;
    try pressKeys(h, "either 1");
    try testing.expectEqual(Text.waiting, h.screen.awaitText(50));
    try testing.expectEqualStrings("either 1", h.screen.question_typed[0..h.screen.question_filled]);
}

test "a masked question draws marks and never the bytes" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    const password = "hunter2correcthorse";
    try asksIn(h, .{ .text = "password for git.example.com", .echo = .masked });
    h.screen.question_settle = 0;
    try pressKeys(h, password);
    try testing.expectEqual(Text.waiting, h.screen.awaitText(50));

    try testing.expectEqualStrings(password, h.screen.question_typed[0..h.screen.question_filled]);

    const drawn = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, drawn, password) == null);
    try testing.expect(std.mem.indexOf(u8, drawn, "hunter") == null);
    try testing.expect(std.mem.indexOf(u8, drawn, &@as([password.len]u8, @splat('*'))) != null);

    try testing.expect(std.mem.indexOf(u8, drawn, "git.example.com") != null);

    h.screen.clearQuestion();
    try testing.expect(std.mem.indexOf(u8, &h.screen.question_typed, "hunter2") == null);
}

test "a masked question never turns a leading digit into an option" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try asksIn(h, .{
        .text = "password",
        .options = &.{ "postgres", "sqlite" },
        .echo = .masked,
    });
    h.screen.question_settle = 0;
    try pressKeys(h, "1234");
    try testing.expectEqualStrings("1234", h.screen.question_typed[0..h.screen.question_filled]);
    h.screen.clearQuestion();

    try asksIn(h, .{ .text = "which one?", .options = &.{ "postgres", "sqlite" } });
    h.screen.question_settle = 0;
    try pressKeys(h, "1");
    switch (h.screen.awaitText(50)) {
        .answered => |said| try testing.expectEqualStrings("postgres", said),
        else => return error.NothingCameBack,
    }
}

test "an ask decides nothing, and there is no member of an answer that could" {
    inline for (@typeInfo(Text).@"union".field_names, @typeInfo(Text).@"union".field_types) |field_name, field_type| {
        const ok = field_type == void or field_type == []const u8;
        if (!ok) @compileError(
            "Text gained the member \"" ++ field_name ++ "\", which is neither a plain case nor " ++
                "the person's own words. An ask grants nothing, and a member that carried a " ++
                "decision would be the route by which one travelled",
        );
    }
    inline for (@typeInfo(Question).@"struct".field_names, @typeInfo(Question).@"struct".field_types) |field_name, field_type| {
        const ok = field_type == []const u8 or field_type == []const []const u8 or
            field_type == i64 or field_type == Question.Echo;
        if (!ok) @compileError(
            "Question gained the member \"" ++ field_name ++ "\", which is neither text, the " ++
                "deadline, nor how it is drawn. An ask names no act, and a member that named one " ++
                "would make this an approval by another name",
        );
    }

    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try asksIn(h, .{ .text = "which one?" });
    h.screen.question_settle = 0;
    try pressKeys(h, "y\r");
    try testing.expectEqual(@as(?Answered, null), h.screen.approval_answer);
    try testing.expect(h.screen.approval == null);
    switch (h.screen.awaitText(50)) {
        .answered => |said| try testing.expectEqualStrings("y", said),
        else => return error.NothingCameBack,
    }
}

test "the raised panel is an approval or a question and never both at once" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    try testing.expectEqual(@as(u16, 0), h.screen.panelRows());

    h.screen.showQuestion(.{ .text = "which one?" });
    try testing.expect(h.screen.panelRows() != 0);
    try testing.expectEqual(h.screen.questionRows(), h.screen.panelRows());

    h.screen.showApproval(a_question);
    try testing.expectEqual(h.screen.approvalRows(), h.screen.panelRows());

    h.screen.clearApproval();
    h.screen.clearQuestion();
    try testing.expectEqual(@as(u16, 0), h.screen.panelRows());
}

test "a backspace takes a whole character and never half of one" {
    try testing.expectEqual(@as(usize, 0), chock_ui.ui.backOne(""));
    try testing.expectEqual(@as(usize, 2), chock_ui.ui.backOne("abc"));
    try testing.expectEqual(@as(usize, 0), chock_ui.ui.backOne("\u{4e2d}"));
    try testing.expectEqual(@as(usize, 1), chock_ui.ui.backOne("a\u{4e2d}"));
}

test "a Ctrl-C says in the transcript what it did, because a frame takes the handler's own line off" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    holdsTerminal(h);
    interrupt.forgetForTest();
    defer interrupt.forgetForTest();

    h.screen.pumpStep();
    try testing.expect(std.mem.indexOf(u8, try screenText(h), "next safe point") == null);

    interrupt.requestStop();
    h.screen.pumpStep();
    const shown = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, shown, "next safe point") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "again to stop now") != null);

    const rows = h.screen.lines.items.len;
    h.screen.pumpStep();
    h.screen.pumpStep();
    try testing.expectEqual(rows, h.screen.lines.items.len);
}

test "a paste keeps its text and loses everything that is not text" {
    const gpa = std.testing.allocator;
    var kept: std.ArrayList(u8) = .empty;
    defer kept.deinit(gpa);

    const measured = "\x00\x37\xe0\x82\x39\xff\x00\x00build v0.8.0";
    chock_ui.ui.keepText(gpa, &kept, measured);
    try std.testing.expectEqualStrings("79build v0.8.0", kept.items);
    try std.testing.expect(std.unicode.utf8ValidateSlice(kept.items));

    kept.clearRetainingCapacity();
    chock_ui.ui.keepText(gpa, &kept, "first\nsecond\tthird");
    try std.testing.expectEqualStrings("first\nsecond\tthird", kept.items);

    kept.clearRetainingCapacity();
    chock_ui.ui.keepText(gpa, &kept, "héllo wörld");
    try std.testing.expectEqualStrings("héllo wörld", kept.items);
}

test "a paste of coloured output keeps the words and none of the colour" {
    const gpa = std.testing.allocator;
    var kept: std.ArrayList(u8) = .empty;
    defer kept.deinit(gpa);

    chock_ui.ui.keepText(gpa, &kept, "\x1b[0;32m   Compiling\x1b[0m flakebom v0.8.0\n");
    try std.testing.expectEqualStrings("   Compiling flakebom v0.8.0\n", kept.items);

    kept.clearRetainingCapacity();
    chock_ui.ui.keepText(gpa, &kept, "before\x1b]0;a title\x07after");
    try std.testing.expectEqualStrings("beforeafter", kept.items);

    kept.clearRetainingCapacity();
    chock_ui.ui.keepText(gpa, &kept, "before\x1b]8;;https://example.com\x1b\\after");
    try std.testing.expectEqualStrings("beforeafter", kept.items);
}

test "an agent's markdown is drawn as words, with the markers off and the runs kept" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.say(.agent, "**What changed** in `Terminal.astro`\n");
    try testing.expect(h.screen.paint());

    const drawn = try screenText(h);
    try testing.expect(std.mem.indexOf(u8, drawn, "What changed in Terminal.astro") != null);
    // The markers themselves never reach a reader.
    try testing.expect(std.mem.indexOf(u8, drawn, "**") == null);
    try testing.expect(std.mem.indexOf(u8, drawn, "`") == null);

    // The runs are kept beside the words, so a renderer can still tell them
    // apart after the markers are gone.
    const line = h.screen.lines.items[h.screen.lines.items.len - 1];
    try testing.expectEqualStrings("What changed in Terminal.astro", line.text);
    try testing.expectEqual(@as(usize, 3), line.spans.len);
    try testing.expectEqualStrings("What changed", line.spans[0].text);
    try testing.expect(line.spans[0].style.strong);
    try testing.expectEqualStrings(" in ", line.spans[1].text);
    try testing.expect(!line.spans[1].style.strong);
    try testing.expectEqualStrings("Terminal.astro", line.spans[2].text);
    try testing.expect(line.spans[2].style.code);

    // Every span points into the line's own text, so the two are freed together.
    for (line.spans) |one| {
        const at = @intFromPtr(one.text.ptr) - @intFromPtr(line.text.ptr);
        try testing.expect(at + one.text.len <= line.text.len);
    }
}

test "a fenced block keeps its code verbatim, markers and all" {
    const gpa = testing.allocator;
    const h = try Headless.open(gpa);
    defer h.close();

    h.screen.say(.agent, "```zig\nconst a = b.*;\n```\n");
    try testing.expect(h.screen.paint());

    // Inside a fence nothing is read as emphasis, so the stars stay.
    var found = false;
    for (h.screen.lines.items) |one| {
        if (std.mem.indexOf(u8, one.text, "const a = b.*;") != null) found = true;
    }
    try testing.expect(found);
}
