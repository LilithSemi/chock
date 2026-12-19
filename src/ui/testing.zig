//! What the interface tests draw on and answer with: a headless screen, a clock
//! the test moves itself, and the readers that say what reached a cell.

const std = @import("std");
const phantom = @import("phantom");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_ui = @import("chock-ui");
const ui_model = chock_ui.model;
const ui_layout = chock_ui.layout;
const Ui = chock_ui.Ui;

const approval = @import("../approval.zig");
const run = @import("../run.zig");
const tty = @import("../tty.zig");
const ui_cmd = @import("../ui.zig");
const TerminalHost = ui_cmd.TerminalHost;
const start = ui_cmd.start;
const startUi = ui_cmd.startUi;
const startUiWithRoot = ui_cmd.startUiWithRoot;
const surfaceOf = ui_cmd.surfaceOf;

const testing = std.testing;

pub const Room = ui_layout.Room;

pub const visibleLine = ui_layout.visibleLine;

pub const Facts = ui_model.Facts;

pub const Layer = ui_model.Layer;

pub const HeaderPiece = ui_model.HeaderPiece;

pub const headerPieces = ui_model.headerPieces;

pub const Approval = ui_model.Approval;

pub const Look = ui_model.Look;

pub const Question = ui_model.Question;

pub fn holdsSgr(bytes: []const u8) bool {
    var at: usize = 0;
    while (std.mem.indexOfPos(u8, bytes, at, "\x1b[")) |found| {
        var index = found + 2;
        while (index < bytes.len and (std.ascii.isDigit(bytes[index]) or bytes[index] == ';')) {
            index += 1;
        }
        if (index < bytes.len and bytes[index] == 'm') return true;
        at = found + 2;
    }
    return false;
}

pub const every_layer_on = [_]Layer{
    .{ .name = "net", .note = "off", .state = .on },
    .{ .name = "fs", .note = "worktree", .state = .on },
    .{ .name = "pid", .state = .on },
    .{ .name = "ipc", .state = .on },
    .{ .name = "seccomp", .state = .on },
    .{ .name = "landlock", .state = .on },
};

pub fn headerText(arena: std.mem.Allocator, facts: Facts, cols: f32) ![]const u8 {
    var said: std.ArrayList(HeaderPiece) = .empty;
    try headerPieces(arena, facts, Room.grid(cols), &said);
    var line: std.ArrayList(u8) = .empty;
    for (said.items) |one| try line.appendSlice(arena, one.text);
    return line.items;
}

pub const Sink = struct {
    gpa: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Sink) void {
        self.bytes.deinit(self.gpa);
    }

    pub fn tap(self: *Sink) Tap {
        return self.tapWith(&.{});
    }

    pub fn tapWith(self: *Sink, buffer: []u8) Tap {
        return .{ .writer = .{ .vtable = &Tap.vtable, .buffer = buffer }, .sink = self };
    }

    pub const Tap = struct {
        writer: std.Io.Writer,
        sink: *Sink,

        const vtable: std.Io.Writer.VTable = .{ .drain = drain };

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *Tap = @fieldParentPtr("writer", w);
            const gpa = self.sink.gpa;
            self.sink.bytes.appendSlice(gpa, w.buffered()) catch return error.WriteFailed;
            w.end = 0;
            var written: usize = 0;
            for (data[0 .. data.len - 1]) |slice| {
                self.sink.bytes.appendSlice(gpa, slice) catch return error.WriteFailed;
                written += slice.len;
            }
            const last = data[data.len - 1];
            for (0..splat) |_| {
                self.sink.bytes.appendSlice(gpa, last) catch return error.WriteFailed;
                written += last.len;
            }
            return written;
        }
    };
};

pub const Recorder = struct {
    gpa: std.mem.Allocator,
    bytes: *std.ArrayList(u8),
    events: usize = 0,
    pieces: usize = 0,
    notices: usize = 0,

    pub fn observer(self: *Recorder) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    pub fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        _ = id;
        _ = ev;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.events += 1;
    }

    pub fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.pieces += 1;
        switch (piece) {
            .text => |text| self.bytes.appendSlice(self.gpa, text) catch {},
            .reasoning => {},
        }
    }

    pub fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        _ = text;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.notices += 1;
    }
};

pub const HandClock = struct {
    at_ms: i64 = 0,

    pub fn clock(self: *HandClock) chock_core.notices.Clock {
        return .{ .ctx = self, .nowMs = nowMs, .utc_offset_minutes = 0 };
    }

    pub fn nowMs(ctx: ?*anyopaque) i64 {
        const self: *HandClock = @ptrCast(@alignCast(ctx.?));
        return self.at_ms;
    }
};

pub const Headless = struct {
    gpa: std.mem.Allocator,
    env: std.process.Environ.Map,
    device: std.Io.File,
    sink: Sink,
    tap: Sink.Tap,
    diagnostics: Sink,
    diagnostics_tap: Sink.Tap,
    recorder: Recorder,
    hand: HandClock,
    screen: *Ui,
    plain: std.ArrayList(u8),
    stopped: bool,

    /// A compact application viewport, not the old three-band terminal fixture.
    /// The shared scaffold owns a three-row app bar and the composer owns three
    /// rows, so eight rows cannot exercise the conversation between them.
    pub const size = phantom.tui.term.Size{ .cols = 40, .rows = 16, .xpixel = 320, .ypixel = 256 };

    pub fn open(gpa: std.mem.Allocator) !*Headless {
        return openSized(gpa, size);
    }

    pub fn openSized(gpa: std.mem.Allocator, screen: phantom.tui.term.Size) !*Headless {
        return openSizedWithRoot(gpa, screen, false);
    }

    pub fn openScaffold(gpa: std.mem.Allocator) !*Headless {
        return openSizedWithRoot(gpa, size, true);
    }

    pub fn openScaffoldSized(gpa: std.mem.Allocator, screen: phantom.tui.term.Size) !*Headless {
        return openSizedWithRoot(gpa, screen, true);
    }

    pub fn openSizedWithRoot(
        gpa: std.mem.Allocator,
        screen: phantom.tui.term.Size,
        comptime scaffold: bool,
    ) !*Headless {
        const self = try gpa.create(Headless);
        errdefer gpa.destroy(self);

        self.gpa = gpa;
        const io = testing.io;
        self.env = std.process.Environ.Map.init(gpa);
        self.sink = .{ .gpa = gpa };
        self.tap = self.sink.tap();
        self.diagnostics = .{ .gpa = gpa };
        self.diagnostics_tap = self.diagnostics.tap();
        self.stopped = false;

        self.plain = .empty;

        self.device = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{});
        errdefer self.device.close(io);
        errdefer tty.useStreams(io, null, null);

        tty.useStreams(io, &self.tap.writer, &self.diagnostics_tap.writer);
        self.screen = try startUiWithRoot(
            gpa,
            io,
            &self.env,
            .{ .terminal = .{ .in = self.device, .out = self.device, .size = screen } },
            scaffold,
        );
        self.screen.phase = .session;
        // Most interface tests exercise an open conversation. Landing-page
        // tests clear this explicitly and supply their own session results.
        self.screen.current_session = "01TEST";
        self.hand = .{};
        self.screen.clock = self.hand.clock();
        self.recorder = .{ .gpa = gpa, .bytes = &self.screen.transcript };
        self.screen.wrap(self.recorder.observer());
        // `startUi` paints the landing page before this fixture names its
        // conversation. Rebuild once so subsequent differential frames and
        // focus assertions start from the same session screen users see.
        self.screen.host.invalidate();
        _ = self.screen.paint();
        return self;
    }

    /// The host behind the interface, so a test can reach the terminal the
    /// interface itself no longer holds.
    pub fn terminal(self: *Headless) *TerminalHost {
        return @ptrCast(@alignCast(self.screen.host.ptr));
    }

    pub fn transcript(self: *Headless) *std.ArrayList(u8) {
        return &self.screen.transcript;
    }

    pub fn stop(self: *Headless) void {
        if (self.stopped) return;
        self.stopped = true;
        self.screen.deinit();
    }

    pub fn close(self: *Headless) void {
        const io = testing.io;
        self.stop();
        self.plain.deinit(self.gpa);
        tty.useStreams(io, null, null);
        self.device.close(io);
        self.sink.deinit();
        self.diagnostics.deinit();
        self.env.deinit();
        self.gpa.destroy(self);
    }
};

pub const FakeTaskRunner = struct {
    pub fn runner(self: *FakeTaskRunner) chock_core.tasks.Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub const vtable = chock_core.tasks.Runner.VTable{ .run = runFn };

    pub fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: *const chock_core.tasks.Request,
    ) chock_core.tasks.Outcome {
        _ = ptr;
        _ = io;
        _ = request;
        return .{
            .status = .exited,
            .code = 0,
            .output = allocator.dupe(u8, "the build passed\n") catch &[_]u8{},
        };
    }
};

pub fn gridRoom(font: *phantom.text.Font, columns: f32) Room {
    return .{
        .measure = .{
            .metrics = .{ .mono = .{ .advance = 1, .line = 1, .ascent = 0.8 } },
            .dpr = 1,
            .font = font,
            .size = 1,
        },
        .width = columns,
    };
}

pub fn openWide(gpa: std.mem.Allocator, columns: u16, rows: u16) !*Headless {
    return Headless.openSized(gpa, .{
        .cols = columns,
        .rows = rows,
        .xpixel = columns * 8,
        .ypixel = rows * 16,
    });
}

pub const four_steps = [_]chock_proto.event.PlanStep{
    .{ .id = "s1", .subject = "read the fold", .status = .in_progress },
    .{ .id = "s2", .subject = "measure it on Darwin", .status = .pending },
    .{ .id = "s3", .subject = "write the rows", .status = .pending },
    .{ .id = "s4", .subject = "ship it", .status = .pending },
};

pub fn resizeTo(h: *Headless, columns: u16, rows: u16) !void {
    const one = surfaceOf(h.screen).terminalSession().?;
    try one.resize(.{
        .cols = columns,
        .rows = rows,
        .xpixel = columns * 8,
        .ypixel = rows * 16,
    });
    try testing.expect(h.screen.paint());
}

pub fn drawnEdgeOf(h: *Headless, words: []const u8) ?f32 {
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .text => |t| {
                var spelled: [64]u8 = undefined;
                var at: usize = 0;
                var reach: f32 = 0;
                for (t.glyphs) |glyph| {
                    if (at + 4 > spelled.len) break;
                    at += std.unicode.utf8Encode(glyph.cp, spelled[at..]) catch break;
                    if (glyph.x > reach) reach = glyph.x;
                }
                if (!std.mem.eql(u8, spelled[0..at], words)) continue;
                return t.origin.x + reach;
            },
            else => {},
        }
    }
    return null;
}

pub const Clocked = struct {
    rows: usize = 0,
    ends_at: usize = 0,
};

pub fn clockedRows(h: *Headless, clock: []const u8) !Clocked {
    var out = Clocked{};
    var rows = std.mem.splitScalar(u8, try screenText(h), '\n');
    while (rows.next()) |line| {
        const drawn = std.mem.trimEnd(u8, line, " ");
        if (!std.mem.endsWith(u8, drawn, clock)) continue;
        try testing.expect(drawn.len > clock.len);
        const across = std.unicode.utf8CountCodepoints(drawn) catch drawn.len;
        if (across > out.ends_at) out.ends_at = across;
        out.rows += 1;
    }
    return out;
}

pub const a_test_command = "{\"argv\":[\"zig\",\"build\",\"test\"]}";

pub fn callAndAnswer(h: *Headless, output: []const u8, is_error: bool, took_ms: i64) void {
    const watcher = h.screen.observer();
    const at = h.hand.at_ms;
    watcher.onEvent(1, .{ .tool_call = .{
        .call_id = "c1",
        .tool = "run_command",
        .arguments = a_test_command,
    } });
    h.hand.at_ms = at + took_ms;
    watcher.onEvent(2, .{ .tool_result = .{
        .call_id = "c1",
        .output = output,
        .is_error = is_error,
        .truncated = false,
    } });
}

pub fn focusTranscript(h: *Headless) !void {
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).focusLast();
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.transcript_focused);
}

pub fn paneRowAsDrawn(
    arena: std.mem.Allocator,
    h: *Headless,
    words: []const u8,
) ![]const u8 {
    const cut = try visibleLine(
        arena,
        try std.fmt.allocPrint(arena, " {s}", .{words}),
        h.screen.screenRoom(),
    );
    return std.mem.trimEnd(u8, cut, " ");
}

pub const a_question = Approval{
    .request_id = 7,
    .action = "policy.widen",
    .summary = "let this session out of its own promise about \"git.push\"",
    .reason = "the fix passes here and I want CI to run it",
    .chain = "you \u{25b8} glm4.7-flash \u{25b8} fixer",
    .depth = 2,
    .detail = "+ src/main.zig 3\n- test/slow.zig 12\n",
    .left_ms = 42 * std.time.ms_per_s,
};

pub fn askIn(h: *Headless, one: Approval) !void {
    try testing.expect(h.screen.paint());
    h.screen.showApproval(one);
    takesKeys(h);
    try testing.expect(h.screen.paint());
}

pub fn takesKeys(h: *Headless) void {
    h.terminal().keys.?.raw = true;
}

pub fn settleOut(h: *Headless) !void {
    var left: u8 = chock_ui.ui.settle_looks;
    while (left > 0) : (left -= 1) {
        try testing.expectEqual(Look.waiting, h.screen.awaitAnswer(50));
    }
}

pub const Settings = struct {
    written: [8]std.posix.termios = undefined,
    count: usize = 0,

    pub var only: Settings = .{};

    pub fn apply(
        _: std.posix.fd_t,
        _: std.posix.TCSA,
        settings: std.posix.termios,
    ) std.posix.TermiosSetError!void {
        if (only.count < only.written.len) only.written[only.count] = settings;
        only.count += 1;
    }

    pub fn now() std.posix.termios {
        return only.written[only.count - 1];
    }
};

pub fn holdsTerminal(h: *Headless) void {
    Settings.only = .{};

    var was = std.mem.zeroes(std.posix.termios);
    was.lflag.ECHO = true;
    was.lflag.ECHONL = true;
    was.lflag.ICANON = true;
    was.lflag.ISIG = true;

    var held = was;
    held.lflag.ECHO = false;
    held.lflag.ECHONL = false;
    held.lflag.ICANON = false;
    held.lflag.ISIG = false;

    h.terminal().apply_termios = Settings.apply;
    h.terminal().keys.?.was = was;
    h.terminal().keys.?.held = held;
    h.terminal().keys.?.raw = true;
}

pub const Raises = struct {
    count: usize = 0,
    raw_at_raise: bool = false,
    terminal: ?*TerminalHost = null,
    signals: [4]std.posix.SIG = @splat(.KILL),

    pub var only: Raises = .{};

    pub fn raise(sig: std.posix.SIG) std.posix.RaiseError!void {
        if (only.count < only.signals.len) only.signals[only.count] = sig;
        only.count += 1;
        if (only.terminal) |one| {
            if (one.keys) |keys| {
                if (keys.raw) only.raw_at_raise = true;
            }
        }
    }
};

pub fn pressesToRead(tmp: *testing.TmpDir, bytes: []const u8) !std.Io.File {
    const io = testing.io;
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    var name: [std.fs.max_path_bytes + 8]u8 = undefined;
    const file = try std.fmt.bufPrint(&name, "{s}/keys", .{path[0..len]});
    {
        var handle = try std.Io.Dir.createFileAbsolute(io, file, .{});
        defer handle.close(io);
        try handle.writeStreamingAll(io, bytes);
    }
    return std.Io.Dir.openFileAbsolute(io, file, .{});
}

pub fn screenText(h: *Headless) ![]const u8 {
    h.plain.clearRetainingCapacity();
    try surfaceOf(h.screen).terminal.grid.writePlain(h.gpa, &h.plain);
    return h.plain.items;
}

pub const ask_everything =
    \\.{
    \\    .policy = .{
    \\        .rules = .{
    \\            .{ .decision = .ask },
    \\        },
    \\    },
    \\}
;

pub const Drove = struct {
    outcome: ?chock_broker.Broker.Outcome,
    answers: []std.meta.Tag(chock_proto.event.ApprovalDecision),
    responders: [][]const u8,
    questions: usize,
    gpa: std.mem.Allocator,

    pub fn deinit(self: *Drove) void {
        for (self.responders) |one| self.gpa.free(one);
        self.gpa.free(self.responders);
        self.gpa.free(self.answers);
    }
};

pub fn droveDisplay(
    gpa: std.mem.Allocator,
    io: std.Io,
    h: *Headless,
    keys: []const u8,
) !Drove {
    var backing = try chock_proto.storage.Memory.init(gpa, "01DISPLAYAPPROVAL");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var typist = Typist{ .h = h, .keys = keys };
    var display = approval.Display{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .screen = h.screen,
        .stop = Typist.neverStopped,
        .owner = std.Thread.getCurrentId(),
    };

    const policy = try chock_policy.table.Table.parse(gpa, ask_everything, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    typist.inner = display.waiter();
    const broker = chock_broker.Broker{ .policy = policy, .waiter = typist.waiter() };
    const outcome = broker.request(gpa, io, store, &locked, .{
        .action = "policy.widen",
        .summary = "let this session out of its own promise about \"git.push\"",
        .detail = "+ src/main.zig 3\n- test/slow.zig 12\n",
        .reason = "the fix passes here and I want CI to run it",
        .agent_kind = "fixer",
        .model_alias = "main",
        .tool = "restrict_self",
        .tool_call_id = "call1",
        .spawn_chain = &.{.{ .agent_kind = "glm4.7-flash", .reason = "the fix needs a test" }},
        .timeout_ms = chock_broker.Broker.default_timeout_ms,
    }, null);

    var answers: std.ArrayList(std.meta.Tag(chock_proto.event.ApprovalDecision)) = .empty;
    errdefer answers.deinit(gpa);
    var responders: std.ArrayList([]const u8) = .empty;
    errdefer responders.deinit(gpa);
    var questions: usize = 0;
    var replay = try store.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => questions += 1,
            .approval_response => |response| {
                try answers.append(gpa, std.meta.activeTag(response.decision));
                try responders.append(gpa, try gpa.dupe(u8, response.responder));
            },
            else => {},
        }
    }

    if (display.failed) |err| return err;

    return .{
        .outcome = if (outcome) |value| value else |_| null,
        .answers = try answers.toOwnedSlice(gpa),
        .responders = try responders.toOwnedSlice(gpa),
        .questions = questions,
        .gpa = gpa,
    };
}

pub const Typist = struct {
    h: *Headless,
    inner: chock_broker.Broker.Waiter = undefined,
    keys: []const u8,
    looks: usize = 0,

    pub fn neverStopped() bool {
        return false;
    }

    pub fn waiter(self: *Typist) chock_broker.Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub const vtable = chock_broker.Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    pub fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        const self: *Typist = @ptrCast(@alignCast(ptr));
        return self.inner.nowMs(io);
    }

    pub fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) chock_broker.Broker.Waiter.Wake {
        const self: *Typist = @ptrCast(@alignCast(ptr));
        takesKeys(self.h);
        if (self.looks == chock_ui.ui.settle_looks + 1) surfaceOf(self.h.screen).terminal.feed(self.keys);
        self.looks += 1;
        return self.inner.wait(io, budget_ms);
    }
};

pub fn drawnPastRight(h: *Headless, limit: f32) f32 {
    var worst: f32 = 0;
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .text => |t| {
                if (t.origin.x >= limit) continue;
                var reach: f32 = 0;
                for (t.glyphs) |glyph| {
                    if (glyph.x > reach) reach = glyph.x;
                }
                const past = t.origin.x + reach - limit;
                if (past > worst) worst = past;
            },
            else => {},
        }
    }
    return worst;
}

pub fn drawnPastBands(h: *Headless) f32 {
    var bottom: f32 = 0;
    var worst: f32 = 0;
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .rrect => |r| bottom = r.rect.y + r.rect.height,
            .text => |t| {
                const past = t.origin.y - bottom;
                if (past > worst) worst = past;
            },
            else => {},
        }
    }
    return worst;
}

pub fn drawnMark(h: *Headless, id: phantom.icon.Id) ?phantom.display_list.IconPrimitive {
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .icon => |mark| if (mark.id == id) return mark,
            else => {},
        }
    }
    return null;
}

pub fn drawsPoint(h: *Headless, point: u21) bool {
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .text => |t| for (t.glyphs) |glyph| {
                if (glyph.cp == point) return true;
            },
            else => {},
        }
    }
    return false;
}

pub fn openProportional(gpa: std.mem.Allocator, columns: u16, rows: u16) !*Headless {
    const h = try openWide(gpa, columns, rows);
    errdefer h.close();
    surfaceOf(h.screen).terminal.owner.text_metrics = .proportional;
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.measure.height() > phantom.tui.term.logical_cell_h);
    return h;
}

pub fn everyMarkSession(h: *Headless) !void {
    h.screen.describe(.{ .layers = &.{
        .{ .name = "seccomp", .state = .on },
        .{ .name = "landlock", .state = .off },
    } });
    h.screen.say(.chock, "\u{2500}\u{2500} 3 rows above. The log keeps them.\n");
    h.screen.observer().onPiece(.{ .reasoning = &repeated("the build file names a test step. ", 64) });
    h.screen.observer().onPiece(.{ .text = "The build file names a test step. I will run it.\n" });
    callAndAnswer(h, "255/255 passed\n", false, 18_200);

    try focusTranscript(h);
    surfaceOf(h.screen).terminal.feed("\x1b[B");
    try testing.expect(h.screen.paint());
    surfaceOf(h.screen).terminal.feed(" ");
    try testing.expect(h.screen.paint());

    h.screen.observer().onEvent(3, .{ .tool_call = .{
        .call_id = "c2",
        .tool = "read_file",
        .arguments = a_test_command,
    } });
    try testing.expect(h.screen.paint());
}

pub fn drawnMarks(
    gpa: std.mem.Allocator,
    h: *Headless,
    id: phantom.icon.Id,
) !std.ArrayList(phantom.display_list.IconPrimitive) {
    var found: std.ArrayList(phantom.display_list.IconPrimitive) = .empty;
    errdefer found.deinit(gpa);
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .icon => |mark| if (mark.id == id) try found.append(gpa, mark),
            else => {},
        }
    }
    return found;
}

pub fn wordsStartOf(h: *Headless, words: []const u8) ?f32 {
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .text => |t| {
                var spelled: [64]u8 = undefined;
                var at: usize = 0;
                for (t.glyphs) |glyph| {
                    if (at + 4 > spelled.len) break;
                    at += std.unicode.utf8Encode(glyph.cp, spelled[at..]) catch break;
                }
                if (!std.mem.eql(u8, spelled[0..at], words)) continue;
                return t.origin.x;
            },
            else => {},
        }
    }
    return null;
}

pub fn drawnTopOf(h: *Headless, words: []const u8) ?f32 {
    for (surfaceOf(h.screen).terminal.canvas.list.primitives.items) |one| {
        switch (one) {
            .text => |said| if (std.mem.eql(u8, said.text, words)) return said.origin.y,
            else => {},
        }
    }
    return null;
}

pub fn asksIn(h: *Headless, one: Question) !void {
    try testing.expect(h.screen.paint());
    h.screen.showQuestion(one);
    takesKeys(h);
    try testing.expect(h.screen.paint());
}

/// `piece` laid end to end `times` over, at comptime.
///
/// Zig 0.17 took the `**` operator away and `@splat` fills an array with ONE
/// element, so a repeated phrase has no operator of its own any more.
pub fn repeated(comptime piece: []const u8, comptime times: usize) [piece.len * times]u8 {
    var out: [piece.len * times]u8 = undefined;
    for (0..times) |i| @memcpy(out[i * piece.len ..][0..piece.len], piece);
    return out;
}
