//! The interface bare `chock` brings up: one widget tree over phantom's terminal and window backends.
//! It runs as a second `chock_core.Loop.Observer`, and the transcript is `src/run.zig`'s own buffer.

const std = @import("std");
const telemetry = @import("chock-telemetry");
const phantom = @import("phantom");
const chock_core = @import("chock-core");
pub const sessions_cmd = @import("sessions.zig");
const tty = @import("tty.zig");
const ui_testing = @import("ui/testing.zig");

// Tests only, so nothing else imports them and the test runner needs the
// reference to analyse them.
const ui_layout_tests = @import("ui/layout.zig");
const ui_drive_tests = @import("ui/drive.zig");

comptime {
    _ = ui_layout_tests;
    _ = ui_drive_tests;
}
const Facts = ui_testing.Facts;
const Headless = ui_testing.Headless;
pub const Layer = ui_testing.Layer;
const interrupt = @import("interrupt.zig");
const run = @import("run.zig");
const workspaces_local = @import("workspaces_local.zig");
const workspaces = chock_ui.workspaces;
const Workspaces = workspaces.Workspaces;
pub const FakeSource = workspaces.Fake;
const main_cmd = @import("main.zig");
const clock_mod = @import("clock.zig");
const chock_ui = @import("chock-ui");

const ui_text = chock_ui.text;
const ui_layout = chock_ui.layout;
const ui_model = chock_ui.model;

pub const Split = ui_layout.Split;
pub const split = ui_layout.split;
pub const Measure = ui_layout.Measure;
pub const spread = ui_layout.spread;
pub const narrow_columns = ui_layout.narrow_columns;
pub const durationText = ui_text.durationText;
pub const sizeText = ui_text.sizeText;
pub const clockText = ui_text.clockText;
pub const argumentText = ui_text.argumentText;
pub const askArgumentText = ui_text.askArgumentText;
pub const summaryText = ui_text.summaryText;

pub const Attach = ui_model.Attach;
pub const statusWord = ui_model.statusWord;
pub const sizeMoved = ui_model.sizeMoved;
pub const isStatus = ui_model.isStatus;
pub const PlanLine = ui_model.PlanLine;
pub const planRows = ui_model.planRows;
pub const layerText = ui_model.layerText;
pub const Voice = ui_model.Voice;
pub const Pane = ui_model.Pane;
pub const Fold = ui_model.Fold;
pub const markerText = ui_model.markerText;
pub const Command = ui_model.Command;
pub const commandOf = ui_model.commandOf;
pub const Resumable = ui_model.Resumable;
pub const Answered = ui_model.Answered;
pub const Text = ui_model.Text;
pub const questionKeys = ui_model.questionKeys;
pub const sidebar_columns = ui_model.sidebar_columns;
pub const sidebar_needs_columns = ui_model.sidebar_needs_columns;
pub const columnsOf = ui_model.columnsOf;

pub const Plan = enum {
    window,
    terminal,
    usage,
};

pub fn decide(backend: phantom.app.Backend, terminal_can_draw: bool) Plan {
    return switch (backend) {
        .gpu => .window,
        .tui => if (terminal_can_draw) .terminal else .usage,
        .none => .usage,
    };
}

const keymap_wait_ms: u32 = 100;

pub const Compositor = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,

    pub const Answer = enum {
        none,
        no_keys,
        ready,
    };

    fn look(self: Compositor) Compositor.Answer {
        if (phantom.backend.prism.builds_here) {
            var opened = phantom.window.open(self.gpa, self.io, self.env, .{}) orelse
                return .none;
            defer opened.close();
            return self.keysArrive(&opened.ctx);
        }
        return .none;
    }

    fn keysArrive(self: Compositor, ctx: anytype) Compositor.Answer {
        const Ignore = struct {
            const Event = @typeInfo(
                @TypeOf(phantom.window.Session.dispatchEvent),
            ).@"fn".param_types[1].?;
            fn take(_: *anyopaque, _: Event) void {}
        };
        var nothing: u8 = 0;

        keymap_watch = .{ .watching = true };
        defer keymap_watch = .{};

        const started = std.Io.Clock.now(.awake, self.io);
        while (!keymap_watch.failed) {
            const spent = started.durationTo(std.Io.Clock.now(.awake, self.io));
            const spent_ms = @divTrunc(spent.nanoseconds, std.time.ns_per_ms);
            if (spent_ms >= keymap_wait_ms) break;
            ctx.poll(
                @intCast(keymap_wait_ms - @as(u32, @intCast(spent_ms))),
                Ignore.take,
                &nothing,
            ) catch return .none;
        }
        return if (keymap_watch.failed) .no_keys else .ready;
    }
};

pub fn windowPossible(can_draw: bool, compositor: anytype) Compositor.Answer {
    if (!can_draw) return .none;
    return compositor.look();
}

var keymap_watch: struct {
    watching: bool = false,
    failed: bool = false,
} = .{};

pub fn logMessage(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    if (comptime saysKeymapFailed(level, format)) {
        if (keymap_watch.watching) keymap_watch.failed = true;
    }
    telemetry.log(level, scope, format, args);
    std.log.defaultLog(level, scope, format, args);
}

pub fn saysKeymapFailed(level: std.log.Level, format: []const u8) bool {
    if (level != .warn and level != .err) return false;
    return std.mem.indexOf(u8, format, "keymap") != null;
}

fn insteadOfAWindow(terminal_can_draw: bool) []const u8 {
    return if (terminal_can_draw) "draws in this terminal" else "prints plainly";
}

pub fn namesADisplay(env: *const std.process.Environ.Map) bool {
    for ([_][]const u8{ "WAYLAND_DISPLAY", "DISPLAY" }) |name| {
        if (env.get(name)) |value| {
            if (value.len != 0) return true;
        }
    }
    return false;
}

const FirstScreen = struct {
    message_in_hand: bool,
    project_named: bool,
};

/// Whether to open the first screen rather than go straight into a session.
///
/// A message or `--project` already says where to go, so the screen is for
/// the case where nothing does, which is every window opened from a menu.
fn wantsFirstScreen(asked: FirstScreen) bool {
    return !asked.message_in_hand and !asked.project_named;
}

test "the first screen opens only when nothing says which workspace to use" {
    // A message or a named project is an answer already, so the screen would
    // only be in the way.
    try testing.expect(wantsFirstScreen(.{ .message_in_hand = false, .project_named = false }));
    try testing.expect(!wantsFirstScreen(.{ .message_in_hand = true, .project_named = false }));
    try testing.expect(!wantsFirstScreen(.{ .message_in_hand = false, .project_named = true }));
    try testing.expect(!wantsFirstScreen(.{ .message_in_hand = true, .project_named = true }));
}

pub fn start(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const environ = init.minimal.environ;
    const env = init.environ_map;

    const asked = (try run.readOptions(arena, args)) orelse return main_cmd.Exit.usage.code();
    if (asked.help_wanted) return main_cmd.Exit.finished.code();

    const terminal_can_draw = tty.stdoutIsTty() and tty.terminalCanDraw(env.get("TERM"));
    const message_in_hand = asked.message_words.len != 0 or
        !(std.Io.File.stdin().isTty(io) catch false);
    const can_draw = phantom.backend.prism.builds_here and phantom.backend.prism.canRasterize(gpa, io);
    const window = windowPossible(
        can_draw,
        Compositor{ .gpa = gpa, .io = io, .env = env },
    );

    if (phantom.backend.prism.builds_here and !can_draw and namesADisplay(env)) {
        tty.print(
            .warn,
            "chock: this machine names a display and no graphics driver on it could draw a test frame, " ++
                "so chock {s} instead of opening a window.\n",
            .{insteadOfAWindow(terminal_can_draw)},
        );
    }
    if (window == .no_keys) {
        if (message_in_hand) {
            tty.print(
                .warn,
                "chock: the keyboard map on this display could not be read, so the window takes no key. " ++
                    "The message is already in hand so the session runs, and scrolling and questions will not work.\n",
                .{},
            );
        } else {
            tty.print(
                .warn,
                "chock: the keyboard map on this display could not be read, so the window takes no key " ++
                    "and the first message cannot be typed into it. Give the message after `--`, " ++
                    "or set PHANTOM_BACKEND=tui to work in this terminal instead.\n",
                .{},
            );
        }
    }
    const window_ready = window != .none;
    const plan = decide(
        phantom.app.selectBackend(env, window_ready, tty.stdoutIsTty()),
        terminal_can_draw,
    );

    const piped = if (asked.message_words.len != 0 or (std.Io.File.stdin().isTty(io) catch false))
        null
    else
        try pipedMessage(arena, io);

    if (plan == .usage) {
        if (asked.message_words.len != 0) {
            return run.main(init, exe_path, args);
        }
        if (piped) |message| {
            const with_message = try std.mem.concat(arena, []const u8, &.{
                args,
                &.{ "--", message },
            });
            return run.main(init, exe_path, with_message);
        }
        main_cmd.printUsage(.err);
        return main_cmd.Exit.usage.code();
    }

    const attach: Attach = switch (plan) {
        .terminal => .{ .terminal = .{ .in = std.Io.File.stdin(), .out = std.Io.File.stdout() } },
        .window => .{ .window = .{} },
        .usage => unreachable,
    };

    // This function owns the interface it makes here. `runSession` borrows it
    // and never frees it.
    var first: ?*Ui = null;
    defer if (first) |one| one.deinit();
    var carried = args;
    if (wantsFirstScreen(.{ .message_in_hand = message_in_hand, .project_named = asked.project != null })) {
        const screen = startUi(gpa, io, env, attach) catch |err| {
            // A first screen with no interface cannot ask anything, so there is
            // no plain fallback the way a session with a message has one.
            tty.print(
                .err,
                "chock: the first screen could not open ({s}). " ++
                    "Give a message or --project to run without it.\n",
                .{@errorName(err)},
            );
            return main_cmd.Exit.faulted.code();
        };
        first = screen;
        switch (try askWorkspace(arena, gpa, io, env, screen)) {
            .left => return main_cmd.Exit.finished.code(),
            .unavailable => return main_cmd.Exit.faulted.code(),
            .project => |root| carried = try std.mem.concat(arena, []const u8, &.{
                &.{ "--project", root },
                args,
            }),
        }
    }
    return run.mainWithInterface(arena, gpa, environ, exe_path, carried, attach, piped orelse "", first);
}

const Workspace = union(enum) {
    left,
    unavailable,
    project: []const u8,
};

fn askWorkspace(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    screen: *Ui,
) !Workspace {
    const here = try std.process.currentPathAlloc(io, arena);
    var local: workspaces_local.Local = .init(gpa, io, env);
    const facts: chock_ui.model.Facts = .{ .project = here };
    const rows = chock_ui.start.Screen.rows(arena, local.workspaces(), facts) catch |err| {
        tty.print(.err, "chock: the workspaces could not be listed: {s}\n", .{@errorName(err)});
        return .unavailable;
    };
    screen.describe(facts);
    screen.openFirstScreen(rows);
    const at = screen.awaitFirstChoice() orelse return .left;
    const row = rows[at];
    // A workspace row is already an answer, and nothing a retry could change,
    // so it never enters the loop below.
    if (row.kind == .workspace) return .{ .project = row.id };
    var failure: ?Workspaces.Error = null;
    while (true) {
        const typed = askTyped(arena, screen, row.kind, failure) orelse return .left;
        if (resolve(arena, local.workspaces(), row.kind, row.id, typed)) |id| {
            return .{ .project = id };
        } else |err| failure = err;
    }
}

/// The workspace id a chosen row stands for. A row that needs a typed answer
/// goes to the source, which has no function to call when it does not offer
/// the action.
pub fn resolve(
    arena: std.mem.Allocator,
    source: Workspaces,
    kind: chock_ui.start.Row.Kind,
    id: []const u8,
    typed: []const u8,
) Workspaces.Error![]const u8 {
    switch (kind) {
        .workspace => return id,
        .open_path => {
            if (!source.canOpenPath()) return error.NotOffered;
            return (try source.openPath(arena, typed)).id;
        },
        .clone => {
            if (!source.canClone()) return error.NotOffered;
            return (try source.clone(arena, typed)).id;
        },
    }
}

/// Null when the person declines or leaves. The text lives in the arena.
fn askTyped(
    arena: std.mem.Allocator,
    screen: *Ui,
    kind: chock_ui.start.Row.Kind,
    failure: ?Workspaces.Error,
) ?[]const u8 {
    const what = if (kind == .clone) "Git url to clone" else "Path of the project";
    const text = if (failure) |err|
        std.fmt.allocPrint(arena, "{s} ({s}). Try again, or send nothing to leave.", .{ what, failureText(err) }) catch what
    else
        what;
    screen.showQuestion(.{ .agent_kind = "chock", .text = text });
    defer screen.clearQuestion();
    while (true) {
        switch (screen.awaitText(Ui.look_ms)) {
            .waiting => continue,
            .canceled, .declined => return null,
            .answered => |said| {
                const trimmed = std.mem.trim(u8, said, " \t\r\n");
                if (trimmed.len == 0) return null;
                return arena.dupe(u8, trimmed) catch null;
            },
        }
    }
}

fn failureText(err: Workspaces.Error) []const u8 {
    return switch (err) {
        error.NotOffered => "this source does not offer that",
        error.SourceFailed => "that did not open",
        error.OutOfMemory => "out of memory",
    };
}

test "a typed path answers the id the source gives" {
    var fake: FakeSource = .{ .offers_path = true };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const id = try resolve(arena.allocator(), fake.workspaces(), .open_path, "", "/home/x/new");
    try testing.expectEqualStrings("/home/x/new", id);
    try testing.expectEqualStrings("/home/x/new", fake.opened);
}

test "a typed url answers the id the source gives" {
    var fake: FakeSource = .{ .offers_clone = true };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const id = try resolve(arena.allocator(), fake.workspaces(), .clone, "", "https://git.example/x");
    try testing.expectEqualStrings("https://git.example/x", id);
    try testing.expectEqualStrings("https://git.example/x", fake.cloned);
}

test "a source that refuses the path answers its failure, not a workspace" {
    const Refuses = struct {
        fn list(_: *anyopaque, _: std.mem.Allocator) Workspaces.Error![]const workspaces.Workspace {
            return &.{};
        }
        fn open(_: *anyopaque, _: std.mem.Allocator, _: []const u8) Workspaces.Error!workspaces.Workspace {
            return error.SourceFailed;
        }
        const table = Workspaces.VTable{ .list = list, .openPath = open };
    };
    var unused: u8 = 0;
    const source: Workspaces = .{ .ptr = &unused, .vtable = &Refuses.table };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.SourceFailed, resolve(arena.allocator(), source, .open_path, "", "/nope"));
}

test "a source that offers nothing is never called" {
    var fake: FakeSource = .{};
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.NotOffered, resolve(arena.allocator(), fake.workspaces(), .open_path, "", "/x"));
    try testing.expectError(error.NotOffered, resolve(arena.allocator(), fake.workspaces(), .clone, "", "u"));
    try testing.expectEqualStrings("", fake.opened);
    try testing.expectEqualStrings("", fake.cloned);
}

fn pipedMessage(arena: std.mem.Allocator, io: std.Io) !?[]const u8 {
    var buffer: [max_message_bytes]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &buffer);
    const line = reader.interface.takeDelimiterExclusive('\n') catch |err| switch (err) {
        error.EndOfStream => return null,
        error.StreamTooLong => {
            tty.print(
                .err,
                "chock: the message is longer than {d} bytes.\n",
                .{max_message_bytes},
            );
            return null;
        },
        error.ReadFailed => {
            tty.print(.err, "chock: standard input could not be read.\n", .{});
            return null;
        },
    };

    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    if (trimmed.len == 0) return null;
    return try arena.dupe(u8, trimmed);
}

const max_message_bytes = 4096;

// The buffer is zero length, so a frame reaches tty's own buffer at once and nothing is left behind when Loop.run forks.
pub const Frames = struct {
    writer: std.Io.Writer = .{ .vtable = &vtable, .buffer = &.{} },

    const vtable: std.Io.Writer.VTable = .{ .drain = drain, .flush = flush };

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        _ = w;
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            _ = tty.writeOut(slice);
            written += slice.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            _ = tty.writeOut(last);
            written += last.len;
        }
        return written;
    }

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = w;
        tty.flushOut();
    }
};

// Must not draw: tty.print holds src/tty.zig's one lock across a message, and a frame taking the same lock here would wait on its own caller.
const Diagnostics = struct {
    writer: std.Io.Writer = .{ .vtable = &vtable, .buffer = &.{} },
    ui: ?*Ui = null,
    was: ?*std.Io.Writer = null,
    held: std.ArrayList(u8) = .empty,
    escape: Escape = .none,

    const Escape = enum { none, after_esc, in_csi };

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Diagnostics = @fieldParentPtr("writer", w);
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            self.keep(slice);
            written += slice.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            self.keep(last);
            written += last.len;
        }
        return written;
    }

    fn keep(self: *Diagnostics, bytes: []const u8) void {
        const one = self.ui orelse return;
        for (bytes) |byte| {
            switch (self.escape) {
                .none => {},
                .after_esc => {
                    self.escape = if (byte == '[') .in_csi else .none;
                    continue;
                },
                .in_csi => {
                    if (byte >= 0x40 and byte <= 0x7e) self.escape = .none;
                    continue;
                },
            }
            if (byte == 0x1b) {
                self.escape = .after_esc;
                continue;
            }
            if (byte == '\n') {
                self.emit(one);
                continue;
            }
            self.held.append(one.gpa, byte) catch {};
        }
    }

    fn emit(self: *Diagnostics, one: *Ui) void {
        one.say(.chock, self.held.items);
        one.endRow();
        one.transcript.appendSlice(one.gpa, self.held.items) catch {};
        one.transcript.append(one.gpa, '\n') catch {};
        self.held.clearRetainingCapacity();
    }

    fn finish(self: *Diagnostics, io: std.Io) void {
        const one = self.ui orelse return;
        if (self.held.items.len != 0) self.emit(one);
        self.ui = null;
        _ = tty.useErrStream(io, self.was);
        self.was = null;
    }
};

fn putTermios(handle: std.posix.fd_t, settings: std.posix.termios) void {
    std.posix.tcsetattr(handle, .FLUSH, settings) catch {};
}

const Surface = union(enum) {
    terminal: *phantom.tui.Session,
    window: *phantom.window.Session,

    fn step(self: Surface) !bool {
        return switch (self) {
            .terminal => |one| one.step(),
            .window => |one| one.step(),
        };
    }

    fn stepWaiting(self: Surface, wait_ms: u32) !bool {
        switch (self) {
            .terminal => |one| return one.step(),
            .window => |one| {
                const was = one.opts.poll_ms;
                one.opts.poll_ms = wait_ms;
                defer one.opts.poll_ms = was;
                return one.step();
            },
        }
    }

    fn deinit(self: Surface) void {
        switch (self) {
            .terminal => |one| one.deinit(),
            .window => |one| one.deinit(),
        }
    }

    fn invalidate(self: Surface) void {
        switch (self) {
            .terminal => |one| one.invalidate(),
            .window => {},
        }
    }

    pub fn terminalSession(self: Surface) ?*phantom.tui.Session {
        return switch (self) {
            .terminal => |one| one,
            .window => null,
        };
    }

    pub fn focusLast(self: Surface) void {
        switch (self) {
            .terminal => |one| if (!one.focus_mgr.focusById(Ui.composer_focus_id))
                one.focus_mgr.focusPrev(),
            .window => |one| if (!one.focus_mgr.focusById(Ui.composer_focus_id))
                one.focus_mgr.focusPrev(),
        }
    }

    fn hasFocus(self: Surface) bool {
        return switch (self) {
            .terminal => |one| one.focus_mgr.current != null,
            .window => |one| one.focus_mgr.current != null,
        };
    }
};

/// What a terminal gives the interface. The other side of `chock_ui.Host`, and
/// the only place in this file that reaches `tty` or `interrupt` on behalf of a
/// screen.
/// What stops a session being taken up, in words, or empty when nothing does.
pub fn refusalFor(ready: sessions_cmd.Readiness, has_work: bool) []const u8 {
    switch (ready) {
        .ready => {},
        .running => return "another process is running it",
        .no_such_session => return "its log is gone",
        .nothing_to_carry_on => return "it holds no conversation",
        .unknown => return "its log could not be read",
    }

    if (has_work) {
        return "it still holds work. `chock workspace` lists it and clears it";
    }
    return "";
}

fn terminalOptions(frames: *Frames, attach: chock_ui.model.Attach.Terminal) phantom.tui.Options {
    return .{
        .in = attach.in,
        .out = attach.out,
        .writer = &frames.writer,
        .size = attach.size,
        .raw_mode = false,
        .install_signal_handlers = false,
        .install_panic_hook = false,
        .stderr = .leave,
        .own_screen = true,
        .color = if (tty.stdoutPainter().on) null else .none,
    };
}

pub fn windowOptions(attach: chock_ui.model.Attach.Window) phantom.window.Options {
    return .{
        .title = "chock",
        .width = attach.width,
        .height = attach.height,
        .poll_ms = 0,
    };
}

/// The surface behind a native interface. Valid only for one made by `startUi`,
/// which is every interface this file builds, and is how a test reaches the grid
/// a frame was drawn into.
pub fn surfaceOf(screen: *Ui) *Surface {
    const self: *TerminalHost = @ptrCast(@alignCast(screen.host.ptr));
    return &self.surface;
}

/// The terminal settings with the two echo bits off, and nothing else touched.
pub fn quietOf(was: std.posix.termios) std.posix.termios {
    var quiet = was;
    quiet.lflag.ECHO = false;
    quiet.lflag.ECHONL = false;
    return quiet;
}

pub fn ctrlCPresses(bytes: []const u8) usize {
    return std.mem.count(u8, bytes, &.{0x03});
}

pub const TerminalHost = struct {
    ui: *Ui,
    /// The keyboard, while the interface holds it. Null until a terminal is
    /// attached, which is every other host.
    keys: ?Keys = null,
    raise: *const fn (std.posix.SIG) std.posix.RaiseError!void = std.posix.raise,
    apply_termios: *const fn (
        std.posix.fd_t,
        std.posix.TCSA,
        std.posix.termios,
    ) std.posix.TermiosSetError!void = std.posix.tcsetattr,

    /// The thing frames are drawn on. Native only: a browser draws its own.
    surface: Surface = undefined,
    /// The writer phantom draws a terminal frame through.
    frames: Frames = .{},
    /// What the session wrote to standard error while the interface held it.
    diagnostics: Diagnostics = .{},

    pub fn flushOut(_: *anyopaque) void {
        tty.flushOut();
    }
    pub fn writeOut(_: *anyopaque, bytes: []const u8) void {
        _ = tty.writeOut(bytes);
    }
    pub fn scrollCount(_: *anyopaque) usize {
        return tty.scrollCount();
    }
    pub fn verbose(_: *anyopaque) bool {
        return tty.verbose();
    }
    pub fn colorOn(_: *anyopaque) bool {
        return tty.stdoutPainter().on;
    }
    pub fn requestStop(_: *anyopaque) void {
        interrupt.requestStop();
    }
    pub fn stopRequested(_: *anyopaque) bool {
        return interrupt.requested();
    }
    /// A press is a real signal, so the session's own handler runs. Falling back
    /// to `requestStop` keeps the stop happening on a machine that refused it.
    pub fn interruptTimes(ptr: *anyopaque, times: usize) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        for (0..times) |_| self.raise(.INT) catch interrupt.requestStop();
    }
    const Keys = struct {
        device: phantom.tui.term.Term,
        session: *phantom.tui.Session,
        raw: bool,
        was: ?std.posix.termios = null,
        held: ?std.posix.termios = null,
    };

    /// The most one read takes. A person types a key at a time and an escape
    /// sequence is a few bytes, so this is a paste and not a stream.
    const read_bytes = 64;

    pub fn whenOf(when: chock_ui.host.When) std.posix.TCSA {
        return switch (when) {
            .now => .NOW,
            .flush => .FLUSH,
        };
    }

    pub fn takeKeys(ptr: *anyopaque, when: chock_ui.host.When) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = if (self.keys) |*one| one else return;
        if (keys.raw) return;
        const held = keys.held orelse return;
        self.apply_termios(keys.device.in.handle, whenOf(when), held) catch return;
        keys.raw = true;
    }

    pub fn giveKeys(ptr: *anyopaque, when: chock_ui.host.When) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = if (self.keys) |*one| one else return;
        if (!keys.raw) return;
        keys.raw = false;
        const was = keys.was orelse return;
        self.apply_termios(keys.device.in.handle, whenOf(when), quietOf(was)) catch {};
    }

    pub fn answersKeys(ptr: *anyopaque) bool {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = self.keys orelse return false;
        return keys.raw;
    }

    pub fn dropKeys(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = if (self.keys) |*one| one else return;
        keys.raw = false;
        const was = keys.was orelse return;
        keys.was = null;
        keys.held = null;
        self.apply_termios(keys.device.in.handle, .FLUSH, was) catch {};
    }

    /// Read what has arrived, hand everything but the interrupt to the tree,
    /// and answer how many interrupts there were.
    pub fn pumpKeys(ptr: *anyopaque) usize {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = if (self.keys) |*one| one else return 0;

        var buffer: [read_bytes]u8 = undefined;
        const read = keys.device.in.readStreaming(self.ui.io, &.{&buffer}) catch 0;
        const said = buffer[0..read];

        const presses = ctrlCPresses(said);
        if (presses != 0) return presses;
        if (read > 0) keys.session.feed(said);
        return 0;
    }

    pub fn keysWaiting(ptr: *anyopaque) bool {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const keys = if (self.keys) |*one| one else return false;
        var fds = [_]std.posix.pollfd{.{
            .fd = keys.device.in.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        // True where it cannot tell: the read that follows finds nothing.
        const ready = std.posix.poll(&fds, 0) catch return true;
        return ready != 0;
    }

    pub fn step(ptr: *anyopaque, wait_ms: u32) bool {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        return self.surface.stepWaiting(wait_ms) catch false;
    }

    pub fn followSize(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const one = self.surface.terminalSession() orelse return;
        const now = one.term.size() catch return;
        if (!chock_ui.model.sizeMoved(now, one.viewport, one.dpr)) return;
        one.resize(now) catch {};
    }

    pub fn invalidate(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        self.surface.invalidate();
    }

    pub fn focusLast(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        self.surface.focusLast();
    }

    pub fn hasFocus(ptr: *anyopaque) bool {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        return self.surface.hasFocus();
    }

    /// Put the terminal back the way it was found, before the transcript is
    /// written out past the interface.
    pub fn finish(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        self.surface.deinit();
        interrupt.disarmTerminalRestore();
        interrupt.disarmTerminalSettings();
        self.diagnostics.finish(self.ui.io);
    }

    /// The other sessions of this project, read off the disk.
    pub fn resumables(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        current: []const u8,
    ) ?[]const chock_ui.model.Resumable {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const ui_self = self.ui;
        if (ui_self.sessions_dir.len == 0) return &.{};

        const found = sessions_cmd.list(arena, ui_self.io, ui_self.sessions_dir) catch return null;

        var offered: std.ArrayList(chock_ui.model.Resumable) = .empty;
        for (found) |one| {
            if (std.mem.eql(u8, one.id, current)) continue;
            const log_path = sessions_cmd.logPathIn(arena, ui_self.sessions_dir, one.id) catch continue;
            const ready = sessions_cmd.readinessOf(arena, ui_self.io, log_path, one.id);
            const ended = if (one.end) |reason| reason.wireName() else "no end recorded";
            const note = chock_ui.model.resumableNote(
                arena,
                one.forked_from,
                one.forked_at,
                ended,
            ) catch ended;
            const words = chock_ui.model.resumableWords(arena, one.id, one.title, note) catch one.id;
            offered.append(arena, .{
                .id = one.id,
                .words = words,
                .refusal = refusalFor(ready, one.has_work),
            }) catch {};
        }
        return offered.items;
    }

    pub fn release(ptr: *anyopaque) void {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        const gpa = self.ui.gpa;
        self.diagnostics.held.deinit(gpa);
        // The session was allocated here, so it is freed here. `finish` has
        // already taken it down; this is only the memory.
        switch (self.surface) {
            .terminal => |one| gpa.destroy(one),
            .window => |one| gpa.destroy(one),
        }
        gpa.destroy(self);
    }

    pub fn nowMs(ptr: *anyopaque) i64 {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        return self.ui.clock.now();
    }
    pub fn utcOffsetMinutes(ptr: *anyopaque) i32 {
        const self: *TerminalHost = @ptrCast(@alignCast(ptr));
        return self.ui.clock.utc_offset_minutes;
    }

    const vtable: chock_ui.Host.VTable = .{
        .flushOut = flushOut,
        .writeOut = writeOut,
        .scrollCount = scrollCount,
        .verbose = verbose,
        .colorOn = colorOn,
        .requestStop = requestStop,
        .stopRequested = stopRequested,
        .interrupt = interruptTimes,
        .nowMs = nowMs,
        .utcOffsetMinutes = utcOffsetMinutes,
        .invalidate = invalidate,
        .focusLast = focusLast,
        .hasFocus = hasFocus,
        .takeKeys = takeKeys,
        .giveKeys = giveKeys,
        .answersKeys = answersKeys,
        .dropKeys = dropKeys,
        .pumpKeys = pumpKeys,
        .keysWaiting = keysWaiting,
        .step = step,
        .followSize = followSize,
        .finish = finish,
        .release = release,
        .resumables = resumables,
    };

    pub fn host(self: *TerminalHost) chock_ui.Host {
        return .{ .ptr = self, .vtable = &vtable, .name = "terminal" };
    }
};

pub const Ui = @import("chock-ui").Ui;

/// Make the interface and attach it to a terminal or a window.
///
/// Native only: it reaches a real terminal, and it is what installs the host
/// the tree then draws through.
pub fn startUi(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: *const std.process.Environ.Map,
    attach: chock_ui.model.Attach,
) !*Ui {
    return startUiWithRoot(gpa, io, environ, attach, true);
}

pub fn startUiWithRoot(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: *const std.process.Environ.Map,
    attach: chock_ui.model.Attach,
    comptime scaffold: bool,
) !*Ui {
    const terminal_host = try gpa.create(TerminalHost);
    errdefer gpa.destroy(terminal_host);

    const self = try Ui.init(gpa, io, terminal_host.host());
    errdefer gpa.destroy(self);
    errdefer self.arena.deinit();
    errdefer self.approval_arena.deinit();
    errdefer self.question_arena.deinit();

    terminal_host.* = .{ .ui = self };

    const at = std.Io.Timestamp.now(io, .real).toMilliseconds();
    self.setClock(self, Ui.realNowMs, clock_mod.localOffsetMinutes(gpa, io, at));

    switch (attach) {
        .terminal => |terminal| {
            var device = phantom.tui.term.Term.initFiles(io, terminal.in, terminal.out);
            const size = terminal.size orelse try device.size();
            self.fixed_size = terminal.size != null;

            var was: ?std.posix.termios = null;
            var held: ?std.posix.termios = null;
            if (terminal.in.isTty(io) catch false) device.enterRaw() catch {};
            if (device.saved) |original| {
                device.saved = null;
                if (std.posix.tcgetattr(terminal.in.handle)) |now| {
                    was = original;
                    held = now;
                } else |_| {
                    putTermios(terminal.in.handle, original);
                }
            }
            const raw = was != null;
            errdefer if (was) |original| putTermios(terminal.in.handle, original);

            const session = try gpa.create(phantom.tui.Session);
            errdefer gpa.destroy(session);
            var options = terminalOptions(&terminal_host.frames, terminal);
            options.size = size;
            options.query_capabilities = raw;
            try session.init(
                gpa,
                io,
                environ,
                phantom.Root.of(Ui, if (scaffold) Ui.rootOf else Ui.bodyRootOf, self),
                options,
            );
            terminal_host.surface = .{ .terminal = session };
            terminal_host.keys = .{
                .device = device,
                .session = session,
                .raw = raw,
                .was = was,
                .held = held,
            };
            self.sayProbe(session.caps, session.mode, raw);

            interrupt.armTerminalRestore();
            if (was) |original| interrupt.armTerminalSettings(terminal.in.handle, original);
        },
        .window => |window| {
            const session = try gpa.create(phantom.window.Session);
            errdefer gpa.destroy(session);
            try session.init(
                gpa,
                io,
                environ,
                phantom.Root.of(Ui, if (scaffold) Ui.rootOf else Ui.bodyRootOf, self),
                windowOptions(window),
            );
            terminal_host.surface = .{ .window = session };
        },
    }

    terminal_host.diagnostics.ui = self;
    terminal_host.diagnostics.was = tty.useErrStream(io, &terminal_host.diagnostics.writer);

    return self;
}

const testing = std.testing;

pub fn themeFont(gpa: std.mem.Allocator) !phantom.text.Font {
    return phantom.text.Font.load(gpa, phantom.text.builtin.mesmerize_rg_bytes);
}

pub fn faceMeasure(font: *phantom.text.Font, size: f32) Measure {
    return .{ .metrics = .proportional, .dpr = 1, .font = font, .size = size };
}

pub fn pressKeys(h: *Headless, keys: []const u8) !void {
    surfaceOf(h.screen).terminal.feed(keys);
    try testing.expect(h.screen.paint());
    try testing.expect(h.screen.paint());
}

pub fn screenEdge(h: *Headless) f32 {
    return h.screen.width * h.screen.measure.ratio();
}

pub fn bandEdge(h: *Headless) f32 {
    return h.screen.transcriptBandRoom().width * h.screen.measure.ratio();
}
