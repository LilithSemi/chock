//! What a session puts on the terminal as it runs, and the machine readable
//! line a non-interactive run writes instead.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");

const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const run = @import("../run.zig");
const Started = run.Started;
const reaches = run.reaches;
const replayInto = @import("fold.zig").replayInto;
const reportInstructions = @import("guidance.zig").reportInstructions;
const shown_result_bytes = run.shown_result_bytes;
const start = run.start;

const testing = std.testing;

pub const JsonLineObserver = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session_id: []const u8,
    last_event_id: *?u64,
    next_offset: u64 = 0,

    pub fn observer(self: *JsonLineObserver) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    pub fn onEventFn(ptr: *anyopaque, _: u64, _: chock_proto.event.Event) void {
        const self: *JsonLineObserver = @ptrCast(@alignCast(ptr));
        self.push();
    }

    pub fn onPieceFn(_: *anyopaque, _: chock_core.Loop.Piece) void {}

    /// Standard output carries the machine records, so a notice meant for a
    /// person goes to standard error rather than nowhere.
    pub fn onNoticeFn(_: *anyopaque, text: []const u8) void {
        tty.print(.warn, "chock: {s}\n", .{text});
    }

    pub fn push(self: *JsonLineObserver) void {
        var replay = self.storage.replay(self.gpa, self.io, self.next_offset) catch return;
        defer replay.deinit();
        while (replay.next(self.io) catch return) |parsed| {
            defer parsed.deinit();
            if (!writeRunEvent(
                self.gpa,
                self.session_id,
                parsed.value.id,
                parsed.value.event,
            )) return;
            self.last_event_id.* = parsed.value.id;
            self.next_offset = replay.at();
        }
    }
};

const RunStreamEvent = struct {
    schema: []const u8 = "chock.run-event",
    version: u32 = 1,
    session_id: []const u8,
    event_id: u64,
    event: chock_proto.event.Event,
};

fn writeRunEvent(
    gpa: std.mem.Allocator,
    session_id: []const u8,
    id: u64,
    ev: chock_proto.event.Event,
) bool {
    const encoded = std.json.Stringify.valueAlloc(gpa, RunStreamEvent{
        .session_id = session_id,
        .event_id = id,
        .event = ev,
    }, .{}) catch return false;
    defer gpa.free(encoded);
    if (!tty.writeMachineOut(encoded)) return false;
    return tty.writeMachineOut("\n");
}

/// Some audit events are written by teardown code rather than the model loop.
/// Complete the stream from the log before its terminal result, without
/// repeating events the live observer already delivered.
pub fn finishRunEvents(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *const Started,
    after: ?u64,
) void {
    var log = chock_proto.log.Log.open(io, started.paths.log, started.session_id) catch return;
    defer log.close(io);
    var replay = log.replayFrom(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        if (after) |last| {
            if (parsed.value.id <= last) continue;
        }
        if (!writeRunEvent(gpa, started.session_id, parsed.value.id, parsed.value.event)) return;
    }
}

pub const Printer = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    out: Out = .stdout,
    paint: tty.Painter = .off,
    streamed: usize = 0,
    plan: chock_proto.state.Plan = .{},
    plan_arena: ?std.heap.ArenaAllocator = null,

    const Out = union(enum) {
        stdout,
        buffer: struct { gpa: std.mem.Allocator, bytes: *std.ArrayList(u8) },
    };

    pub fn init(gpa: std.mem.Allocator, io: std.Io) Printer {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(self: *Printer) void {
        if (self.plan_arena) |*one| one.deinit();
        self.plan_arena = null;
        self.plan = .{};
    }

    pub fn observer(self: *Printer) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    pub fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        self.open(.dim);
        self.write("\nchock: ");
        self.write(text);
        self.write("\n");
        self.close(.dim);
    }

    pub fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        switch (piece) {
            .text => |text| {
                if (text.len == 0) return;
                self.write(text);
                self.streamed += 1;
            },
            .reasoning => {},
        }
    }

    pub fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        _ = id;
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        switch (ev) {
            .message => |m| {
                if (m.role == .system) {
                    self.open(.dim);
                    for (m.content) |part| {
                        if (part != .text or part.text.len == 0) continue;
                        self.write("\n");
                        self.write(part.text);
                    }
                    self.close(.dim);
                    return;
                }
                if (m.role != .assistant) return;
                const streamed = self.streamed;
                self.streamed = 0;
                var wrote_anything = streamed != 0;
                for (m.content) |part| switch (part) {
                    .text => |text| {
                        if (text.len == 0) continue;
                        if (streamed != 0) continue;
                        self.write(text);
                        wrote_anything = true;
                    },
                    .reasoning => {},
                    .tool_use, .tool_result, .image, .unknown => {},
                };
                if (wrote_anything) self.write("\n");
            },
            .tool_call => |call| {
                self.open(.dim);
                defer self.close(.dim);
                // A hook's own run reaches the log as a call like any other,
                // so the line says who asked for it rather than leaving a
                // person to read it as the model's.
                if (chock_core.hooks.nameInCallId(call.call_id)) |name| {
                    self.write("\nhook ");
                    self.write(name);
                    self.write(": ");
                } else {
                    self.write("\n$ ");
                }
                self.write(call.tool);
                self.write(" ");
                self.write(call.arguments);
                self.write("\n");
            },
            .tool_result => |result| {
                if (result.note.len != 0) {
                    self.open(.dim);
                    self.write("chock: ");
                    self.write(result.note);
                    self.write("\n");
                    self.close(.dim);
                }
                const rank: tty.Rank = if (result.is_error) .err else .plain;
                self.open(rank);
                defer self.close(rank);
                if (result.is_error) self.write("! ");
                const shown = result.output[0..@min(result.output.len, shown_result_bytes)];
                self.write(shown);
                if (shown.len != result.output.len) self.write("\n[...the whole result is in the log]");
                self.write("\n");
            },
            .compaction => |folded| {
                const rank: tty.Rank = if (folded.stand_in_reason.len != 0) .warn else .dim;
                self.open(rank);
                defer self.close(rank);
                self.write("\nchock: the context was folded into a summary");
                if (folded.model_alias.len != 0) {
                    self.write(", written by ");
                    self.write(folded.model_alias);
                }
                if (folded.stand_in_reason.len != 0) {
                    self.write(", written by the harness, because ");
                    self.write(folded.stand_in_reason);
                }
                self.write(". Every turn is still in the session log.\n");
            },
            .task_complete => |done| {
                self.open(.dim);
                defer self.close(.dim);
                self.write("\nchock: the background task ");
                self.write(done.task_id);
                self.write(" finished, ");
                self.write(done.status.wireName());
                var code_buffer: [16]u8 = undefined;
                self.write(std.fmt.bufPrint(&code_buffer, " {d}", .{done.code}) catch "");
                self.write(": ");
                self.write(done.command);
                self.write("\n");
            },
            .plan_update => |update| self.foldPlan(update),
            .policy_self => |update| {
                self.open(.dim);
                defer self.close(.dim);
                for (update.restrictions) |one| {
                    self.write("\nchock: the agent promised ");
                    self.write(one.action);
                    self.write(" at most ");
                    self.write(one.ceiling.wireName());
                    if (one.reason.len != 0) {
                        self.write(": ");
                        self.write(one.reason);
                    }
                    self.write("\n");
                }
            },
            .session_end => |ended| {
                const rank: tty.Rank = if (ended.reason == .finished) .dim else .warn;
                self.open(rank);
                defer self.close(rank);
                self.write("\nchock: session ended, ");
                self.write(ended.reason.wireName());
                if (ended.detail.len != 0) {
                    self.write(": ");
                    self.write(ended.detail);
                }
                self.write("\n");
            },
            else => {},
        }
    }

    pub fn foldPlan(self: *Printer, update: chock_proto.event.PlanUpdate) void {
        var gave_up: [max_said_steps]usize = undefined;
        var count: usize = 0;
        for (update.steps, 0..) |step, at| {
            if (!ui.isStatus(step.status, .abandoned)) continue;
            if (self.plan.find(step.id)) |had| {
                if (ui.isStatus(had.status, .abandoned)) continue;
            }
            if (count == gave_up.len) break;
            gave_up[count] = at;
            count += 1;
        }

        if (self.plan_arena == null) self.plan_arena = .init(self.gpa);
        self.plan.apply(self.plan_arena.?.allocator(), update) catch {};

        self.open(.dim);
        defer self.close(.dim);

        for (gave_up[0..count]) |at| {
            self.write("\nchock: plan step ");
            self.write(update.steps[at].id);
            self.write(" was given up");
            const said = self.subjectOf(update.steps[at]);
            if (said.len != 0) {
                self.write(": ");
                self.write(said);
            }
            self.write("\n");
        }

        const counts = self.plan.counts();
        var buffer: [32]u8 = undefined;
        self.write("\nchock: plan: ");
        self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.done}) catch "?");
        self.write(" of ");
        self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.total()}) catch "?");
        self.write(" done");
        if (counts.abandoned != 0) {
            self.write(", ");
            self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.abandoned}) catch "?");
            self.write(" given up");
        }
        if (self.stepInProgress()) |one| {
            self.write(", now on \"");
            self.write(one.subject);
            self.write("\"");
        }
        self.write("\n");
    }

    const max_said_steps = 64;

    pub fn subjectOf(self: *const Printer, step: chock_proto.event.PlanStep) []const u8 {
        if (step.subject.len != 0) return step.subject;
        const held = self.plan.find(step.id) orelse return "";
        return held.subject;
    }

    pub fn stepInProgress(self: *const Printer) ?chock_proto.state.Plan.Step {
        for (self.plan.steps.items) |step| {
            if (ui.isStatus(step.status, .in_progress)) return step;
        }
        return null;
    }

    pub fn open(self: *Printer, rank: tty.Rank) void {
        self.write(self.paint.open(rank));
    }

    pub fn close(self: *Printer, rank: tty.Rank) void {
        self.write(self.paint.close(rank));
    }

    pub fn write(self: *Printer, bytes: []const u8) void {
        switch (self.out) {
            .stdout => _ = tty.writeOutOrOwn(self.io, bytes),
            .buffer => |buffer| buffer.bytes.appendSlice(buffer.gpa, bytes) catch {},
        }
    }

    pub fn flush(self: *Printer) void {
        switch (self.out) {
            .stdout => tty.flushOut(),
            .buffer => {},
        }
    }
};

pub fn printedFor(gpa: std.mem.Allocator, events: []const chock_proto.event.Event) ![]u8 {
    var steps: std.ArrayList(PrinterStep) = .empty;
    defer steps.deinit(gpa);
    for (events) |ev| try steps.append(gpa, .{ .event = ev });
    return printedForSteps(gpa, steps.items);
}

pub const PrinterStep = union(enum) {
    event: chock_proto.event.Event,
    piece: chock_core.Loop.Piece,
};

pub fn printedForSteps(gpa: std.mem.Allocator, steps: []const PrinterStep) ![]u8 {
    return printedForStepsPainted(gpa, steps, .off);
}

fn printedForStepsPainted(
    gpa: std.mem.Allocator,
    steps: []const PrinterStep,
    paint: tty.Painter,
) ![]u8 {
    var shown: std.ArrayList(u8) = .empty;
    errdefer shown.deinit(gpa);
    var printer = Printer.init(gpa, testing.io);
    defer printer.deinit();
    printer.out = .{ .buffer = .{ .gpa = gpa, .bytes = &shown } };
    printer.paint = paint;
    const watcher = printer.observer();
    for (steps, 0..) |step, index| switch (step) {
        .event => |ev| watcher.onEvent(index, ev),
        .piece => |piece| watcher.onPiece(piece),
    };
    return shown.toOwnedSlice(gpa);
}

fn lineCount(text: []const u8) usize {
    if (text.len == 0) return 0;
    var seen = std.mem.count(u8, text, "\n");
    if (text[text.len - 1] != '\n') seen += 1;
    return seen;
}

test "a quiet start says less than a verbose one and still names every instruction file" {
    const gpa = testing.allocator;
    const loaded = chock_core.instructions.Loaded{ .files = &.{
        .{ .layer = .operator, .path = "/home/a/.config/chock/AGENTS.md", .bytes = 900 },
        .{ .layer = .project, .path = "AGENTS.md", .bytes = 4096 },
    } };

    var quiet: std.Io.Writer.Allocating = .init(gpa);
    defer quiet.deinit();
    var loud: std.Io.Writer.Allocating = .init(gpa);
    defer loud.deinit();

    defer tty.configure(.{});
    defer tty.useStreams(testing.io, null, null);

    tty.configure(.{ .verbose = false });
    tty.useStreams(testing.io, null, &quiet.writer);
    reportInstructions(loaded);

    tty.configure(.{ .verbose = true });
    tty.useStreams(testing.io, null, &loud.writer);
    reportInstructions(loaded);

    try testing.expect(lineCount(quiet.written()) < lineCount(loud.written()));
    try testing.expectEqual(@as(usize, 1), lineCount(quiet.written()));

    for (loaded.files) |file| {
        try testing.expect(std.mem.indexOf(u8, quiet.written(), file.path) != null);
    }
    try testing.expect(std.mem.indexOf(u8, quiet.written(), "4096 bytes") == null);
    try testing.expect(std.mem.indexOf(u8, loud.written(), "4096 bytes") != null);
}

test "a display opens on the conversation the log already holds" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
    defer backing.deinit();
    const store = backing.storage();

    var locked = try store.lock(io);
    _ = try locked.append(gpa, io, .{ .message = .{
        .role = .user,
        .content = &.{.{ .text = "fix the parser" }},
    } }, 0);
    _ = try locked.append(gpa, io, .{ .message = .{
        .role = .assistant,
        .content = &.{.{ .text = "the parser is where it fails" }},
    } }, 0);
    try locked.unlock(io);

    var frames: std.Io.Writer.Allocating = .init(gpa);
    defer frames.deinit();
    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    defer tty.useStreams(io, null, null);
    tty.useStreams(io, &frames.writer, &said.writer);
    defer tty.configure(.{});
    tty.configure(.{});

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const device = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{});
    defer device.close(io);

    const screen = try ui.startUi(gpa, io, &env, .{ .terminal = .{
        .in = device,
        .out = device,
        .size = .{ .cols = 80, .rows = 24, .xpixel = 640, .ypixel = 384 },
    } });
    defer screen.deinit();

    replayInto(gpa, io, store, screen);

    var said_by_person = false;
    var said_by_model = false;
    for (screen.lines.items) |line| {
        if (std.mem.eql(u8, line.text, "fix the parser")) said_by_person = true;
        if (std.mem.eql(u8, line.text, "the parser is where it fails")) said_by_model = true;
    }
    try testing.expect(said_by_person);
    try testing.expect(said_by_model);

    try testing.expectEqualStrings("", screen.transcript.items);
}

test "no startup line carries an escape sequence when the stream is not a terminal" {
    const gpa = testing.allocator;
    var shown: std.Io.Writer.Allocating = .init(gpa);
    defer shown.deinit();

    defer tty.configure(.{});
    defer tty.useStreams(testing.io, null, null);
    tty.configure(.{ .verbose = true, .stderr_is_tty = false, .term = "xterm-256color" });
    tty.useStreams(testing.io, null, &shown.writer);

    reportInstructions(.{
        .files = &.{.{ .layer = .project, .path = "AGENTS.md", .bytes = 4096 }},
        .subtrees_left_out = 3,
    });

    try testing.expect(shown.written().len != 0);
    try testing.expect(std.mem.indexOfScalar(u8, shown.written(), 0x1b) == null);
}

test "a printer that is not writing to a terminal emits no escape sequence at all" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "the answer" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .event = .{ .message = .{ .role = .system, .content = &content } } },
        .{ .event = .{ .tool_call = .{ .call_id = "1", .tool = "read_file", .arguments = "{}" } } },
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "no such file", .is_error = true, .truncated = false } } },
        .{ .event = .{ .compaction = .{
            .summary = "what happened",
            .from_id = 1,
            .through_id = 2,
            .kept_ranges = &.{},
            .model_alias = "small",
        } } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
        .{ .event = .{ .session_end = .{ .reason = .errored, .detail = "the provider hung up" } } },
    });
    defer gpa.free(shown);

    try testing.expect(shown.len != 0);
    try testing.expect(std.mem.indexOfScalar(u8, shown, 0x1b) == null);
}

test "a printer writing to a terminal paints a failed tool result and leaves the answer alone" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "the answer" }};

    const failed = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "no such file", .is_error = true, .truncated = false } } },
    }, .colour);
    defer gpa.free(failed);
    try testing.expectEqualStrings("\x1b[31m! no such file\n\x1b[0m", failed);

    const worked = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "ok", .is_error = false, .truncated = false } } },
    }, .colour);
    defer gpa.free(worked);
    try testing.expectEqualStrings("ok\n", worked);

    const answer = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    }, .colour);
    defer gpa.free(answer);
    try testing.expectEqualStrings("the answer\n", answer);
}

test "a result's note is written above the result, in Chock's own voice" {
    const gpa = testing.allocator;
    const shown = try printedForSteps(gpa, &.{
        .{ .event = .{ .tool_result = .{
            .call_id = "1",
            .output = "nothing was read: which you cannot write and the user can.",
            .is_error = true,
            .truncated = false,
            .note = "add a rule to chock.zon to read ziglang.org.",
        } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "chock: add a rule to chock.zon to read ziglang.org.\n" ++
            "! nothing was read: which you cannot write and the user can.\n",
        shown,
    );

    const plain = try printedForSteps(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "ok", .is_error = false, .truncated = false } } },
    });
    defer gpa.free(plain);
    try testing.expectEqualStrings("ok\n", plain);
}

test "a session that finished and one that did not are painted differently" {
    const gpa = testing.allocator;

    const clean = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .session_end = .{ .reason = .finished, .detail = "" } } },
    }, .colour);
    defer gpa.free(clean);

    const bad = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .session_end = .{ .reason = .budget_reached, .detail = "" } } },
    }, .colour);
    defer gpa.free(bad);

    try testing.expect(std.mem.startsWith(u8, clean, tty.Painter.colour.open(.dim)));
    try testing.expect(std.mem.startsWith(u8, bad, tty.Painter.colour.open(.warn)));
    try testing.expect(!std.mem.eql(u8, clean[0..4], bad[0..4]));
}

test "the answer is on the screen before the turn ends, and the event that closes the turn does not print it again" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "Hello world" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .text = "Hello " } },
        .{ .piece = .{ .text = "world" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("Hello world\n", shown);
}

test "what was streamed belongs to its own turn, and the next turn starts from nothing" {
    const gpa = testing.allocator;
    const first = [_]chock_proto.event.ContentPart{.{ .text = "first" }};
    const second = [_]chock_proto.event.ContentPart{.{ .text = "second" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .text = "first" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &first } } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &second } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("first\nsecond\n", shown);
}

test "the model's reasoning is not printed as it arrives, so the answer is not buried in it" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "42" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .reasoning = "counting on my fingers" } },
        .{ .piece = .{ .text = "42" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("42\n", shown);
}

test "a turn that only reasoned prints nothing at all, and not a blank line" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
        .{ .tool_use = .{ .call_id = "toolu_1", .tool = "list_directory", .arguments = "{}" } },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("", shown);
}

test "a turn that said something keeps the newline that closes it" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
        .{ .text = "I will list the files." },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("I will list the files.\n", shown);
}

test "a reasoning only turn ahead of a tool call leaves one blank line and not two" {
    const gpa = testing.allocator;
    const thinking = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
    };
    const answer = [_]chock_proto.event.ContentPart{.{ .text = "There are 4 entries." }};
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &thinking } },
        .{ .tool_call = .{ .call_id = "toolu_1", .tool = "list_directory", .arguments = "{\"path\":\".\"}" } },
        .{ .tool_result = .{
            .call_id = "toolu_1",
            .output = "README.md",
            .is_error = false,
            .truncated = false,
        } },
        .{ .message = .{ .role = .assistant, .content = &answer } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        \\
        \\$ list_directory {"path":"."}
        \\README.md
        \\There are 4 entries.
        \\
    , shown);
}

test "a user's own message is still not echoed, whatever the newline rule does" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "list the files" }};
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .user, .content = &content } },
    });
    defer gpa.free(shown);
    try testing.expectEqualStrings("", shown);
}

test "a compaction says so on the terminal, and says the log kept everything" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .compaction = .{
            .summary = "the parser work is half done",
            .from_id = 12,
            .through_id = 900,
            .kept_ranges = &.{},
            .model_alias = "local",
        } },
    });
    defer gpa.free(shown);

    try testing.expect(std.mem.indexOf(u8, shown, "folded into a summary") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "local") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "still in the session log") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "the parser work") == null);
}

test "what the harness tells the model reaches the user too" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .text = "[chock] Your context holds 40000 tokens of the 65536 this model can take" },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .system, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expect(std.mem.indexOf(u8, shown, "40000 tokens") != null);
}

test "a whole plan update is one row, and it names the step being worked on" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .done },
            .{ .id = "s2", .subject = "write the command", .status = .in_progress },
            .{ .id = "s3", .subject = "measure it on Darwin", .status = .pending, .blocked_by = "s2" },
            .{ .id = "s4", .subject = "write the tests", .status = .pending },
        } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: plan: 1 of 4 done, now on \"write the command\"\n",
        shown,
    );
}

test "a step starting work moves no count and is still reported by name" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .pending },
            .{ .id = "s2", .subject = "write the command", .status = .pending },
        } } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s2", .subject = "", .status = .in_progress }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: plan: 0 of 2 done\n" ++
            "\nchock: plan: 0 of 2 done, now on \"write the command\"\n",
        shown,
    );
}

test "a step given up keeps a row of its own, once, and rides the summary after" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .done },
            .{ .id = "s2", .subject = "write the command", .status = .pending },
            .{ .id = "s3", .subject = "measure it on Darwin", .status = .pending },
        } } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s3", .subject = "", .status = .abandoned }} } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s3", .subject = "", .status = .abandoned }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, shown, "was given up"));
    try testing.expect(std.mem.indexOf(
        u8,
        shown,
        "chock: plan step s3 was given up: measure it on Darwin\n",
    ) != null);
    try testing.expect(std.mem.endsWith(u8, shown, "\nchock: plan: 1 of 3 done, 1 given up\n"));
}

test "a promise the agent makes is printed as it is made, with the reason it gave" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "net.fetch",
            .ceiling = .deny,
            .reason = "this task reads local files only",
        }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: the agent promised net.fetch at most deny: this task reads local files only\n",
        shown,
    );

    const newer = try printedFor(gpa, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "git.*",
            .ceiling = .{ .unknown = "ask_two_people" },
            .reason = "",
        }} } },
    });
    defer gpa.free(newer);
    try testing.expectEqualStrings("\nchock: the agent promised git.* at most ask_two_people\n", newer);
}
