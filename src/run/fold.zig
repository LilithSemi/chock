//! Reading a session back out of its log. The state a resumed fold reaches is
//! the state a single fold reaches, and the exit code comes from the last end
//! the log holds.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const subagent = chock_core.subagent;

const handover = @import("../handover.zig");
const interrupt = @import("../interrupt.zig");
const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const Exit = @import("../exit.zig").Exit;
const exitFor = @import("../main.zig").exitFor;
const run = @import("../run.zig");
const noteTurnFault = run.noteTurnFault;
const reaches = run.reaches;

const testing = std.testing;

pub fn foldSessionById(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    session: *chock_proto.state.Session,
) bool {
    std.debug.assert(session_paths.isValidId(id));
    const path = std.fmt.allocPrintSentinel(gpa, "{s}/{s}.jsonl", .{ dir, id }, 0) catch return false;
    defer gpa.free(path);
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;

    const log = chock_proto.log.Log.open(io, path, id) catch return false;
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var replay = store.replay(gpa, io, 0) catch return false;
    defer replay.deinit();
    while (replay.next(io) catch return false) |parsed| {
        defer parsed.deinit();
        session.apply(parsed.value) catch return false;
    }
    return true;
}

pub fn foldSession(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: *chock_proto.state.Session,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch null) |parsed| {
        defer parsed.deinit();
        session.apply(parsed.value) catch return;
    }
}

pub fn foldSessionSince(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: anytype,
    at: *u64,
) void {
    var replay = storage.replay(gpa, io, at.*) catch return;
    defer replay.deinit();
    while (true) {
        const parsed = replay.next(io) catch return;
        const envelope = parsed orelse break;
        defer envelope.deinit();
        session.apply(envelope.value) catch return;
        at.* = replay.at();
    }
    at.* = replay.at();
}

pub fn replayInto(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    screen: *ui.Ui,
) void {
    var replay = storage.replay(gpa, io, 0) catch |err| {
        tty.print(
            .warn,
            "chock: this session's log could not be read back ({s}), so the display opens " ++
                "empty. The conversation itself is unaffected.\n",
            .{@errorName(err)},
        );
        return;
    };
    defer replay.deinit();

    while (true) {
        const parsed = replay.next(io) catch |err| {
            tty.print(
                .warn,
                "chock: this session's log stops being readable ({s}), so the display shows " ++
                    "only what came before that point.\n",
                .{@errorName(err)},
            );
            return;
        } orelse {
            if (replay.truncated()) tty.print(
                .warn,
                "chock: this session's log ends part way through a line, so the last event " ++
                    "before it is not on the display.\n",
                .{},
            );
            return;
        };
        defer parsed.deinit();
        screen.replay(parsed.value.id, parsed.value.event);
    }
}

pub fn reconcileChildReceipts(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    table: *chock_core.subagent.Table,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => |spawn| table.adoptChild(gpa, io, spawn.child_session) catch {},
            .agent_complete => |done| table.markDelivered(done.child_session),
            else => {},
        }
    }
}

pub fn reconcileTaskReceipts(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    table: *chock_core.tasks.Table,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .task_complete) {
            table.markDelivered(parsed.value.event.task_complete.task_id);
        }
    }
}

/// Whether the interface asks for another message. The human reading the screen
/// is the one who decides a session is over, so every way a session can end is
/// a thing to read and answer. A handover is the exception, because the daemon
/// owns the session from then on.
pub fn keepAsking(ending: Exit, interrupted: bool) bool {
    if (interrupted) return false;
    return ending != .handed_over;
}

pub fn finalExit(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !Exit {
    const ending = finalEnding(gpa, io, storage) catch |err| switch (err) {
        error.MissingSessionEnd => return .faulted,
        else => return err,
    };
    return ending.exit;
}

pub const FinalEnding = struct {
    exit: Exit,
    event: u64,
};

pub fn finalEnding(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !FinalEnding {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();

    var last: Exit = .faulted;
    var event_id: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        const ended = parsed.value.event.session_end;
        last = exitFor(ended.reason);
        event_id = parsed.value.id;
    }
    return .{ .exit = last, .event = event_id orelse return error.MissingSessionEnd };
}

test "the exit code comes from the last session end in the log, and a log with none is a fault" {
    const gpa = testing.allocator;
    const io = testing.io;

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "hello" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        try locked.unlock(io);
        try testing.expectEqual(Exit.faulted, try finalExit(gpa, io, storage));
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1);
        try locked.unlock(io);
        try testing.expectEqual(Exit.finished, try finalExit(gpa, io, storage));
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{
            .reason = .canceled_by_user,
            .detail = "nobody answered",
        } }, 2);
        try locked.unlock(io);
        try testing.expectEqual(Exit.refused, try finalExit(gpa, io, storage));
    }
}

test "foldSessionSince, resumed across many calls, reaches the same state a single fold would" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01RESUME");
    const storage = backing.storage();
    defer storage.close(io);

    var resumed = chock_proto.state.Session.init(gpa);
    defer resumed.deinit();
    var at: u64 = 0;
    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var locked = try storage.lock(io);
        var i: usize = 0;
        while (i < 10) : (i += 1) {
            _ = try locked.append(gpa, io, .{ .usage = .{ .input_tokens = round * 10 + i } }, 0);
        }
        try locked.unlock(io);
        foldSessionSince(gpa, io, storage, &resumed, &at);
    }

    var whole = chock_proto.state.Session.init(gpa);
    defer whole.deinit();
    foldSession(gpa, io, storage, &whole);

    try std.testing.expectEqual(whole.last_input_tokens, resumed.last_input_tokens);
    try std.testing.expectEqual(whole.spend.turns, resumed.spend.turns);
    try std.testing.expectEqual(whole.spend.input_tokens, resumed.spend.input_tokens);
}

test "a turn that faulted leaves an ending the interface can read, so the next message is a new turn" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TURNFAULT000000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    try noteTurnFault(gpa, io, storage, error.MountTreeFailed);

    const ending = try finalEnding(gpa, io, storage);
    try testing.expectEqual(Exit.faulted, ending.exit);
    try testing.expect(keepAsking(ending.exit, false));

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var said: ?[]const u8 = null;
    var buffer: [128]u8 = undefined;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        const detail = parsed.value.event.session_end.detail;
        @memcpy(buffer[0..detail.len], detail);
        said = buffer[0..detail.len];
    }
    try testing.expectEqualStrings("the turn ended with MountTreeFailed", said.?);
}

test "the interface asks again after every ending but a handover, and never after an interrupt" {
    for ([_]Exit{
        .finished,
        .usage,
        .faulted,
        .refused,
        .turn_limit,
        .not_implemented,
        .no_progress,
        .budget,
        .audit_gap,
        .empty_response,
        .model_refused,
        .rate_limited,
    }) |ending| {
        try testing.expect(keepAsking(ending, false));
        try testing.expect(!keepAsking(ending, true));
    }

    try testing.expect(!keepAsking(.handed_over, false));
    try testing.expect(!keepAsking(.handed_over, true));
}
