//! Taking a session away, and the two things that are not that: forking one and
//! exporting one. A live session is refused rather than removed.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const chock_core = @import("chock-core");
const chock_workspace = @import("chock-workspace");
const chock_proto = @import("chock-proto");
const event = chock_proto.event;
const state = chock_proto.state;
const chain = chock_proto.chain;

const approval = @import("../approval.zig");
const session_paths = @import("../session.zig");
const workspace_cmd = @import("../workspace.zig");
const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const sessions_cmd = @import("../sessions.zig");
const parseOptions = sessions_cmd.parseOptions;
const Forked = sessions_cmd.Forked;
const log_suffix = sessions_cmd.log_suffix;
const root_suffix = sessions_cmd.root_suffix;
const scratchDir = sessions_cmd.scratchDir;
const work_suffix = sessions_cmd.work_suffix;
const ForkPoint = sessions_cmd.ForkPoint;
const time_text_bytes = sessions_cmd.time_text_bytes;
const usage_cmd = sessions_cmd.usage_cmd;
const RemoveError = sessions_cmd.RemoveError;
const answer_timeout_ms = sessions_cmd.answer_timeout_ms;
const day_ms = sessions_cmd.day_ms;
const stateText = sessions_cmd.stateText;
const turnWord = sessions_cmd.turnWord;
const retentionBundle = sessions_cmd.retentionBundle;
const retentionRefusal = sessions_cmd.retentionRefusal;
const remove_action = sessions_cmd.remove_action;
const prune_action = sessions_cmd.prune_action;
const retention_kind = sessions_cmd.retention_kind;
const sessions_listing = @import("listing.zig");
const Session = sessions_listing.Session;
const fold = sessions_listing.fold;
const list = sessions_listing.list;
const logPathIn = sessions_listing.logPathIn;
const chainText = sessions_listing.chainText;
const modelText = sessions_listing.modelText;
const timeText = sessions_listing.timeText;

const testing = std.testing;
const sessions_testing = @import("testing.zig");
const FakeConsole = sessions_testing.FakeConsole;
const makeLog = sessions_testing.makeLog;
const makeWorkspace = sessions_testing.makeWorkspace;

pub const Exported = struct {
    id: []const u8,
    path: []const u8,
    lines: u64,
    report: chain.Report = .{},
    fault: ?anyerror = null,
};

pub fn exportSession(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    to: []const u8,
    id: []const u8,
) !Exported {
    const log_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    const copy_path = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ log_suffix, .{ to, id });

    var backing = chock_proto.storage.JsonLines{
        .log = chock_proto.log.Log.open(io, log_path, id) catch |err| {
            return Exported{ .id = id, .path = copy_path, .lines = 0, .fault = err };
        },
    };
    const store = backing.storage();
    defer store.close(io);

    var drop = chock_proto.ship.FileDrop{ .path = copy_path };
    defer drop.close(io);
    var shipper = chock_proto.ship.Shipper{ .sink = drop.sink(), .session = id };
    shipper.finish(allocator, io, store);

    var exported = Exported{
        .id = id,
        .path = copy_path,
        .lines = shipper.health.delivered,
        .fault = shipper.health.first_fault,
    };

    var arrived = chock_proto.storage.JsonLines{
        .log = chock_proto.log.Log.open(io, try std.fmt.allocPrintSentinel(
            allocator,
            "{s}",
            .{copy_path},
            0,
        ), id) catch |err| {
            if (exported.fault == null) exported.fault = err;
            return exported;
        },
    };
    const arrived_store = arrived.storage();
    defer arrived_store.close(io);

    const report = chock_proto.storage.verify(arrived_store, allocator, io) catch |err| {
        if (exported.fault == null) exported.fault = err;
        return exported;
    };
    exported.report = report;
    return exported;
}

pub fn exportSessions(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    to: []const u8,
) !u8 {
    std.Io.Dir.cwd().createDirPath(io, to) catch |err| {
        tty.print(.err, "chock sessions export: {s} could not be made: {s}\n", .{ to, @errorName(err) });
        return Exit.usage.code();
    };

    const sessions = if (id.len == 0) try list(arena, io, dir) else one: {
        const folded = try fold(arena, io, dir, id) orelse {
            tty.print(.err, "chock sessions export: this project has no session {s} ({s})\n", .{ id, dir });
            return Exit.usage.code();
        };
        const only = try arena.alloc(Session, 1);
        only[0] = folded;
        break :one only;
    };

    if (sessions.len == 0) {
        tty.print(.plain, "chock sessions export: this project has no sessions ({s})\n", .{dir});
        return Exit.usage.code();
    }

    var faulted: usize = 0;
    for (sessions) |one| {
        const done = try exportSession(arena, io, dir, to, one.id);
        if (done.fault != null or done.report.verdict == .broken or done.report.verdict == .undecodable) {
            faulted += 1;
            tty.print(.err, "{s}  {s}  {s}\n", .{
                done.id,
                if (done.fault) |err| @errorName(err) else "the copy did not check out",
                try chainText(arena, done.report),
            });
            continue;
        }
        tty.out(.plain, "{s}  {d} lines  {s}\n", .{ done.id, done.lines, done.path });
    }

    tty.out(.plain, "\n{s}\n", .{chain.not_a_signature});
    tty.out(
        .plain,
        "A copy proves only that the bytes which arrived hold a chain that agrees with itself.\n" ++
            "What it adds is that they are no longer only here: a rewrite of the log on this\n" ++
            "machine now disagrees with a copy this machine cannot reach.\n",
        .{},
    );

    if (faulted == 0) return Exit.finished.code();
    tty.print(
        .err,
        "\nchock sessions export: {d} of {d} {s} did not copy cleanly.\n",
        .{ faulted, sessions.len, if (sessions.len == 1) "log" else "logs" },
    );
    return Exit.faulted.code();
}

/// Copy a guest that is already quiescent on disk. The CLI cannot stop a warm
/// daemon-owned guest, but it can preserve a checkpoint left by a prior run or
/// daemon shutdown. Failure is a cold-boot fallback and never damages the
/// source checkpoint.
pub fn copyStoredGuestSnapshotForFork(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    source_id: []const u8,
    child_id: []const u8,
) bool {
    const state_dir = chock_auth.paths.stateDir(arena, env) catch return false;
    const source = session_paths.guestSnapshotPath(arena, state_dir, source_id) catch return false;
    const stat = std.Io.Dir.cwd().statFile(io, source, .{}) catch return false;
    if (stat.kind != .file or stat.size == 0) return false;

    const child = session_paths.guestSnapshotPath(arena, state_dir, child_id) catch return false;
    std.Io.Dir.copyFileAbsolute(source, child, io, .{}) catch |err| {
        std.Io.Dir.deleteFileAbsolute(io, child) catch {};
        tty.print(
            .warn,
            "chock sessions fork: the stored microVM checkpoint could not be copied: {t}\n",
            .{err},
        );
        return false;
    };
    return true;
}

pub fn reportFork(source_id: []const u8, forked: Forked, guest: bool) void {
    tty.out(.plain, "{s}\n", .{&forked.id});
    tty.print(
        .plain,
        "chock sessions fork: forked {s} at event {d}{s}{s}. Continue with:\n" ++
            "  chock run --session {s}\n",
        .{
            source_id,
            forked.source_event,
            if (forked.workspace) " with its workspace" else " with a fresh workspace",
            if (guest) " and quiescent microVM" else "",
            &forked.id,
        },
    );
}

pub fn forkSession(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    dir: []const u8,
    project_root: []const u8,
    source_id: []const u8,
    wanted: ?u64,
    forked_out: ?*Forked,
) !u8 {
    const source_path = try logPathIn(arena, dir, source_id);
    _ = std.Io.Dir.cwd().statFile(io, source_path, .{}) catch {
        tty.print(.err, "chock sessions fork: this project has no session {s} ({s})\n", .{
            source_id,
            dir,
        });
        return Exit.usage.code();
    };
    var source_backing = chock_proto.storage.JsonLines{
        .log = chock_proto.log.Log.open(io, source_path, source_id) catch |err| {
            tty.print(.err, "chock sessions fork: session {s} could not be read: {s}\n", .{
                source_id,
                @errorName(err),
            });
            return Exit.usage.code();
        },
    };
    const source = source_backing.storage();
    defer source.close(io);

    var source_lock = source.lock(io) catch |err| {
        if (err == error.Busy) {
            tty.print(.err, "chock sessions fork: session {s} is still running\n", .{source_id});
        } else {
            tty.print(.err, "chock sessions fork: session {s} could not be locked: {s}\n", .{
                source_id,
                @errorName(err),
            });
        }
        return Exit.usage.code();
    };
    defer source_lock.unlock(io) catch {};

    var verifier = try source.verifier(io);
    var replay = try source.replay(arena, io, 0);
    defer replay.deinit();

    var point: ?ForkPoint = null;
    var latest_end: ?u64 = null;
    var wanted_was_not_end = false;
    var ending: chain.Ending = .complete;
    var ending_at: u64 = 0;
    while (true) {
        const line_start = replay.at();
        const parsed = replay.next(io) catch {
            ending = .undecodable;
            ending_at = line_start;
            break;
        } orelse {
            ending = if (replay.truncated()) .torn else .complete;
            ending_at = line_start;
            break;
        };
        defer parsed.deinit();

        verifier.take(parsed.value.id, replay.line(), parsed.value.prev);
        if (parsed.value.event == .session_end) latest_end = parsed.value.id;
        const is_wanted = if (wanted) |offset| parsed.value.id == offset else true;
        if (is_wanted and parsed.value.event == .session_end) {
            point = .{
                .event = parsed.value.id,
                .after = replay.at(),
                .head = chain.of(replay.line()),
            };
        } else if (wanted != null and is_wanted) {
            wanted_was_not_end = true;
        }
    }

    const report = verifier.finish(ending, ending_at);
    if (report.verdict != .intact) {
        tty.print(.err, "chock sessions fork: session {s} is not an intact complete hash chain ({s})\n", .{
            source_id,
            @tagName(report.verdict),
        });
        return Exit.faulted.code();
    }

    const chosen = point orelse {
        if (wanted) |offset| {
            tty.print(.err, "chock sessions fork: event {d} {s}\n", .{
                offset,
                if (wanted_was_not_end) "is not a session.end event" else "does not exist",
            });
        } else {
            tty.print(.err, "chock sessions fork: session {s} has no completed turn to fork\n", .{source_id});
        }
        return Exit.usage.code();
    };

    const child_id = session_paths.newId(io);
    const child_id_text: []const u8 = &child_id;
    const child_paths = try session_paths.pathsFor(arena, env, project_root, child_id_text);
    var keep_child = false;
    defer if (!keep_child) {
        // A failed fork owns none of these, including paths `create` may have
        // made before a later path failed. Do not leave an invisible partial
        // session behind.
        std.Io.Dir.deleteFileAbsolute(io, child_paths.log) catch {};
        std.Io.Dir.cwd().deleteTree(io, child_paths.work) catch {};
        std.Io.Dir.cwd().deleteTree(io, child_paths.root) catch {};
    };
    session_paths.create(io, child_paths) catch |err| {
        tty.print(.err, "chock sessions fork: the child session directory could not be made: {s}\n", .{@errorName(err)});
        return Exit.faulted.code();
    };

    var child_file = std.Io.Dir.createFileAbsolute(io, child_paths.log, .{ .exclusive = true }) catch |err| {
        tty.print(.err, "chock sessions fork: the child log could not be made: {s}\n", .{@errorName(err)});
        return Exit.faulted.code();
    };
    defer if (child_file.handle != -1) child_file.close(io);

    var source_file = try std.Io.Dir.openFileAbsolute(io, source_path, .{});
    defer source_file.close(io);
    var copied: u64 = 0;
    var buffer: [64 * 1024]u8 = undefined;
    while (copied < chosen.after) {
        const want: usize = @intCast(@min(buffer.len, chosen.after - copied));
        const read = try source_file.readPositionalAll(io, buffer[0..want], copied);
        if (read == 0) return error.Unexpected;
        try child_file.writeStreamingAll(io, buffer[0..read]);
        copied += read;
    }
    try child_file.sync(io);
    child_file.close(io);
    child_file.handle = -1;

    var child_backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, child_paths.log, child_id_text),
    };
    const child = child_backing.storage();
    defer child.close(io);
    var child_lock = try child.lock(io);
    defer child_lock.unlock(io) catch {};
    _ = try child_lock.append(arena, io, .{ .session_fork = .{
        .source_session = source_id,
        .source_event = chosen.event,
        .source_head = &chosen.head,
    } }, std.Io.Timestamp.now(io, .real).toMilliseconds());

    const source_paths = try session_paths.pathsFor(arena, env, project_root, source_id);
    const restored_workspace = chock_workspace.checkpoint.copyForFork(
        arena,
        io,
        source_paths.work,
        child_paths.work,
        chosen.event,
    ) catch |err| {
        tty.print(.err, "chock sessions fork: the workspace checkpoint could not be copied: {s}\n", .{@errorName(err)});
        return Exit.faulted.code();
    };

    keep_child = true;
    session_paths.markProject(io, child_paths, project_root);
    const result = Forked{
        .id = child_id,
        .source_event = chosen.event,
        .latest = latest_end != null and latest_end.? == chosen.event,
        .workspace = restored_workspace,
    };
    if (forked_out) |out| {
        out.* = result;
        return Exit.finished.code();
    }
    reportFork(source_id, result, false);
    return Exit.finished.code();
}

pub const Removal = struct {
    id: []const u8,
    log_path: []const u8,
    log_bytes: u64 = 0,
    snapshot_path: []const u8 = "",
    snapshot_bytes: u64 = 0,
    has_snapshot: bool = false,
    work_path: []const u8,
    work: chock_core.cache.Size = .{},
    has_work: bool = false,
    root_path: []const u8,
    root: chock_core.cache.Size = .{},
    has_root: bool = false,

    pub fn totalBytes(self: Removal) u64 {
        return self.log_bytes + self.snapshot_bytes + self.work.bytes + self.root.bytes;
    }
};

pub fn planRemoval(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
) std.mem.Allocator.Error!?Removal {
    return planRemovalWithSnapshots(allocator, io, dir, null, id);
}

pub fn planRemovalWithSnapshots(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    state_dir: ?[]const u8,
    id: []const u8,
) std.mem.Allocator.Error!?Removal {
    std.debug.assert(session_paths.isValidId(id));

    const log_path = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ log_suffix, .{ dir, id });
    const stat = std.Io.Dir.cwd().statFile(io, log_path, .{}) catch return null;

    var plan = Removal{
        .id = try allocator.dupe(u8, id),
        .log_path = log_path,
        .log_bytes = stat.size,
        .work_path = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ work_suffix, .{ dir, id }),
        .root_path = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ root_suffix, .{ dir, id }),
    };

    if (state_dir) |state_path| {
        plan.snapshot_path = try session_paths.guestSnapshotPath(allocator, state_path, id);
        if (std.Io.Dir.cwd().statFile(io, plan.snapshot_path, .{})) |snapshot| {
            if (snapshot.kind == .file) {
                plan.has_snapshot = true;
                plan.snapshot_bytes = snapshot.size;
            }
        } else |_| {}
    }

    plan.has_work = chock_core.cache.exists(io, plan.work_path);
    if (plan.has_work) {
        plan.work = chock_core.cache.measure(allocator, io, plan.work_path, std.math.maxInt(u64));
    }
    plan.has_root = chock_core.cache.exists(io, plan.root_path);
    if (plan.has_root) {
        plan.root = chock_core.cache.measure(allocator, io, plan.root_path, std.math.maxInt(u64));
    }
    return plan;
}

pub fn removalText(
    allocator: std.mem.Allocator,
    one: Session,
    plan: Removal,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    var time_buffer: [time_text_bytes]u8 = undefined;
    try text.print(allocator, "\nchock sessions: this would remove one session and everything it owns.\n\n", .{});
    try text.print(allocator, "  session  {s}\n", .{one.id});
    try text.print(allocator, "  started  {s}\n", .{timeText(&time_buffer, one.started_ms)});
    try text.print(allocator, "  state    {s}\n", .{stateText(one)});
    try text.print(allocator, "  model    {s}\n", .{try modelText(allocator, one)});
    try text.print(allocator, "  {d} {s}, {s}\n", .{
        one.spend.turns,
        turnWord(one.spend.turns),
        try usage_cmd.costText(allocator, one.spend),
    });

    try text.print(allocator, "\n  the log             {s}  {d} bytes\n", .{ plan.log_path, plan.log_bytes });
    if (plan.has_snapshot) {
        try text.print(allocator, "  its VM checkpoint   {s}  {d} bytes\n", .{
            plan.snapshot_path,
            plan.snapshot_bytes,
        });
    }
    if (plan.has_work) {
        try text.print(allocator, "  its workspace       {s}  {d} bytes in {d} files\n", .{
            plan.work_path,
            plan.work.bytes,
            plan.work.files,
        });
    }
    if (plan.has_root) {
        try text.print(allocator, "  its sandbox root    {s}  {d} bytes in {d} files\n", .{
            plan.root_path,
            plan.root.bytes,
            plan.root.files,
        });
    }

    try text.appendSlice(
        allocator,
        "\nThe log is the only record of what this agent did. Nothing else holds a copy,\n" ++
            "and no step makes it again.\n",
    );
    if (plan.has_work) {
        try text.appendSlice(
            allocator,
            "The workspace goes too. Take what you want out of it first.\n",
        );
    }
    try text.appendSlice(allocator, "\nRemove it? [y/N] ");
    return text.toOwnedSlice(allocator);
}

pub fn remove(io: std.Io, plan: Removal) RemoveError!void {
    if (plan.has_snapshot) {
        std.Io.Dir.deleteFileAbsolute(io, plan.snapshot_path) catch return error.CheckpointKept;
    }
    if (plan.has_work) {
        std.Io.Dir.cwd().deleteTree(io, plan.work_path) catch return error.WorkspaceKept;
    }
    if (plan.has_root) {
        std.Io.Dir.cwd().deleteTree(io, plan.root_path) catch return error.SandboxRootKept;
    }
    std.Io.Dir.cwd().deleteTree(io, plan.log_path) catch return error.LogKept;
}

pub fn agreed(io: std.Io, console: approval.Console, question: []const u8) bool {
    approval.writeFiltered(console, io, question);

    var line: [approval.max_answer_bytes]u8 = undefined;
    var filled: usize = 0;
    while (filled < line.len) {
        switch (console.read(io, line[filled..], answer_timeout_ms)) {
            .bytes => |count| {
                if (count == 0) return false;
                const before = filled;
                filled += count;
                const at = std.mem.indexOfScalar(u8, line[before..filled], '\n') orelse continue;
                return approval.saysYes(line[0 .. before + at]);
            },
            .idle, .ended, .canceled => return false,
        }
    }
    return false;
}

pub fn removeSession(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    console: approval.Console,
    ask: bool,
    dir: []const u8,
    project_root: []const u8,
    id: []const u8,
) !u8 {
    if (!session_paths.isValidId(id)) {
        tty.print(.err, "chock sessions remove: \"{s}\" is not a session identifier\n", .{id});
        return Exit.usage.code();
    }

    const one = try fold(arena, io, dir, id) orelse {
        tty.print(.err, "chock sessions remove: this project has no session {s} ({s})\n", .{ id, dir });
        return Exit.usage.code();
    };

    if (one.live != .idle) {
        printLiveRefusal(one);
        return Exit.usage.code();
    }

    const state_dir: ?[]const u8 = chock_auth.paths.stateDir(arena, env) catch null;
    const plan = try planRemovalWithSnapshots(arena, io, dir, state_dir, id) orelse {
        tty.print(.err, "chock sessions remove: this project has no session {s} ({s})\n", .{ id, dir });
        return Exit.usage.code();
    };

    if (ask) {
        const question = try removalText(arena, one, plan);
        if (!agreed(io, console, question)) {
            tty.print(.warn, "\nchock sessions: nothing was removed.\n", .{});
            return Exit.refused.code();
        }
    }

    return finishRemoval(arena, io, env, project_root, &.{plan});
}

pub fn printLiveRefusal(one: Session) void {
    switch (one.live) {
        .live => tty.print(
            .warn,
            "chock sessions remove: {s} is running now, so it was not removed. Its log's " ++
                "lock is held, which is what says a process still owns this session.\n",
            .{one.id},
        ),
        .unknown => tty.print(
            .warn,
            "chock sessions remove: {s} was not removed, because its log's lock could not be " ++
                "tested and so this cannot tell whether it is running.\n",
            .{one.id},
        ),
        .idle => unreachable,
    }
}

pub fn finishRemoval(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    plans: []const Removal,
) !u8 {
    var removed: usize = 0;
    var went: u64 = 0;
    var took_a_workspace = false;
    for (plans) |plan| {
        if (plan.has_work) took_a_workspace = true;
        remove(io, plan) catch |err| {
            tty.print(
                .warn,
                "chock sessions: {s} was not fully removed: {s}. The log is still there, " ++
                    "so what is left on disk can still be explained.\n",
                .{ plan.id, @errorName(err) },
            );
            continue;
        };
        removed += 1;
        went += plan.totalBytes();
    }

    if (took_a_workspace) workspace_cmd.pruneWorktrees(arena, io, env, project_root);

    tty.print(.plain, "chock sessions: removed {d} of {d} {s}, {d} bytes\n", .{
        removed,
        plans.len,
        if (plans.len == 1) "session" else "sessions",
        went,
    });
    if (removed == 0) return Exit.usage.code();
    return Exit.finished.code();
}

pub fn prunable(
    allocator: std.mem.Allocator,
    sessions: []const Session,
    now_ms: u64,
    older_than_days: u32,
) std.mem.Allocator.Error![]Session {
    const window = @as(u64, older_than_days) * day_ms;
    var found: std.ArrayList(Session) = .empty;
    for (sessions) |one| {
        if (one.live != .idle) continue;
        if (one.started_ms +| window > now_ms) continue;
        try found.append(allocator, one);
    }
    return found.toOwnedSlice(allocator);
}

pub fn pruneSessions(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    console: approval.Console,
    ask: bool,
    dir: []const u8,
    project_root: []const u8,
    now_ms: u64,
    older_than_days: u32,
) !u8 {
    const sessions = try list(arena, io, dir);
    const going = try prunable(arena, sessions, now_ms, older_than_days);
    const state_dir: ?[]const u8 = chock_auth.paths.stateDir(arena, env) catch null;

    if (going.len == 0) {
        tty.print(
            .warn,
            "chock sessions prune: no session of this project is more than {d} days old " ++
                "and not running ({s})\n",
            .{ older_than_days, dir },
        );
        return Exit.usage.code();
    }

    tty.out(.plain, "chock sessions prune: this would remove {d} of {d} {s}, all of them\n", .{
        going.len,
        sessions.len,
        if (sessions.len == 1) "session" else "sessions",
    });
    tty.out(.plain, "more than {d} days old and none of them running.\n\n", .{older_than_days});

    var plans: std.ArrayList(Removal) = .empty;
    var total: u64 = 0;
    for (going) |one| {
        const plan = try planRemovalWithSnapshots(arena, io, dir, state_dir, one.id) orelse continue;
        total += plan.totalBytes();
        try plans.append(arena, plan);

        var time_buffer: [time_text_bytes]u8 = undefined;
        tty.out(.plain, "  {s}  {s}  {s}  {d} bytes{s}\n", .{
            one.id,
            timeText(&time_buffer, one.started_ms),
            stateText(one),
            plan.totalBytes(),
            if (plan.has_work) "  (holds a workspace)" else "",
        });
    }

    tty.out(
        .plain,
        "\n{d} bytes in all. Every log listed above is the only record of what that agent did.\n",
        .{total},
    );

    if (ask) {
        if (!agreed(io, console, "\nRemove them all? [y/N] ")) {
            tty.print(.warn, "\nchock sessions: nothing was removed.\n", .{});
            return Exit.refused.code();
        }
    }

    return finishRemoval(arena, io, env, project_root, plans.items);
}

test "a CLI fork copies a stored guest checkpoint without consuming its source" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const state_home = try scratchDir(arena, &tmp, "state");
    var env = std.process.Environ.Map.init(arena);
    try env.put("XDG_STATE_HOME", state_home);

    const state_dir = try chock_auth.paths.stateDir(arena, &env);
    try std.Io.Dir.cwd().createDirPath(io, state_dir);
    const source_id = "01JQ" ++ @as([22]u8, @splat('C'));
    const child_id = "01JQ" ++ @as([22]u8, @splat('D'));
    const source = try session_paths.guestSnapshotPath(arena, state_dir, source_id);
    const child = try session_paths.guestSnapshotPath(arena, state_dir, child_id);
    var snapshot = try std.Io.Dir.createFileAbsolute(io, source, .{ .exclusive = true });
    try snapshot.writeStreamingAll(io, "quiescent guest");
    snapshot.close(io);

    try testing.expect(copyStoredGuestSnapshotForFork(arena, io, &env, source_id, child_id));
    const source_bytes = try std.Io.Dir.readFileAlloc(.cwd(), io, source, arena, .limited(64));
    const child_bytes = try std.Io.Dir.readFileAlloc(.cwd(), io, child, arena, .limited(64));
    try testing.expectEqualStrings("quiescent guest", source_bytes);
    try testing.expectEqualStrings(source_bytes, child_bytes);
}

test "a failed fork removes every path made for its child" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const state_home = try scratchDir(arena, &tmp, "state");
    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);

    var env = std.process.Environ.Map.init(arena);
    try env.put("XDG_STATE_HOME", state_home);

    const source_id = "01JQ" ++ @as([22]u8, @splat('F'));
    const source_paths = try session_paths.pathsFor(arena, &env, project, source_id);
    try session_paths.create(io, source_paths);
    try makeLog(arena, io, source_paths.dir, source_id, &.{
        .{ .message = .{ .role = .user, .content = &.{.{ .text = "fork this" }} } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    });

    var source_backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, source_paths.log, source_id),
    };
    const source = source_backing.storage();
    defer source.close(io);
    var replay = try source.replay(arena, io, 0);
    defer replay.deinit();
    var end_at: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .session_end) end_at = parsed.value.id;
    }

    const checkpoint = try std.fmt.allocPrint(
        arena,
        "{s}/checkpoints/{d}",
        .{ source_paths.work, end_at.? },
    );
    try std.Io.Dir.cwd().createDirPath(io, checkpoint);
    const unsupported = try std.fmt.allocPrintSentinel(arena, "{s}/named-pipe", .{checkpoint}, 0);
    const made = std.os.linux.mknod(unsupported.ptr, std.os.linux.S.IFIFO | 0o600, 0);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(made));

    var output: tty.Capture = undefined;
    output.start(io, testing.allocator);
    defer output.stop(io);
    try testing.expectEqual(
        Exit.faulted.code(),
        try forkSession(arena, io, &env, source_paths.dir, project, source_id, null, null),
    );

    var dir = try std.Io.Dir.openDirAbsolute(io, source_paths.dir, .{ .iterate = true });
    defer dir.close(io);
    var entries = dir.iterate();
    var count: usize = 0;
    while (try entries.next(io)) |entry| {
        count += 1;
        try testing.expect(std.mem.startsWith(u8, entry.name, source_id));
    }
    try testing.expectEqual(@as(usize, 3), count);
}

test "a historical fork is not reported as the latest checkpoint" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const state_home = try scratchDir(arena, &tmp, "state");
    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);
    var env = std.process.Environ.Map.init(arena);
    try env.put("XDG_STATE_HOME", state_home);

    const source_id = "01JQ" ++ @as([22]u8, @splat('H'));
    const paths = try session_paths.pathsFor(arena, &env, project, source_id);
    try session_paths.create(io, paths);
    try makeLog(arena, io, paths.dir, source_id, &.{
        .{ .message = .{ .role = .user, .content = &.{.{ .text = "first" }} } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
        .{ .message = .{ .role = .user, .content = &.{.{ .text = "second" }} } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    });

    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, paths.log, source_id),
    };
    const store = backing.storage();
    var replay = try store.replay(arena, io, 0);
    var first_end: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .session_end) {
            first_end = parsed.value.id;
            break;
        }
    }
    replay.deinit();
    store.close(io);

    const checkpoint = try std.fmt.allocPrint(arena, "{s}/checkpoints/{d}", .{ paths.work, first_end.? });
    try std.Io.Dir.cwd().createDirPath(io, checkpoint);
    const marker = try std.fs.path.join(arena, &.{ checkpoint, "chosen-turn" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = marker, .data = "first\n" });

    var output: tty.Capture = undefined;
    output.start(io, testing.allocator);
    defer output.stop(io);
    var forked: Forked = undefined;
    try testing.expectEqual(
        Exit.finished.code(),
        try forkSession(arena, io, &env, paths.dir, project, source_id, first_end.?, &forked),
    );
    try testing.expectEqual(first_end.?, forked.source_event);
    try testing.expect(!forked.latest);
    try testing.expect(forked.workspace);
    const child_paths = try session_paths.pathsFor(arena, &env, project, &forked.id);
    const restored_marker = try std.fs.path.join(arena, &.{ child_paths.work, chock_workspace.checkpoint.restore_leaf, "chosen-turn" });
    const restored = try std.Io.Dir.readFileAlloc(.cwd(), io, restored_marker, arena, .limited(32));
    try testing.expectEqualStrings("first\n", restored);
}

test "a live session is never removable, and the refusal is not an exit of zero" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    _ = try makeWorkspace(arena, testing.io, dir, id);

    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(testing.io, project, .default_dir);
    var env = std.process.Environ.Map.init(arena);

    var fake = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"y\n"} };
    defer fake.deinit();

    var owner = try chock_proto.log.Log.open(testing.io, path, id);
    var held = try owner.lock(testing.io);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const code = try removeSession(arena, testing.io, &env, fake.console(), true, dir, project, id);
    try testing.expect(code != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, said.err(), id) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "running now") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "lock") != null);
    try testing.expectEqualStrings("", said.out());
    said.clear();
    try testing.expectEqual(@as(usize, 0), fake.reads);

    _ = try std.Io.Dir.cwd().statFile(testing.io, path, .{});
    const work = try std.fmt.allocPrint(arena, "{s}/{s}" ++ work_suffix, .{ dir, id });
    try testing.expect(chock_core.cache.exists(testing.io, work));

    try held.unlock(testing.io);
    owner.close(testing.io);
    fake.reads = 0;
    try testing.expectEqual(
        Exit.finished.code(),
        try removeSession(arena, testing.io, &env, fake.console(), true, dir, project, id),
    );
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, path, .{}),
    );
}

test "removing a session takes its workspace and its sandbox root, and takes the log last" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");
    const state_dir = try scratchDir(arena, &tmp, "state");
    try std.Io.Dir.createDirAbsolute(testing.io, state_dir, .default_dir);

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    const wrote = try makeWorkspace(arena, testing.io, dir, id);
    const root = try std.fmt.allocPrint(arena, "{s}/{s}" ++ root_suffix, .{ dir, id });
    try std.Io.Dir.createDirAbsolute(testing.io, root, .default_dir);
    const snapshot = try session_paths.guestSnapshotPath(arena, state_dir, id);
    var snapshot_file = try std.Io.Dir.createFileAbsolute(testing.io, snapshot, .{});
    try snapshot_file.writeStreamingAll(testing.io, "saved guest");
    snapshot_file.close(testing.io);

    const plan = (try planRemovalWithSnapshots(arena, testing.io, dir, state_dir, id)).?;
    try testing.expect(plan.has_snapshot);
    try testing.expect(plan.has_work);
    try testing.expect(plan.has_root);
    try testing.expectEqual(@as(u64, 10), plan.work.bytes);
    try testing.expect(plan.log_bytes != 0);
    try testing.expect(plan.totalBytes() > plan.log_bytes);

    try remove(testing.io, plan);

    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, wrote, .{}));
    try testing.expect(!chock_core.cache.exists(testing.io, plan.work_path));
    try testing.expect(!chock_core.cache.exists(testing.io, plan.root_path));
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, snapshot, .{}));
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, plan.log_path, .{}),
    );
    try testing.expectEqual(@as(usize, 0), (try list(arena, testing.io, dir)).len);
}

test "a removal that cannot take the workspace keeps the log, so nothing is left unexplained" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    var plan = (try planRemoval(arena, testing.io, dir, id)).?;

    plan.has_work = true;
    plan.work_path = try std.fmt.allocPrint(arena, "{s}/inside-a-file", .{plan.log_path});

    try testing.expectError(error.WorkspaceKept, remove(testing.io, plan));

    _ = try std.Io.Dir.cwd().statFile(testing.io, plan.log_path, .{});
    try testing.expectEqual(@as(usize, 1), (try list(arena, testing.io, dir)).len);
}

test "the question names what will go and says the log is the only copy, and only yes removes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01K2F2DKG0" ++ @as([16]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{
        .{ .usage = .{ .model = "claude-opus-5", .cost = .free } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    });
    _ = try makeWorkspace(arena, testing.io, dir, id);

    const one = (try fold(arena, testing.io, dir, id)).?;
    const plan = (try planRemoval(arena, testing.io, dir, id)).?;
    const question = try removalText(arena, one, plan);

    try testing.expect(std.mem.indexOf(u8, question, id) != null);
    try testing.expect(std.mem.indexOf(u8, question, "2025-08-12 12:00 UTC") != null);
    try testing.expect(std.mem.indexOf(u8, question, "claude-opus-5") != null);
    try testing.expect(std.mem.indexOf(u8, question, plan.log_path) != null);
    try testing.expect(std.mem.indexOf(u8, question, plan.work_path) != null);
    try testing.expect(std.mem.indexOf(u8, question, "only record") != null);
    try testing.expect(std.mem.indexOf(u8, question, "Take what you want out of it") != null);
    try testing.expect(std.mem.endsWith(u8, question, "[y/N] "));

    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(testing.io, project, .default_dir);
    var env = std.process.Environ.Map.init(arena);

    var wrote: tty.Capture = undefined;
    wrote.start(testing.io, testing.allocator);
    defer wrote.stop(testing.io);

    const refusals = [_][]const u8{ "n\n", "\n", "sure\n", "yes please\n" };
    for (refusals) |said| {
        var no = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{said} };
        defer no.deinit();
        const code = try removeSession(arena, testing.io, &env, no.console(), true, dir, project, id);
        try testing.expectEqual(Exit.refused.code(), code);
        try testing.expect(std.mem.indexOf(u8, no.shown.items, "only record") != null);
        _ = try std.Io.Dir.cwd().statFile(testing.io, plan.log_path, .{});
    }

    var nobody = FakeConsole{ .gpa = arena, .replies = &.{.ended} };
    defer nobody.deinit();
    try testing.expectEqual(
        Exit.refused.code(),
        try removeSession(arena, testing.io, &env, nobody.console(), true, dir, project, id),
    );
    _ = try std.Io.Dir.cwd().statFile(testing.io, plan.log_path, .{});

    try testing.expect(std.mem.indexOf(u8, wrote.err(), "nothing was removed") != null);

    wrote.clear();
    var yes = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"Y\n"} };
    defer yes.deinit();
    try testing.expectEqual(
        Exit.finished.code(),
        try removeSession(arena, testing.io, &env, yes.console(), true, dir, project, id),
    );
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, plan.log_path, .{}),
    );
    try testing.expect(std.mem.indexOf(u8, wrote.err(), "removed 1 of 1") != null);
}

test "asking about a session this project never had removes nothing and creates no log" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");
    try std.Io.Dir.createDirAbsolute(testing.io, dir, .default_dir);

    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(testing.io, project, .default_dir);
    var env = std.process.Environ.Map.init(arena);

    const never = "01JQ" ++ @as([22]u8, @splat('Z'));
    try testing.expectEqual(@as(?Session, null), try fold(arena, testing.io, dir, never));
    try testing.expectEqual(@as(?Removal, null), try planRemoval(arena, testing.io, dir, never));

    const path = try std.fmt.allocPrint(arena, "{s}/{s}" ++ log_suffix, .{ dir, never });
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, path, .{}),
    );

    var fake = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"y\n"} };
    defer fake.deinit();

    var wrote: tty.Capture = undefined;
    wrote.start(testing.io, testing.allocator);
    defer wrote.stop(testing.io);

    try testing.expect((try removeSession(
        arena,
        testing.io,
        &env,
        fake.console(),
        true,
        dir,
        project,
        never,
    )) != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, wrote.err(), never) != null);
    try testing.expect(std.mem.indexOf(u8, wrote.err(), dir) != null);

    wrote.clear();
    try testing.expect((try removeSession(
        arena,
        testing.io,
        &env,
        fake.console(),
        true,
        dir,
        project,
        "../../etc/passwd",
    )) != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, wrote.err(), "not a session identifier") != null);
    try testing.expectEqualStrings("", wrote.out());

    try testing.expectEqual(@as(usize, 0), fake.reads);
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, path, .{}),
    );
}

test "a retention row in the org bundle refuses a removal, and --yes does not answer it" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const keeps = try retentionBundle(arena,
        \\ .subject = "ross@example.org",
        \\ .rules = .{ .{ .action = "session.remove", .decision = .deny } },
    );

    const why = (try retentionRefusal(arena, keeps.rules, remove_action)).?;
    try testing.expect(std.mem.indexOf(u8, why, "requires session logs to be kept") != null);
    try testing.expect(std.mem.indexOf(u8, why, remove_action) != null);
    try testing.expect(std.mem.indexOf(u8, why, "--yes does not answer this") != null);

    try testing.expectEqual(
        @as(?[]const u8, null),
        try retentionRefusal(arena, keeps.rules, prune_action),
    );

    const no_sweeping = try retentionBundle(arena,
        \\ .rules = .{ .{ .action = "session.prune", .decision = .deny } },
    );
    try testing.expect((try retentionRefusal(arena, no_sweeping.rules, prune_action)) != null);
    try testing.expectEqual(
        @as(?[]const u8, null),
        try retentionRefusal(arena, no_sweeping.rules, remove_action),
    );

    const keeps_everything = try retentionBundle(arena,
        \\ .rules = .{ .{ .action = "session.*", .decision = .deny } },
    );
    try testing.expect((try retentionRefusal(arena, keeps_everything.rules, remove_action)) != null);
    try testing.expect((try retentionRefusal(arena, keeps_everything.rules, prune_action)) != null);
}

test "a retention row keeps binding after the bundle it came in has expired" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const stale = try retentionBundle(arena,
        \\ .expires_ms = 5000,
        \\ .rules = .{ .{ .action = "session.remove", .decision = .deny } },
    );
    try testing.expect(stale.expiredAt(std.math.maxInt(i64)));
    try testing.expect((try retentionRefusal(arena, stale.rules, remove_action)) != null);
}

test "a retention row narrowed to one agent kind is read for the kind a person's session runs under" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const for_main = try retentionBundle(arena,
        \\ .rules = .{ .{ .agent_kind = "main", .action = "session.remove", .decision = .deny } },
    );
    try testing.expect((try retentionRefusal(arena, for_main.rules, remove_action)) != null);

    const for_somebody_else = try retentionBundle(arena,
        \\ .rules = .{ .{ .agent_kind = "reviewer", .action = "session.remove", .decision = .deny } },
    );
    try testing.expectEqual(
        @as(?[]const u8, null),
        try retentionRefusal(arena, for_somebody_else.rules, remove_action),
    );
    try testing.expectEqualStrings("main", retention_kind);
}

test "the org bundle is a command line option here too, and it takes a path" {
    const with_bundle = try parseOptions(&.{
        "remove",       "01JQ" ++ @as([22]u8, @splat('A')),
        "--org-bundle", "/somewhere/org-policy.zon",
    });
    try testing.expectEqualStrings("/somewhere/org-policy.zon", with_bundle.org_bundle.?);

    try testing.expectEqual(@as(?[]const u8, null), (try parseOptions(&.{})).org_bundle);
    try testing.expectError(error.BadArguments, parseOptions(&.{ "prune", "--org-bundle" }));
}

test "an exported log is byte for byte the original, and verifies as the copy" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const dir = try std.fmt.allocPrint(arena, "{s}/sessions", .{root});
    const to = try std.fmt.allocPrint(arena, "{s}/audit", .{root});
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().createDirPath(io, to);

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    {
        var backing = chock_proto.storage.JsonLines{
            .log = try chock_proto.log.Log.open(io, log_path, id),
        };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        _ = try locked.append(arena, io, .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } }, 1000);
        _ = try locked.append(arena, io, .{
            .session_end = .{ .reason = .finished, .detail = "" },
        }, 2000);
        try locked.unlock(io);
    }

    const done = try exportSession(arena, io, dir, to, id);
    try testing.expectEqual(@as(?anyerror, null), done.fault);
    try testing.expectEqual(@as(u64, 3), done.lines);
    try testing.expectEqual(chain.Verdict.intact, done.report.verdict);

    const original = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, done.path, arena, .limited(1 << 20));
    try testing.expectEqualStrings(original, copy);
}

test "exporting a log takes nothing away and leaves its lock free" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const dir = try std.fmt.allocPrint(arena, "{s}/sessions", .{root});
    const to = try std.fmt.allocPrint(arena, "{s}/audit", .{root});
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().createDirPath(io, to);

    const id = "01JQ" ++ @as([22]u8, @splat('B'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, log_path, id),
    };
    const store = backing.storage();
    defer store.close(io);
    {
        var locked = try store.lock(io);
        _ = try locked.append(arena, io, .{
            .session_end = .{ .reason = .finished, .detail = "" },
        }, 1000);
        try locked.unlock(io);
    }
    const before = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));

    _ = try exportSession(arena, io, dir, to, id);

    const after = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    try testing.expectEqualStrings(before, after);
    var locked = try store.lock(io);
    try locked.unlock(io);
}

test "a log somebody edited exports, and the copy says it was edited" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const dir = try std.fmt.allocPrint(arena, "{s}/sessions", .{root});
    const to = try std.fmt.allocPrint(arena, "{s}/audit", .{root});
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().createDirPath(io, to);

    const id = "01JQ" ++ @as([22]u8, @splat('C'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    {
        var backing = chock_proto.storage.JsonLines{
            .log = try chock_proto.log.Log.open(io, log_path, id),
        };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        for (0..3) |turn| {
            _ = try locked.append(arena, io, .{
                .session_end = .{ .reason = .finished, .detail = "" },
            }, @intCast(1000 + turn));
        }
        try locked.unlock(io);
    }

    const whole = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    const at = std.mem.indexOf(u8, whole, "\"detail\":\"\"").?;
    const edited = try std.mem.concat(arena, u8, &.{
        whole[0..at],
        "\"detail\":\"x\"",
        whole[at + "\"detail\":\"\"".len ..],
    });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = log_path, .data = edited });

    const done = try exportSession(arena, io, dir, to, id);
    try testing.expectEqual(chain.Verdict.broken, done.report.verdict);
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, done.path, arena, .limited(1 << 20));
    try testing.expectEqualStrings(edited, copy);
}
