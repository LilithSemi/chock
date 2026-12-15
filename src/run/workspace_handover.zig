//! What becomes of the workspace when a session ends. A clean ending removes
//! it, a handover gives it to the next owner, and every other ending keeps it.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_workspace = @import("chock-workspace");

const handover = @import("../handover.zig");
const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const run = @import("../run.zig");
const Applied = run.Applied;
const Hardening = run.Hardening;
const StartError = run.StartError;
const exitWithApply = run.exitWithApply;
const busy_detail = run.busy_detail;
const start = run.start;
const ShippingReport = @import("sinks.zig").ShippingReport;

const testing = std.testing;
const makeGitProject = @import("testing.zig").makeGitProject;

pub const Cleanup = enum {
    remove,
    keep,
    hand_on,
};

pub fn cleanupFor(session_exit: ?Exit, applied: Applied) Cleanup {
    const ended = session_exit orelse return .keep;
    if (ended == .handed_over) return .hand_on;
    if (ended != .finished) return .keep;
    return switch (applied) {
        .nothing_to_apply, .landed => .remove,
        .uncommitted, .refused, .failed => .keep,
    };
}

pub fn releaseOnFailure(adopted: bool) Cleanup {
    return if (adopted) .keep else .remove;
}

pub fn handedOver(outcome: anyerror!Exit) bool {
    const ended = outcome catch return false;
    return ended == .handed_over;
}

pub fn takeDownWorkspace(
    workspace: *chock_workspace.Workspace,
    cleanup: Cleanup,
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    scratch_path: []const u8,
) void {
    var close_diag: ?chock_workspace.Diagnostic = null;
    switch (cleanup) {
        .remove => workspace.close(arena, io, env, &close_diag) catch |err| {
            if (close_diag) |*fault| {
                tty.print(.err, "chock run: the workspace at {s} could not be removed: {f}\n", .{
                    scratch_path,
                    fault,
                });
            } else {
                tty.print(.err, "chock run: the workspace at {s} could not be removed: {s}\n", .{
                    scratch_path,
                    @errorName(err),
                });
            }
        },
        .keep => {
            reportKeptWorkspace(workspace.workPath());
            workspace.keep(arena);
        },
        .hand_on => {
            tty.detail("chock run: the workspace stays for the next owner: {s}\n", .{workspace.workPath()});
            workspace.keep(arena);
        },
    }
}

pub fn reportKeptWorkspace(path: []const u8) void {
    tty.print(
        .warn,
        "chock run: this session did not end cleanly, so its workspace is kept:\n" ++
            "           {s}\n" ++
            "chock run: whatever the agent wrote is still there. `chock workspace` lists every\n" ++
            "           kept workspace of this project with its size, and `chock workspace clear`\n" ++
            "           removes them.\n",
        .{path},
    );
}

pub fn takenOver(
    gpa: std.mem.Allocator,
    io: std.Io,
    arena: std.mem.Allocator,
    log_path: [:0]const u8,
    work_path: []const u8,
) ?struct {
    attempt: [session_paths.id_length]u8,
    kind: chock_workspace.KindTag,
    base_commit: []const u8,
} {
    _ = std.Io.Dir.cwd().statFile(io, log_path, .{}) catch return null;
    const log = chock_proto.log.Log.open(io, log_path, "") catch return null;
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var replay = store.replay(gpa, io, 0) catch return null;
    defer replay.deinit();

    var handed_over = false;
    var ended_at: u64 = 0;
    var opened_at: ?u64 = null;
    var attempt: [session_paths.id_length]u8 = undefined;
    var kind: chock_workspace.KindTag = .worktree;
    var base_buffer: [128]u8 = undefined;
    var base_len: usize = 0;

    while (replay.next(io) catch null) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_end => |end| {
                handed_over = end.reason == .handed_over;
                ended_at = parsed.value.id;
            },
            .workspace_open => |opened| {
                if (opened.attempt.len != session_paths.id_length) continue;
                if (!session_paths.isValidId(opened.attempt)) continue;
                if (opened.base_commit.len > base_buffer.len) continue;
                @memcpy(&attempt, opened.attempt);
                kind = switch (opened.kind) {
                    .worktree => .worktree,
                    .overlay => .overlay,
                    .unknown => {
                        opened_at = null;
                        continue;
                    },
                };
                @memcpy(base_buffer[0..opened.base_commit.len], opened.base_commit);
                base_len = opened.base_commit.len;
                opened_at = parsed.value.id;
            },
            else => {},
        }
    }

    if (!handed_over) return null;
    const opened = opened_at orelse return null;
    if (opened > ended_at) return null;

    const path = switch (kind) {
        .worktree => std.fs.path.join(arena, &.{ work_path, &attempt }) catch return null,
        // Overlay backings use the session work directory itself. The attempt
        // identifier belongs to the log, but unlike a Git worktree it is not
        // another path component.
        .overlay => std.fs.path.join(arena, &.{ work_path, "upper" }) catch return null,
    };
    var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return null;
    dir.close(io);

    const base_commit = arena.dupe(u8, base_buffer[0..base_len]) catch return null;
    return .{ .attempt = attempt, .kind = kind, .base_commit = base_commit };
}

pub fn recordWorkspace(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    workspace: *const chock_workspace.Workspace,
    attempt: []const u8,
) !void {
    var locked = try storage.lock(io);
    defer locked.unlock(io) catch {};
    _ = try locked.append(gpa, io, .{
        .workspace_open = .{
            .kind = switch (workspace.kind) {
                .worktree => .worktree,
                .overlay => .overlay,
            },
            .attempt = attempt,
            .path = workspace.workPath(),
            .base_commit = switch (workspace.kind) {
                .worktree => |wt| wt.base_commit,
                .overlay => "",
            },
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds());
}

pub fn recordSandbox(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    attempt: []const u8,
    hardening: Hardening,
) StartError!void {
    var locked = storage.lock(io) catch |err| return reportSandboxRecord(err);
    defer locked.unlock(io) catch {};
    _ = locked.append(gpa, io, .{
        .sandbox_open = .{
            .attempt = attempt,
            .write_execute = switch (hardening.rule) {
                .strict => .strict,
                .relaxed => .relaxed,
            },
            .decision = @tagName(hardening.decision),
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| return reportSandboxRecord(err);
}

pub fn reportSandboxRecord(err: anyerror) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (err == error.Busy) {
        tty.print(.err, "chock run: {s}\n", .{busy_detail});
        return error.Reported;
    }
    tty.print(
        .err,
        "chock run: the sandbox this run built could not be written to the log: {s}. A session " ++
            "that cannot say which layers it ran with is one nobody can audit afterwards.\n",
        .{@errorName(err)},
    );
    return error.Reported;
}

pub fn writeHandoverLog(
    gpa: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    id: []const u8,
    attempt: []const u8,
    base_commit: []const u8,
    reason: ?chock_proto.event.SessionEndReason,
) !void {
    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};
    _ = try locked.append(gpa, io, .{ .session_start = .{
        .agent_kind = "main",
        .model_alias = "local",
        .parent_session = "",
    } }, 1);
    _ = try locked.append(gpa, io, .{ .workspace_open = .{
        .kind = .worktree,
        .attempt = attempt,
        .path = "/state/somewhere",
        .base_commit = base_commit,
    } }, 2);
    if (reason) |ended| {
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = ended, .detail = "" } }, 3);
    }
}

test "the next owner finds the handed over workspace in the log, and takes nothing else" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    const base_commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    try std.Io.Dir.createDirAbsolute(io, work, .default_dir);

    try writeHandoverLog(gpa, io, log_path, id, attempt, base_commit, .handed_over);

    try testing.expect(takenOver(gpa, io, arena, log_path, work) == null);

    const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, attempt });
    try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqualStrings(attempt, &taken.attempt);
    try testing.expectEqual(chock_workspace.KindTag.worktree, taken.kind);
    try testing.expectEqualStrings(base_commit, taken.base_commit);
}

test "the next owner finds a handed over overlay workspace" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];
    const id = "01JQ" ++ @as([22]u8, @splat('O'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('P'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    const upper = try std.fmt.allocPrint(arena, "{s}/upper", .{work});
    try std.Io.Dir.cwd().createDirPath(io, upper);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    _ = try locked.append(gpa, io, .{ .workspace_open = .{
        .kind = .overlay,
        .attempt = attempt,
        .path = upper,
        .base_commit = "",
    } }, 1);
    _ = try locked.append(gpa, io, .{ .session_end = .{
        .reason = .handed_over,
        .detail = "",
    } }, 2);
    try locked.unlock(io);

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqual(chock_workspace.KindTag.overlay, taken.kind);
    try testing.expectEqualStrings(attempt, &taken.attempt);
    try testing.expectEqualStrings("", taken.base_commit);
}

test "a workspace opened after the handover belongs to the owner that came next" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const first_attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    const second_attempt = "01JQ" ++ @as([22]u8, @splat('C'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    try std.Io.Dir.createDirAbsolute(io, work, .default_dir);
    for ([_][]const u8{ first_attempt, second_attempt }) |one| {
        const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, one });
        try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);
    }

    {
        const log = try chock_proto.log.Log.open(io, log_path, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .workspace_open = .{
            .kind = .worktree,
            .attempt = first_attempt,
            .path = "/state/a",
            .base_commit = "aaaa",
        } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{
            .reason = .handed_over,
            .detail = "",
        } }, 2);
    }

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqualStrings(first_attempt, &taken.attempt);

    {
        const log = try chock_proto.log.Log.open(io, log_path, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .workspace_open = .{
            .kind = .worktree,
            .attempt = second_attempt,
            .path = "/state/b",
            .base_commit = "bbbb",
        } }, 3);
    }

    try testing.expect(takenOver(gpa, io, arena, log_path, work) == null);
}

test "only a session that handed over gives its workspace away" {
    const gpa = testing.allocator;
    const io = testing.io;

    const others = [_]?chock_proto.event.SessionEndReason{
        null,
        .finished,
        .errored,
        .canceled_by_user,
        .budget_reached,
    };
    var answered: std.ArrayList(u8) = .empty;
    defer answered.deinit(gpa);
    var wanted: std.ArrayList(u8) = .empty;
    defer wanted.deinit(gpa);

    for (others) |reason| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(io, &buffer);
        const dir = buffer[0..len];

        const id = "01JQ" ++ @as([22]u8, @splat('A'));
        const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
        const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
        const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
        const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, attempt });
        try std.Io.Dir.createDirAbsolute(io, work, .default_dir);
        try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);

        try writeHandoverLog(gpa, io, log_path, id, attempt, "a1b2c3", reason);
        const named: []const u8 = if (reason) |one| @tagName(one) else "no ending at all";
        try answered.print(gpa, "{s}: {s}\n", .{
            named,
            if (takenOver(gpa, io, arena, log_path, work) == null) "nothing adopted" else "adopted",
        });
        try wanted.print(gpa, "{s}: nothing adopted\n", .{named});
    }

    try testing.expectEqualStrings(wanted.items, answered.items);
}

test "a run that adopted a workspace never removes it, however it fails" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const tmp_path = buffer[0..len];

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{tmp_path});
    const scratch = try std.fmt.allocPrint(arena, "{s}/scratch", .{tmp_path});
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, scratch, .default_dir);

    var env = try std.testing.environ.createMap(arena);
    try env.put("GIT_CEILING_DIRECTORIES", tmp_path);
    try makeGitProject(arena, io, &env, project);

    const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    var first = try chock_workspace.Workspace.open(arena, io, &env, project, scratch, attempt, null);
    const base_commit = try arena.dupe(u8, first.kind.worktree.base_commit);
    const written = try std.fmt.allocPrint(arena, "{s}/agent-wrote-this.txt", .{first.workPath()});
    {
        var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
        defer handle.close(io);
        try handle.writeStreamingAll(io, "work nobody committed\n");
    }
    first.keep(arena);

    var second = try chock_workspace.Workspace.adopt(
        arena,
        io,
        &env,
        project,
        scratch,
        attempt,
        base_commit,
        null,
    );
    switch (releaseOnFailure(true)) {
        .keep => second.keep(arena),
        .remove => second.close(arena, io, &env, null) catch {},
        .hand_on => unreachable,
    }
    try testing.expectEqual(Cleanup.remove, releaseOnFailure(false));

    const stat = try std.Io.Dir.cwd().statFile(io, written, .{});
    try testing.expectEqual(@as(u64, "work nobody committed\n".len), stat.size);

    var third = try chock_workspace.Workspace.adopt(
        arena,
        io,
        &env,
        project,
        scratch,
        attempt,
        base_commit,
        null,
    );
    try testing.expectEqualStrings(base_commit, third.kind.worktree.base_commit);
    third.keep(arena);
}

test "a handover keeps the workspace and the scratchpad, and applies nothing" {
    try testing.expect(handedOver(Exit.handed_over));
    try testing.expect(!handedOver(Exit.finished));
    try testing.expect(!handedOver(Exit.faulted));
    try testing.expect(!handedOver(Exit.refused));
    try testing.expect(!handedOver(error.Busy));

    try testing.expectEqual(Cleanup.hand_on, cleanupFor(.handed_over, .nothing_to_apply));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.faulted, .nothing_to_apply));
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .nothing_to_apply));

    const nothing_shipped = ShippingReport{};
    try testing.expectEqual(
        Exit.handed_over,
        exitWithApply(.handed_over, .nothing_to_apply, &nothing_shipped),
    );
}

test "only a clean ending removes the workspace, and every way a session can go wrong keeps it" {
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .landed));
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .nothing_to_apply));

    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .uncommitted));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .refused));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .failed));

    for ([_]Exit{ .faulted, .budget, .no_progress, .turn_limit, .refused, .usage }) |ended| {
        for ([_]Applied{ .nothing_to_apply, .landed, .refused, .failed, .uncommitted }) |applied| {
            try testing.expectEqual(Cleanup.keep, cleanupFor(ended, applied));
        }
    }

    try testing.expectEqual(Cleanup.keep, cleanupFor(null, .landed));
}

test "the run keeps the workspace on an abnormal ending, with the agent's file still in it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const tmp_path = buffer[0..len];

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{tmp_path});
    const scratch = try std.fmt.allocPrint(arena, "{s}/scratch", .{tmp_path});
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, scratch, .default_dir);

    var env = try std.testing.environ.createMap(arena);
    try env.put("GIT_CEILING_DIRECTORIES", tmp_path);
    try makeGitProject(arena, io, &env, project);

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    for ([_]Cleanup{ .keep, .remove, .hand_on }) |verdict| {
        said.clear();
        var workspace = try chock_workspace.Workspace.open(
            arena,
            io,
            &env,
            project,
            scratch,
            @tagName(verdict),
            null,
        );
        const written = try std.fmt.allocPrint(
            arena,
            "{s}/agent-wrote-this.txt",
            .{workspace.workPath()},
        );
        {
            var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
            defer handle.close(io);
            try handle.writeStreamingAll(io, "work nobody committed\n");
        }

        const work_path = try arena.dupe(u8, workspace.workPath());
        takeDownWorkspace(&workspace, verdict, arena, io, &env, scratch);

        switch (verdict) {
            .keep, .hand_on => {
                const stat = try std.Io.Dir.cwd().statFile(io, written, .{});
                try testing.expectEqual(@as(u64, "work nobody committed\n".len), stat.size);
                if (verdict == .keep) {
                    try testing.expect(std.mem.indexOf(u8, said.err(), work_path) != null);
                }
            },
            .remove => {
                try testing.expectError(
                    error.FileNotFound,
                    std.Io.Dir.cwd().statFile(io, written, .{}),
                );
                try testing.expectEqualStrings("", said.err());
            },
        }
        try testing.expectEqualStrings("", said.out());
    }
}

test "the log says which sandbox one attempt ran under, and it says it either way" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('C'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('D'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    try recordSandbox(gpa, io, store, attempt, .{ .decision = .ask, .rule = .strict });
    try recordSandbox(gpa, io, store, attempt, .{ .decision = .allow, .rule = .relaxed });

    const text = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, text, "sandbox.open") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"write_execute\":\"strict\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"write_execute\":\"relaxed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, attempt) != null);
}
