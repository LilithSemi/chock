//! The one result line a non-interactive run writes. It is folded from the
//! session log, so it says what happened and never what was asked for.

const std = @import("std");
const chock_proto = @import("chock-proto");

const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const run = @import("../run.zig");
const Applied = run.Applied;
const Started = run.Started;
const parseOptions = run.parseOptions;
const start = run.start;
const Output = @import("options.zig").Output;
const finishRunEvents = @import("printer.zig").finishRunEvents;

const testing = std.testing;

const RunResultUsage = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    cache_creation_input_tokens: u64 = 0,
    cache_read_input_tokens: u64 = 0,
    turns: u64 = 0,
    cost: ?f64 = null,
    currency: ?[]const u8 = null,
};

const RunResultWorkspace = struct {
    outcome: Applied,
    changed_files: []const []const u8 = &.{},
};

const RunResultApprovals = struct {
    requested: u64 = 0,
    approved: u64 = 0,
    refused: u64 = 0,
    unanswered: u64 = 0,
};

const RunResult = struct {
    schema: []const u8 = "chock.run-result",
    version: u32 = 1,
    session_id: ?[]const u8,
    status: Exit,
    exit_code: u8,
    final_answer: ?[]const u8,
    usage: RunResultUsage = .{},
    approvals: RunResultApprovals = .{},
    workspace: RunResultWorkspace,
    audit_log: ?[]const u8,
};

const RunResultFold = struct {
    answer: ?[]const u8 = null,
    usage: RunResultUsage = .{},
    approvals: RunResultApprovals = .{},
    changed_files: []const []const u8 = &.{},
};

pub fn writeRunResult(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: ?std.Io,
    started: ?*const Started,
    exit: Exit,
    applied: Applied,
    output: Output,
    streamed_event: ?u64,
) void {
    if (output == .jsonl and io != null and started != null) {
        finishRunEvents(gpa, io.?, started.?, streamed_event);
    }
    const folded = if (io != null and started != null)
        foldRunResult(arena, gpa, io.?, started.?.paths.log, started.?.session_id) catch RunResultFold{}
    else
        RunResultFold{};
    const result = RunResult{
        .session_id = if (started) |one| one.session_id else null,
        .status = exit,
        .exit_code = exit.code(),
        .final_answer = folded.answer,
        .usage = folded.usage,
        .approvals = folded.approvals,
        .workspace = .{
            .outcome = applied,
            .changed_files = folded.changed_files,
        },
        .audit_log = if (started) |one| one.paths.log else null,
    };
    const encoded = std.json.Stringify.valueAlloc(arena, result, .{}) catch return;
    _ = tty.writeMachineOut(encoded);
    _ = tty.writeMachineOut("\n");
}

pub fn foldRunResult(
    arena: std.mem.Allocator,
    scratch: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    session_id: []const u8,
) !RunResultFold {
    var log = try chock_proto.log.Log.open(io, log_path, session_id);
    defer log.close(io);
    var replay = try log.replayFrom(scratch, io, 0);
    defer replay.deinit();

    var answer: ?[]const u8 = null;
    var spend = chock_proto.state.Spend{};
    var approvals = RunResultApprovals{};
    var files: std.ArrayList([]const u8) = .empty;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .message => |message| if (message.role == .assistant) {
                var text: std.ArrayList(u8) = .empty;
                for (message.content) |part| switch (part) {
                    .text => |one| try text.appendSlice(arena, one),
                    else => {},
                };
                if (text.items.len != 0) answer = try arena.dupe(u8, text.items);
            },
            .usage => |usage| {
                var owned = usage;
                if (usage.cost == .known) owned.cost = .{ .known = .{
                    .value = usage.cost.known.value,
                    .currency = try arena.dupe(u8, usage.cost.known.currency),
                } };
                spend.add(owned);
            },
            .approval_request => approvals.requested += 1,
            .approval_response => |response| {
                switch (response.decision) {
                    .allowed_by_policy,
                    .approved_by_user,
                    .approved_by_user_for_session,
                    .approved_by_review,
                    => approvals.approved += 1,
                    .denied_by_policy,
                    .refused_by_user,
                    .expired,
                    .refused_by_review,
                    .review_unavailable,
                    .unknown,
                    => approvals.refused += 1,
                }
            },
            .diff => |diff| {
                var seen = false;
                for (files.items) |path| {
                    if (std.mem.eql(u8, path, diff.path)) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) try files.append(arena, try arena.dupe(u8, diff.path));
            },
            else => {},
        }
    }
    std.mem.sort([]const u8, files.items, {}, struct {
        fn lessThan(_: void, left: []const u8, right: []const u8) bool {
            return std.mem.order(u8, left, right) == .lt;
        }
    }.lessThan);
    const answered = approvals.approved + approvals.refused;
    approvals.unanswered = approvals.requested -| answered;
    return .{
        .answer = answer,
        .usage = .{
            .input_tokens = spend.input_tokens,
            .output_tokens = spend.output_tokens,
            .cache_creation_input_tokens = spend.cache_creation_input_tokens,
            .cache_read_input_tokens = spend.cache_read_input_tokens,
            .turns = spend.turns,
            .cost = if (spend.enforceable()) spend.amount else null,
            .currency = if (spend.enforceable() and spend.currency.len != 0) spend.currency else null,
        },
        .approvals = approvals,
        .changed_files = try files.toOwnedSlice(arena),
    };
}

test "--output json selects the versioned non-interactive result" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = try parseOptions(arena, &.{ "--output", "json", "do it" });
    try testing.expectEqual(Output.json, parsed.output);
    try testing.expectEqual(@as(usize, 1), parsed.message_words.len);
    try testing.expectEqual(
        Output.jsonl,
        (try parseOptions(arena, &.{ "--output", "jsonl", "do it" })).output,
    );

    var said: tty.Capture = undefined;
    said.start(testing.io, std.testing.allocator);
    defer said.stop(testing.io);
    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--output", "xml", "do it" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "human, json, or jsonl") != null);
}

test "the machine result folds the last answer, usage, and sorted changed paths from the audit log" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var root: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root);
    const id = "01JQ" ++ @as([22]u8, @splat('R'));
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/result.jsonl", .{root[0..root_len]}, 0);

    {
        var log = try chock_proto.log.Log.open(io, path, id);
        defer log.close(io);
        var locked = try log.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .message = .{
            .role = .assistant,
            .content = &.{ .{ .text = "done" }, .{ .text = " now" } },
        } }, 1);
        _ = try locked.append(gpa, io, .{ .usage = .{
            .input_tokens = 10,
            .output_tokens = 4,
            .cost = .{ .known = .{ .value = 0.25, .currency = "USD" } },
        } }, 2);
        _ = try locked.append(gpa, io, .{ .approval_request = .{
            .action = "workspace.apply",
            .summary = "apply the work",
            .detail = "",
            .reason = "",
            .agent_kind = "",
            .spawn_chain = &.{},
            .timeout_at_ms = 10,
            .tool_call_id = "call_1",
        } }, 3);
        _ = try locked.append(gpa, io, .{ .approval_response = .{
            .request_id = 3,
            .decision = .denied_by_policy,
            .responder = "policy",
        } }, 4);
        _ = try locked.append(gpa, io, .{ .approval_request = .{
            .action = "net.fetch",
            .summary = "fetch a URL",
            .detail = "",
            .reason = "",
            .agent_kind = "",
            .spawn_chain = &.{},
            .timeout_at_ms = 10,
            .tool_call_id = "call_2",
        } }, 5);
        for ([_][]const u8{ "z.zig", "a.zig", "z.zig" }) |changed| {
            _ = try locked.append(gpa, io, .{ .diff = .{
                .path = changed,
                .patch = "",
                .change_set_id = "one",
                .review = .none,
                .review_note = "",
            } }, 3);
        }
    }

    const folded = try foldRunResult(arena, gpa, io, path, id);
    try testing.expectEqualStrings("done now", folded.answer.?);
    try testing.expectEqual(@as(u64, 10), folded.usage.input_tokens);
    try testing.expectEqual(@as(u64, 4), folded.usage.output_tokens);
    try testing.expectEqual(@as(u64, 1), folded.usage.turns);
    try testing.expectEqual(@as(f64, 0.25), folded.usage.cost.?);
    try testing.expectEqualStrings("USD", folded.usage.currency.?);
    try testing.expectEqual(@as(u64, 2), folded.approvals.requested);
    try testing.expectEqual(@as(u64, 0), folded.approvals.approved);
    try testing.expectEqual(@as(u64, 1), folded.approvals.refused);
    try testing.expectEqual(@as(u64, 1), folded.approvals.unanswered);
    try testing.expectEqual(@as(usize, 2), folded.changed_files.len);
    try testing.expectEqualStrings("a.zig", folded.changed_files[0]);
    try testing.expectEqualStrings("z.zig", folded.changed_files[1]);

    const encoded = try std.json.Stringify.valueAlloc(arena, RunResult{
        .session_id = id,
        .status = .finished,
        .exit_code = 0,
        .final_answer = folded.answer,
        .usage = folded.usage,
        .approvals = folded.approvals,
        .workspace = .{ .outcome = .landed, .changed_files = folded.changed_files },
        .audit_log = path,
    }, .{});
    try testing.expect(std.mem.indexOf(u8, encoded, "\"schema\":\"chock.run-result\"") != null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"version\":1") != null);
}
