//! What the loop tells the agent between turns: the tasks and children that
//! finished, and what the session has spent against its budget.

const std = @import("std");
const chock_cost = @import("chock-cost");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const task_table = @import("../tasks.zig");
const subagent = @import("../subagent.zig");
const event = chock_proto.event;
const message = chock_provider.message;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const appendAndApply = Loop.appendAndApply;
const budget_action = Loop.budget_action;
const budget_detail_prefix = Loop.budget_detail_prefix;
const run = Loop.run;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const seedEvent = loop_testing.seedEvent;
const testDeps = loop_testing.testDeps;

pub const TaskDelivery = enum {
    tell_the_agent,
    record_only,
};

pub fn recordFinishedTasks(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    delivery: TaskDelivery,
) Error!void {
    const table = deps.tasks orelse return;
    const finished = try table.take(allocator, io);
    defer task_table.freeCompletions(allocator, finished);

    for (finished) |one| {
        _ = try appendAndApply(allocator, io, locked, session, deps, .{ .task_complete = .{
            .task_id = one.id,
            .command = one.command,
            .status = one.status,
            .code = one.code,
            .output_path = one.output_path,
            .output_bytes = one.output_bytes,
            .truncated = one.truncated,
        } });

        if (delivery == .record_only) continue;

        const text = try taskFinishedText(allocator, one);
        defer allocator.free(text);
        const content = [_]event.ContentPart{.{ .text = text }};
        _ = try appendAndApply(allocator, io, locked, session, deps, .{ .message = .{
            .role = .user,
            .content = &content,
        } });
    }
}

pub fn taskFinishedText(
    allocator: std.mem.Allocator,
    one: task_table.Completion,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.print(allocator, "[chock] the background task {s} finished: {s}\n", .{ one.id, one.command });
    switch (one.status) {
        .exited => try text.print(allocator, "It exited with status {d}.\n", .{one.code}),
        .signaled => try text.print(allocator, "A signal ended it: signal {d}.\n", .{one.code}),
        .timed_out => try text.print(
            allocator,
            "It ran past its {d} minute limit and was stopped, so the work is not finished.\n",
            .{task_table.default_timeout_ns / (60 * std.time.ns_per_s)},
        ),
        .did_not_run => try text.appendSlice(
            allocator,
            "It produced no exit status: read the output for why.\n",
        ),
        .unknown => |name| try text.print(allocator, "It ended as {s}.\n", .{name}),
    }
    try text.print(
        allocator,
        "Its output is {d} bytes at {s}. That file is read only. Read it with run_command, for " ++
            "example {{\"argv\":[\"tail\",\"-n\",\"40\",\"{s}\"]}}.\n",
        .{ one.output_bytes, one.output_path, one.output_path },
    );
    if (one.truncated) {
        try text.appendSlice(
            allocator,
            "The command wrote more than the file kept, so the end of the output is missing.\n",
        );
    }
    return text.toOwnedSlice(allocator);
}

pub fn recordFinishedChildren(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    delivery: TaskDelivery,
) Error!void {
    const table = deps.children orelse return;
    const finished = try table.take(allocator, io);
    defer subagent.freeCompletions(allocator, finished);

    for (finished) |one| {
        _ = try appendAndApply(allocator, io, locked, session, deps, .{ .agent_complete = .{
            .child_session = one.child_session,
            .child_agent_kind = one.agent_kind,
            .outcome = one.outcome,
            .result = one.result,
            .scratchpad_path = one.scratchpad_path,
        } });

        if (delivery == .record_only) continue;

        const text = try childFinishedText(allocator, one);
        defer allocator.free(text);
        const content = [_]event.ContentPart{.{ .text = text }};
        _ = try appendAndApply(allocator, io, locked, session, deps, .{ .message = .{
            .role = .user,
            .content = &content,
        } });
    }
}

pub fn childFinishedText(
    allocator: std.mem.Allocator,
    one: subagent.Completion,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.print(
        allocator,
        "[chock] the subagent {s} ({s}) you started earlier has finished: {s}.\n",
        .{ one.child_session, one.agent_kind, one.outcome.wireName() },
    );
    try text.print(allocator, "What it answered: {s}\n", .{one.result});
    if (one.scratchpad_path.len != 0) {
        try text.print(
            allocator,
            "Anything longer than that answer is in its scratchpad at {s}.\n",
            .{one.scratchpad_path},
        );
    }
    return text.toOwnedSlice(allocator);
}

pub fn appendUsage(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    reported_neutral: message.Usage,
) Error!void {
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const reported = try chock_provider.proto.toEventUsage(arena_state.allocator(), reported_neutral);
    var usage = reported;
    usage.model = deps.model;
    usage.model_alias = deps.model_alias;

    const cost = chock_cost.prices.costFor(deps.model, reported, deps.billing);
    if (cost == .known and reported.cost == .unknown) {
        usage.price_table_version = chock_cost.prices.version;
    }
    usage.cost = cost;

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .usage = usage });
}

pub fn refuseForBudget(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
) Error!bool {
    const cap = deps.budget orelse return false;
    const spend = session.spend;
    if (!spend.enforceable()) return false;
    if (spend.turns == 0) return false;
    if (spend.currency.len != 0 and !std.mem.eql(u8, spend.currency, cap.currency)) return false;

    const projected = spend.amount / @as(f64, @floatFromInt(spend.turns));
    if (spend.amount + projected <= cap.max_cost) return false;

    const summary = try std.fmt.allocPrint(
        allocator,
        "the session has spent {d:.4} {s} of a {d:.4} {s} budget, and the next turn is " ++
            "projected to cost about {d:.4} {s}",
        .{ spend.amount, spend.currency, cap.max_cost, cap.currency, projected, spend.currency },
    );
    defer allocator.free(summary);

    const request_id = try appendAndApply(allocator, io, locked, session, deps, .{
        .approval_request = .{
            .action = budget_action,
            .summary = summary,
            .detail = summary,
            .reason = "the next turn would take the session past the budget in chock.zon",
            .agent_kind = deps.agent_kind,
            .spawn_chain = deps.spawn_chain,
            .timeout_at_ms = std.Io.Timestamp.now(io, .real).toMilliseconds(),
            .tool_call_id = "",
        },
    });
    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .approval_response = .{
        .request_id = request_id,
        .decision = .expired,
        .responder = "",
        .action = budget_action,
        .tool_call_id = "",
    } });

    const detail = try std.fmt.allocPrint(allocator, budget_detail_prefix ++ ": {s}", .{summary});
    defer allocator.free(detail);
    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .session_end = .{
        .reason = .budget_reached,
        .detail = detail,
    } });
    return true;
}

pub fn spentPercent(session: *const chock_proto.state.Session, deps: Deps) ?u8 {
    const cap = deps.budget orelse return null;
    if (cap.max_cost <= 0) return null;
    const spend = session.spend;
    if (!spend.enforceable()) return null;
    if (spend.turns == 0) return null;
    if (spend.currency.len != 0 and !std.mem.eql(u8, spend.currency, cap.currency)) return null;

    const fraction = spend.amount / cap.max_cost * 100;
    if (std.math.isNan(fraction)) return null;
    if (fraction <= 0) return 0;
    if (fraction >= 100) return 100;
    return @intFromFloat(fraction);
}

pub fn foldSpend(
    allocator: std.mem.Allocator,
    io: std.Io,
    store: chock_proto.storage.Storage,
) !chock_proto.state.Spend {
    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
    }
    return session.spend;
}

test "a session under a cap it has not reached runs, and its usage lands in the log" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .input_tokens = 100,
        .cost = .{ .known = .{ .value = 0.01, .currency = "USD" } },
    } });

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{
        .{ .text = "all done" },
        .{ .usage = .{ .input_tokens = 1200, .output_tokens = 150 } },
    } }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 5.00, .currency = "USD" };
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);

    const spend = try foldSpend(allocator, io, store);
    try testing.expectEqual(@as(u64, 2), spend.turns);
    try testing.expectEqual(@as(u64, 1300), spend.input_tokens);
    try testing.expectEqual(@as(u64, 150), spend.output_tokens);
    try testing.expectEqual(@as(u64, 1), spend.unpriced_turns);
    try testing.expect(!spend.enforceable());
}

test "a free provider under a cap runs to completion, because free is not unknown" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 0.01, .currency = "USD" };
    deps.billing = .free;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);

    const spend = try foldSpend(allocator, io, store);
    try testing.expectEqual(@as(u64, 2), spend.turns);
    try testing.expectEqual(@as(u64, 0), spend.unpriced_turns);
    try testing.expect(spend.enforceable());
    try testing.expectEqual(@as(f64, 0), spend.amount);
}

test "the cost of a session survives a replay: two folds of one log agree" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{
            .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
            .{ .usage = .{ .input_tokens = 1200, .output_tokens = 40 } },
        } },
        .{ .deltas = &.{
            .{ .text = "done" },
            .{ .usage = .{ .input_tokens = 1800, .output_tokens = 90 } },
        } },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.billing = .free;
    try run(allocator, io, deps);

    const first = try foldSpend(allocator, io, store);
    const second = try foldSpend(allocator, io, store);
    try testing.expectEqual(first.turns, second.turns);
    try testing.expectEqual(first.input_tokens, second.input_tokens);
    try testing.expectEqual(first.output_tokens, second.output_tokens);
    try testing.expectEqual(first.amount, second.amount);
    try testing.expectEqual(first.unpriced_turns, second.unpriced_turns);
    try testing.expectEqual(@as(u64, 2), first.turns);
    try testing.expectEqual(@as(u64, 3000), first.input_tokens);
    try testing.expectEqual(@as(u64, 130), first.output_tokens);
}
