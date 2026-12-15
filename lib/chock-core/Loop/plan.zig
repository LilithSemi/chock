//! The agent's own task list. A plan update is one record in the log, so the
//! list survives compaction and a dropped step is visible.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const compaction = @import("../compaction.zig");
const notices = @import("../notices.zig");
const event = chock_proto.event;
const message = chock_provider.message;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const SeenRequests = @import("policy_actions.zig").SeenRequests;
const appendAndApply = Loop.appendAndApply;
const firstCompaction = @import("context_window.zig").firstCompaction;
const run = Loop.run;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FakeTurn = loop_testing.FakeTurn;
const seedEvent = loop_testing.seedEvent;
const seedMessages = loop_testing.seedMessages;
const testDeps = loop_testing.testDeps;

pub const plan_tool_name = @tagName(tools.Tool.update_plan);

pub const max_plan_steps: usize = 64;

pub const max_plan_id_bytes: usize = 32;

pub const max_plan_subject_bytes: usize = 200;

pub const max_plan_blocked_by_bytes: usize = 200;

pub fn runPlanUpdate(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(
        tools.UpdatePlanArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return planRefusal(allocator, call, try allocator.dupe(
        u8,
        plan_tool_name ++ " needs a JSON object with one field, \"steps\", holding a list of " ++
            "objects with \"id\", \"subject\" and \"status\".",
    ));

    const given = parsed.value.steps;
    if (given.len == 0) {
        return planRefusal(allocator, call, try allocator.dupe(
            u8,
            "the task list was not changed: \"steps\" was empty. Name the steps you mean to do, " ++
                "or leave the task list alone.",
        ));
    }

    var changed: std.ArrayList(event.PlanStep) = .empty;
    var added: usize = 0;
    for (given) |step| {
        if (planFieldRefusal(step)) |detail| {
            return planRefusal(allocator, call, try allocator.dupe(u8, detail));
        }
        const status = tools.planStatusFor(step.status) orelse return planRefusal(
            allocator,
            call,
            try std.fmt.allocPrint(
                allocator,
                "the task list was not changed: \"{s}\" is not a status. Use one of: {s}.",
                .{ step.status, tools.plan_status_names_text },
            ),
        );

        const blocked_by: []const u8 = step.blocked_by orelse "";
        const known = session.plan.find(step.id);
        if (known == null) added += 1;
        if (!planStepMoved(known, step.subject, status, blocked_by)) continue;
        try changed.append(arena, .{
            .id = step.id,
            .subject = step.subject,
            .status = status,
            .blocked_by = blocked_by,
        });
    }

    if (session.plan.steps.items.len + added > max_plan_steps) {
        return planRefusal(allocator, call, try std.fmt.allocPrint(
            allocator,
            "the task list was not changed: a task list holds at most {d} steps, and this call " ++
                "would make {d}. Keep the list to the work, and say the detail in your answer.",
            .{ max_plan_steps, session.plan.steps.items.len + added },
        ));
    }

    if (changed.items.len == 0) {
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try planText(allocator, session.plan, "The task list is already this."),
            .is_error = false,
            .truncated = false,
        };
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{
        .plan_update = .{ .steps = changed.items },
    });

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try planText(allocator, session.plan, "The task list is now:"),
        .is_error = false,
        .truncated = false,
    };
}

pub fn planFieldRefusal(step: tools.PlanStepArgs) ?[]const u8 {
    if (step.id.len == 0) {
        return "the task list was not changed: every step needs an \"id\", which is the short " ++
            "name you use to report that step again.";
    }
    if (step.id.len > max_plan_id_bytes) {
        return "the task list was not changed: an \"id\" is a short name you repeat, not a " ++
            "sentence.";
    }
    if (step.subject.len > max_plan_subject_bytes) {
        return "the task list was not changed: a \"subject\" is a few words, read one step to " ++
            "a line. Say the detail in your answer instead.";
    }
    const blocked_by: []const u8 = step.blocked_by orelse "";
    if (blocked_by.len > max_plan_blocked_by_bytes) {
        return "the task list was not changed: \"blocked_by\" is a few words.";
    }
    if (hasALineBreak(step.id) or hasALineBreak(step.subject) or hasALineBreak(blocked_by)) {
        return "the task list was not changed: a step is read one to a line, so no part of one " ++
            "may hold a line break. Say the detail in your answer instead.";
    }
    return null;
}

pub fn hasALineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\n\r") != null;
}

pub fn planStepMoved(
    known: ?*chock_proto.state.Plan.Step,
    subject: []const u8,
    status: event.PlanStatus,
    blocked_by: []const u8,
) bool {
    const step = known orelse return true;
    if (!std.mem.eql(u8, step.status.wireName(), status.wireName())) return true;
    if (!std.mem.eql(u8, step.blocked_by, blocked_by)) return true;
    return subject.len != 0 and !std.mem.eql(u8, step.subject, subject);
}

pub fn planRefusal(
    allocator: std.mem.Allocator,
    call: event.ToolCall,
    output: []u8,
) std.mem.Allocator.Error!event.ToolResult {
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = output,
        .is_error = true,
        .truncated = false,
    };
}

pub fn planText(
    allocator: std.mem.Allocator,
    plan: chock_proto.state.Plan,
    heading: []const u8,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.appendSlice(allocator, heading);
    try text.append(allocator, '\n');
    for (plan.steps.items) |step| {
        try text.print(allocator, "  [{s}] {s} {s}", .{ step.status.wireName(), step.id, step.subject });
        if (step.blocked_by.len != 0) try text.print(allocator, " (waiting on: {s})", .{step.blocked_by});
        try text.append(allocator, '\n');
    }

    const counts = plan.counts();
    try text.print(
        allocator,
        "{d} of {d} left to do. A step you decided not to do is \"abandoned\", never dropped.\n",
        .{ counts.left(), counts.total() },
    );
    return text.toOwnedSlice(allocator);
}

pub fn unfinishedPlan(
    arena: std.mem.Allocator,
    session: *const chock_proto.state.Session,
) Error![]notices.Step {
    var left: std.ArrayList(notices.Step) = .empty;
    for (session.plan.steps.items) |step| {
        switch (step.status) {
            .done, .abandoned => continue,
            .pending, .in_progress, .unknown => {},
        }
        try left.append(arena, .{
            .id = step.id,
            .subject = step.subject,
            .status = step.status.wireName(),
        });
    }
    return left.toOwnedSlice(arena);
}

pub const PlanRun = struct {
    outputs: []const []const u8,
    refused: []const bool,
    events: usize,
    written_steps: usize,
    runner_calls: usize,
};

pub fn runPlanSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
    session: *chock_proto.state.Session,
) !PlanRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01PLANRUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |arguments, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "plan{d}", .{index}),
            .name = plan_tool_name,
            .arguments = arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "that is the list" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try run(allocator, io, deps);

    var outputs = try arena.alloc([]const u8, calls.len);
    var refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;
    var out = PlanRun{
        .outputs = outputs,
        .refused = refused,
        .events = 0,
        .written_steps = 0,
        .runner_calls = fake_tools.calls,
    };

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        switch (parsed.value.event) {
            .plan_update => |update| {
                out.events += 1;
                out.written_steps += update.steps.len;
            },
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "plan")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingPlanResult;
    return out;
}

test "a compaction puts the task list back in front of the model, and only when there is one" {
    const allocator = testing.allocator;
    const io = testing.io;

    const plan_arguments =
        "{\"steps\":[" ++
        "{\"id\":\"read\",\"subject\":\"read the fold\",\"status\":\"in_progress\"}," ++
        "{\"id\":\"fix\",\"subject\":\"fix the width count\",\"status\":\"pending\"}," ++
        "{\"id\":\"old\",\"subject\":\"work that is finished\",\"status\":\"done\"}]}";

    {
        var backing = try chock_proto.storage.Memory.init(allocator, "01PLANFOLD");
        const store = backing.storage();
        defer store.close(io);

        const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
        try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
        try seedMessages(allocator, io, store, "MIDDLE", 5);
        try seedMessages(allocator, io, store, "RECENT", 6);

        var seen = SeenRequests{ .allocator = allocator };
        defer seen.deinit();

        var fake_client = FakeClient{
            .seen = &seen,
            .turns = &.{
                .{ .deltas = &.{.{ .tool_call = .{
                    .index = 0,
                    .id = "plan1",
                    .name = plan_tool_name,
                    .arguments = plan_arguments,
                } }} },
                .{ .deltas = &.{
                    .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
                    .{ .usage = .{ .input_tokens = 60000 } },
                } },
                .{ .deltas = &.{.{ .text = "SUMMARY" }} },
                .{ .deltas = &.{.{ .text = "all done" }} },
            },
        };
        var fake_tools = FakeToolRunner{ .output = "ok" };

        var deps = testDeps(fake_client.client(), store, fake_tools.runner());
        deps.compaction = .{ .context_limit_tokens = 65536 };
        try run(allocator, io, deps);

        var found = (try firstCompaction(allocator, io, store)).?;
        defer found.deinit(allocator);

        try testing.expect(seen.anyTailHolds("folded into a summary"));
        try testing.expect(seen.anyTailHolds("read the fold"));
        try testing.expect(seen.anyTailHolds("fix the width count"));
        try testing.expect(!seen.anyTailHolds("work that is finished"));

        var replay = try store.replay(allocator, io, 0);
        defer replay.deinit();
        while (try replay.next(io)) |parsed| {
            defer parsed.deinit();
            const line = try std.json.Stringify.valueAlloc(allocator, parsed.value.event, .{});
            defer allocator.free(line);
            try testing.expect(std.mem.indexOf(u8, line, "folded into a summary") == null);
        }
    }

    {
        var backing = try chock_proto.storage.Memory.init(allocator, "01NOPLANFOLD");
        const store = backing.storage();
        defer store.close(io);

        const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
        try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
        try seedMessages(allocator, io, store, "MIDDLE", 5);
        try seedMessages(allocator, io, store, "RECENT", 6);

        var seen = SeenRequests{ .allocator = allocator };
        defer seen.deinit();

        var fake_client = FakeClient{ .seen = &seen, .turns = &.{
            .{ .deltas = &.{
                .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
                .{ .usage = .{ .input_tokens = 60000 } },
            } },
            .{ .deltas = &.{.{ .text = "SUMMARY" }} },
            .{ .deltas = &.{.{ .text = "all done" }} },
        } };
        var fake_tools = FakeToolRunner{ .output = "ok" };

        var deps = testDeps(fake_client.client(), store, fake_tools.runner());
        deps.compaction = .{ .context_limit_tokens = 65536 };
        try run(allocator, io, deps);

        var found = (try firstCompaction(allocator, io, store)).?;
        defer found.deinit(allocator);
        try testing.expect(!seen.anyTailHolds("folded into a summary"));
    }
}

test "the task list a session ends with is folded out of its own log, never held beside it" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPlanSession(allocator, arena, io, &.{
        \\{"steps":[
        \\{"id":"s1","subject":"read the fold","status":"in_progress"},
        \\{"id":"s2","subject":"write the command","status":"pending"},
        \\{"id":"s3","subject":"measure it on Darwin","status":"pending","blocked_by":"s2"}]}
        ,
        \\{"steps":[{"id":"s1","subject":"read the fold","status":"done"},
        \\{"id":"s2","subject":"write the command","status":"in_progress"}]}
        ,
    }, &session);

    try testing.expectEqual(@as(usize, 0), outcome.runner_calls);
    try testing.expectEqual(@as(usize, 2), outcome.events);
    try testing.expect(!outcome.refused[0]);
    try testing.expect(!outcome.refused[1]);

    try testing.expectEqual(@as(usize, 5), outcome.written_steps);

    try testing.expectEqual(@as(usize, 3), session.plan.steps.items.len);
    try testing.expectEqual(event.PlanStatus.done, std.meta.activeTag(session.plan.find("s1").?.status));
    try testing.expectEqual(event.PlanStatus.in_progress, std.meta.activeTag(session.plan.find("s2").?.status));
    try testing.expectEqual(event.PlanStatus.pending, std.meta.activeTag(session.plan.find("s3").?.status));
    try testing.expectEqualStrings("s2", session.plan.find("s3").?.blocked_by);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "measure it on Darwin") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "2 of 3 left to do") != null);
}

test "a step the agent stops naming stays on the list, and only abandoned takes it off" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPlanSession(allocator, arena, io, &.{
        \\{"steps":[{"id":"s1","subject":"port the driver","status":"pending"},
        \\{"id":"s2","subject":"write the escape test","status":"pending"},
        \\{"id":"s3","subject":"rewrite the build script","status":"pending"}]}
        ,
        \\{"steps":[{"id":"s1","subject":"port the driver","status":"done"},
        \\{"id":"s3","subject":"rewrite the build script","status":"abandoned"}]}
        ,
    }, &session);
    try testing.expectEqual(@as(usize, 2), outcome.events);

    try testing.expectEqual(@as(usize, 3), session.plan.steps.items.len);
    const dropped = session.plan.find("s3").?;
    try testing.expectEqual(event.PlanStatus.abandoned, std.meta.activeTag(dropped.status));
    try testing.expect(dropped.status != .done);
    try testing.expectEqual(event.PlanStatus.pending, std.meta.activeTag(session.plan.find("s2").?.status));

    const counts = session.plan.counts();
    try testing.expectEqual(@as(usize, 1), counts.done);
    try testing.expectEqual(@as(usize, 1), counts.abandoned);
    try testing.expectEqual(@as(usize, 1), counts.left());
}

test "a call that repeats the list unchanged appends nothing, and is not an error" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const same = "{\"steps\":[{\"id\":\"s1\",\"subject\":\"read the fold\",\"status\":\"pending\"}]}";
    const outcome = try runPlanSession(allocator, arena, io, &.{ same, same }, &session);

    try testing.expectEqual(@as(usize, 1), outcome.events);
    try testing.expectEqual(@as(usize, 1), outcome.written_steps);
    for (outcome.refused) |one| try testing.expect(!one);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "already this") != null);
    try testing.expectEqual(@as(usize, 1), session.plan.steps.items.len);
}

test "a call this loop cannot record changes nothing, and says so as an error" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPlanSession(allocator, arena, io, &.{
        "{\"steps\":[{\"id\":\"s1\",\"subject\":\"ship it\",\"status\":\"dnoe\"}]}",
        "{\"steps\":[{\"id\":\"\",\"subject\":\"ship it\",\"status\":\"pending\"}]}",
        "{\"steps\":[]}",
        "{\"steps\":\"read the fold\"}",
        "{\"steps\":[{\"id\":\"s1\",\"subject\":\"read the fold\\nand the log\",\"status\":\"pending\"}]}",
    }, &session);

    for (outcome.refused) |one| try testing.expect(one);
    try testing.expectEqual(@as(usize, 0), outcome.events);
    try testing.expect(session.plan.isEmpty());
    try testing.expectEqual(@as(usize, 0), outcome.runner_calls);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "\"pending\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "dnoe") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"id\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[3], "\"steps\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[4], "one to a line") != null);
}

test "a plan longer than the bound is refused whole, and leaves the list it had" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var too_many: std.ArrayList(u8) = .empty;
    try too_many.appendSlice(arena, "{\"steps\":[");
    for (0..max_plan_steps + 1) |index| {
        if (index != 0) try too_many.append(arena, ',');
        try too_many.print(arena, "{{\"id\":\"s{d}\",\"subject\":\"a step\",\"status\":\"pending\"}}", .{index});
    }
    try too_many.appendSlice(arena, "]}");

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPlanSession(allocator, arena, io, &.{
        "{\"steps\":[{\"id\":\"s1\",\"subject\":\"the one real step\",\"status\":\"pending\"}]}",
        too_many.items,
    }, &session);

    try testing.expect(!outcome.refused[0]);
    try testing.expect(outcome.refused[1]);
    try testing.expectEqual(@as(usize, 1), outcome.events);
    try testing.expectEqual(@as(usize, 1), session.plan.steps.items.len);
    try testing.expectEqualStrings("the one real step", session.plan.steps.items[0].subject);
}
