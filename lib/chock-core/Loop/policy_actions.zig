//! The two tools that move the agent's own permission. restrict_self narrows
//! and is free, request_action asks to widen and needs an answer.

const std = @import("std");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const self_policy = @import("../self_policy.zig");
const arbiter_mod = @import("../arbiter.zig");
const handback_mod = @import("../handback.zig");
const compaction = @import("../compaction.zig");
const notices = @import("../notices.zig");
const redact = @import("../redact.zig");
const event = chock_proto.event;
const message = chock_provider.message;
const ratchet = chock_policy.ratchet;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const appendAndApply = Loop.appendAndApply;
const firstCompaction = @import("context_window.zig").firstCompaction;
const refusalFor = @import("dispatch.zig").refusalFor;
const run = Loop.run;
const FakeHandback = @import("work_actions.zig").FakeHandback;
const hasALineBreak = @import("plan.zig").hasALineBreak;
const FetchRun = @import("web.zig").FetchRun;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FakeTurn = loop_testing.FakeTurn;
const RecordingObserver = loop_testing.RecordingObserver;
const ScriptedToolRunner = loop_testing.ScriptedToolRunner;
const fake_key = loop_testing.fake_key;
const foreign_flake_turns = loop_testing.foreign_flake_turns;
const readCall = loop_testing.readCall;
const readResult = loop_testing.readResult;
const seedEvent = loop_testing.seedEvent;
const seedMessages = loop_testing.seedMessages;
const testDeps = loop_testing.testDeps;

pub const restrict_tool_name = @tagName(tools.Tool.restrict_self);

pub fn runRestrictSelf(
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
        tools.RestrictSelfArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return restrictRefusal(allocator, call, try allocator.dupe(
        u8,
        restrict_tool_name ++ " needs a JSON object with three fields: \"action\", \"ceiling\" " ++
            "and \"reason\".",
    ));

    const ceiling = ratchet.ceilingNamed(parsed.value.ceiling) orelse return restrictRefusal(
        allocator,
        call,
        try std.fmt.allocPrint(
            allocator,
            "nothing was promised: \"{s}\" is not a ceiling. Use one of: {s}.",
            .{ parsed.value.ceiling, ratchet.ceiling_names_text },
        ),
    );

    const proposal = ratchet.Restriction{
        .action = parsed.value.action,
        .ceiling = ceiling,
        .reason = parsed.value.reason,
    };
    if (ratchet.refusalFor(proposal)) |detail| {
        return restrictRefusal(allocator, call, try allocator.dupe(u8, detail));
    }
    if (hasALineBreak(proposal.action) or hasALineBreak(proposal.reason)) {
        return restrictRefusal(allocator, call, try allocator.dupe(
            u8,
            "nothing was promised: a promise is read one to a line, so no part of one may hold " ++
                "a line break. Say the detail in your answer instead.",
        ));
    }

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    switch (ratchet.classify(ratchet.ceilingFor(held, proposal.action), ceiling)) {
        .narrows => {},
        .no_change => if (ceiling == .allow) return restrictRefusal(
            allocator,
            call,
            try promiseText(
                allocator,
                held,
                "Nothing was promised and nothing was lifted: a ceiling of \"allow\" gives up " ++
                    "nothing. If you meant to be let out of a promise, name exactly the action " ++
                    "you promised, and that is a widening, which you cannot do. You have " ++
                    "promised:",
            ),
        ) else return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try promiseText(
                allocator,
                held,
                "Nothing changed: you already hold this, or something narrower. You have promised:",
            ),
            .is_error = false,
            .truncated = false,
        },
        .widens => return runWiden(allocator, io, locked, session, deps, call, proposal, held),
    }

    if (session.self_policy.restrictions.items.len >= ratchet.max_restrictions) {
        return restrictRefusal(allocator, call, try std.fmt.allocPrint(
            allocator,
            "nothing was promised: a session holds at most {d} promises, and this one already " ++
                "holds them. Nothing removes one, so there is no room for another.",
            .{ratchet.max_restrictions},
        ));
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .policy_self = .{
        .restrictions = &.{.{
            .action = proposal.action,
            .ceiling = self_policy.wireCeiling(ceiling),
            .reason = proposal.reason,
        }},
    } });

    const now_held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try promiseText(
            allocator,
            now_held,
            "Promised. This holds for the rest of the session and you cannot take it back. " ++
                "You have promised:",
        ),
        .is_error = false,
        .truncated = false,
    };
}

pub fn runWiden(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
    proposal: ratchet.Restriction,
    held: []const ratchet.Restriction,
) Error!event.ToolResult {
    const was = ratchet.ceilingFor(held, proposal.action);

    if (!promisedExactly(session, proposal.action)) {
        const list = try promiseText(allocator, held, "You have promised:");
        defer allocator.free(list);
        return restrictRefusal(allocator, call, try std.fmt.allocPrint(
            allocator,
            "nothing was promised and nothing was lifted: \"{s}\" is held at \"{t}\" by a promise " ++
                "that was written under a different name, so lifting it means naming exactly the " ++
                "promise you made. Use the name the list shows.\n{s}",
            .{ proposal.action, was, list },
        ));
    }

    const arbiter = deps.arbiter orelse return restrictRefusal(allocator, call, try std.fmt.allocPrint(
        allocator,
        "nothing was lifted: you promised at most \"{t}\" for \"{s}\" and this asks for \"{t}\", " ++
            "which is more. Widening a promise has to be authorised by somebody other than you, " ++
            "and {s}, so nobody weighed this. That is not a decision against you. Do the part of " ++
            "the task that does not need it, or stop and say what is left and why.",
        .{ was, proposal.action, proposal.ceiling, arbiter_mod.not_asked.outcome },
    ));

    const detail = try std.fmt.allocPrint(
        allocator,
        "the promise \"{s}\" was made at \"{t}\" and would be held at \"{t}\" instead.\n" ++
            "the agent's reason: {s}\n",
        .{ proposal.action, was, proposal.ceiling, proposal.reason },
    );
    defer allocator.free(detail);
    const summary = try std.fmt.allocPrint(
        allocator,
        "let this session out of its own promise about \"{s}\", from \"{t}\" to \"{t}\"",
        .{ proposal.action, was, proposal.ceiling },
    );
    defer allocator.free(summary);

    const answer = arbiter.decide(allocator, io, locked, .{
        .action = ratchet.widen_action,
        .summary = summary,
        .detail = detail,
        .reason = proposal.reason,
        .tool = restrict_tool_name,
        .tool_call_id = call.call_id,
    });

    if (!answer.permitted) {
        return restrictRefusal(allocator, call, try std.fmt.allocPrint(
            allocator,
            "nothing was lifted: you asked to be let out of your promise about \"{s}\", and the " ++
                "answer was \"{s}\". {s}{s}Do the part of the task that does not need it, or " ++
                "stop and say what is left and why.",
            .{
                proposal.action,
                answer.outcome,
                answer.review_text,
                if (answer.review_text.len == 0) "" else " ",
            },
        ));
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{
        .policy_self = .{
            .authorised = true,
            .restrictions = &.{.{
                .action = proposal.action,
                .ceiling = self_policy.wireCeiling(proposal.ceiling),
                .reason = proposal.reason,
            }},
        },
    });

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const now_held = try self_policy.restrictionsFrom(
        arena_state.allocator(),
        session.self_policy.restrictions.items,
    );
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try promiseText(
            allocator,
            now_held,
            "Lifted. Somebody other than you weighed this and allowed it, and it is in the log " ++
                "with their answer. You have promised:",
        ),
        .is_error = false,
        .truncated = false,
    };
}

pub fn promisedExactly(session: *const chock_proto.state.Session, action: []const u8) bool {
    for (session.self_policy.restrictions.items) |one| {
        if (std.mem.eql(u8, one.action, action)) return true;
    }
    return false;
}

pub fn restrictRefusal(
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

pub const request_tool_name = @tagName(tools.Tool.request_action);

pub fn runRequestAction(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();

    const parsed = std.json.parseFromSlice(
        tools.RequestActionArgs,
        arena_state.allocator(),
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return requestRefusal(allocator, call, try allocator.dupe(
        u8,
        "nothing was asked for: " ++ request_tool_name ++ " needs a JSON object with two " ++
            "fields, \"action\" and \"reason\".",
    ));

    if (!tools.actionIsRequestable(parsed.value.action)) {
        return requestRefusal(allocator, call, try std.fmt.allocPrint(
            allocator,
            "nothing was asked for: \"{s}\" is not a brokered act request_action can name. " ++
                "The requestable acts are: {s}. Nothing was put to anybody.",
            .{ parsed.value.action, tools.requestable_actions_text },
        ));
    }

    if (std.mem.trim(u8, parsed.value.reason, " \t\r\n").len == 0) {
        return requestRefusal(allocator, call, try allocator.dupe(
            u8,
            "nothing was asked for: say why this act is needed. A person or policy reads your " ++
                "reason, and a request with none is one they cannot weigh.",
        ));
    }

    if (!std.mem.eql(u8, parsed.value.action, handback_mod.apply_action)) {
        const arbiter = deps.arbiter orelse return requestRefusal(allocator, call, try allocator.dupe(
            u8,
            "nothing was asked for: this session has no approval broker attached.",
        ));
        const summary = try std.fmt.allocPrint(allocator, "allow this session to perform {s}", .{parsed.value.action});
        defer allocator.free(summary);
        const detail = try std.fmt.allocPrint(
            allocator,
            "the agent asked about {s} before attempting the operation.\nthe agent's reason: {s}\n",
            .{ parsed.value.action, parsed.value.reason },
        );
        defer allocator.free(detail);
        const answer = arbiter.decide(allocator, io, locked, .{
            .action = parsed.value.action,
            .summary = summary,
            .detail = detail,
            .reason = parsed.value.reason,
            .tool = request_tool_name,
            .tool_call_id = call.call_id,
        });
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try std.fmt.allocPrint(
                allocator,
                "the answer for {s} was \"{s}\".{s}{s} This call performed no operation; " ++
                    "use the tool or command that needs the act next.",
                .{
                    parsed.value.action,
                    answer.outcome,
                    if (answer.review_text.len == 0) "" else " ",
                    answer.review_text,
                },
            ),
            .is_error = !answer.permitted,
            .truncated = false,
        };
    }

    const handback = deps.handback orelse return requestRefusal(
        allocator,
        call,
        try allocator.dupe(u8, handback_mod.not_offered),
    );

    const result = try handback.apply(allocator, io, locked, .{
        .reason = parsed.value.reason,
        .tool_call_id = call.call_id,
    });
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = result.output,
        .is_error = !result.carried,
        .truncated = false,
    };
}

pub fn requestRefusal(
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

pub fn promiseText(
    allocator: std.mem.Allocator,
    held: []const ratchet.Restriction,
    heading: []const u8,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.appendSlice(allocator, heading);
    try text.append(allocator, '\n');
    for (held) |one| {
        try text.print(allocator, "  {s} at most {t}: {s}\n", .{ one.action, one.ceiling, one.reason });
    }
    if (held.len == 0) try text.appendSlice(allocator, "  nothing\n");
    return text.toOwnedSlice(allocator);
}

test "a tool call whose row the policy allows runs, with no reviewer weighed in" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01GATEALLOW");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "allowed_by_policy" } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(!parsed.value.event.tool_result.is_error);
            try testing.expectEqualStrings("ok", parsed.value.event.tool_result.output);
            saw_result = true;
        }
    }
    try testing.expect(saw_result);
}

test "a tool call whose row asks, with an arbiter that permits, runs" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01GATEASKYES");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "approved_by_user" } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
}

test "a tool call whose row asks, with an arbiter that refuses, does not run, and the model is told" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01GATEASKNO");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "that is what I will not do" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{
        .permitted = false,
        .outcome = "refused_by_user",
        .review_text = "a reviewer weighed this and said no",
    } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_error_result = false;
    var saw_tool_message = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_result => |r| {
                try testing.expect(r.is_error);
                try testing.expect(std.mem.indexOf(u8, r.output, "refused_by_user") != null);
                try testing.expect(
                    std.mem.indexOf(u8, r.output, "a reviewer weighed this and said no") != null,
                );
                saw_error_result = true;
            },
            .message => |m| if (m.role == .tool) {
                try testing.expect(m.content[0].tool_result.is_error);
                saw_tool_message = true;
            },
            else => {},
        }
    }
    try testing.expect(saw_error_result);
    try testing.expect(saw_tool_message);
}

test "a build is decided under the attribute path it named, and not under the call" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDNAME");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "nix_build",
            .arguments = "{\"attribute\":[\"packages\",\"x86_64-linux\",\"default\"]}",
        } }} },
        .{ .deltas = &.{.{ .text = "built" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "approved_by_user" } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings("nix.build.packages.x86_64-linux.default", judge.sawDetail());
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
}

test "a build that names a flake asks about the attribute path and about the reference" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDFLAKE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &foreign_flake_turns };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = ActionArbiter{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), judge.calls);
    try testing.expectEqualStrings("nix.build.packages.x86_64-linux.default", judge.sawAt(0));
    try testing.expectEqualStrings("nix.build.flake.github.evil.repo", judge.sawAt(1));
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
}

test "a rule that allows the attribute does not authorise a foreign flake" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDFOREIGN");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &foreign_flake_turns };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = ActionArbiter{ .refuse_prefix = "nix.build.flake" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_error_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(parsed.value.event.tool_result.is_error);
            saw_error_result = true;
        }
    }
    try testing.expect(saw_error_result);
}

test "a rule that allows the reference does not authorise an attribute the project denied" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDATTRDENY");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &foreign_flake_turns };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = ActionArbiter{ .refuse_prefix = "nix.build.packages" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings("nix.build.packages.x86_64-linux.default", judge.sawAt(0));
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
}

test "a build whose action is denied does not run, and the model is told" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDDENY");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "nix_build",
            .arguments = "{\"attribute\":[\"packages\",\"x86_64-linux\",\"default\"]}",
        } }} },
        .{ .deltas = &.{.{ .text = "then I will not build it" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{ .permitted = false, .outcome = "refused_by_policy" } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_error_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(parsed.value.event.tool_result.is_error);
            saw_error_result = true;
        }
    }
    try testing.expect(saw_error_result);
}

test "a policy deny names the action it refused, and a review refusal keeps the tool name" {
    const allocator = testing.allocator;
    const io = testing.io;

    inline for (.{
        .{ "denied_by_policy", "policy denied \"" },
        .{ "refused_by_user", "\"read_file\" needs approval" },
    }) |case| {
        var backing = try chock_proto.storage.Memory.init(allocator, "01DENYNAMESACTION");
        const store = backing.storage();
        defer store.close(io);

        var fake_client = FakeClient{ .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{
                .index = 0,
                .id = "call1",
                .name = "read_file",
                .arguments = "{\"path\":\"a.txt\"}",
            } }} },
            .{ .deltas = &.{.{ .text = "done" }} },
        } };
        var fake_tools = FakeToolRunner{ .output = "ok" };
        var judge = TestArbiter{ .answer = .{ .permitted = false, .outcome = case[0] } };

        var deps = testDeps(fake_client.client(), store, fake_tools.runner());
        deps.arbiter = judge.arbiter();
        try run(allocator, io, deps);

        var replay = try store.replay(allocator, io, 0);
        defer replay.deinit();
        var said: ?[]u8 = null;
        defer if (said) |owned| allocator.free(owned);
        while (try replay.next(io)) |parsed| {
            defer parsed.deinit();
            if (parsed.value.event == .tool_result) {
                said = try allocator.dupe(u8, parsed.value.event.tool_result.output);
            }
        }
        try testing.expect(std.mem.indexOf(u8, said.?, case[1]) != null);
        if (std.mem.eql(u8, case[0], "denied_by_policy")) {
            try testing.expect(!std.mem.eql(u8, judge.sawDetail(), "read_file"));
            const named = try std.fmt.allocPrint(allocator, "policy denied \"{s}\"", .{judge.sawDetail()});
            defer allocator.free(named);
            try testing.expect(std.mem.indexOf(u8, said.?, named) != null);
        }
    }
}

test "a build whose attribute path cannot be named is refused, and nobody is asked" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NIXBUILDUNNAMED");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "nix_build",
            .arguments = "{\"attribute\":\"packages.x86_64-linux.default\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "I will send a list" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "allowed_by_policy" } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
}

test "the compaction call is redacted too, so the second road out is not a way past" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    const leaked = [_]event.ContentPart{.{ .text = "the file held " ++ fake_key }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .assistant, .content = &leaked } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{
                .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
                .{ .usage = .{ .input_tokens = 60000, .output_tokens = 10 } },
            } },
            .{ .deltas = &.{.{ .text = "SUMMARY WRITTEN AT THE THRESHOLD" }} },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
        .seen = &seen,
    };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.compaction = .{ .context_limit_tokens = 65536 };
    deps.redact = .{ .secrets = &.{.{ .value = fake_key, .source = .credential }} };
    try run(allocator, io, deps);

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);

    var saw_summary_call = false;
    for (seen.items.items) |one| {
        try testing.expect(std.mem.indexOf(u8, one.system, fake_key) == null);
        try testing.expect(std.mem.indexOf(u8, one.tail, fake_key) == null);
        if (!std.mem.eql(u8, one.system, compaction.summary_system)) continue;
        saw_summary_call = true;
        try testing.expect(std.mem.indexOf(u8, one.tail, redact.Source.credential.marker()) != null);
    }
    try testing.expect(saw_summary_call);
}

pub const SeenRequest = struct {
    system: []u8,
    tail: []u8,
    messages: usize,
};

pub const SeenRequests = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(SeenRequest) = .empty,

    pub fn deinit(self: *SeenRequests) void {
        for (self.items.items) |seen| {
            self.allocator.free(seen.system);
            self.allocator.free(seen.tail);
        }
        self.items.deinit(self.allocator);
    }

    pub fn record(self: *SeenRequests, request: message.Request) std.mem.Allocator.Error!void {
        var tail: std.ArrayList(u8) = .empty;
        errdefer tail.deinit(self.allocator);
        if (request.messages.len != 0) {
            for (request.messages[request.messages.len - 1].content) |part| {
                if (part == .text) try tail.appendSlice(self.allocator, part.text);
            }
        }
        const system = try self.allocator.dupe(u8, request.system);
        errdefer self.allocator.free(system);
        try self.items.append(self.allocator, .{
            .system = system,
            .tail = try tail.toOwnedSlice(self.allocator),
            .messages = request.messages.len,
        });
    }

    pub fn anyTailHolds(self: SeenRequests, needle: []const u8) bool {
        for (self.items.items) |seen| {
            if (std.mem.indexOf(u8, seen.tail, needle) != null) return true;
        }
        return false;
    }
};

test "the system prompt is byte identical on every turn, whatever the notices say" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const same = try readResult(allocator, "hello");
    defer allocator.free(same);
    var scripted = ScriptedToolRunner{ .outputs = &.{ same, same } };

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    const arguments = "{\"path\":\"a.zig\"}";
    var fake_client = FakeClient{
        .seen = &seen,
        .turns = &.{
            .{ .deltas = &.{readCall("c1", arguments)} },
            .{ .deltas = &.{readCall("c2", arguments)} },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };

    var deps = testDeps(fake_client.client(), store, scripted.runner());
    deps.uncommitted_files = 5;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 3), seen.items.items.len);
    for (seen.items.items) |request| {
        try testing.expectEqualStrings(deps.system_prompt, request.system);
    }

    try testing.expect(std.mem.indexOf(u8, seen.items.items[0].tail, "5 files") != null);
    try testing.expect(std.mem.indexOf(u8, seen.items.items[2].tail, "did not change") != null);
    try testing.expect(!std.mem.eql(u8, seen.items.items[0].tail, seen.items.items[2].tail));
}

test "a notice reaches the model on the turn it applies and on no other turn" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_tools = FakeToolRunner{ .output = "ok" };
    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    var fake_client = FakeClient{
        .seen = &seen,
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c1", .name = "run_command", .arguments = "{\"a\":1}" } }} },
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c2", .name = "run_command", .arguments = "{\"b\":2}" } }} },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.uncommitted_files = 7;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 3), seen.items.items.len);
    try testing.expect(std.mem.indexOf(u8, seen.items.items[0].tail, "7 files") != null);
    for (seen.items.items[1..]) |request| {
        try testing.expect(std.mem.indexOf(u8, request.tail, notices.prefix) == null);
    }
}

test "a file read again unchanged is reported to the model" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const before = try readResult(allocator, "the same bytes\n");
    defer allocator.free(before);
    var scripted = ScriptedToolRunner{ .outputs = &.{ before, before } };

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    const arguments = "{\"path\":\"src/main.zig\"}";
    var fake_client = FakeClient{
        .seen = &seen,
        .turns = &.{
            .{ .deltas = &.{readCall("c1", arguments)} },
            .{ .deltas = &.{readCall("c2", arguments)} },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };

    try run(allocator, io, testDeps(fake_client.client(), store, scripted.runner()));

    try testing.expect(std.mem.indexOf(u8, seen.items.items[1].tail, notices.prefix) == null);
    const told = seen.items.items[2].tail;
    try testing.expect(std.mem.indexOf(u8, told, "src/main.zig") != null);
    try testing.expect(std.mem.indexOf(u8, told, "did not change") != null);
}

test "a file that changed between two reads is never reported as unchanged" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const before = try readResult(allocator, "the first bytes\n");
    defer allocator.free(before);
    const after = try readResult(allocator, "somebody edited it\n");
    defer allocator.free(after);
    var scripted = ScriptedToolRunner{ .outputs = &.{ before, after } };

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    const arguments = "{\"path\":\"src/main.zig\"}";
    var fake_client = FakeClient{
        .seen = &seen,
        .turns = &.{
            .{ .deltas = &.{readCall("c1", arguments)} },
            .{ .deltas = &.{readCall("c2", arguments)} },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };

    try run(allocator, io, testDeps(fake_client.client(), store, scripted.runner()));

    try testing.expect(!seen.anyTailHolds("did not change"));
}

test "the repeated call notice names the tool and the arguments, and one call alone gets none" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_tools = FakeToolRunner{ .output = "/home/ross/chock" };
    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();

    const repeated = "{\"command\":\"readlink -f .\"}";
    var fake_client = FakeClient{
        .seen = &seen,
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c1", .name = "run_command", .arguments = repeated } }} },
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c2", .name = "run_command", .arguments = repeated } }} },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expect(std.mem.indexOf(u8, seen.items.items[1].tail, notices.prefix) == null);

    const told = seen.items.items[2].tail;
    try testing.expect(std.mem.indexOf(u8, told, "run_command") != null);
    try testing.expect(std.mem.indexOf(u8, told, "readlink -f .") != null);
    try testing.expect(std.mem.indexOf(u8, told, "2 times") != null);
}

test "notices turned off leave the request exactly as the fold built it" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const same = try readResult(allocator, "hello");
    defer allocator.free(same);
    var scripted = ScriptedToolRunner{ .outputs = &.{ same, same } };

    var on_seen = SeenRequests{ .allocator = allocator };
    defer on_seen.deinit();
    var off_seen = SeenRequests{ .allocator = allocator };
    defer off_seen.deinit();

    const arguments = "{\"path\":\"a.zig\"}";
    const script = [_]FakeTurn{
        .{ .deltas = &.{readCall("c1", arguments)} },
        .{ .deltas = &.{readCall("c2", arguments)} },
        .{ .deltas = &.{.{ .text = "done" }} },
    };

    var off_client = FakeClient{ .seen = &off_seen, .turns = &script };
    var deps = testDeps(off_client.client(), store, scripted.runner());
    deps.uncommitted_files = 5;
    deps.notices = .{ .enabled = false };
    try run(allocator, io, deps);

    for (off_seen.items.items) |request| {
        try testing.expect(std.mem.indexOf(u8, request.tail, notices.prefix) == null);
    }

    var other_backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const other_store = other_backing.storage();
    defer other_store.close(io);

    var on_tools = ScriptedToolRunner{ .outputs = &.{ same, same } };
    var on_client = FakeClient{ .seen = &on_seen, .turns = &script };
    var on_deps = testDeps(on_client.client(), other_store, on_tools.runner());
    on_deps.uncommitted_files = 5;
    try run(allocator, io, on_deps);

    try testing.expect(on_seen.anyTailHolds(notices.prefix));

    try testing.expectEqual(off_seen.items.items.len, on_seen.items.items.len);
    for (off_seen.items.items, on_seen.items.items) |off, on| {
        try testing.expect(on.messages == off.messages or on.messages == off.messages + 1);
    }
}

test "the notice the model is given is the notice a watching person is shown" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();
    var fake_client = FakeClient{ .seen = &seen, .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "ok" };
    var watcher = RecordingObserver{ .allocator = allocator };
    defer watcher.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.uncommitted_files = 9;
    deps.observer = watcher.observer();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), watcher.notices.items.len);
    try testing.expectEqualStrings(seen.items.items[0].tail, watcher.notices.items[0]);
}

test "the budget notice reaches the model, and a spend Chock cannot measure is never given a percent" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .input_tokens = 1000,
        .output_tokens = 500,
        .cost = .{ .known = .{ .value = 0.50, .currency = "USD" } },
        .model = "test-model",
    } });

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();
    var fake_client = FakeClient{ .seen = &seen, .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 1.00, .currency = "USD" };
    try run(allocator, io, deps);

    try testing.expect(seen.anyTailHolds("50 percent"));

    var other_backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const other_store = other_backing.storage();
    defer other_store.close(io);

    try seedEvent(allocator, io, other_store, .{ .usage = .{
        .input_tokens = 1000,
        .output_tokens = 500,
        .cost = .{ .known = .{ .value = 0.50, .currency = "USD" } },
        .model = "test-model",
    } });
    try seedEvent(allocator, io, other_store, .{ .usage = .{
        .input_tokens = 10,
        .output_tokens = 5,
        .cost = .unknown,
        .model = "test-model",
    } });

    var quiet_seen = SeenRequests{ .allocator = allocator };
    defer quiet_seen.deinit();
    var quiet_client = FakeClient{
        .seen = &quiet_seen,
        .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }},
    };
    var quiet_deps = testDeps(quiet_client.client(), other_store, fake_tools.runner());
    quiet_deps.budget = .{ .max_cost = 1.00, .currency = "USD" };
    try run(allocator, io, quiet_deps);

    try testing.expect(!quiet_seen.anyTailHolds("percent"));
}

test "a session with no cap at all is never told about a budget" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .input_tokens = 1000,
        .output_tokens = 500,
        .cost = .{ .known = .{ .value = 99.0, .currency = "USD" } },
        .model = "test-model",
    } });

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();
    var fake_client = FakeClient{ .seen = &seen, .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    try testing.expect(!seen.anyTailHolds("percent"));
}

test "the task is put back in front of the agent in a long session, and not in a short one" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = "make the parser accept a trailing comma";
    const said = [_]event.ContentPart{.{ .text = task }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &said } });

    const turn_count = 12;
    var script: [turn_count]FakeTurn = undefined;
    var arguments: [turn_count][]u8 = undefined;
    var deltas: [turn_count][1]chock_provider.Client.Delta = undefined;
    for (0..turn_count) |i| {
        arguments[i] = try std.fmt.allocPrint(allocator, "{{\"step\":{d}}}", .{i});
        deltas[i] = .{.{ .tool_call = .{
            .index = 0,
            .id = "c",
            .name = "run_command",
            .arguments = arguments[i],
        } }};
        script[i] = .{ .deltas = &deltas[i] };
    }
    defer for (arguments) |owned| allocator.free(owned);

    var seen = SeenRequests{ .allocator = allocator };
    defer seen.deinit();
    var fake_client = FakeClient{ .seen = &seen, .turns = &script };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.max_turns = turn_count;
    try run(allocator, io, deps);

    const triggers = notices.Policy{};
    for (seen.items.items[0..triggers.goal_every_turns]) |request| {
        try testing.expect(std.mem.indexOf(u8, request.tail, notices.prefix) == null);
    }
    var restated = false;
    for (seen.items.items) |request| {
        if (std.mem.indexOf(u8, request.tail, notices.prefix) == null) continue;
        if (std.mem.indexOf(u8, request.tail, task) != null) restated = true;
    }
    try testing.expect(restated);
}

pub const PromiseRun = struct {
    outputs: []const []const u8,
    refused: []const bool,
    events: usize,
    runner_calls: usize,
};

pub const ActionArbiter = struct {
    refuse_prefix: []const u8 = "",
    calls: usize = 0,
    seen: [4][256]u8 = undefined,
    seen_len: [4]usize = @splat(0),

    pub fn sawAt(self: *const ActionArbiter, index: usize) []const u8 {
        return self.seen[index][0..self.seen_len[index]];
    }

    pub fn arbiter(self: *ActionArbiter) arbiter_mod.Arbiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = arbiter_mod.Arbiter.VTable{ .decide = decideFn };

    pub fn decideFn(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: std.Io,
        _: *arbiter_mod.Locked,
        ask: arbiter_mod.Ask,
    ) arbiter_mod.Answer {
        const self: *ActionArbiter = @ptrCast(@alignCast(ptr));
        if (self.calls < self.seen.len) {
            const length = @min(ask.action.len, self.seen[self.calls].len);
            @memcpy(self.seen[self.calls][0..length], ask.action[0..length]);
            self.seen_len[self.calls] = length;
        }
        self.calls += 1;

        if (self.refuse_prefix.len != 0 and std.mem.startsWith(u8, ask.action, self.refuse_prefix)) {
            return .{ .permitted = false, .outcome = "refused_by_policy" };
        }
        return .{ .permitted = true, .outcome = "allowed_by_policy" };
    }
};

pub const TestArbiter = struct {
    answer: arbiter_mod.Answer = .{ .permitted = false, .outcome = "refused_by_user" },
    calls: usize = 0,
    saw_action: []const u8 = "",
    saw_tool: []const u8 = "",
    summary_buffer: [512]u8 = undefined,
    summary_len: usize = 0,
    detail_buffer: [1024]u8 = undefined,
    detail_len: usize = 0,

    pub fn sawSummary(self: *const TestArbiter) []const u8 {
        return self.summary_buffer[0..self.summary_len];
    }

    pub fn sawDetail(self: *const TestArbiter) []const u8 {
        return self.detail_buffer[0..self.detail_len];
    }

    pub fn arbiter(self: *TestArbiter) arbiter_mod.Arbiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = arbiter_mod.Arbiter.VTable{ .decide = decideFn };

    pub fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *arbiter_mod.Locked,
        ask: arbiter_mod.Ask,
    ) arbiter_mod.Answer {
        _ = gpa;
        _ = io;
        _ = locked;
        const self: *TestArbiter = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.saw_action = ask.action;
        self.saw_tool = ask.tool;
        self.summary_len = @min(ask.summary.len, self.summary_buffer.len);
        @memcpy(self.summary_buffer[0..self.summary_len], ask.summary[0..self.summary_len]);
        self.detail_len = @min(ask.detail.len, self.detail_buffer.len);
        @memcpy(self.detail_buffer[0..self.detail_len], ask.detail[0..self.detail_len]);
        return self.answer;
    }
};

pub fn runPromiseSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
    session: *chock_proto.state.Session,
) !PromiseRun {
    return runPromiseSessionWith(allocator, arena, io, calls, session, null);
}

pub fn runPromiseSessionWith(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
    session: *chock_proto.state.Session,
    arbiter: ?arbiter_mod.Arbiter,
) !PromiseRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01PROMISERUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |arguments, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "promise{d}", .{index}),
            .name = restrict_tool_name,
            .arguments = arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "that is what I will not do" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = arbiter;
    try run(allocator, io, deps);

    var outputs = try arena.alloc([]const u8, calls.len);
    var refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;
    var out = PromiseRun{
        .outputs = outputs,
        .refused = refused,
        .events = 0,
        .runner_calls = fake_tools.calls,
    };

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        switch (parsed.value.event) {
            .policy_self => out.events += 1,
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "promise")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingPromiseResult;
    return out;
}

test "an agent cannot lift a promise it made, and the refusal writes nothing" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPromiseSession(allocator, arena, io, &.{
        \\{"action":"net.fetch","ceiling":"deny","reason":"this task reads local files only"}
        ,
        \\{"action":"net.fetch","ceiling":"allow","reason":"I have changed my mind"}
        ,
        \\{"action":"net.fetch","ceiling":"ask","reason":"a person could decide"}
        ,
    }, &session);

    try testing.expectEqual(@as(usize, 0), outcome.runner_calls);

    try testing.expectEqual(@as(usize, 1), outcome.events);
    try testing.expect(!outcome.refused[0]);
    try testing.expect(outcome.refused[1]);
    try testing.expect(outcome.refused[2]);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "cannot take it back") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "net.fetch at most deny") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "nothing was lifted") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "authorised by somebody other than you") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "stop and say what is left") != null);

    try testing.expectEqual(@as(usize, 1), session.self_policy.restrictions.items.len);
    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.deny, ratchet.ceilingFor(held, "net.fetch"));
    try testing.expectEqual(
        chock_policy.table.Decision.deny,
        ratchet.narrow(.allow, held, "net.fetch"),
    );
}

test "a widening proposal is put to somebody, and the refusal says it was weighed" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var judge = TestArbiter{ .answer = .{
        .permitted = false,
        .outcome = "refused_by_review",
        .review_text = "A reviewer read this request and did not allow it.",
    } };

    const outcome = try runPromiseSessionWith(allocator, arena, io, &.{
        \\{"action":"net.fetch","ceiling":"deny","reason":"this task reads local files only"}
        ,
        \\{"action":"net.fetch","ceiling":"ask","reason":"the task turned out to need one fetch"}
        ,
    }, &session, judge.arbiter());

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings(ratchet.widen_action, judge.saw_action);
    try testing.expectEqualStrings(restrict_tool_name, judge.saw_tool);
    try testing.expect(std.mem.indexOf(u8, judge.sawDetail(), "net.fetch") != null);
    try testing.expect(std.mem.indexOf(u8, judge.sawDetail(), "deny") != null);
    try testing.expect(std.mem.indexOf(u8, judge.sawDetail(), "ask") != null);
    try testing.expect(std.mem.indexOf(u8, judge.sawDetail(), "the task turned out to need one fetch") != null);
    try testing.expect(std.mem.indexOf(u8, judge.sawSummary(), "net.fetch") != null);

    try testing.expect(outcome.refused[1]);
    try testing.expectEqual(@as(usize, 1), outcome.events);
    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.deny, ratchet.ceilingFor(held, "net.fetch"));

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "refused_by_review") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "A reviewer read this request") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "nothing was lifted") != null);
}

test "a widening somebody authorised is the one thing that lifts a promise" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "approved_by_user" } };

    const outcome = try runPromiseSessionWith(allocator, arena, io, &.{
        \\{"action":"net.fetch","ceiling":"deny","reason":"this task reads local files only"}
        ,
        \\{"action":"net.fetch","ceiling":"ask","reason":"the task turned out to need one fetch"}
        ,
    }, &session, judge.arbiter());

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expect(!outcome.refused[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "Lifted") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "Somebody other than you") != null);

    try testing.expectEqual(@as(usize, 2), outcome.events);

    try testing.expectEqual(@as(usize, 1), session.self_policy.restrictions.items.len);
    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.ask, ratchet.ceilingFor(held, "net.fetch"));
    try testing.expectEqual(
        chock_policy.table.Decision.ask,
        ratchet.narrow(.allow, held, "net.fetch"),
    );
}

test "a lift that names a wider pattern than the promise is refused before anybody is asked" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var judge = TestArbiter{ .answer = .{ .permitted = true, .outcome = "approved_by_user" } };

    const outcome = try runPromiseSessionWith(allocator, arena, io, &.{
        \\{"action":"git.*","ceiling":"deny","reason":"this task changes no history"}
        ,
        \\{"action":"git.push","ceiling":"ask","reason":"I would like to publish it"}
        ,
    }, &session, judge.arbiter());

    try testing.expectEqual(@as(usize, 0), judge.calls);
    try testing.expect(outcome.refused[1]);
    try testing.expectEqual(@as(usize, 1), outcome.events);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "under a different name") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "git.*") != null);

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.deny, ratchet.ceilingFor(held, "git.push"));
}

test "a promise applies at once when it narrows, and a session may narrow twice" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPromiseSession(allocator, arena, io, &.{
        \\{"action":"git.*","ceiling":"ask","reason":"no git without a person"}
        ,
        \\{"action":"git.push","ceiling":"deny","reason":"and nothing leaves this machine"}
        ,
        \\{"action":"git.commit","ceiling":"ask","reason":"saying it again"}
        ,
    }, &session);

    try testing.expectEqual(@as(usize, 0), outcome.runner_calls);
    try testing.expectEqual(@as(usize, 2), outcome.events);
    try testing.expect(!outcome.refused[0]);
    try testing.expect(!outcome.refused[1]);
    try testing.expect(!outcome.refused[2]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[2], "Nothing changed") != null);

    try testing.expectEqual(@as(usize, 2), session.self_policy.restrictions.items.len);

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.deny, ratchet.ceilingFor(held, "git.push"));
    try testing.expectEqual(chock_policy.table.Decision.ask, ratchet.ceilingFor(held, "git.commit"));
    try testing.expectEqual(chock_policy.table.Decision.allow, ratchet.ceilingFor(held, "net.fetch"));
}

test "a promise cannot be lifted by naming a wider pattern than the one it was made about" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPromiseSession(allocator, arena, io, &.{
        \\{"action":"git.push","ceiling":"deny","reason":"nothing leaves this machine"}
        ,
        \\{"action":"git.*","ceiling":"allow","reason":"git should be fine after all"}
        ,
    }, &session);

    try testing.expect(!outcome.refused[0]);
    try testing.expect(outcome.refused[1]);
    try testing.expectEqual(@as(usize, 1), outcome.events);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "gives up nothing") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "name exactly the action") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "git.push at most deny") != null);

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    try testing.expectEqual(chock_policy.table.Decision.deny, ratchet.ceilingFor(held, "git.push"));
    try testing.expectEqual(chock_policy.table.Decision.allow, ratchet.ceilingFor(held, "git.commit"));
}

test "a promise that binds nothing is refused, and nothing reaches the log" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    const outcome = try runPromiseSession(allocator, arena, io, &.{
        "not json at all",
        \\{"action":"net.fetch","ceiling":"denny","reason":"a misspelled ceiling"}
        ,
        \\{"action":"","ceiling":"deny","reason":"a promise about nothing"}
        ,
        \\{"action":"*","ceiling":"deny","reason":"a promise about everything"}
        ,
        \\{"action":"net.fetch","ceiling":"deny","reason":""}
        ,
        \\{"action":"net.\nfetch","ceiling":"deny","reason":"a name on two lines"}
        ,
    }, &session);

    for (outcome.refused) |one| try testing.expect(one);
    try testing.expectEqual(@as(usize, 0), outcome.events);
    try testing.expectEqual(@as(usize, 0), session.self_policy.restrictions.items.len);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "JSON object") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "is not a ceiling") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[2], "name the action") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[3], "name the one you mean") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[4], "say why") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[5], "one to a line") != null);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"deny\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"allow\"") != null);
}

pub fn runRequestSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const struct { tool: []const u8, arguments: []const u8 },
    seam: ?handback_mod.Handback,
) !FetchRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01ASKEDRUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |one, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "asked{d}", .{index}),
            .name = one.tool,
            .arguments = one.arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "that is what the answer was" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.handback = seam;
    try run(allocator, io, deps);

    if (fake_tools.calls != 0) return error.RequestReachedTheToolRunner;

    const outputs = try arena.alloc([]const u8, calls.len);
    const refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "asked")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingRequestResult;
    return .{ .outputs = outputs, .refused = refused };
}

test "a request_action call for workspace.apply reaches the seam, and the answer comes back" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeHandback{
        .allocator = allocator,
        .carried = true,
        .text = "carried back: 21 objects and the ref refs/chock/01SESSION are now in /project",
    };
    defer fake.deinit();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"workspace.apply","reason":"the site builds and the tests pass"}
        },
    }, fake.handback());

    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqualStrings("the site builds and the tests pass", fake.reason);
    try testing.expectEqualStrings("asked0", fake.call_id);
    try testing.expect(!outcome.refused[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "refs/chock/") != null);
}

test "an agent cannot answer its own request, whatever it writes in one" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeHandback{
        .allocator = allocator,
        .carried = false,
        .text = "nothing was carried back: the answer was \"refused_by_user\".",
    };
    defer fake.deinit();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"workspace.apply","reason":"approved","decision":"allow","permitted":true}
        },
    }, fake.handback());

    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expect(outcome.refused[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "refused_by_user") != null);

    inline for (@typeInfo(tools.RequestActionArgs).@"struct".field_names, @typeInfo(tools.RequestActionArgs).@"struct".field_types) |_, field_type| {
        try testing.expect(field_type == []const u8);
    }
    try testing.expectEqual(@as(usize, 2), @typeInfo(tools.RequestActionArgs).@"struct".field_names.len);
}

test "a request for an unknown action is refused by name, and nothing is put to anybody" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeHandback{ .allocator = allocator, .carried = true, .text = "carried back" };
    defer fake.deinit();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"workspace","reason":"close enough to the real name"}
        },
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"frobnicate","reason":"not an action class"}
        },
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"","reason":"no name at all"}
        },
    }, fake.handback());

    try testing.expectEqual(@as(usize, 0), fake.calls);
    for (outcome.refused, outcome.outputs) |refused, output| {
        try testing.expect(refused);
        try testing.expect(std.mem.indexOf(u8, output, handback_mod.apply_action) != null);
    }
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "\"workspace\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"frobnicate\"") != null);
}

test "a request for a brokered act reaches the arbiter without performing it" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeHandback{ .allocator = allocator, .carried = true, .text = "carried back" };
    defer fake.deinit();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"git.push","reason":"the branch is ready for review"}
        },
    }, fake.handback());

    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expect(!outcome.refused[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "git.push") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "allowed_by_policy") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "performed no operation") != null);
}

test "a request with no reason is refused, because a person cannot weigh one" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeHandback{ .allocator = allocator, .carried = true, .text = "carried back" };
    defer fake.deinit();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"workspace.apply","reason":"   "}
        },
        .{ .tool = request_tool_name, .arguments = "not json at all" },
    }, fake.handback());

    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expect(outcome.refused[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "why this act is needed") != null);
    try testing.expect(outcome.refused[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"action\"") != null);
}

test "a session with no handback carries nothing and says nobody was asked" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outcome = try runRequestSession(allocator, arena, io, &.{
        .{ .tool = request_tool_name, .arguments =
        \\{"action":"workspace.apply","reason":"the work is done"}
        },
    }, null);

    try testing.expect(outcome.refused[0]);
    try testing.expectEqualStrings(handback_mod.not_offered, outcome.outputs[0]);
}

test "a serve_port call is gated under the port it names, and a bad port never reaches a tool" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SERVEGATE1");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = @tagName(tools.Tool.serve_port),
            .arguments = "{\"port\":3000}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "published" };
    var judge = ActionArbiter{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    // The port is in the action, so a rule and a person answer that port alone.
    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings("net.serve.3000", judge.sawAt(0));
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
}

test "a serve_port call the arbiter refuses never reaches the runner" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SERVEGATE2");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = @tagName(tools.Tool.serve_port),
            .arguments = "{\"port\":8080}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "never reached" };
    var judge = ActionArbiter{ .refuse_prefix = "net.serve" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings("net.serve.8080", judge.sawAt(0));
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
}

test "a serve_port call that names no usable port is refused before anybody is asked" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SERVEGATE3");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = @tagName(tools.Tool.serve_port),
            .arguments = "{\"port\":0}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "never reached" };
    var judge = ActionArbiter{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    try run(allocator, io, deps);

    // Nothing is asked about a port that cannot exist, and the agent is told
    // which field to send.
    try testing.expectEqual(@as(usize, 0), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var said: ?[]const u8 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .tool_result) continue;
        try testing.expect(parsed.value.event.tool_result.is_error);
        said = try allocator.dupe(u8, parsed.value.event.tool_result.output);
    }
    const text = said orelse return error.TestUnexpectedResult;
    defer allocator.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "\"port\"") != null);
}
