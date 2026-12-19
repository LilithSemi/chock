//! How a session ends: a refusal, an empty turn, a loop it is going round in,
//! a limit it reached, a handover, or somebody stopping it.
//!
//! The loop itself is `lib/chock-core/Loop.zig`.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const event = chock_proto.event;
const retry = chock_provider.retry;

const subagent = @import("../subagent.zig");

const Loop = @import("../Loop.zig");
const HandingOverToolRunner = Loop.HandingOverToolRunner;
const budget_detail_prefix = Loop.budget_detail_prefix;
const task_table = Loop.task_table;
const testHandover = Loop.testHandover;
const CancelingToolRunner = Loop.CancelingToolRunner;
const arbiter_mod = Loop.arbiter_mod;
const askForCancelDuringWait = Loop.askForCancelDuringWait;
const budget_action = Loop.budget_action;
const no_progress_window = Loop.no_progress_window;
const same_failure_repeats = Loop.same_failure_repeats;
const testCanceled = Loop.testCanceled;
const whichTurn = Loop.whichTurn;
const Failing = Loop.Failing;
const Progress = Loop.Progress;
const emptyReplyDetail = Loop.emptyReplyDetail;
const refusalDetail = Loop.refusalDetail;
const run = Loop.run;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FailsOnceToolRunner = loop_testing.FailsOnceToolRunner;
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FakeTurn = loop_testing.FakeTurn;
const RecordingSleeper = loop_testing.RecordingSleeper;
const endDetailOf = loop_testing.endDetailOf;
const endReasonOf = loop_testing.endReasonOf;
const lastAssistantText = loop_testing.lastAssistantText;
const measured_rate_limit_body = loop_testing.measured_rate_limit_body;
const seedEvent = loop_testing.seedEvent;
const testDeps = loop_testing.testDeps;

test "the same dispatch failure three times in a row ends the session" {
    const allocator = std.testing.allocator;
    var failing = Failing{};
    defer failing.deinit(allocator);

    const wedged = "the sandbox could not be built: MountTreeFailed";
    try std.testing.expectEqual(@as(usize, 1), try failing.observe(allocator, wedged));
    try std.testing.expectEqual(@as(usize, 2), try failing.observe(allocator, wedged));
    try std.testing.expectEqual(@as(usize, 3), try failing.observe(allocator, wedged));
    try std.testing.expect(failing.repeats >= same_failure_repeats);

    try std.testing.expectEqual(@as(usize, 1), try failing.observe(allocator, "GuestCannotPlacePath"));
    try std.testing.expect(failing.repeats < same_failure_repeats);

    _ = try failing.observe(allocator, wedged);
    failing.clear(allocator);
    try std.testing.expectEqual(@as(usize, 0), failing.repeats);
    try std.testing.expectEqual(@as(usize, 1), try failing.observe(allocator, wedged));
}

test "a session with no arbiter refuses every ordinary tool call and does not run it" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01GATENOARBITER");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "that is what I will not do" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = null;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_error_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(parsed.value.event.tool_result.is_error);
            try testing.expect(
                std.mem.indexOf(u8, parsed.value.event.tool_result.output, arbiter_mod.not_asked.outcome) != null,
            );
            saw_error_result = true;
        }
    }
    try testing.expect(saw_error_result);
}

test "an empty turn carries the provider's own stop reason into the log" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{.{ .stop_reason = .{ .reason = "end_turn" } }} }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.empty_response, std.meta.activeTag(reason));

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expect(std.mem.endsWith(u8, detail, "because of end_turn"));
}

test "a refusal that came with text ends the session and keeps the text" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{
            .{ .text = "Here is how the exploit works" },
            .{ .stop_reason = .{
                .reason = "refusal",
                .category = "cyber",
                .explanation = "This request was declined because it could enable cyber harm.",
            } },
        } }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.refused_by_model, std.meta.activeTag(reason));

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expectEqualStrings(
        "the model backend refused the first turn of the session, in the category cyber: This " ++
            "request was declined because it could enable cyber harm.",
        detail,
    );

    const said = try lastAssistantText(allocator, io, store);
    defer allocator.free(said);
    try testing.expectEqualStrings("Here is how the exploit works", said);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
}

test "a refusal with no text ends refused_by_model and never empty_response" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{.{ .stop_reason = .{
            .reason = "refusal",
            .explanation = "This request was declined.",
        } }} }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.refused_by_model, std.meta.activeTag(reason));
    try testing.expect(std.meta.activeTag(reason) != event.SessionEndReason.empty_response);

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expectEqualStrings(
        "the model backend refused the first turn of the session: This request was declined.",
        detail,
    );
}

test "a refusal with no category and no explanation still ends, and invents nothing" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{.{ .stop_reason = .{ .reason = "refusal" } }} }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.refused_by_model, std.meta.activeTag(reason));

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expectEqualStrings(
        "the model backend refused the first turn of the session, and gave no reason for the " ++
            "refusal",
        detail,
    );
    try testing.expect(std.mem.indexOf(u8, detail, "category") == null);
    try testing.expectEqual(@as(usize, 1), fake_client.calls);
}

test "every shape of a refusal gets its own sentence" {
    const allocator = testing.allocator;
    const opening = "the model backend refused a turn of the session";

    const cases = [_]struct { stop: chock_provider.Client.Stop, want: []const u8 }{
        .{
            .stop = .{ .reason = "refusal" },
            .want = opening ++ ", and gave no reason for the refusal",
        },
        .{
            .stop = .{ .reason = "refusal", .category = "cyber" },
            .want = opening ++ ", in the category cyber",
        },
        .{
            .stop = .{ .reason = "refusal", .explanation = "This request was declined." },
            .want = opening ++ ": This request was declined.",
        },
        .{
            .stop = .{
                .reason = "refusal",
                .category = "cyber",
                .explanation = "This request was declined.",
            },
            .want = opening ++ ", in the category cyber: This request was declined.",
        },
    };

    for (cases) |case| {
        const detail = try refusalDetail(allocator, case.stop, whichTurn(3));
        defer allocator.free(detail);
        try testing.expectEqualStrings(case.want, detail);
    }

    const first = try refusalDetail(allocator, .{ .reason = "refusal" }, whichTurn(0));
    defer allocator.free(first);
    try testing.expectEqualStrings(
        "the model backend refused the first turn of the session, and gave no reason for the " ++
            "refusal",
        first,
    );
}

test "an empty turn reports the word the provider sent, or that it sent none" {
    const allocator = testing.allocator;
    const opening = "the model backend answered a turn of the session with no text and no tool call";

    const said_nothing = try emptyReplyDetail(allocator, .{ .reason = "" }, 3);
    defer allocator.free(said_nothing);
    try testing.expectEqualStrings(opening ++ ", and gave no stop reason", said_nothing);

    const said_a_word = try emptyReplyDetail(allocator, .{ .reason = "end_turn" }, 3);
    defer allocator.free(said_a_word);
    try testing.expectEqualStrings(opening ++ ", and said it stopped because of end_turn", said_a_word);

    const first = try emptyReplyDetail(allocator, .{ .reason = "end_turn" }, 0);
    defer allocator.free(first);
    try testing.expectEqualStrings(
        "the model backend answered the first turn of the session with no text and no tool " ++
            "call, and said it stopped because of end_turn",
        first,
    );

    const with_words = try emptyReplyDetail(
        allocator,
        .{ .reason = "max_tokens", .explanation = "The answer was cut short." },
        3,
    );
    defer allocator.free(with_words);
    try testing.expectEqualStrings(
        opening ++ ", and said it stopped because of max_tokens: The answer was cut short.",
        with_words,
    );
}

test "a turn of nothing but whitespace is an empty turn" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{ .{ .text = " " }, .{ .text = "\n" } } }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.empty_response, std.meta.activeTag(reason));
}

test "an empty turn after real work ends empty_response, and says it was not the first turn" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "run_command",
            .arguments = "{\"argv\":[\"true\"]}",
        } }} },
        .{ .deltas = &.{} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.empty_response, std.meta.activeTag(reason));

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expect(std.mem.indexOf(u8, detail, "the first turn") == null);
}

test "a legitimate retry does not trip the no progress detector" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const same_call = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "call1",
        .name = "run_command",
        .arguments = "{\"argv\":[\"git\",\"fetch\"]}",
    } }} };
    var fake_client = FakeClient{
        .turns = &.{
            same_call,
            same_call,
            .{ .deltas = &.{.{ .text = "it worked the second time" }} },
        },
    };
    var fake_tools = FailsOnceToolRunner{};

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 3), fake_client.calls);
    try testing.expectEqual(@as(usize, 2), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "build, write, build, write, build is work and is not stopped" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const build = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "build",
        .name = "run_command",
        .arguments = "{\"argv\":[\"zig\",\"build\",\"test\"]}",
    } }} };
    const first_fix = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "fix1",
        .name = "write_file",
        .arguments = "{\"path\":\"a.zig\",\"content\":\"const A = u16;\"}",
    } }} };
    const second_fix = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "fix2",
        .name = "write_file",
        .arguments = "{\"path\":\"b.zig\",\"content\":\"const B = i64;\"}",
    } }} };
    var fake_client = FakeClient{ .turns = &.{
        build,
        first_fix,
        build,
        second_fix,
        build,
        .{ .deltas = &.{.{ .text = "it builds" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 6), fake_client.calls);
    try testing.expectEqual(@as(usize, 5), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "read, write, read of one file is not a loop" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const read = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "read",
        .name = "read_file",
        .arguments = "{\"path\":\"a.zig\"}",
    } }} };
    const edit = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "edit",
        .name = "write_file",
        .arguments = "{\"path\":\"a.zig\",\"content\":\"const A = u16;\"}",
    } }} };
    var fake_client = FakeClient{ .turns = &.{
        read,
        edit,
        read,
        .{ .deltas = &.{.{ .text = "the edit landed" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 4), fake_client.calls);
    try testing.expectEqual(@as(usize, 3), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "the window holds the last calls only, so an old repeat leaves it" {
    const allocator = testing.allocator;

    var progress = Progress{};
    defer progress.deinit(allocator);

    _ = try progress.observe(allocator, "read_file", "{\"path\":\"a\"}");
    _ = try progress.observe(allocator, "read_file", "{\"path\":\"a\"}");
    for (0..no_progress_window) |index| {
        var buffer: [64]u8 = undefined;
        const arguments = try std.fmt.bufPrint(&buffer, "{{\"path\":\"f{d}\"}}", .{index});
        _ = try progress.observe(allocator, "read_file", arguments);
    }
    const observed = try progress.observe(allocator, "read_file", "{\"path\":\"a\"}");

    try testing.expectEqual(@as(usize, no_progress_window), observed.seen);
    try testing.expectEqual(@as(usize, 1), observed.repeats);
    try testing.expect(!observed.isLoop());
}

test "the same call twice is not a loop, and the third time inside the window is" {
    const allocator = testing.allocator;

    var straight = Progress{};
    defer straight.deinit(allocator);
    const once = try straight.observe(allocator, "run_command", "{\"argv\":[\"git\",\"fetch\"]}");
    try testing.expect(!once.isLoop());
    const twice = try straight.observe(allocator, "run_command", "{\"argv\":[\"git\",\"fetch\"]}");
    try testing.expectEqual(@as(usize, 2), twice.repeats);
    try testing.expect(!twice.isLoop());
    const thrice = try straight.observe(allocator, "run_command", "{\"argv\":[\"git\",\"fetch\"]}");
    try testing.expectEqual(@as(usize, 3), thrice.repeats);
    try testing.expectEqual(@as(usize, 1), thrice.distinct);
    try testing.expect(thrice.isLoop());

    var cycle = Progress{};
    defer cycle.deinit(allocator);
    const a = "{\"argv\":[\"bash\",\"-c\",\"find / | head\"]}";
    const b = "{\"argv\":[\"bash\",\"-c\",\"find /\"]}";
    _ = try cycle.observe(allocator, "run_command", a);
    _ = try cycle.observe(allocator, "run_command", b);
    _ = try cycle.observe(allocator, "run_command", a);
    const fourth = try cycle.observe(allocator, "run_command", b);
    try testing.expect(!fourth.isLoop());
    const fifth = try cycle.observe(allocator, "run_command", a);
    try testing.expectEqual(@as(usize, 3), fifth.repeats);
    try testing.expectEqual(@as(usize, 2), fifth.distinct);
    try testing.expect(fifth.isLoop());
}

test "a session of more than fifty turns runs to completion" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const working_turns = 60;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const turns = try arena.alloc(FakeTurn, working_turns + 1);
    for (turns[0..working_turns], 0..) |*turn, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "call{d}", .{index}),
            .name = "read_file",
            .arguments = try std.fmt.allocPrint(arena, "{{\"path\":\"file{d}\"}}", .{index}),
        } };
        turn.* = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "read all sixty" };
    turns[working_turns] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, working_turns + 1), fake_client.calls);
    try testing.expectEqual(@as(usize, working_turns), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "a caller that asks for a turn limit gets one, and the session ends turn_limit" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c1", .name = "read_file", .arguments = "{\"path\":\"a\"}" } }} },
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c2", .name = "read_file", .arguments = "{\"path\":\"b\"}" } }} },
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c3", .name = "read_file", .arguments = "{\"path\":\"c\"}" } }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.max_turns = 3;

    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 3), fake_client.calls);
    try testing.expectEqual(@as(usize, 3), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.turn_limit, std.meta.activeTag(reason));
}

test "a session handed over ends its log saying so, and not saying a person canceled it" {
    const allocator = testing.allocator;
    const io = testing.io;

    Loop.test_handover_agree = true;
    Loop.test_handover_asks = 0;
    defer Loop.test_handover_agree = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{.{ .text = "never sent" }} }},
    };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    var tasks = task_table.Table{ .gpa = allocator, .dir = "/tmp", .runner = undefined };
    var children = subagent.Table{ .gpa = allocator, .spawner = undefined };
    deps.tasks = &tasks;
    deps.children = &children;
    deps.handover = testHandover;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), Loop.test_handover_asks);

    try testing.expectEqual(@as(usize, 0), Loop.test_handover_seen.tasks);
    try testing.expectEqual(@as(usize, 0), Loop.test_handover_seen.children);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var last_kind: ?event.Kind = null;
    var ends: usize = 0;
    var reason: ?event.SessionEndReason = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        last_kind = std.meta.activeTag(parsed.value.event);
        if (parsed.value.event != .session_end) continue;
        ends += 1;
        reason = parsed.value.event.session_end.reason;
    }
    try testing.expectEqual(event.Kind.session_end, last_kind.?);
    try testing.expectEqual(@as(usize, 1), ends);
    try testing.expectEqual(event.SessionEndReason.handed_over, std.meta.activeTag(reason.?));
    try testing.expect(std.meta.activeTag(reason.?) != .canceled_by_user);
}

test "a session nobody asked for runs exactly as one with no handover hook at all" {
    const allocator = testing.allocator;
    const io = testing.io;

    Loop.test_handover_agree = false;
    Loop.test_handover_asks = 0;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const one_call = [_]chock_provider.Client.Delta{
        .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
    };
    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &one_call },
            .{ .deltas = &.{.{ .text = "done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.handover = testHandover;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
    try testing.expectEqual(@as(usize, 2), Loop.test_handover_asks);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var reason: ?event.SessionEndReason = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        reason = parsed.value.event.session_end.reason;
    }
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason.?));
}

test "a handover agreed to mid turn waits for the turn to end, so no tool call is left unanswered" {
    const allocator = testing.allocator;
    const io = testing.io;

    Loop.test_handover_agree = false;
    Loop.test_handover_asks = 0;
    defer Loop.test_handover_agree = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const two_calls = [_]chock_provider.Client.Delta{
        .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
        .{ .tool_call = .{ .index = 1, .id = "call2", .name = "run_command", .arguments = "{\"x\":1}" } },
    };
    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &two_calls },
            .{ .deltas = &.{.{ .text = "unreachable" }} },
        },
    };
    var fake_tools = HandingOverToolRunner{ .after = 1 };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.handover = testHandover;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_tools.calls);
    try testing.expectEqual(@as(usize, 1), fake_client.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var calls: usize = 0;
    var results: usize = 0;
    var reason: ?event.SessionEndReason = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_call => calls += 1,
            .tool_result => results += 1,
            .session_end => |end| reason = end.reason,
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 2), calls);
    try testing.expectEqual(calls, results);
    try testing.expectEqual(event.SessionEndReason.handed_over, std.meta.activeTag(reason.?));
}

test "a session that is stopped still ends its log, and says it was the user who stopped it" {
    const allocator = testing.allocator;
    const io = testing.io;

    Loop.test_cancel_asked = false;
    defer Loop.test_cancel_asked = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const two_calls = [_]chock_provider.Client.Delta{
        .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
        .{ .tool_call = .{ .index = 1, .id = "call2", .name = "run_command", .arguments = "{\"x\":1}" } },
    };
    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &two_calls },
            .{ .deltas = &.{.{ .text = "unreachable" }} },
        },
    };
    var fake_tools = CancelingToolRunner{ .after = 1 };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.canceled = testCanceled;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
    try testing.expectEqual(@as(usize, 1), fake_client.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var last_kind: ?event.Kind = null;
    var ends: usize = 0;
    var reason: ?event.SessionEndReason = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        last_kind = std.meta.activeTag(parsed.value.event);
        if (parsed.value.event != .session_end) continue;
        ends += 1;
        reason = parsed.value.event.session_end.reason;
    }
    try testing.expectEqual(event.Kind.session_end, last_kind.?);
    try testing.expectEqual(@as(usize, 1), ends);
    try testing.expectEqual(
        event.SessionEndReason.canceled_by_user,
        std.meta.activeTag(reason.?),
    );
}

test "a session stopped before its first turn spends nothing at all" {
    const allocator = testing.allocator;
    const io = testing.io;

    Loop.test_cancel_asked = true;
    defer Loop.test_cancel_asked = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "never sent" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.canceled = testCanceled;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_client.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.canceled_by_user, std.meta.activeTag(reason));
}

test "a cap is checked before the request, and a refused turn sends nothing at all" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .input_tokens = 1000,
        .output_tokens = 500,
        .cost = .{ .known = .{ .value = 4.90, .currency = "USD" } },
        .model = "test-model",
    } });

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "never asked for" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 5.00, .currency = "USD" };
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_client.calls);

    var saw_request = false;
    var saw_response = false;
    var request_id: u64 = 0;
    var end_detail: []const u8 = "";
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => |request| {
                saw_request = true;
                request_id = parsed.value.id;
                try testing.expectEqualStrings(budget_action, request.action);
            },
            .approval_response => |response| {
                saw_response = true;
                try testing.expectEqual(
                    event.ApprovalDecision.expired,
                    std.meta.activeTag(response.decision),
                );
                try testing.expect(request_id != 0);
                try testing.expectEqual(request_id, response.request_id);
            },
            .session_end => |ended| {
                try testing.expectEqual(
                    event.SessionEndReason.budget_reached,
                    std.meta.activeTag(ended.reason),
                );
                end_detail = try allocator.dupe(u8, ended.detail);
            },
            else => {},
        }
    }
    defer allocator.free(end_detail);

    try testing.expect(saw_request);
    try testing.expect(saw_response);
    try testing.expect(std.mem.startsWith(u8, end_detail, budget_detail_prefix));
}

test "a Retry-After longer than the session waits ends it at once instead of retrying blind" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{
            .status = .too_many_requests,
            .body = measured_rate_limit_body,
            .retry_after_s = 3_600,
        } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expectEqual(@as(usize, 0), sleeper.waits.items.len);
    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expect(std.mem.indexOf(u8, detail, "3600 seconds") != null);
}

test "a session canceled during a wait ends as canceled, and never sends the request the wait was for" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .refusal = .{ .status = .too_many_requests, .body = measured_rate_limit_body } },
            .{ .deltas = &.{.{ .text = "should never be sent" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    Loop.test_cancel_asked = false;
    defer Loop.test_cancel_asked = false;
    var sleeper = RecordingSleeper{ .allocator = allocator, .on_wait = askForCancelDuringWait };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    deps.canceled = testCanceled;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), sleeper.waits.items.len);
    try testing.expectEqual(
        event.SessionEndReason.canceled_by_user,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}
