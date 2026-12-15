//! What a reviewer decides, and what the broker does with it. A reviewer that
//! nothing can record does not run, and that is a refusal.

const std = @import("std");
const Broker = @import("../Broker.zig");
const theOnlyAnswer = Broker.theOnlyAnswer;
const freeAnswer = Broker.freeAnswer;
const secrets_mod = @import("../secrets.zig");
const ask_every_action = Broker.ask_every_action;
const fake_key = Broker.fake_key;
const review_the_push = Broker.review_the_push;
const review_then_ask_about_the_push = Broker.review_then_ask_about_the_push;
const testRequest = Broker.testRequest;
const the_parent_denies_and_the_child_would_review = Broker.the_parent_denies_and_the_child_would_review;
const LockedHandle = Broker.LockedHandle;
const Outcome = Broker.Outcome;
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const event = chock_proto.event;
const request = Broker.request;
const review_mod = @import("../review.zig");
const table = chock_policy.table;
const testBroker = Broker.testBroker;

const testing = std.testing;
const broker_testing = @import("testing.zig");
const TestWaiter = broker_testing.TestWaiter;
const TestReviewer = broker_testing.TestReviewer;
const findRequestId = broker_testing.findRequestId;
const countKind = broker_testing.countKind;
const answerAsUser = broker_testing.answerAsUser;
const theQuestion = broker_testing.theQuestion;

test "a reviewer cannot approve what its requester was denied" {
    // `evaluateChain` alone can't give this: it bounds tool calls, and a verdict isn't one.
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var waiter = TestWaiter{};
    var arbiter = TestReviewer{ .says = .approved };
    const broker = Broker{
        .policy = try table.Table.parse(gpa, the_parent_denies_and_the_child_would_review, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
    };
    defer table.Table.destroy(gpa, broker.policy);

    var ask = testRequest("git.push");
    ask.spawn_chain = &.{.{ .agent_kind = "main", .reason = "the user asked for the fix" }};

    const outcome = try broker.request(gpa, io, store, &locked, ask, null);

    // Same outcome either way; the call count is what separates the two.
    try testing.expectEqual(Outcome.denied_by_policy, outcome);
    try testing.expect(!outcome.permits());
    try testing.expectEqual(@as(usize, 0), arbiter.calls);

    try testing.expectEqual(
        chock_policy.table.Decision.agent_review,
        broker.policy.evaluateKindAlone(.{
            .agent_kind = "coder",
            .model = "main",
            .tool = "git",
            .action = "git.push",
        }),
    );

    const alone = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
    try testing.expectEqual(Outcome.approved_by_review, alone);
    try testing.expectEqual(@as(usize, 1), arbiter.calls);
}

test "a reviewer cannot review its own request, and pays nothing to find out" {
    const gpa = testing.allocator;
    const io = testing.io;

    const cases = [_]struct { asker: []const u8, parent: []const u8 }{
        .{ .asker = "arbiter", .parent = "main" },
        .{ .asker = "worker", .parent = "arbiter" },
    };

    for (cases) |one| {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        var arbiter = TestReviewer{ .kind = "arbiter", .says = .approved };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        var ask = testRequest("git.push");
        ask.agent_kind = one.asker;
        ask.spawn_chain = &.{.{ .agent_kind = one.parent, .reason = "started it" }};

        const outcome = try broker.request(gpa, io, store, &locked, ask, null);
        try testing.expectEqual(Outcome.review_unavailable, outcome);
        try testing.expect(!outcome.permits());
        try testing.expectEqual(@as(usize, 0), arbiter.calls);

        const answer = try theOnlyAnswer(gpa, io, store);
        defer freeAnswer(gpa, answer);
        try testing.expectEqualStrings("review_unavailable", answer.decision_name);
        try testing.expectEqualStrings("none", answer.review_name);
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        var arbiter = TestReviewer{ .kind = "arbiter", .says = .approved };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        var ask = testRequest("git.push");
        ask.spawn_chain = &.{.{ .agent_kind = "main", .reason = "started it" }};
        try testing.expectEqual(
            Outcome.approved_by_review,
            try broker.request(gpa, io, store, &locked, ask, null),
        );
        try testing.expectEqual(@as(usize, 1), arbiter.calls);
    }
}

test "a review that could not run refuses, and never allows" {
    const gpa = testing.allocator;
    const io = testing.io;

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        const broker = try testBroker(gpa, review_the_push, &waiter);
        defer table.Table.destroy(gpa, broker.policy);
        try testing.expect(broker.reviewer == null);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        try testing.expectEqual(Outcome.review_unavailable, outcome);
        try testing.expect(!outcome.permits());
        try testing.expectEqual(@as(usize, 0), try countKind(gpa, io, store, .approval_request));
        try testing.expectEqual(@as(usize, 0), waiter.waits);
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        var arbiter = TestReviewer{ .says = null };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        try testing.expectEqual(Outcome.review_unavailable, outcome);
        try testing.expect(!outcome.permits());
        try testing.expectEqual(@as(usize, 1), arbiter.calls);
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        var arbiter = TestReviewer{ .says = .none };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        try testing.expectEqual(Outcome.refused_by_review, outcome);
        try testing.expect(!outcome.permits());
    }
}

test "a reviewer that says yes permits, and the record says who and why" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var waiter = TestWaiter{};
    var arbiter = TestReviewer{
        .kind = "arbiter",
        .says = .approved,
        .note = "the push carries only the parser fix the task named",
    };
    const broker = Broker{
        .policy = try table.Table.parse(gpa, review_the_push, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
    };
    defer table.Table.destroy(gpa, broker.policy);

    const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
    try testing.expectEqual(Outcome.approved_by_review, outcome);
    try testing.expect(outcome.permits());

    try testing.expectEqual(@as(usize, 0), try countKind(gpa, io, store, .approval_request));
    try testing.expectEqual(@as(usize, 0), waiter.waits);

    const answer = try theOnlyAnswer(gpa, io, store);
    defer freeAnswer(gpa, answer);
    try testing.expectEqualStrings("approved_by_review", answer.decision_name);
    try testing.expectEqualStrings("arbiter", answer.responder);
    try testing.expectEqualStrings("approved", answer.review_name);
    try testing.expectEqualStrings("the push carries only the parser fix the task named", answer.review_note);
    try testing.expectEqualStrings("git.push", answer.action);

    try testing.expectEqualStrings("git.push", arbiter.saw_action);
    try testing.expectEqualStrings("a1b2c3 fix the parser\n", arbiter.saw_detail);
    try testing.expectEqual(chock_policy.table.Decision.agent_review, arbiter.saw_decision.?);
    try testing.expectEqual(@as(usize, 1), arbiter.saw_chain_len);
    try testing.expectEqualStrings("coder", arbiter.saw_first_kind);
}

test "a reviewer that says no is its own refusal, and the reason stays in the log" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var waiter = TestWaiter{};
    var arbiter = TestReviewer{
        .says = .rejected,
        .note = "the diff rewrites chock.zon, which is the file the policy is in",
    };
    const broker = Broker{
        .policy = try table.Table.parse(gpa, review_the_push, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
    };
    defer table.Table.destroy(gpa, broker.policy);

    const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
    try testing.expectEqual(Outcome.refused_by_review, outcome);
    try testing.expect(!outcome.permits());
    try testing.expect(outcome != .review_unavailable);

    const answer = try theOnlyAnswer(gpa, io, store);
    defer freeAnswer(gpa, answer);
    try testing.expectEqualStrings("refused_by_review", answer.decision_name);
    try testing.expectEqualStrings("rejected", answer.review_name);
    try testing.expect(std.mem.indexOf(u8, answer.review_note, "chock.zon") != null);

    // Stays in the log only; the asking agent reads `review.requesterText` instead.
    const said = review_mod.requesterText(outcome.reviewOutcome().?);
    try testing.expect(std.mem.indexOf(u8, said, "chock.zon") == null);
    try testing.expect(std.mem.indexOf(u8, said, answer.review_note) == null);
}

test "agent_then_human puts the review in front of the person and still needs a yes" {
    const gpa = testing.allocator;
    const io = testing.io;

    const Answerer = struct {
        gpa: std.mem.Allocator,
        store: chock_proto.storage.Storage,
        locked: *LockedHandle,
        decision: event.ApprovalDecision,

        fn onWait(ctx: ?*anyopaque, io_inner: std.Io, waits: usize) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (waits != 1) return;
            const id = (try findRequestId(self.gpa, io_inner, self.store, "git.push")).?;
            _ = try answerAsUser(self.gpa, io_inner, self.locked, id, self.decision, "ross");
        }
    };

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var answerer = Answerer{
            .gpa = gpa,
            .store = store,
            .locked = &locked,
            .decision = .approved_by_user,
        };
        var waiter = TestWaiter{ .ctx = &answerer, .on_wait = Answerer.onWait };
        var arbiter = TestReviewer{
            .says = .approved,
            .note = "the diff is the parser fix and nothing else",
        };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_then_ask_about_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        if (waiter.failed) |err| return err;
        try testing.expectEqual(Outcome.approved_by_user, outcome);
        try testing.expect(outcome.permits());
        try testing.expectEqual(@as(usize, 1), arbiter.calls);

        const question = try theQuestion(gpa, io, store, "git.push");
        defer question.free(gpa);
        try testing.expectEqualStrings("approved", question.review_name);
        try testing.expectEqualStrings(
            "the diff is the parser fix and nothing else",
            question.review_note,
        );
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var answerer = Answerer{
            .gpa = gpa,
            .store = store,
            .locked = &locked,
            .decision = .refused_by_user,
        };
        var waiter = TestWaiter{ .ctx = &answerer, .on_wait = Answerer.onWait };
        var arbiter = TestReviewer{ .says = .approved };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_then_ask_about_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        if (waiter.failed) |err| return err;
        try testing.expectEqual(Outcome.refused_by_user, outcome);
        try testing.expect(!outcome.permits());
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = TestWaiter{};
        var arbiter = TestReviewer{ .says = .rejected };
        const broker = Broker{
            .policy = try table.Table.parse(gpa, review_then_ask_about_the_push, null),
            .waiter = waiter.waiter(),
            .reviewer = arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        try testing.expectEqual(Outcome.refused_by_review, outcome);
        try testing.expectEqual(@as(usize, 0), try countKind(gpa, io, store, .approval_request));
        try testing.expectEqual(@as(usize, 0), waiter.waits);
    }
}

test "agent_then_human pays for no review when nobody can answer the second half" {
    // `Loop.run` holds the log's exclusive lock, so nothing can append a response mid-turn.
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var waiter = TestWaiter{};
    var arbiter = TestReviewer{ .says = .approved };
    const broker = Broker{
        .policy = try table.Table.parse(gpa, review_then_ask_about_the_push, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
    };
    defer table.Table.destroy(gpa, broker.policy);

    var ask = testRequest("git.push");
    ask.timeout_ms = 0;

    const outcome = try broker.request(gpa, io, store, &locked, ask, null);
    try testing.expectEqual(Outcome.expired, outcome);
    try testing.expect(!outcome.permits());
    try testing.expectEqual(@as(usize, 0), arbiter.calls);
    try testing.expectEqual(@as(usize, 0), try countKind(gpa, io, store, .approval_request));

    {
        var review_backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const review_store = review_backing.storage();
        defer review_store.close(io);
        var review_locked = try review_store.lock(io);
        defer review_locked.unlock(io) catch {};

        var review_waiter = TestWaiter{};
        var review_arbiter = TestReviewer{ .says = .approved };
        const review_broker = Broker{
            .policy = try table.Table.parse(gpa, review_the_push, null),
            .waiter = review_waiter.waiter(),
            .reviewer = review_arbiter.reviewer(),
        };
        defer table.Table.destroy(gpa, review_broker.policy);

        var no_wait = testRequest("git.push");
        no_wait.timeout_ms = 0;
        try testing.expectEqual(
            Outcome.approved_by_review,
            try review_broker.request(gpa, io, review_store, &review_locked, no_wait, null),
        );
        try testing.expectEqual(@as(usize, 1), review_arbiter.calls);
    }
}

test "a promise can turn an allow into a review, so the acceptance modes carry it too" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const allow_the_push: [:0]const u8 =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "git.push", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    var waiter = TestWaiter{};
    var arbiter = TestReviewer{ .says = .approved, .note = "the push is what the task asked for" };
    const broker = Broker{
        .policy = try table.Table.parse(gpa, allow_the_push, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
    };
    defer table.Table.destroy(gpa, broker.policy);

    var ask = testRequest("git.push");
    const promised = [_]chock_policy.ratchet.Restriction{
        .{ .action = "git.push", .ceiling = .agent_review, .reason = "somebody should read this first" },
    };
    ask.self_policy = &promised;

    const outcome = try broker.request(gpa, io, store, &locked, ask, null);
    try testing.expectEqual(Outcome.approved_by_review, outcome);
    try testing.expectEqual(@as(usize, 1), arbiter.calls);
    try testing.expectEqual(chock_policy.table.Decision.agent_review, arbiter.saw_decision.?);

    {
        var second_backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const second = second_backing.storage();
        defer second.close(io);
        var second_locked = try second.lock(io);
        defer second_locked.unlock(io) catch {};

        var plain_waiter = TestWaiter{};
        const no_reviewer = try testBroker(gpa, allow_the_push, &plain_waiter);
        defer table.Table.destroy(gpa, no_reviewer.policy);

        const refused = try no_reviewer.request(gpa, io, second, &second_locked, ask, null);
        try testing.expectEqual(Outcome.review_unavailable, refused);
        try testing.expect(!refused.permits());
    }
}

test "a decision only the broker's own review writes is not an answer a client can give" {
    // A settled request has no open question, so finding one here is a false claim of review.
    const gpa = testing.allocator;
    const io = testing.io;

    const Answerer = struct {
        gpa: std.mem.Allocator,
        store: chock_proto.storage.Storage,
        locked: *LockedHandle,
        decision: event.ApprovalDecision,

        fn onWait(ctx: ?*anyopaque, io_inner: std.Io, waits: usize) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (waits != 1) return;
            const id = (try findRequestId(self.gpa, io_inner, self.store, "git.push")).?;
            _ = try answerAsUser(self.gpa, io_inner, self.locked, id, self.decision, "ross");
        }
    };

    for ([_]event.ApprovalDecision{ .approved_by_review, .refused_by_review, .review_unavailable }) |claimed| {
        var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var answerer = Answerer{ .gpa = gpa, .store = store, .locked = &locked, .decision = claimed };
        var waiter = TestWaiter{ .ctx = &answerer, .on_wait = Answerer.onWait };
        const broker = try testBroker(gpa, ask_every_action, &waiter);
        defer table.Table.destroy(gpa, broker.policy);

        const outcome = try broker.request(gpa, io, store, &locked, testRequest("git.push"), null);
        if (waiter.failed) |err| return err;
        try testing.expectEqual(Outcome.mismatched_answer, outcome);
        try testing.expect(!outcome.permits());
    }
}

test "a reviewer reads a clean case, and the note it writes is scanned again" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const Answerer = struct {
        gpa: std.mem.Allocator,
        store: chock_proto.storage.Storage,
        locked: *LockedHandle,

        fn onWait(ctx: ?*anyopaque, io_inner: std.Io, waits: usize) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (waits != 1) return;
            const id = (try findRequestId(self.gpa, io_inner, self.store, "git.push")).?;
            _ = try answerAsUser(self.gpa, io_inner, self.locked, id, .approved_by_user, "ross");
        }
    };

    var answerer = Answerer{ .gpa = gpa, .store = store, .locked = &locked };
    var waiter = TestWaiter{ .ctx = &answerer, .on_wait = Answerer.onWait };
    var arbiter = TestReviewer{
        .kind = "arbiter",
        .says = .approved,
        .note = "the commit adds " ++ fake_key ++ " and the task asked for it",
        .never = fake_key,
    };

    const broker = Broker{
        .policy = try table.Table.parse(gpa, review_then_ask_about_the_push, null),
        .waiter = waiter.waiter(),
        .reviewer = arbiter.reviewer(),
        .redaction = &.{fake_key},
    };
    defer table.Table.destroy(gpa, broker.policy);

    var ask = testRequest("git.push");
    ask.detail = "a1b2c3 add the client\n+const token = \"" ++ fake_key ++ "\";\n";

    const outcome = try broker.request(gpa, io, store, &locked, ask, null);
    if (waiter.failed) |err| return err;
    try testing.expectEqual(Outcome.approved_by_user, outcome);

    try testing.expectEqual(@as(usize, 1), arbiter.calls);
    try testing.expect(!arbiter.saw_never);

    try testing.expect(std.mem.indexOf(u8, backing.bytes.items, fake_key) == null);

    const question = try theQuestion(gpa, io, store, "git.push");
    defer question.free(gpa);
    try testing.expect(std.mem.indexOf(u8, question.review_note, secrets_mod.redacted_marker) != null);
    try testing.expect(std.mem.indexOf(u8, question.review_note, "the task asked for it") != null);

    // `agent_review` is where the broker writes the note into the answer itself.
    var review_backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const review_store = review_backing.storage();
    defer review_store.close(io);
    var review_locked = try review_store.lock(io);
    defer review_locked.unlock(io) catch {};

    var quiet = TestWaiter{};
    const review_only = Broker{
        .policy = try table.Table.parse(gpa, review_the_push, null),
        .waiter = quiet.waiter(),
        .reviewer = arbiter.reviewer(),
        .redaction = &.{fake_key},
    };
    defer table.Table.destroy(gpa, review_only.policy);

    try testing.expectEqual(
        Outcome.approved_by_review,
        try review_only.request(gpa, io, review_store, &review_locked, ask, null),
    );
    try testing.expect(std.mem.indexOf(u8, review_backing.bytes.items, fake_key) == null);

    const answer = try theOnlyAnswer(gpa, io, review_store);
    defer freeAnswer(gpa, answer);
    try testing.expect(std.mem.indexOf(u8, answer.review_note, secrets_mod.redacted_marker) != null);
    try testing.expect(std.mem.indexOf(u8, answer.review_note, "the task asked for it") != null);
}
