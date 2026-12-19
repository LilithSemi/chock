//! What the broker tests answer with: a waiter that gives a fixed decision, a
//! reviewer that gives a fixed verdict, and the readers that say what the log
//! holds.

const std = @import("std");
const Broker = @import("../Broker.zig");
const Grants = Broker.Grants;
const LockedHandle = Broker.LockedHandle;
const LoggedAnswer = Broker.LoggedAnswer;
const LoggedQuestion = Broker.LoggedQuestion;
const OnWait = Broker.OnWait;
const Outcome = Broker.Outcome;
const Request = Broker.Request;
const Waiter = Broker.Waiter;
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const event = chock_proto.event;
const poison_width = Broker.poison_width;
const request = Broker.request;
const review_mod = @import("../review.zig");
const table = chock_policy.table;
const testBroker = Broker.testBroker;

const testing = std.testing;

pub const TestWaiter = struct {
    now_ms: i64 = 1_700_000_000_000,
    waits: usize = 0,
    frozen: bool = false,
    ctx: ?*anyopaque = null,
    on_wait: ?OnWait = null,
    failed: ?anyerror = null,
    cancel_at_wait: ?usize = null,

    pub fn waiter(self: *TestWaiter) Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    pub fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = io;
        const self: *TestWaiter = @ptrCast(@alignCast(ptr));
        return self.now_ms;
    }

    pub fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) Waiter.Wake {
        const self: *TestWaiter = @ptrCast(@alignCast(ptr));
        self.waits += 1;
        if (self.on_wait) |answer| {
            answer(self.ctx, io, self.waits) catch |err| {
                if (self.failed == null) self.failed = err;
            };
        }
        if (!self.frozen) self.now_ms += @intCast(budget_ms);
        if (self.cancel_at_wait) |at| {
            if (self.waits >= at) return .canceled;
        }
        return .slept;
    }
};

pub fn findRequestId(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    action: []const u8,
) !?u64 {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_request) continue;
        if (!std.mem.eql(u8, parsed.value.event.approval_request.action, action)) continue;
        return parsed.value.id;
    }
    return null;
}

pub fn countKind(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    kind: event.Kind,
) !usize {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var count: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (std.meta.activeTag(parsed.value.event) == kind) count += 1;
    }
    return count;
}

pub fn theAnswer(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    request_id: u64,
) !LoggedAnswer {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();

    var found: ?LoggedAnswer = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_response) continue;
        const answer = parsed.value.event.approval_response;
        if (answer.request_id != request_id) continue;
        if (found != null) return error.MoreThanOneAnswer;
        found = .{
            .id = parsed.value.id,
            .request_id = answer.request_id,
            .decision_name = try gpa.dupe(u8, answer.decision.wireName()),
            .responder = try gpa.dupe(u8, answer.responder),
            .action = try gpa.dupe(u8, answer.action),
            .tool_call_id = try gpa.dupe(u8, answer.tool_call_id),
            .review_name = try gpa.dupe(u8, answer.review.wireName()),
            .review_note = try gpa.dupe(u8, answer.review_note),
        };
    }
    return found orelse error.NoAnswer;
}

/// Omits `action` and `tool_call_id` on purpose: a writer lacking them must still answer.
pub fn answerAsUser(
    gpa: std.mem.Allocator,
    io: std.Io,
    locked: *LockedHandle,
    request_id: u64,
    decision: event.ApprovalDecision,
    responder: []const u8,
) !u64 {
    return locked.append(gpa, io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = decision,
        .responder = responder,
    } }, 1_700_000_000_000);
}

pub fn answerAbout(
    gpa: std.mem.Allocator,
    io: std.Io,
    locked: *LockedHandle,
    request_id: u64,
    decision: event.ApprovalDecision,
    action: []const u8,
    tool_call_id: []const u8,
) !u64 {
    return locked.append(gpa, io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = decision,
        .responder = "ross",
        .action = action,
        .tool_call_id = tool_call_id,
    } }, 1_700_000_000_000);
}

/// Padded to a fixed size so the offsets after this line stay put.
pub fn stalePoison(
    gpa: std.mem.Allocator,
    io: std.Io,
    locked: *LockedHandle,
    request_id: u64,
) !void {
    var digits: [20]u8 = undefined;
    const printed = try std.fmt.bufPrint(&digits, "{d}", .{request_id});
    const padding: [poison_width]u8 = @splat('p');
    _ = try locked.append(gpa, io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = .approved_by_user,
        .responder = padding[0 .. poison_width - printed.len],
    } }, 1_700_000_000_000);
}

/// Counts calls: an outcome alone can't tell refused from never-run.
pub const TestReviewer = struct {
    kind: []const u8 = "arbiter",
    says: ?review_mod.Verdict = .approved,
    note: []const u8 = "the change is the one the task asked for",
    calls: usize = 0,
    /// `Case.chain` is freed by `request` after the call, so fields are copied
    /// out rather than the case kept whole.
    saw_action: []const u8 = "",
    saw_detail: []const u8 = "",
    saw_decision: ?chock_policy.table.Decision = null,
    saw_chain_len: usize = 0,
    saw_first_kind: []const u8 = "",
    never: []const u8 = "",
    saw_never: bool = false,

    pub fn reviewer(self: *TestReviewer) review_mod.Reviewer {
        return .{ .ptr = self, .vtable = &vtable, .kind = self.kind };
    }

    const vtable = review_mod.Reviewer.VTable{ .review = reviewFn };

    pub fn reviewFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        case: review_mod.Case,
    ) review_mod.ReviewError!review_mod.Report {
        _ = io;
        const self: *TestReviewer = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.saw_action = case.action;
        self.saw_detail = case.detail;
        self.saw_decision = case.decision;
        self.saw_chain_len = case.chain.len;
        self.saw_first_kind = if (case.chain.len == 0) "" else case.chain[0];
        if (self.never.len > 0 and std.mem.indexOf(u8, case.detail, self.never) != null) {
            self.saw_never = true;
        }
        const verdict = self.says orelse return error.ReviewNotRun;
        return .{ .verdict = verdict, .note = try gpa.dupe(u8, self.note) };
    }
};

pub fn theQuestion(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    action: []const u8,
) !LoggedQuestion {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_request) continue;
        const question = parsed.value.event.approval_request;
        if (!std.mem.eql(u8, question.action, action)) continue;
        return .{
            .id = parsed.value.id,
            .review_name = try gpa.dupe(u8, question.review.wireName()),
            .review_note = try gpa.dupe(u8, question.review_note),
        };
    }
    return error.NoQuestion;
}

/// Grants the first ask for the session, folds the log, and reports how a second broker answered the second ask.
pub fn askAfterGrant(first: Request, second: Request) !struct { outcome: Outcome, waits: usize } {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01GRANTSCOPE0000000000000");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const ask_everything: [:0]const u8 =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "git.*", .decision = .ask },
        \\            .{ .action = "workspace.*", .decision = .ask },
        \\        },
        \\    },
        \\}
    ;

    const Answerer = struct {
        gpa: std.mem.Allocator,
        store: chock_proto.storage.Storage,
        locked: *LockedHandle,
        action: []const u8,

        fn onWait(ctx: ?*anyopaque, io_inner: std.Io, waits: usize) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (waits != 1) return;
            const id = try findRequestId(self.gpa, io_inner, self.store, self.action) orelse return;
            _ = try answerAbout(self.gpa, io_inner, self.locked, id, .approved_by_user_for_session, self.action, "call1");
        }
    };
    var answerer = Answerer{ .gpa = gpa, .store = store, .locked = &locked, .action = first.action };
    var first_waiter = TestWaiter{ .ctx = &answerer, .on_wait = Answerer.onWait };
    var first_broker = try testBroker(gpa, ask_everything, &first_waiter);
    defer table.Table.destroy(gpa, first_broker.policy);

    const first_outcome = try first_broker.request(gpa, io, store, &locked, first, null);
    if (first_waiter.failed) |err| return err;
    try testing.expectEqual(Outcome.approved_by_user, first_outcome);

    var folded = chock_proto.state.Session.init(gpa);
    defer folded.deinit();
    {
        var replay = try store.replay(gpa, io, 0);
        defer replay.deinit();
        while (try replay.next(io)) |parsed| {
            defer parsed.deinit();
            try folded.apply(parsed.value);
        }
    }

    var second_waiter = TestWaiter{};
    var second_broker = try testBroker(gpa, ask_everything, &second_waiter);
    defer table.Table.destroy(gpa, second_broker.policy);
    second_broker.grants = .{ .memory = &folded.grants, .allocator = folded.arena.allocator() };

    const second_outcome = try second_broker.request(gpa, io, store, &locked, second, null);
    return .{ .outcome = second_outcome, .waits = second_waiter.waits };
}
