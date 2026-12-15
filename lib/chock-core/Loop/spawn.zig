//! The spawn tool. A session starts a subagent, the child is a child in the
//! parent's own log, and a parent with no spawner refuses rather than pretends.

const std = @import("std");
const chock_cost = @import("chock-cost");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const chock_policy = @import("chock-policy");

const tools = @import("../tools.zig");
const subagent = @import("../subagent.zig");
const self_policy = @import("../self_policy.zig");
const redact = @import("../redact.zig");
const event = chock_proto.event;
const message = chock_provider.message;
const subagents = chock_policy.subagents;

const Loop = @import("../Loop.zig");
const CapturedInternalTool = Loop.CapturedInternalTool;
const Deps = Loop.Deps;
const Error = Loop.Error;
const InternalToolTape = Loop.InternalToolTape;
const appendAndApply = Loop.appendAndApply;
const plan_tool_name = @import("plan.zig").plan_tool_name;
const restrict_tool_name = @import("policy_actions.zig").restrict_tool_name;
const run = Loop.run;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const seedEvent = loop_testing.seedEvent;
const testDeps = loop_testing.testDeps;

pub const spawn_tool_name = @tagName(tools.Tool.spawn_agent);

pub const spawn_has_no_spawner_detail = "no subagent was started: the limits in chock.zon allow " ++
    "one, and this session was started with no way to run a child process. Do the work yourself.";

pub const spawn_cannot_carry_on_detail = "no subagent was started: this session cannot run a " ++
    "subagent while it works. Ask again without \"background\", and the subagent's answer comes " ++
    "back in that call.";

pub const spawn_no_budget_detail = "no subagent was started: this session has spent or promised " ++
    "the whole budget in chock.zon, so there is nothing left to give a subagent. Do the work " ++
    "yourself, or stop and say what is left.";

pub fn runSpawn(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    const standing = subagents.Standing{
        .depth = deps.spawn_chain.len + 1,
        .width = session.children.items.len,
    };
    if (subagents.check(deps.subagents, standing)) |refusal| {
        return spawnRefusal(
            allocator,
            call,
            try subagents.explain(allocator, refusal, deps.subagents, standing),
        );
    }

    const spawner = deps.spawner orelse return spawnRefusal(
        allocator,
        call,
        try allocator.dupe(u8, spawn_has_no_spawner_detail),
    );

    const parsed = std.json.parseFromSlice(
        tools.SpawnAgentArgs,
        allocator,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return spawnRefusal(allocator, call, try allocator.dupe(
        u8,
        spawn_tool_name ++ " needs a JSON object with the fields: \"agent_kind\", \"task\"",
    ));
    defer parsed.deinit();

    if (parsed.value.agent_kind.len == 0 or parsed.value.task.len == 0) {
        return spawnRefusal(allocator, call, try allocator.dupe(
            u8,
            "no subagent was started: \"agent_kind\" and \"task\" both have to say something. " ++
                "A subagent reads the task and nothing else.",
        ));
    }

    const committed = subagent.committedToChildren(session.children.items, deps.budget);
    const children_left = deps.subagents.max_width - standing.width;
    const slice = subagent.budgetSlice(deps.budget, session.spend, committed, children_left);
    if (slice == null and subagent.nothingLeft(deps.budget, session.spend, committed)) {
        return spawnRefusal(allocator, call, try allocator.dupe(u8, spawn_no_budget_detail));
    }

    const request = subagent.Request{
        .agent_kind = parsed.value.agent_kind,
        .task = parsed.value.task,
        .shape = if (parsed.value.result_fields) |fields|
            if (fields.len == 0) .prose else .{ .schema = fields }
        else
            .prose,
        .reason = subagent.reasonFor(parsed.value.task),
        .budget = slice,
    };

    const mode: subagent.Mode = if (parsed.value.background orelse false) .carry_on else .wait;
    if (mode == .carry_on and deps.children == null) {
        return spawnRefusal(allocator, call, try allocator.dupe(u8, spawn_cannot_carry_on_detail));
    }

    const prepared = spawner.prepare(allocator, io, request) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ChildNotStarted => return spawnRefusal(allocator, call, try allocator.dupe(
            u8,
            "no subagent was started: the session it needs could not be built. The reason is on " ++
                "this run's own output.",
        )),
    };
    defer subagent.freePrepared(allocator, prepared);

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .session_spawn = .{
        .child_session = prepared.child_session,
        .child_agent_kind = request.agent_kind,
        .reason = request.reason,
        .budget_max_cost = if (slice) |one| one.max_cost else 0,
        .budget_currency = if (slice) |one| one.currency else "",
    } });

    if (mode == .carry_on) {
        try deps.children.?.start(io, request, prepared);
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try spawnStartedText(allocator, prepared, request),
            .is_error = false,
            .truncated = false,
        };
    }

    const report = spawner.run(allocator, io, request, prepared) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ChildNotStarted => subagent.Report{
            .outcome = .died,
            .result = try allocator.dupe(u8, "the subagent's process could not be started"),
        },
    };
    defer subagent.freeReport(allocator, report);

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .agent_complete = .{
        .child_session = prepared.child_session,
        .child_agent_kind = request.agent_kind,
        .outcome = report.outcome,
        .result = report.result,
        .scratchpad_path = prepared.scratchpad_path,
    } });

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try spawnResultText(allocator, prepared, request, report),
        .is_error = report.outcome != .finished,
        .truncated = false,
    };
}

pub fn spawnRefusal(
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

pub fn spawnResultText(
    allocator: std.mem.Allocator,
    prepared: subagent.Prepared,
    request: subagent.Request,
    report: subagent.Report,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.print(allocator, "the {s} subagent {s} ended {s}.\n", .{
        request.agent_kind,
        prepared.child_session,
        report.outcome.wireName(),
    });
    try text.print(allocator, "It said: {s}\n", .{report.result});
    if (prepared.scratchpad_path.len != 0) {
        try text.print(
            allocator,
            "Anything it wrote down is in its own scratchpad, at {s} on the host. It is not in " ++
                "your workspace and you cannot read it with read_file.\n",
            .{prepared.scratchpad_path},
        );
    }
    return text.toOwnedSlice(allocator);
}

pub fn spawnStartedText(
    allocator: std.mem.Allocator,
    prepared: subagent.Prepared,
    request: subagent.Request,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "the {s} subagent {s} is running. It has not answered yet, and there is nothing for you " ++
            "to read in the meantime: you are told what it answered at the start of a later " ++
            "turn. Carry on with your own work until then.\n",
        .{ request.agent_kind, prepared.child_session },
    );
}

pub const FakeSpawner = struct {
    child_session: []const u8 = "01CHILDAA",
    scratchpad_path: []const u8 = "/tmp/chock/01SPAWN/agents/01CHILDAA/scratch",
    outcome: event.AgentOutcome = .finished,
    result: []const u8 = "the diff is safe to apply",
    prepare_fails: bool = false,
    run_fails: bool = false,

    prepared: usize = 0,
    ran: usize = 0,
    seen_budget: ?f64 = null,
    seen_kind: [64]u8 = @splat(0),
    seen_kind_len: usize = 0,
    seen_task: [1024]u8 = @splat(0),
    seen_task_len: usize = 0,
    seen_reason: [256]u8 = @splat(0),
    seen_reason_len: usize = 0,

    pub fn spawner(self: *FakeSpawner) subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    pub fn kind(self: *const FakeSpawner) []const u8 {
        return self.seen_kind[0..self.seen_kind_len];
    }

    pub fn task(self: *const FakeSpawner) []const u8 {
        return self.seen_task[0..self.seen_task_len];
    }

    pub fn reason(self: *const FakeSpawner) []const u8 {
        return self.seen_reason[0..self.seen_reason_len];
    }

    pub fn keep(into: []u8, from: []const u8) usize {
        const len = @min(into.len, from.len);
        @memcpy(into[0..len], from[0..len]);
        return len;
    }

    pub fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: subagent.Request,
    ) subagent.Error!subagent.Prepared {
        _ = io;
        const self: *FakeSpawner = @ptrCast(@alignCast(ptr));
        self.prepared += 1;
        if (self.prepare_fails) return error.ChildNotStarted;

        self.seen_kind_len = keep(&self.seen_kind, request.agent_kind);
        self.seen_reason_len = keep(&self.seen_reason, request.reason);
        self.seen_budget = if (request.budget) |one| one.max_cost else null;
        const written = try subagent.taskFor(allocator, request.task, request.shape);
        defer allocator.free(written);
        self.seen_task_len = keep(&self.seen_task, written);

        return .{
            .child_session = try allocator.dupe(u8, self.child_session),
            .log_path = try allocator.dupe(u8, "/tmp/chock/01CHILDAA.jsonl"),
            .scratchpad_path = try allocator.dupe(u8, self.scratchpad_path),
        };
    }

    pub fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: subagent.Request,
        prepared: subagent.Prepared,
    ) subagent.Error!subagent.Report {
        _ = io;
        _ = request;
        _ = prepared;
        const self: *FakeSpawner = @ptrCast(@alignCast(ptr));
        self.ran += 1;
        if (self.run_fails) return error.ChildNotStarted;
        return .{ .outcome = self.outcome, .result = try allocator.dupe(u8, self.result) };
    }
};

pub const SpawnAttempt = struct {
    output: []u8,
    is_error: bool,
    runner_calls: usize,
    spawn_events: usize,
    complete_events: usize,
    child_budget: f64,
    child_budget_named_currency: bool,
    reached_the_model: bool,
    assistant_turns: usize,
};

pub const SpawnCase = struct {
    limits: subagents.Limits = .{},
    chain: []const event.SpawnLink = &.{},
    already_started: usize = 0,
    committed_each: f64 = 0,
    spawner: ?subagent.Spawner = null,
    arguments: []const u8 = "{\"agent_kind\":\"reviewer\",\"task\":\"read the diff\"}",
    budget: ?chock_cost.budget.Budget = null,
    spent: f64 = 0,
    internal_tool_tape: ?InternalToolTape = null,
    redact_policy: redact.Policy = .{},
};

pub fn attemptSpawn(allocator: std.mem.Allocator, io: std.Io, case: SpawnCase) !SpawnAttempt {
    var backing = try chock_proto.storage.Memory.init(allocator, "01SPAWN");
    const store = backing.storage();
    defer store.close(io);

    if (case.spent != 0) {
        try seedEvent(allocator, io, store, .{ .usage = .{
            .model_alias = "main",
            .model = "test-model",
            .input_tokens = 1000,
            .cost = .{ .known = .{ .value = case.spent, .currency = "USD" } },
        } });
    }

    for (0..case.already_started) |index| {
        var id_buffer: [32]u8 = undefined;
        const child = try std.fmt.bufPrint(&id_buffer, "01CHILD{d}", .{index});
        try seedEvent(allocator, io, store, .{ .session_spawn = .{
            .child_session = child,
            .child_agent_kind = "reviewer",
            .reason = "an earlier piece of the work",
            .budget_max_cost = case.committed_each,
            .budget_currency = if (case.committed_each == 0) "" else "USD",
        } });
    }

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "spawn1",
            .name = spawn_tool_name,
            .arguments = case.arguments,
        } }} },
        .{ .deltas = &.{.{ .text = "understood" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.subagents = case.limits;
    deps.spawn_chain = case.chain;
    deps.spawner = case.spawner;
    deps.budget = case.budget;
    deps.internal_tool_tape = case.internal_tool_tape;
    deps.redact = case.redact_policy;
    try run(allocator, io, deps);

    var attempt = SpawnAttempt{
        .output = &.{},
        .is_error = false,
        .runner_calls = fake_tools.calls,
        .spawn_events = 0,
        .complete_events = 0,
        .child_budget = 0,
        .child_budget_named_currency = false,
        .reached_the_model = false,
        .assistant_turns = 0,
    };
    errdefer allocator.free(attempt.output);

    var found = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => |spawn| {
                attempt.spawn_events += 1;
                if (std.mem.eql(u8, spawn.child_session, "01CHILDAA")) {
                    attempt.child_budget = spawn.budget_max_cost;
                    attempt.child_budget_named_currency = spawn.budget_currency.len != 0;
                }
            },
            .agent_complete => attempt.complete_events += 1,
            .tool_result => |result| {
                if (!std.mem.eql(u8, result.call_id, "spawn1")) continue;
                if (found) return error.MoreThanOneResult;
                found = true;
                attempt.output = try allocator.dupe(u8, result.output);
                attempt.is_error = result.is_error;
            },
            .message => |written| {
                if (written.role == .assistant) attempt.assistant_turns += 1;
                if (written.role != .tool) continue;
                for (written.content) |part| {
                    if (part != .tool_result) continue;
                    if (std.mem.eql(u8, part.tool_result.call_id, "spawn1")) {
                        attempt.reached_the_model = true;
                    }
                }
            },
            else => {},
        }
    }
    if (!found) return error.NoSpawnResult;
    return attempt;
}

pub const ReplayedSpawnTape = struct {
    effects_json: []const []const u8,
    starts: usize = 0,
    finishes: usize = 0,

    pub fn tape(self: *ReplayedSpawnTape) InternalToolTape {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = InternalToolTape.VTable{
        .start = start,
        .observe = observe,
        .finish = finish,
    };

    pub fn start(
        raw: *anyopaque,
        allocator: std.mem.Allocator,
        call: event.ToolCall,
        _: []const u8,
    ) InternalToolTape.TapeError!?CapturedInternalTool {
        const self: *ReplayedSpawnTape = @ptrCast(@alignCast(raw));
        self.starts += 1;
        if (!std.mem.eql(u8, call.tool, spawn_tool_name)) return error.ReplayMismatch;
        return .{
            .result = .{
                .call_id = try allocator.dupe(u8, call.call_id),
                .output = try allocator.dupe(u8, "reviewer finished: captured result"),
                .is_error = false,
                .truncated = false,
            },
            .effects_json = self.effects_json,
        };
    }

    pub fn observe(_: *anyopaque, _: std.mem.Allocator, _: event.Event) InternalToolTape.TapeError!void {}

    pub fn finish(
        raw: *anyopaque,
        _: std.mem.Allocator,
        _: event.ToolResult,
    ) InternalToolTape.TapeError!void {
        const self: *ReplayedSpawnTape = @ptrCast(@alignCast(raw));
        self.finishes += 1;
        return error.ReplayMismatch;
    }
};

pub const RecordingSpawnProbe = struct {
    active: bool = false,
    completed: bool = false,
    leaked: bool = false,

    pub fn tape(self: *RecordingSpawnProbe) InternalToolTape {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = InternalToolTape.VTable{
        .start = start,
        .observe = observe,
        .finish = finish,
    };

    pub fn start(
        raw: *anyopaque,
        _: std.mem.Allocator,
        _: event.ToolCall,
        _: []const u8,
    ) InternalToolTape.TapeError!?CapturedInternalTool {
        const self: *RecordingSpawnProbe = @ptrCast(@alignCast(raw));
        self.active = true;
        return null;
    }

    pub fn observe(
        raw: *anyopaque,
        _: std.mem.Allocator,
        ev: event.Event,
    ) InternalToolTape.TapeError!void {
        const self: *RecordingSpawnProbe = @ptrCast(@alignCast(raw));
        if (!self.active or ev != .agent_complete) return;
        self.completed = true;
        self.leaked = std.mem.indexOf(u8, ev.agent_complete.result, "supersecret") != null;
    }

    pub fn finish(
        raw: *anyopaque,
        _: std.mem.Allocator,
        _: event.ToolResult,
    ) InternalToolTape.TapeError!void {
        const self: *RecordingSpawnProbe = @ptrCast(@alignCast(raw));
        self.active = false;
    }
};

test "captured spawn effects restore child state without starting a child" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const spawn_json = try std.json.Stringify.valueAlloc(arena, event.Event{ .session_spawn = .{
        .child_session = "01CAPTURED",
        .child_agent_kind = "reviewer",
        .reason = "inspect",
    } }, .{});
    const complete_json = try std.json.Stringify.valueAlloc(arena, event.Event{ .agent_complete = .{
        .child_session = "01CAPTURED",
        .child_agent_kind = "reviewer",
        .outcome = .finished,
        .result = "captured result",
        .scratchpad_path = "",
    } }, .{});
    var tape = ReplayedSpawnTape{ .effects_json = &.{ spawn_json, complete_json } };

    const attempt = try attemptSpawn(testing.allocator, testing.io, .{
        .spawner = null,
        .internal_tool_tape = tape.tape(),
    });
    defer testing.allocator.free(attempt.output);

    try testing.expectEqual(@as(usize, 1), tape.starts);
    try testing.expectEqual(@as(usize, 0), tape.finishes);
    try testing.expectEqual(@as(usize, 1), attempt.spawn_events);
    try testing.expectEqual(@as(usize, 1), attempt.complete_events);
    try testing.expectEqual(@as(usize, 0), attempt.runner_calls);
    try testing.expectEqualStrings("reviewer finished: captured result", attempt.output);
}

test "captured spawn effects see redaction before fixture recording" {
    var spawner = FakeSpawner{ .result = "the child found supersecret" };
    var tape = RecordingSpawnProbe{};
    const attempt = try attemptSpawn(testing.allocator, testing.io, .{
        .spawner = spawner.spawner(),
        .internal_tool_tape = tape.tape(),
        .redact_policy = .{ .secrets = &.{.{ .value = "supersecret" }} },
    });
    defer testing.allocator.free(attempt.output);

    try testing.expect(tape.completed);
    try testing.expect(!tape.leaked);
}

test "a spawn under a limit of zero is refused, names the limit, and starts nothing" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    const attempt = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 6, .max_width = 0 },
        .spawner = spawner.spawner(),
    });
    defer allocator.free(attempt.output);

    try testing.expect(std.mem.indexOf(u8, attempt.output, "max_width to 0") != null);
    try testing.expect(std.mem.indexOf(u8, attempt.output, "chock.zon") != null);
    try testing.expect(attempt.is_error);
    try testing.expect(attempt.reached_the_model);

    try testing.expectEqual(@as(usize, 0), attempt.runner_calls);
    try testing.expectEqual(@as(usize, 0), attempt.spawn_events);
    try testing.expectEqual(@as(usize, 0), attempt.complete_events);
    try testing.expectEqual(@as(usize, 0), spawner.prepared);
    try testing.expectEqual(@as(usize, 0), spawner.ran);

    const by_depth = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 0, .max_width = 6 },
        .spawner = spawner.spawner(),
    });
    defer allocator.free(by_depth.output);
    try testing.expect(std.mem.indexOf(u8, by_depth.output, "max_depth to 0") != null);
    try testing.expectEqual(@as(usize, 0), by_depth.spawn_events);
    try testing.expectEqual(@as(usize, 0), spawner.ran);
}

test "a limit of one lets the first spawn past the limits and refuses the second" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    const first = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 6, .max_width = 1 },
        .spawner = spawner.spawner(),
    });
    defer allocator.free(first.output);
    try testing.expectEqual(@as(usize, 1), spawner.ran);
    try testing.expectEqual(@as(usize, 1), first.spawn_events);
    try testing.expectEqual(@as(usize, 1), first.complete_events);
    try testing.expect(!first.is_error);
    try testing.expectEqual(@as(usize, 0), first.runner_calls);

    const second = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 6, .max_width = 1 },
        .already_started = 1,
        .spawner = spawner.spawner(),
    });
    defer allocator.free(second.output);
    try testing.expect(std.mem.indexOf(u8, second.output, "max_width to 1") != null);
    try testing.expect(std.mem.indexOf(u8, second.output, "already started 1 subagent") != null);
    try testing.expectEqual(@as(usize, 1), second.spawn_events);
    try testing.expectEqual(@as(usize, 0), second.complete_events);
    try testing.expectEqual(@as(usize, 1), spawner.ran);
}

test "the width the loop measures is the number of session.spawn events in the log" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    for (0..subagents.default_max_width + 3) |already_started| {
        const attempt = try attemptSpawn(allocator, io, .{
            .already_started = already_started,
            .spawner = spawner.spawner(),
        });
        defer allocator.free(attempt.output);

        if (already_started < subagents.default_max_width) {
            try testing.expectEqual(already_started + 1, attempt.spawn_events);
            try testing.expectEqual(@as(usize, 1), attempt.complete_events);
        } else {
            try testing.expect(std.mem.indexOf(u8, attempt.output, "max_width to 6") != null);
            try testing.expectEqual(already_started, attempt.spawn_events);
            try testing.expectEqual(@as(usize, 0), attempt.complete_events);
        }
        try testing.expectEqual(@as(usize, 0), attempt.runner_calls);
    }
}

test "the depth the loop measures is the length of the spawn chain" {
    const allocator = testing.allocator;
    const io = testing.io;

    const parents = [_]event.SpawnLink{
        .{ .agent_kind = "main", .reason = "split the work" },
        .{ .agent_kind = "planner", .reason = "read the tree" },
        .{ .agent_kind = "reader", .reason = "read one file" },
        .{ .agent_kind = "reviewer", .reason = "review one change" },
        .{ .agent_kind = "fixer", .reason = "fix one line" },
        .{ .agent_kind = "checker", .reason = "check the fix" },
        .{ .agent_kind = "reporter", .reason = "say what happened" },
    };

    var spawner = FakeSpawner{};
    for (0..parents.len + 1) |links| {
        const attempt = try attemptSpawn(allocator, io, .{
            .chain = parents[0..links],
            .spawner = spawner.spawner(),
        });
        defer allocator.free(attempt.output);

        if (links + 1 < subagents.default_max_depth) {
            try testing.expectEqual(@as(usize, 1), attempt.spawn_events);
            try testing.expectEqual(@as(usize, 1), attempt.complete_events);
        } else {
            try testing.expect(std.mem.indexOf(u8, attempt.output, "max_depth to 6") != null);
            try testing.expectEqual(@as(usize, 0), attempt.spawn_events);
            try testing.expectEqual(@as(usize, 0), attempt.complete_events);
        }
        try testing.expectEqual(@as(usize, 0), attempt.runner_calls);
    }
}

test "a spawn the limits allow writes the spawn before the child runs and the completion after" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SPAWN");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "spawn1",
            .name = spawn_tool_name,
            .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"read the diff\\nand say what is wrong\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "understood" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var spawner = FakeSpawner{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.spawner = spawner.spawner();
    try run(allocator, io, deps);

    var order: std.ArrayList(event.Kind) = .empty;
    defer order.deinit(allocator);
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => |spawn| {
                try order.append(allocator, .session_spawn);
                try testing.expectEqualStrings("01CHILDAA", spawn.child_session);
                try testing.expectEqualStrings("reviewer", spawn.child_agent_kind);
                try testing.expectEqualStrings("read the diff", spawn.reason);
            },
            .agent_complete => |done| {
                try order.append(allocator, .agent_complete);
                try testing.expectEqualStrings("01CHILDAA", done.child_session);
                try testing.expectEqual(event.AgentOutcome.finished, done.outcome);
                try testing.expectEqualStrings("the diff is safe to apply", done.result);
                try testing.expectEqualStrings(spawner.scratchpad_path, done.scratchpad_path);
            },
            else => {},
        }
    }

    try testing.expectEqual(@as(usize, 2), order.items.len);
    try testing.expectEqual(event.Kind.session_spawn, order.items[0]);
    try testing.expectEqual(event.Kind.agent_complete, order.items[1]);

    try testing.expectEqual(@as(usize, 1), spawner.prepared);
    try testing.expectEqual(@as(usize, 1), spawner.ran);
    try testing.expectEqualStrings("reviewer", spawner.kind());
    try testing.expectEqualStrings("read the diff\nand say what is wrong", spawner.task());
}

test "a subagent's turns are not in its parent's log, whatever the child said" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{ .result = "the parser refuses an empty file" };
    const attempt = try attemptSpawn(allocator, io, .{ .spawner = spawner.spawner() });
    defer allocator.free(attempt.output);

    try testing.expectEqual(@as(usize, 2), attempt.assistant_turns);
    try testing.expectEqual(@as(usize, 1), attempt.spawn_events);
    try testing.expectEqual(@as(usize, 1), attempt.complete_events);

    try testing.expect(std.mem.indexOf(u8, attempt.output, "the parser refuses an empty file") != null);
    try testing.expect(std.mem.indexOf(u8, attempt.output, spawner.scratchpad_path) != null);
    try testing.expect(attempt.reached_the_model);
    try testing.expect(!attempt.is_error);
}

test "a child that did not finish is an error result, and the reason reaches the model" {
    const allocator = testing.allocator;
    const io = testing.io;

    const cases = [_]event.AgentOutcome{ .died, .no_progress, .budget, .refused };
    for (cases) |outcome| {
        var spawner = FakeSpawner{ .outcome = outcome, .result = "what it managed to say" };
        const attempt = try attemptSpawn(allocator, io, .{ .spawner = spawner.spawner() });
        defer allocator.free(attempt.output);

        try testing.expect(attempt.is_error);
        try testing.expect(std.mem.indexOf(u8, attempt.output, outcome.wireName()) != null);
        try testing.expect(attempt.reached_the_model);
        try testing.expectEqual(@as(usize, 1), attempt.spawn_events);
        try testing.expectEqual(@as(usize, 1), attempt.complete_events);
    }

    var broken = FakeSpawner{ .run_fails = true };
    const attempt = try attemptSpawn(allocator, io, .{ .spawner = broken.spawner() });
    defer allocator.free(attempt.output);
    try testing.expect(attempt.is_error);
    try testing.expect(std.mem.indexOf(u8, attempt.output, "died") != null);
    try testing.expectEqual(@as(usize, 1), attempt.spawn_events);
    try testing.expectEqual(@as(usize, 1), attempt.complete_events);
}

test "the child is given a slice of the budget, and the slice is in the parent's own log" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    const first = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 6, .max_width = 4 },
        .spawner = spawner.spawner(),
        .budget = .{ .max_cost = 8.0, .currency = "USD" },
        .spent = 4.0,
    });
    defer allocator.free(first.output);

    try testing.expectEqual(@as(f64, 1.0), spawner.seen_budget.?);
    try testing.expectEqual(@as(f64, 1.0), first.child_budget);
    try testing.expect(first.child_budget_named_currency);

    var uncapped = FakeSpawner{};
    const no_cap = try attemptSpawn(allocator, io, .{ .spawner = uncapped.spawner() });
    defer allocator.free(no_cap.output);
    try testing.expectEqual(@as(?f64, null), uncapped.seen_budget);
    try testing.expectEqual(@as(f64, 0), no_cap.child_budget);
    try testing.expect(!no_cap.child_budget_named_currency);

    var refused = FakeSpawner{};
    const nothing_left = try attemptSpawn(allocator, io, .{
        .limits = .{ .max_depth = 6, .max_width = 4 },
        .already_started = 3,
        .committed_each = 0.5,
        .spawner = refused.spawner(),
        .budget = .{ .max_cost = 2.0, .currency = "USD" },
        .spent = 0.5,
    });
    defer allocator.free(nothing_left.output);
    try testing.expectEqualStrings(spawn_no_budget_detail, nothing_left.output);
    try testing.expectEqual(@as(usize, 0), refused.prepared);
    try testing.expectEqual(@as(usize, 3), nothing_left.spawn_events);
    try testing.expectEqual(@as(usize, 0), nothing_left.complete_events);
}

test "the shape the spawn asked for is what the child is told to produce" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    const schema = try attemptSpawn(allocator, io, .{
        .spawner = spawner.spawner(),
        .arguments =
        \\{"agent_kind":"reviewer","task":"review the parser","result_fields":["verdict","notes_path"]}
        ,
    });
    defer allocator.free(schema.output);

    try testing.expect(std.mem.startsWith(u8, spawner.task(), "review the parser"));
    try testing.expect(std.mem.indexOf(u8, spawner.task(), "one JSON object") != null);
    try testing.expect(std.mem.indexOf(u8, spawner.task(), "\"verdict\"") != null);
    try testing.expect(std.mem.indexOf(u8, spawner.task(), "\"notes_path\"") != null);

    var plain = FakeSpawner{};
    const prose = try attemptSpawn(allocator, io, .{ .spawner = plain.spawner() });
    defer allocator.free(prose.output);
    try testing.expectEqualStrings("read the diff", plain.task());
}

test "a spawn with no spawner, and one with arguments that say nothing, both start nothing" {
    const allocator = testing.allocator;
    const io = testing.io;

    const none = try attemptSpawn(allocator, io, .{});
    defer allocator.free(none.output);
    try testing.expectEqualStrings(spawn_has_no_spawner_detail, none.output);
    try testing.expect(none.is_error);
    try testing.expectEqual(@as(usize, 0), none.spawn_events);

    var spawner = FakeSpawner{};
    const empty = try attemptSpawn(allocator, io, .{
        .spawner = spawner.spawner(),
        .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"\"}",
    });
    defer allocator.free(empty.output);
    try testing.expect(std.mem.indexOf(u8, empty.output, "\"task\"") != null);
    try testing.expect(empty.is_error);
    try testing.expectEqual(@as(usize, 0), spawner.prepared);

    const broken = try attemptSpawn(allocator, io, .{
        .spawner = spawner.spawner(),
        .arguments = "not json",
    });
    defer allocator.free(broken.output);
    try testing.expect(std.mem.indexOf(u8, broken.output, "agent_kind") != null);
    try testing.expectEqual(@as(usize, 0), spawner.prepared);

    var unbuildable = FakeSpawner{ .prepare_fails = true };
    const failed = try attemptSpawn(allocator, io, .{ .spawner = unbuildable.spawner() });
    defer allocator.free(failed.output);
    try testing.expect(failed.is_error);
    try testing.expectEqual(@as(usize, 0), failed.spawn_events);
    try testing.expectEqual(@as(usize, 0), failed.complete_events);
}

pub const ChildGate = struct {
    open: std.atomic.Value(bool) = .init(false),

    const give_up_yields: usize = 10_000_000;

    pub fn release(self: *ChildGate) void {
        self.open.store(true, .release);
    }

    pub fn wait(self: *ChildGate) void {
        var yields: usize = 0;
        while (yields < give_up_yields) : (yields += 1) {
            if (self.open.load(.acquire)) return;
            std.Thread.yield() catch std.atomic.spinLoopHint();
        }
    }
};

var carry_on_gate = ChildGate{};

var carry_on_table: ?*subagent.Table = null;

pub fn releaseCarryOnChild() void {
    carry_on_gate.release();
    if (carry_on_table) |table| table.waitAll();
}

pub const GatedSpawner = struct {
    child_session: []const u8 = "01CHILDAA",
    result: []const u8 = "the tests pass",

    pub fn spawner(self: *GatedSpawner) subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    pub fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: subagent.Request,
    ) subagent.Error!subagent.Prepared {
        _ = io;
        _ = request;
        const self: *GatedSpawner = @ptrCast(@alignCast(ptr));
        return .{
            .child_session = try allocator.dupe(u8, self.child_session),
            .log_path = try allocator.dupe(u8, "/tmp/chock/01CHILDAA.jsonl"),
            .scratchpad_path = try allocator.dupe(u8, "/tmp/chock/scratch/01CHILDAA"),
        };
    }

    pub fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: subagent.Request,
        prepared: subagent.Prepared,
    ) subagent.Error!subagent.Report {
        _ = io;
        _ = request;
        _ = prepared;
        const self: *GatedSpawner = @ptrCast(@alignCast(ptr));
        carry_on_gate.wait();
        return .{ .outcome = .finished, .result = try allocator.dupe(u8, self.result) };
    }
};

test "a spawn that carries on lets the parent work between the spawn and the answer" {
    const allocator = testing.allocator;
    const io = testing.io;

    carry_on_gate = .{};

    var backing = try chock_proto.storage.Memory.init(allocator, "01ASYNC");
    const store = backing.storage();
    defer store.close(io);

    var gated = GatedSpawner{};
    var table = subagent.Table{ .gpa = allocator, .spawner = gated.spawner() };
    defer table.deinit();
    carry_on_table = &table;
    defer carry_on_table = null;

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{
                .index = 0,
                .id = "spawn1",
                .name = spawn_tool_name,
                .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"run the tests\",\"background\":true}",
            } }} },
            .{
                .deltas = &.{.{ .tool_call = .{
                    .index = 0,
                    .id = "own-work",
                    .name = "read_file",
                    .arguments = "{\"path\":\"README.md\"}",
                } }},
                .before = releaseCarryOnChild,
            },
            .{ .deltas = &.{.{ .text = "the child says the tests pass and I read the file" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "the first line of the readme" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.spawner = gated.spawner();
    deps.children = &table;
    try run(allocator, io, deps);

    var spawn_id: ?u64 = null;
    var own_call_id: ?u64 = null;
    var own_result_id: ?u64 = null;
    var complete_id: ?u64 = null;
    var told_id: ?u64 = null;
    var spawn_result: []u8 = &.{};
    defer allocator.free(spawn_result);
    var spawn_was_error = true;

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => |spawn| {
                try testing.expectEqualStrings("01CHILDAA", spawn.child_session);
                spawn_id = parsed.value.id;
            },
            .tool_call => |call| {
                if (std.mem.eql(u8, call.tool, "read_file")) own_call_id = parsed.value.id;
            },
            .tool_result => |result| {
                if (std.mem.eql(u8, result.call_id, "own-work")) own_result_id = parsed.value.id;
                if (std.mem.eql(u8, result.call_id, "spawn1")) {
                    spawn_result = try allocator.dupe(u8, result.output);
                    spawn_was_error = result.is_error;
                }
            },
            .agent_complete => |done| {
                try testing.expectEqualStrings("01CHILDAA", done.child_session);
                try testing.expectEqual(event.AgentOutcome.finished, done.outcome);
                try testing.expectEqualStrings("the tests pass", done.result);
                try testing.expectEqualStrings("/tmp/chock/scratch/01CHILDAA", done.scratchpad_path);
                complete_id = parsed.value.id;
            },
            .message => |written| {
                if (written.role != .user) continue;
                if (std.mem.indexOf(u8, written.content[0].text, "01CHILDAA") == null) continue;
                told_id = parsed.value.id;
            },
            else => {},
        }
    }

    try testing.expect(spawn_id != null);
    try testing.expect(own_call_id != null);
    try testing.expect(own_result_id != null);
    try testing.expect(complete_id != null);
    try testing.expect(told_id != null);

    try testing.expect(spawn_id.? < own_call_id.?);
    try testing.expect(own_call_id.? < own_result_id.?);
    try testing.expect(own_result_id.? < complete_id.?);
    try testing.expect(complete_id.? < told_id.?);

    try testing.expect(!spawn_was_error);
    try testing.expect(std.mem.indexOf(u8, spawn_result, "01CHILDAA") != null);
    try testing.expect(std.mem.indexOf(u8, spawn_result, "has not answered yet") != null);

    const again = try table.take(allocator, io);
    defer subagent.freeCompletions(allocator, again);
    try testing.expectEqual(@as(usize, 0), again.len);
}

test "a spawn that waits still answers in its own call, and nothing is drained afterwards" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01WAITS");
    const store = backing.storage();
    defer store.close(io);

    var spawner = FakeSpawner{ .result = "the diff is fine" };
    var table = subagent.Table{ .gpa = allocator, .spawner = spawner.spawner() };
    defer table.deinit();

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "spawn1",
            .name = spawn_tool_name,
            .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"read the diff\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "understood" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.spawner = spawner.spawner();
    deps.children = &table;
    try run(allocator, io, deps);

    var spawn_id: ?u64 = null;
    var complete_id: ?u64 = null;
    var result_id: ?u64 = null;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => spawn_id = parsed.value.id,
            .agent_complete => complete_id = parsed.value.id,
            .tool_result => |result| {
                if (std.mem.eql(u8, result.call_id, "spawn1")) {
                    result_id = parsed.value.id;
                    try testing.expect(std.mem.indexOf(u8, result.output, "the diff is fine") != null);
                }
            },
            else => {},
        }
    }

    try testing.expect(spawn_id != null);
    try testing.expect(complete_id != null);
    try testing.expect(result_id != null);
    try testing.expect(spawn_id.? < complete_id.?);
    try testing.expect(complete_id.? < result_id.?);
    try testing.expectEqual(@as(usize, 0), table.startedCount());
}

test "a spawn that asks to carry on with no table for it is refused, and names the other shape" {
    const allocator = testing.allocator;
    const io = testing.io;

    var spawner = FakeSpawner{};
    const attempt = try attemptSpawn(allocator, io, .{
        .spawner = spawner.spawner(),
        .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"read the diff\",\"background\":true}",
    });
    defer allocator.free(attempt.output);

    try testing.expect(attempt.is_error);
    try testing.expectEqualStrings(spawn_cannot_carry_on_detail, attempt.output);
    try testing.expect(attempt.reached_the_model);
    try testing.expectEqual(@as(usize, 0), spawner.prepared);
    try testing.expectEqual(@as(usize, 0), spawner.ran);
    try testing.expectEqual(@as(usize, 0), attempt.spawn_events);
    try testing.expectEqual(@as(usize, 0), attempt.complete_events);
}

test "a child still running when the session ends is waited for and recorded, not lost" {
    const allocator = testing.allocator;
    const io = testing.io;

    carry_on_gate = .{};
    carry_on_table = null;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LATE");
    const store = backing.storage();
    defer store.close(io);

    var gated = GatedSpawner{ .result = "finished after the last turn" };
    var table = subagent.Table{ .gpa = allocator, .spawner = gated.spawner() };
    defer table.deinit();

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{
                .index = 0,
                .id = "spawn1",
                .name = spawn_tool_name,
                .arguments = "{\"agent_kind\":\"reviewer\",\"task\":\"run the tests\",\"background\":true}",
            } }} },
            .{ .deltas = &.{.{ .text = "I am done" }}, .before = releaseCarryOnChild },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.spawner = gated.spawner();
    deps.children = &table;
    try run(allocator, io, deps);

    var end_id: ?u64 = null;
    var complete_id: ?u64 = null;
    var told_after_the_end = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_end => end_id = parsed.value.id,
            .agent_complete => |done| {
                try testing.expectEqualStrings("finished after the last turn", done.result);
                complete_id = parsed.value.id;
            },
            .message => |written| {
                if (written.role != .user) continue;
                if (std.mem.indexOf(u8, written.content[0].text, "01CHILDAA") != null) {
                    told_after_the_end = true;
                }
            },
            else => {},
        }
    }

    try testing.expect(end_id != null);
    try testing.expect(complete_id != null);
    try testing.expect(end_id.? < complete_id.?);
    try testing.expect(!told_after_the_end);
}

test "an arbitrator runs no tool at all, and the three the loop answers itself are not exceptions" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01ARBITER");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "one",
            .name = "run_command",
            .arguments = "{\"argv\":[\"/bin/echo\",\"hi\"]}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "two",
            .name = spawn_tool_name,
            .arguments = "{\"agent_kind\":\"worker\",\"task\":\"do the act for me\"}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "three",
            .name = plan_tool_name,
            .arguments = "{\"steps\":[{\"id\":\"a\",\"subject\":\"weigh the case\",\"status\":\"pending\"}]}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "four",
            .name = restrict_tool_name,
            .arguments = "{\"action\":\"git.push\",\"ceiling\":\"deny\",\"reason\":\"this task reaches no other machine\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "{\"verdict\":\"refuse\",\"why\":\"the diff rewrites chock.zon\"}" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var spawner = FakeSpawner{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.role = .arbitrator;
    deps.spawner = spawner.spawner();
    deps.subagents = .{ .max_depth = 6, .max_width = 6 };
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
    try testing.expectEqual(@as(usize, 0), spawner.prepared);
    try testing.expectEqual(@as(usize, 0), spawner.ran);

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var refusals: usize = 0;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        switch (parsed.value.event) {
            .session_spawn,
            .plan_update,
            .policy_self,
            .session_title,
            => return error.TheArbitratorActed,
            .tool_result => |result| {
                try testing.expect(result.is_error);
                try testing.expectEqualStrings(tools.arbitrator_holds_no_tool, result.output);
                refusals += 1;
            },
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 4), refusals);
    try testing.expect(session.plan.isEmpty());
    try testing.expectEqual(@as(usize, 0), session.self_policy.restrictions.items.len);
    try testing.expectEqual(@as(usize, 0), session.children.items.len);
}

test "a worker with the same session runs every one of those four calls" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01WORKER");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "one",
            .name = "run_command",
            .arguments = "{\"argv\":[\"/bin/echo\",\"hi\"]}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "two",
            .name = spawn_tool_name,
            .arguments = "{\"agent_kind\":\"worker\",\"task\":\"do the act for me\"}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "three",
            .name = plan_tool_name,
            .arguments = "{\"steps\":[{\"id\":\"a\",\"subject\":\"weigh the case\",\"status\":\"pending\"}]}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "four",
            .name = restrict_tool_name,
            .arguments = "{\"action\":\"git.push\",\"ceiling\":\"deny\",\"reason\":\"this task reaches no other machine\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var spawner = FakeSpawner{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.spawner = spawner.spawner();
    deps.subagents = .{ .max_depth = 6, .max_width = 6 };
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
    try testing.expectEqual(@as(usize, 1), spawner.ran);

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
    }
    try testing.expectEqual(@as(usize, 1), session.plan.steps.items.len);
    try testing.expectEqual(@as(usize, 1), session.self_policy.restrictions.items.len);
    try testing.expectEqual(@as(usize, 1), session.children.items.len);
}
