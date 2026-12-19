//! The project's lifecycle hooks, as the loop fires them. A hook's own run is a
//! tool call of its own in the log, so nothing a hook does is unrecorded.

const std = @import("std");
const chock_proto = @import("chock-proto");

const tools = @import("../tools.zig");
const hooks_mod = @import("../hooks.zig");
const event = chock_proto.event;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const DispatchError = Loop.DispatchError;
const Error = Loop.Error;
const ToolRunner = Loop.ToolRunner;
const appendAndApply = Loop.appendAndApply;
const loop_dispatch = @import("dispatch.zig");
const gateToolCall = loop_dispatch.gateToolCall;
const gate_action_bytes = loop_dispatch.gate_action_bytes;
const run = Loop.run;
const run_command_tool_name = @import("work_actions.zig").run_command_tool_name;
const TestArbiter = @import("policy_actions.zig").TestArbiter;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const Seen = loop_testing.Seen;
const oneToolCallThenDone = loop_testing.oneToolCallThenDone;
const seenInLog = loop_testing.seenInLog;
const testDeps = loop_testing.testDeps;

/// A hook's run is a `run_command` call of its own, so the call id says which
/// hook asked for it rather than looking like something the model wanted.
pub const hook_call_prefix = hooks_mod.call_id_prefix;

/// What the hooks at one moment did between them.
pub const Fired = struct {
    /// The name of the first hook that refused, borrowed from the hook.
    refused_by: []const u8 = "",
    /// What the hooks told the agent, where their output reaches it.
    note: ?[]u8 = null,

    pub fn deinit(self: *Fired, allocator: std.mem.Allocator) void {
        if (self.note) |owned| allocator.free(owned);
        self.* = .{};
    }
};

/// Runs every hook the moment matches, in the order the project wrote them.
/// A refusal does not stop the ones after it: a project that declared two
/// checks wants both answers in the log.
pub fn fireHooks(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    moment: hooks_mod.Moment,
) Error!Fired {
    var out = Fired{};
    errdefer out.deinit(allocator);
    if (!hooks_mod.anyFor(deps.hooks, moment.trigger)) return out;

    var said: std.ArrayList(u8) = .empty;
    errdefer said.deinit(allocator);

    for (deps.hooks) |hook| {
        if (!hook.matches(moment.trigger, moment.tool)) continue;

        var one = try runOneHook(allocator, io, locked, session, deps, hook, moment);
        defer one.deinit(allocator);

        if (one.refused and out.refused_by.len == 0) out.refused_by = hook.name;
        if (one.note) |text| {
            if (said.items.len != 0) try said.append(allocator, '\n');
            try said.print(allocator, "[chock: the {s} hook \"{s}\" says]\n{s}", .{
                moment.trigger.wireName(),
                hook.name,
                text,
            });
        }
    }

    if (said.items.len != 0) out.note = try said.toOwnedSlice(allocator);
    return out;
}

pub const HookSaid = struct {
    refused: bool = false,
    note: ?[]u8 = null,

    pub fn deinit(self: *HookSaid, allocator: std.mem.Allocator) void {
        if (self.note) |owned| allocator.free(owned);
        self.* = .{};
    }
};

/// One hook's run, through the gate and the runner every tool call goes
/// through. A hook that cannot run refuses, where its output says refuse: a
/// check that did not happen is not a check that passed.
pub fn runOneHook(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    hook: hooks_mod.Hook,
    moment: hooks_mod.Moment,
) Error!HookSaid {
    const arguments = try hooks_mod.argumentsFor(allocator, hook, .{
        .trigger = moment.trigger,
        .tool = moment.tool,
        .action = moment.action,
        .session = deps.session_id,
    });
    defer allocator.free(arguments);

    const call_id = try hooks_mod.callIdFor(allocator, hook.name, moment.aboutOr());
    defer allocator.free(call_id);

    const call = event.ToolCall{
        .call_id = call_id,
        .tool = run_command_tool_name,
        .arguments = arguments,
    };

    var action_buffer: [gate_action_bytes]u8 = undefined;
    var action: []const u8 = "";

    if (try gateToolCall(allocator, io, locked, deps, call, &action_buffer, &action)) |refusal| {
        allocator.free(refusal.call_id);
        allocator.free(refusal.output);
        try recordHookRun(allocator, io, locked, session, deps, hook, moment, action, .{
            .outcome = "refused_by_policy",
            .errored = true,
            .refused = hook.output == .refuse,
        });
        return .{ .refused = hook.output == .refuse };
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .tool_call = call });

    const ran = deps.tool_runner.dispatch(allocator, io, call, action) catch {
        try recordHookRun(allocator, io, locked, session, deps, hook, moment, action, .{
            .outcome = "could_not_run",
            .errored = true,
            .refused = hook.output == .refuse,
        });
        return .{ .refused = hook.output == .refuse };
    };
    defer allocator.free(ran.call_id);
    defer allocator.free(ran.output);
    defer if (ran.note.len != 0) allocator.free(ran.note);
    defer if (ran.image) |image| {
        allocator.free(image.media_type);
        allocator.free(image.content_hash);
        allocator.free(image.data);
    };

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .tool_result = ran });

    const refused = ran.is_error and hook.output == .refuse;
    try recordHookRun(allocator, io, locked, session, deps, hook, moment, action, .{
        .outcome = "ran",
        .errored = ran.is_error,
        .refused = refused,
    });

    return .{
        .refused = refused,
        .note = if (hook.output == .note and ran.output.len != 0)
            try allocator.dupe(u8, ran.output[0..@min(ran.output.len, hooks_mod.max_note_bytes)])
        else
            null,
    };
}

/// The tool's own output with what the hooks said after it. Null where no
/// hook said anything, so an ordinary call allocates nothing.
pub fn withHookNotes(
    allocator: std.mem.Allocator,
    output: []const u8,
    before: ?[]const u8,
    after: ?[]const u8,
) Error!?[]u8 {
    if (before == null and after == null) return null;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, output);
    for ([_]?[]const u8{ before, after }) |maybe| {
        const text = maybe orelse continue;
        if (out.items.len != 0) try out.appendSlice(allocator, "\n\n");
        try out.appendSlice(allocator, text);
    }
    return try out.toOwnedSlice(allocator);
}

/// The action name a call would be gated under, for a hook that asked for it
/// at `tool.before`, where the gate has not run yet. This derives the name and
/// decides nothing: the gate still decides, straight after.
pub fn actionNameFor(
    allocator: std.mem.Allocator,
    deps: Deps,
    call: event.ToolCall,
    buffer: []u8,
) Error![]const u8 {
    const tool = std.meta.stringToEnum(tools.Tool, call.tool) orelse return "";

    var argv0_owned: ?[]u8 = null;
    defer if (argv0_owned) |owned| allocator.free(owned);
    if (tool == .run_command) argv0_owned = try tools.firstArgvIn(allocator, call.arguments);

    return tool.actionInto(
        buffer,
        argv0_owned,
        deps.project_root,
        deps.store_closure,
    ) orelse "";
}

pub const HookOutcome = struct {
    outcome: []const u8,
    errored: bool,
    refused: bool,
};

pub fn recordHookRun(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    hook: hooks_mod.Hook,
    moment: hooks_mod.Moment,
    action: []const u8,
    outcome: HookOutcome,
) Error!void {
    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .hook_run = .{
        .name = hook.name,
        .trigger = moment.trigger.wireName(),
        .tool = moment.tool,
        .action = action,
        .outcome = outcome.outcome,
        .errored = outcome.errored,
        .refused = outcome.refused,
    } });
}

/// Answers a hook's own call differently from the agent's, which is what a
/// hook test has to tell apart.
pub const HookToolRunner = struct {
    hook_fails: bool = false,
    hook_output: []const u8 = "",
    hook_calls: usize = 0,
    agent_calls: usize = 0,

    pub fn dispatch(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: event.ToolCall,
        action: []const u8,
    ) DispatchError!event.ToolResult {
        _ = action;
        _ = io;
        const self: *HookToolRunner = @ptrCast(@alignCast(ptr));
        const is_hook = std.mem.startsWith(u8, call.call_id, hook_call_prefix);
        if (is_hook) self.hook_calls += 1 else self.agent_calls += 1;

        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try allocator.dupe(u8, if (is_hook) self.hook_output else "the tool ran"),
            .is_error = is_hook and self.hook_fails,
            .truncated = false,
        };
    }

    pub fn runner(self: *HookToolRunner) ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = ToolRunner.VTable{ .dispatch = dispatch };
};

test "a tool.before hook that ends with an error refuses the call, and the tool never runs" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKREFUSE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{ .hook_fails = true, .hook_output = "the tree is dirty" };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "clean-tree",
        .trigger = .tool_before,
        .argv = &.{"./check"},
        .output = .refuse,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.hook_calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqual(@as(usize, 1), seen.hook_runs);
    try testing.expectEqual(@as(usize, 1), seen.refused);
    try testing.expectEqualStrings("ran", seen.outcome);
    try testing.expect(seen.tool_errored);
    try testing.expect(std.mem.indexOf(u8, seen.tool_result, "clean-tree") != null);
    try testing.expect(std.mem.indexOf(u8, seen.tool_result, "nothing to ask") != null);
}

test "a tool.before hook that passes lets the call run" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKPASS");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{};

    const hooks = [_]hooks_mod.Hook{.{
        .name = "clean-tree",
        .trigger = .tool_before,
        .argv = &.{"./check"},
        .output = .refuse,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.hook_calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqual(@as(usize, 0), seen.refused);
    try testing.expect(!seen.tool_errored);
    try testing.expectEqualStrings("the tool ran", seen.tool_result);
}

test "a hook's own run is in the log as a call of its own, under the hook's name" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKLOG");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{};

    const hooks = [_]hooks_mod.Hook{.{
        .name = "watch",
        .trigger = .tool_before,
        .argv = &.{"./watch"},
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    // The program it ran is a tool call with its own id, so an auditor reads
    // the same machinery as for anything else the session ran.
    try testing.expectEqual(@as(usize, 1), seen.hook_call_ids);
    try testing.expectEqual(@as(usize, 1), seen.hook_runs);
}

test "what a tool.after hook wrote reaches the agent with the tool's own output" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKNOTE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{ .hook_output = "the formatter changed two files" };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "formatter",
        .trigger = .tool_after,
        .tool = "write_file",
        .argv = &.{"./fmt"},
        .output = .note,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expect(std.mem.indexOf(u8, seen.tool_result, "the tool ran") != null);
    try testing.expect(std.mem.indexOf(u8, seen.tool_result, "formatter") != null);
    try testing.expect(
        std.mem.indexOf(u8, seen.tool_result, "the formatter changed two files") != null,
    );
}

test "a hook named for one tool does not fire for another" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKOTHER");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{ .hook_fails = true };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "only-commands",
        .trigger = .tool_before,
        .tool = "run_command",
        .argv = &.{"./check"},
        .output = .refuse,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    // The call was write_file, so the hook never ran and never refused it.
    try testing.expectEqual(@as(usize, 0), fake_tools.hook_calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqual(@as(usize, 0), seen.hook_runs);
}

test "a session.start hook that ends with an error ends the session before any turn" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKSTART");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{ .hook_fails = true };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "needs-a-clean-tree",
        .trigger = .session_start,
        .argv = &.{"./check"},
        .output = .refuse,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    // The model was never asked anything.
    try testing.expectEqual(@as(usize, 0), fake_client.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqualStrings("refused_by_hook", seen.end_reason);
    try testing.expectEqual(@as(usize, 1), seen.refused);
}

test "a session.end hook runs once the session is over, and refuses nothing" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKEND");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = HookToolRunner{ .hook_fails = true };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "say-so",
        .trigger = .session_end,
        .argv = &.{"./say"},
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.hook_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqual(@as(usize, 1), seen.hook_runs);
    try testing.expectEqual(@as(usize, 0), seen.refused);
    try testing.expectEqualStrings("finished", seen.end_reason);
}

test "a hook whose own program the policy refuses refuses what it fired on" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKGATED");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{};
    var judge = TestArbiter{ .answer = .{
        .permitted = false,
        .outcome = "refused_by_policy",
    } };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "cannot-run",
        .trigger = .tool_before,
        .argv = &.{"./check"},
        .output = .refuse,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    // Nothing ran: the hook's program was refused, and the call it was about
    // is refused with it, because a check that did not happen is not a check
    // that passed.
    try testing.expectEqual(@as(usize, 0), fake_tools.hook_calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqualStrings("refused_by_policy", seen.outcome);
    try testing.expectEqual(@as(usize, 1), seen.refused);
    try testing.expect(seen.tool_errored);
}

test "a hook that only watches changes nothing about the call it watched" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKWATCH");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{ .hook_fails = true, .hook_output = "I did not like it" };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "watch",
        .trigger = .tool_before,
        .argv = &.{"./watch"},
        .output = .ignore,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_tools.agent_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    // The log holds that it failed, and the session carried on.
    try testing.expectEqual(@as(usize, 0), seen.refused);
    try testing.expectEqualStrings("the tool ran", seen.tool_result);
    try testing.expect(!seen.tool_errored);
}

test "a tool.before hook is told the action the call would be gated under" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKACTION");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{};

    const hooks = [_]hooks_mod.Hook{.{
        .name = "watch",
        .trigger = .tool_before,
        .inputs = &.{ .trigger, .tool, .action },
        .argv = &.{"./watch"},
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    const arena = seen_arena.allocator();

    var replay = try store.replay(arena, io, 0);
    defer replay.deinit();
    var hook_arguments: []const u8 = "";
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_call => |one| {
                if (!std.mem.startsWith(u8, one.call_id, hook_call_prefix)) continue;
                hook_arguments = try arena.dupe(u8, one.arguments);
            },
            else => {},
        }
    }

    // The name is the one the gate itself will use for this call, so a check
    // reads the same action a policy rule is written against.
    try testing.expect(
        std.mem.indexOf(u8, hook_arguments, "\"--action\",\"call.write_file\"") != null,
    );
    try testing.expect(std.mem.indexOf(u8, hook_arguments, "\"--tool\",\"write_file\"") != null);
    try testing.expect(std.mem.indexOf(u8, hook_arguments, "\"--trigger\",\"tool.before\"") != null);
}

test "one hook firing on two calls writes two call ids, so nothing keyed on one collides" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKTWICE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "write_file",
            .arguments = "{}",
        } }} },
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call2",
            .name = "write_file",
            .arguments = "{}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = HookToolRunner{};

    const hooks = [_]hooks_mod.Hook{.{
        .name = "watch",
        .trigger = .tool_before,
        .argv = &.{"./watch"},
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_tools.hook_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    const arena = seen_arena.allocator();

    var replay = try store.replay(arena, io, 0);
    defer replay.deinit();
    var ids: std.ArrayList([]const u8) = .empty;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_call => |one| {
                if (!std.mem.startsWith(u8, one.call_id, hook_call_prefix)) continue;
                try ids.append(arena, try arena.dupe(u8, one.call_id));
            },
            else => {},
        }
    }

    try testing.expectEqual(@as(usize, 2), ids.items.len);
    try testing.expect(!std.mem.eql(u8, ids.items[0], ids.items[1]));
    // The id says which hook, and which call it was about.
    try testing.expectEqualStrings("hook:watch:call1", ids.items[0]);
    try testing.expectEqualStrings("hook:watch:call2", ids.items[1]);
    try testing.expectEqualStrings("watch", hooks_mod.nameInCallId(ids.items[0]).?);
}

test "a tool.after hook does not fire for a call the policy refused" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01HOOKAFTERNO");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = oneToolCallThenDone();
    var fake_tools = HookToolRunner{};
    var judge = TestArbiter{ .answer = .{
        .permitted = false,
        .outcome = "refused_by_policy",
    } };

    const hooks = [_]hooks_mod.Hook{.{
        .name = "formatter",
        .trigger = .tool_after,
        .argv = &.{"./fmt"},
        .output = .note,
    }};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    deps.hooks = &hooks;
    try run(allocator, io, deps);

    // The write never happened, so there was nothing for the hook to be about.
    try testing.expectEqual(@as(usize, 0), fake_tools.agent_calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.hook_calls);

    var seen_arena = std.heap.ArenaAllocator.init(allocator);
    defer seen_arena.deinit();
    var seen = Seen{};
    try seenInLog(seen_arena.allocator(), io, store, &seen);
    try testing.expectEqual(@as(usize, 0), seen.hook_runs);
}
