//! The agent loop: it joins a model client, a session log, and a tool runner
//! into a session that goes back and forth. The log is the truth, and the
//! context the model sees is a fold of it that each turn rebuilds.

const std = @import("std");
const chock_cost = @import("chock-cost");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const chock_net = @import("chock-net");
const tools = @import("tools.zig");
const skills_mod = @import("skills.zig");
const context = @import("context.zig");
const compaction = @import("compaction.zig");
const notices = @import("notices.zig");
pub const task_table = @import("tasks.zig");
const subagent = @import("subagent.zig");
const self_policy = @import("self_policy.zig");
pub const arbiter_mod = @import("arbiter.zig");
const fetch_mod = @import("fetch.zig");
const search_mod = @import("search.zig");
const ask_mod = @import("ask.zig");
const handback_mod = @import("handback.zig");
const commit_mod = @import("commit.zig");
const hooks_mod = @import("hooks.zig");
const redact = @import("redact.zig");

const event = chock_proto.event;
const message = chock_provider.message;
const retry = chock_provider.retry;
const subagents = chock_policy.subagents;
const ratchet = chock_policy.ratchet;

pub const DispatchError = tools.Error;

pub const ToolRunner = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        dispatch: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            io: std.Io,
            call: event.ToolCall,
            action: []const u8,
        ) DispatchError!event.ToolResult,
    };

    pub fn dispatch(
        self: ToolRunner,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: event.ToolCall,
        action: []const u8,
    ) DispatchError!event.ToolResult {
        return self.vtable.dispatch(self.ptr, allocator, io, call, action);
    }
};

/// The part of a Chock-owned tool call that deterministic evaluation needs to
/// restore without performing the external action again. `effects_json`
/// contains redacted log events in the order the live call appended them.
pub const CapturedInternalTool = struct {
    result: event.ToolResult,
    effects_json: []const []const u8,
};

pub const InternalToolTape = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const TapeError = std.mem.Allocator.Error || chock_provider.Client.SendError;

    pub const VTable = struct {
        start: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            call: event.ToolCall,
            action: []const u8,
        ) TapeError!?CapturedInternalTool,
        observe: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            ev: event.Event,
        ) TapeError!void,
        finish: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            result: event.ToolResult,
        ) TapeError!void,
    };

    pub fn start(
        self: InternalToolTape,
        allocator: std.mem.Allocator,
        call: event.ToolCall,
        action: []const u8,
    ) TapeError!?CapturedInternalTool {
        return self.vtable.start(self.ptr, allocator, call, action);
    }

    pub fn observe(
        self: InternalToolTape,
        allocator: std.mem.Allocator,
        ev: event.Event,
    ) TapeError!void {
        return self.vtable.observe(self.ptr, allocator, ev);
    }

    pub fn finish(
        self: InternalToolTape,
        allocator: std.mem.Allocator,
        result: event.ToolResult,
    ) TapeError!void {
        return self.vtable.finish(self.ptr, allocator, result);
    }
};

pub const SandboxToolRunner = struct {
    env: *const std.process.Environ.Map,
    sandbox_config: chock_net.Call,
    context: tools.Context = .{},

    pub fn runner(self: *const SandboxToolRunner) ToolRunner {
        return .{ .ptr = @constCast(self), .vtable = &vtable };
    }

    const vtable = ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: event.ToolCall,
        action: []const u8,
    ) DispatchError!event.ToolResult {
        const self: *SandboxToolRunner = @ptrCast(@alignCast(ptr));
        var per_call = self.context;
        per_call.action = action;
        return tools.Registry.dispatchWith(allocator, io, self.env, self.sandbox_config, call, per_call);
    }
};

pub const GiveLocked = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        give: *const fn (ptr: *anyopaque, locked: *arbiter_mod.Locked) void,
    };

    pub fn give(self: GiveLocked, locked: *arbiter_mod.Locked) void {
        self.vtable.give(self.ptr, locked);
    }
};

pub const Observer = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        onEvent: *const fn (ptr: *anyopaque, id: u64, ev: event.Event) void,
        onPiece: *const fn (ptr: *anyopaque, piece: Piece) void,
        onNotice: *const fn (ptr: *anyopaque, text: []const u8) void,
    };

    pub fn onEvent(self: Observer, id: u64, ev: event.Event) void {
        self.vtable.onEvent(self.ptr, id, ev);
    }

    pub fn onNotice(self: Observer, text: []const u8) void {
        self.vtable.onNotice(self.ptr, text);
    }

    pub fn onPiece(self: Observer, piece: Piece) void {
        self.vtable.onPiece(self.ptr, piece);
    }
};

pub const Piece = union(enum) {
    text: []const u8,
    reasoning: []const u8,
};

const PieceWatcher = struct {
    observer: Observer,

    fn watcher(self: *PieceWatcher) chock_provider.Client.Watcher {
        return .{ .ctx = self, .on_delta = onDelta };
    }

    fn onDelta(ctx: ?*anyopaque, delta: chock_provider.Client.Delta) void {
        const self: *PieceWatcher = @ptrCast(@alignCast(ctx.?));
        switch (delta) {
            .text => |text| self.observer.onPiece(.{ .text = text }),
            .reasoning => |text| self.observer.onPiece(.{ .reasoning = text }),
            .reasoning_signature, .tool_call, .usage, .stop_reason, .training_trace => {},
        }
    }
};

pub const no_progress_repeats: usize = 3;

pub const no_progress_window: usize = 5;

pub const no_progress_distinct: usize = 2;

pub const same_failure_repeats: usize = 3;

pub const InFlight = struct {
    tasks: usize = 0,
    children: usize = 0,
};

pub const Deps = struct {
    client: chock_provider.Client.Client,
    storage: chock_proto.storage.Storage,
    tool_runner: ToolRunner,
    internal_tool_tape: ?InternalToolTape = null,
    give_locked: ?GiveLocked = null,
    tool_definitions: []const message.ToolDefinition,
    provider_search: ?message.ProviderSearch = null,
    model: []const u8,
    model_alias: []const u8,
    agent_kind: []const u8,
    role: tools.Role = .worker,
    spawn_chain: []const event.SpawnLink = &.{},
    config: ?event.SessionConfig = null,
    parent_session: []const u8 = "",
    spawner: ?subagent.Spawner = null,
    children: ?*subagent.Table = null,
    subagents: subagents.Limits = .{},
    system_prompt: []const u8,
    max_turns: ?usize = null,
    observer: ?Observer = null,
    canceled: ?*const fn () bool = null,
    handover: ?*const fn (io: std.Io, in_flight: InFlight) bool = null,
    tasks: ?*task_table.Table = null,
    budget: ?chock_cost.budget.Budget = null,
    billing: chock_cost.prices.Billing = .billed,
    compaction: compaction.Policy = .{},
    retry: retry.Policy = .{},
    notices: notices.Policy = .{},
    uncommitted_files: usize = 0,
    sleeper: ?retry.Sleeper = null,
    arbiter: ?arbiter_mod.Arbiter = null,
    skills: []const skills_mod.Skill = &.{},
    project_root: []const u8 = "",
    store_closure: []const []const u8 = &.{},
    fetcher: ?fetch_mod.Fetcher = null,
    searcher: ?search_mod.Searcher = null,
    asker: ?ask_mod.Asker = null,
    handback: ?handback_mod.Handback = null,
    committer: ?commit_mod.Committer = null,
    redact: redact.Policy = .{},
    /// The project's lifecycle hooks, in the order it wrote them.
    hooks: []const hooks_mod.Hook = &.{},
    /// This session's own identifier, for a hook that asked for it.
    session_id: []const u8 = "",
};

pub const budget_detail_prefix = "the session budget was reached";

pub const budget_action = "budget.raise";

pub const Error =
    std.mem.Allocator.Error ||
    chock_provider.Client.SendError ||
    chock_proto.storage.ReplayError;

pub fn run(allocator: std.mem.Allocator, io: std.Io, deps: Deps) Error!void {
    var locked = try deps.storage.lock(io);
    defer locked.unlock(io) catch {};

    if (deps.give_locked) |give| give.give(&locked);

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var telling = notices.State{};
    defer telling.deinit(allocator);

    try foldExisting(allocator, io, deps.storage, &session, &telling);
    if (telling.started_ms == null) telling.started_ms = nowMs(io, deps);

    if (session.agent_kind.len == 0) {
        _ = try appendAndApply(allocator, io, &locked, &session, deps, .{
            .session_start = .{
                .agent_kind = deps.agent_kind,
                .model_alias = deps.model_alias,
                .parent_session = deps.parent_session,
                .spawn_chain = deps.spawn_chain,
            },
        });
    }

    if (deps.config) |config| {
        _ = try appendAndApply(allocator, io, &locked, &session, deps, .{
            .session_config = config,
        });
    }

    {
        var started = try fireHooks(allocator, io, &locked, &session, deps, .{
            .trigger = .session_start,
        });
        defer started.deinit(allocator);

        if (started.refused_by.len != 0) {
            const detail = try std.fmt.allocPrint(
                allocator,
                "the session.start hook \"{s}\" refused this session",
                .{started.refused_by},
            );
            defer allocator.free(detail);
            _ = try appendAndApply(allocator, io, &locked, &session, deps, .{ .session_end = .{
                .reason = .refused_by_hook,
                .detail = detail,
            } });
            return recordAtTheEnd(allocator, io, &locked, &session, deps);
        }
    }

    var progress = Progress{};
    defer progress.deinit(allocator);
    var failing = Failing{};
    defer failing.deinit(allocator);
    var watch = ContextWatch{};

    var turn: usize = 0;
    while (deps.max_turns == null or turn < deps.max_turns.?) : (turn += 1) {
        if (try runTurn(allocator, io, &locked, &session, deps, &progress, &failing, &watch, &telling, turn)) {
            return recordAtTheEnd(allocator, io, &locked, &session, deps);
        }
    }

    const detail = try std.fmt.allocPrint(
        allocator,
        "the caller asked for at most {d} turns, and the session reached that with no final answer",
        .{deps.max_turns.?},
    );
    defer allocator.free(detail);
    _ = try appendAndApply(allocator, io, &locked, &session, deps, .{ .session_end = .{
        .reason = .turn_limit,
        .detail = detail,
    } });
    try recordAtTheEnd(allocator, io, &locked, &session, deps);
}

fn recordAtTheEnd(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
) Error!void {
    try recordFinishedTasks(allocator, io, locked, session, deps, .record_only);
    if (deps.children) |table| table.waitAll();
    try recordFinishedChildren(allocator, io, locked, session, deps, .record_only);

    // Last, after the children are waited for, so a hook that reads the
    // workspace sees everything the session did. It can refuse nothing: the
    // session has ended.
    var ended = try fireHooks(allocator, io, locked, session, deps, .{
        .trigger = .session_end,
    });
    ended.deinit(allocator);
}

pub const Failing = struct {
    last: ?[]u8 = null,
    repeats: usize = 0,

    pub fn deinit(self: *Failing, allocator: std.mem.Allocator) void {
        if (self.last) |owned| allocator.free(owned);
        self.* = undefined;
    }

    pub fn clear(self: *Failing, allocator: std.mem.Allocator) void {
        if (self.last) |owned| allocator.free(owned);
        self.last = null;
        self.repeats = 0;
    }

    pub fn observe(
        self: *Failing,
        allocator: std.mem.Allocator,
        reason: []const u8,
    ) std.mem.Allocator.Error!usize {
        if (self.last) |prev| {
            if (std.mem.eql(u8, prev, reason)) {
                self.repeats += 1;
                return self.repeats;
            }
            allocator.free(prev);
            self.last = null;
        }
        self.last = try allocator.dupe(u8, reason);
        self.repeats = 1;
        return 1;
    }
};

pub const Progress = struct {
    calls: [no_progress_window]?[]u8 = @splat(null),
    next: usize = 0,

    pub fn deinit(self: *Progress, allocator: std.mem.Allocator) void {
        for (self.calls) |entry| {
            if (entry) |owned| allocator.free(owned);
        }
        self.* = undefined;
    }

    pub fn observe(
        self: *Progress,
        allocator: std.mem.Allocator,
        tool: []const u8,
        arguments: []const u8,
    ) std.mem.Allocator.Error!Observation {
        const key = try std.fmt.allocPrint(allocator, "{s}\x00{s}", .{ tool, arguments });
        if (self.calls[self.next]) |leaving| allocator.free(leaving);
        self.calls[self.next] = key;
        self.next = (self.next + 1) % no_progress_window;

        var seen: usize = 0;
        var repeats: usize = 0;
        var distinct: usize = 0;
        for (self.calls, 0..) |entry, index| {
            const call = entry orelse continue;
            seen += 1;
            if (std.mem.eql(u8, call, key)) repeats += 1;
            var first = true;
            for (self.calls[0..index]) |earlier| {
                const before = earlier orelse continue;
                if (std.mem.eql(u8, before, call)) first = false;
            }
            if (first) distinct += 1;
        }
        return .{ .seen = seen, .repeats = repeats, .distinct = distinct };
    }
};

fn runTurn(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    progress: *Progress,
    failing: *Failing,
    watch: *ContextWatch,
    telling: *notices.State,
    turn_index: usize,
) Error!bool {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    if (try endIfCanceled(allocator, io, locked, session, deps)) return true;

    try recordFinishedTasks(allocator, io, locked, session, deps, .tell_the_agent);

    try recordFinishedChildren(allocator, io, locked, session, deps, .tell_the_agent);

    if (try endIfHandedOver(allocator, io, locked, session, deps)) return true;

    if (try refuseForBudget(allocator, io, locked, session, deps)) return true;

    try watchContext(allocator, io, locked, session, deps, watch, telling);

    const messages = try context.build(arena, session);
    const request = message.Request{
        .model = deps.model,
        .system = deps.system_prompt,
        .messages = try withNotice(allocator, arena, io, session, deps, telling, turn_index, messages),
        .tools = deps.tool_definitions,
        .provider_search = deps.provider_search,
    };

    var piece_watcher: ?PieceWatcher = if (deps.observer) |watching|
        .{ .observer = watching }
    else
        null;
    const reply = try sendWithRetry(
        allocator,
        arena,
        io,
        locked,
        session,
        deps,
        request,
        if (piece_watcher) |*watching| watching.watcher() else null,
    ) orelse return true;
    defer chock_provider.Client.freeUsage(allocator, reply.usage);

    switch (reply.outcome) {
        .status_error => |status_error| {
            defer allocator.free(status_error.body);
            const class = chock_provider.failure.classify(status_error.status, status_error.body);

            if (class == .context_overflow) {
                if (try compactNow(allocator, io, locked, session, deps, telling)) {
                    watch.warned = false;
                    return false;
                }
                const detail = try std.fmt.allocPrint(
                    allocator,
                    "the request was larger than the model can take, and the context cannot be made " ++
                        "shorter than it already is: {s}",
                    .{status_error.body},
                );
                defer allocator.free(detail);
                _ = try appendAndApply(allocator, io, locked, session, deps, .{
                    .session_end = .{ .reason = .errored, .detail = detail },
                });
                return true;
            }

            const detail = try std.fmt.allocPrint(
                allocator,
                "the model backend answered with status {d} ({s}): {s}",
                .{ @backingInt(status_error.status), @tagName(class), status_error.body },
            );
            defer allocator.free(detail);
            _ = try appendAndApply(allocator, io, locked, session, deps, .{
                .session_end = .{ .reason = .errored, .detail = detail },
            });
            return true;
        },
        .failed => |failed| {
            defer chock_provider.Client.freeAssembledMessage(allocator, failed.partial);
            const detail = if (failed.err == error.StreamStalled) try std.fmt.allocPrint(
                allocator,
                "the model backend went quiet partway through its reply: nothing at all arrived " ++
                    "for long enough that the session stopped waiting",
                .{},
            ) else if (failed.reason.len != 0) try std.fmt.allocPrint(
                allocator,
                "the reply from the model backend did not complete: {s} ({s})",
                .{ @errorName(failed.err), failed.reason },
            ) else try std.fmt.allocPrint(
                allocator,
                "the reply from the model backend did not complete: {s}",
                .{@errorName(failed.err)},
            );
            defer allocator.free(detail);
            _ = try appendAndApply(allocator, io, locked, session, deps, .{
                .session_end = .{ .reason = .errored, .detail = detail },
            });
            return true;
        },
        .message => |reply_message| {
            defer chock_provider.Client.freeAssembledMessage(allocator, reply_message);

            var logged_reply = try chock_provider.proto.toEventMessage(arena, reply_message);
            logged_reply.role = .assistant;
            logged_reply.model_alias = deps.model_alias;
            _ = try appendAndApply(allocator, io, locked, session, deps, .{ .message = logged_reply });
            telling.observeEvent(nowMs(io, deps), true);

            if (reply.stop().isRefusal()) {
                const detail = try refusalDetail(allocator, reply.stop(), whichTurn(turn_index));
                defer allocator.free(detail);
                _ = try appendAndApply(allocator, io, locked, session, deps, .{
                    .session_end = .{ .reason = .refused_by_model, .detail = detail },
                });
                return true;
            }

            if (!saidSomething(reply_message)) {
                const detail = try emptyReplyDetail(allocator, reply.stop(), turn_index);
                defer allocator.free(detail);
                _ = try appendAndApply(allocator, io, locked, session, deps, .{
                    .session_end = .{ .reason = .empty_response, .detail = detail },
                });
                return true;
            }

            var ran_a_tool = false;
            for (logged_reply.content) |part| {
                if (part != .tool_use) continue;
                const observed = try progress.observe(
                    allocator,
                    part.tool_use.tool,
                    part.tool_use.arguments,
                );
                if (observed.isLoop()) {
                    const detail = try std.fmt.allocPrint(
                        allocator,
                        "the last {d} tool calls were only {d} different calls, and {s} with the " ++
                            "same arguments was {d} of them",
                        .{ observed.seen, observed.distinct, part.tool_use.tool, observed.repeats },
                    );
                    defer allocator.free(detail);
                    _ = try appendAndApply(allocator, io, locked, session, deps, .{
                        .session_end = .{ .reason = .no_progress, .detail = detail },
                    });
                    return true;
                }
                try telling.observeCall(
                    allocator,
                    part.tool_use.tool,
                    part.tool_use.arguments,
                    observed.repeats,
                );
                ran_a_tool = true;
                try runTool(allocator, io, locked, session, deps, telling, failing, part.tool_use);
                if (failing.repeats >= same_failure_repeats) {
                    const detail = try std.fmt.allocPrint(
                        allocator,
                        "the last {d} tool calls all failed the same way, so the sandbox is not " ++
                            "going to answer the next one: {s}",
                        .{ failing.repeats, failing.last orelse "no reason kept" },
                    );
                    defer allocator.free(detail);
                    _ = try appendAndApply(allocator, io, locked, session, deps, .{
                        .session_end = .{ .reason = .no_progress, .detail = detail },
                    });
                    return true;
                }
                if (try endIfCanceled(allocator, io, locked, session, deps)) return true;
            }

            if (!ran_a_tool) {
                _ = try appendAndApply(allocator, io, locked, session, deps, .{
                    .session_end = .{ .reason = .finished, .detail = "" },
                });
                return true;
            }
            return false;
        },
    }
}

fn saidSomething(reply: chock_provider.message.Message) bool {
    for (reply.content) |part| switch (part) {
        .tool_use => return true,
        .text => |text| if (std.mem.trim(u8, text, &std.ascii.whitespace).len != 0) return true,
        else => {},
    };
    return false;
}

pub fn whichTurn(turn_index: usize) []const u8 {
    return if (turn_index == 0) "the first turn of the session" else "a turn of the session";
}

fn stopWords(
    allocator: std.mem.Allocator,
    stop: chock_provider.Client.Stop,
) std.mem.Allocator.Error![]u8 {
    if (stop.category.len != 0 and stop.explanation.len != 0) {
        return std.fmt.allocPrint(
            allocator,
            ", in the category {s}: {s}",
            .{ stop.category, stop.explanation },
        );
    }
    if (stop.category.len != 0) {
        return std.fmt.allocPrint(allocator, ", in the category {s}", .{stop.category});
    }
    if (stop.explanation.len != 0) {
        return std.fmt.allocPrint(allocator, ": {s}", .{stop.explanation});
    }
    return allocator.dupe(u8, "");
}

pub fn refusalDetail(
    allocator: std.mem.Allocator,
    stop: chock_provider.Client.Stop,
    what: []const u8,
) std.mem.Allocator.Error![]u8 {
    const words = try stopWords(allocator, stop);
    defer allocator.free(words);
    if (words.len == 0) {
        return std.fmt.allocPrint(
            allocator,
            "the model backend refused {s}, and gave no reason for the refusal",
            .{what},
        );
    }
    return std.fmt.allocPrint(allocator, "the model backend refused {s}{s}", .{ what, words });
}

pub fn emptyReplyDetail(
    allocator: std.mem.Allocator,
    stop: chock_provider.Client.Stop,
    turn_index: usize,
) std.mem.Allocator.Error![]u8 {
    const which = whichTurn(turn_index);
    const opening = "the model backend answered {s} with no text and no tool call";
    if (stop.reason.len == 0) {
        return std.fmt.allocPrint(allocator, opening ++ ", and gave no stop reason", .{which});
    }
    const words = try stopWords(allocator, stop);
    defer allocator.free(words);
    const refusal = try std.fmt.allocPrint(
        allocator,
        opening ++ ", and said it stopped because of {s}{s}",
        .{ which, stop.reason, words },
    );
    return refusal;
}

pub fn sendPrepared(
    allocator: std.mem.Allocator,
    deps: Deps,
    request: message.Request,
    watcher: ?chock_provider.Client.Watcher,
) Error!chock_provider.Client.AssembledReply {
    return chock_provider.Client.sendAndAssembleWatching(deps.client, allocator, request, watcher);
}

fn sendWithRetry(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    request: message.Request,
    watcher: ?chock_provider.Client.Watcher,
) Error!?chock_provider.Client.AssembledReply {
    const sleeper = deps.sleeper orelse retry.SystemSleeper.sleeper();

    var attempts: usize = 0;
    while (true) {
        attempts += 1;
        const outbound = try redact.request(arena, deps.redact, request);
        try recordContextRequest(allocator, arena, io, locked, session, deps, outbound, "turn", attempts);
        const answer = try sendPrepared(allocator, deps, outbound, watcher);
        var held = true;
        errdefer if (held) freeReply(allocator, answer);

        try appendUsage(allocator, io, locked, session, deps, answer.usage);

        const refusal = switch (answer.outcome) {
            .status_error => |status_error| status_error,
            .message, .failed => return answer,
        };

        const class = chock_provider.failure.classify(refusal.status, refusal.body);
        const decision = retry.decide(
            deps.retry,
            class,
            attempts,
            refusal.retry_after_s,
            retry.jitterFrom(io),
        );

        switch (decision) {
            .stop => |why| switch (why) {
                .not_retryable => return answer,
                .attempts_spent, .wait_too_long => {
                    const detail = try givingUpDetail(allocator, why, attempts, refusal);
                    defer allocator.free(detail);
                    held = false;
                    freeReply(allocator, answer);
                    _ = try appendAndApply(allocator, io, locked, session, deps, .{
                        .session_end = .{ .reason = endReasonFor(class), .detail = detail },
                    });
                    return null;
                },
            },
            .wait_ms => |wait_ms| {
                if (deps.observer) |watching| {
                    const notice = try waitingNotice(allocator, deps.retry, class, attempts, wait_ms);
                    defer allocator.free(notice);
                    watching.onNotice(notice);
                }
                held = false;
                freeReply(allocator, answer);

                sleeper.sleep(io, wait_ms);

                if (try endIfCanceled(allocator, io, locked, session, deps)) return null;
            },
        }
    }
}

fn freeReply(allocator: std.mem.Allocator, reply: chock_provider.Client.AssembledReply) void {
    chock_provider.Client.freeUsage(allocator, reply.usage);
    switch (reply.outcome) {
        .status_error => |status_error| allocator.free(status_error.body),
        .message => |said| chock_provider.Client.freeAssembledMessage(allocator, said),
        .failed => |failed| chock_provider.Client.freeAssembledMessage(allocator, failed.partial),
    }
}

fn givingUpDetail(
    allocator: std.mem.Allocator,
    why: retry.Stop,
    attempts: usize,
    refusal: chock_provider.Client.StatusError,
) std.mem.Allocator.Error![]u8 {
    return switch (why) {
        .attempts_spent => std.fmt.allocPrint(
            allocator,
            "the model backend refused {d} attempts at the same request, and the last one " ++
                "answered with status {d}: {s}",
            .{ attempts, @backingInt(refusal.status), refusal.body },
        ),
        .wait_too_long => std.fmt.allocPrint(
            allocator,
            "the model backend asked for a wait of {d} seconds after {d} attempts, which is " ++
                "longer than this session waits, and it answered with status {d}: {s}",
            .{
                refusal.retry_after_s orelse 0,
                attempts,
                @backingInt(refusal.status),
                refusal.body,
            },
        ),
        .not_retryable => unreachable,
    };
}

fn endReasonFor(class: chock_provider.failure.Class) chock_proto.event.SessionEndReason {
    return switch (class) {
        .rate_limited => .rate_limited,
        .transient, .permanent, .context_overflow => .errored,
    };
}

fn waitingNotice(
    allocator: std.mem.Allocator,
    policy: retry.Policy,
    class: chock_provider.failure.Class,
    attempts: usize,
    wait_ms: u64,
) std.mem.Allocator.Error![]u8 {
    const refusal = try std.fmt.allocPrint(
        allocator,
        "the model backend answered {t}, so this turn waits {d}.{d:0>1} seconds and asks again " ++
            "(attempt {d} of {d})",
        .{ class, wait_ms / 1000, (wait_ms % 1000) / 100, attempts + 1, policy.max_attempts },
    );
    return refusal;
}

fn endIfCanceled(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
) Error!bool {
    const asked = deps.canceled orelse return false;
    if (!asked()) return false;

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .session_end = .{
        .reason = .canceled_by_user,
        .detail = "the session was asked to stop, and stopped at its next safe point",
    } });
    return true;
}

fn endIfHandedOver(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
) Error!bool {
    const asked = deps.handover orelse return false;
    const in_flight = InFlight{
        .tasks = if (deps.tasks) |table|
            if (table.independentlySupervised()) 0 else table.runningCount()
        else
            0,
        .children = if (deps.children) |table|
            if (table.independentlySupervised()) 0 else table.runningCount()
        else
            0,
    };
    if (!asked(io, in_flight)) return false;

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .session_end = .{
        .reason = .handed_over,
        .detail = "another process asked for this session, and this one let go of it at a turn boundary",
    } });
    return true;
}

fn nowMs(io: std.Io, deps: Deps) i64 {
    const clock = deps.notices.clock orelse
        return std.Io.Timestamp.now(io, .real).toMilliseconds();
    return clock.now();
}

fn withNotice(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    session: *const chock_proto.state.Session,
    deps: Deps,
    telling: *notices.State,
    turn_index: usize,
    messages: []message.Message,
) Error![]message.Message {
    const rendered = try notices.render(allocator, deps.notices, telling, .{
        .index = turn_index,
        .now_ms = nowMs(io, deps),
        .goal = firstUserText(session),
        .spent_percent = spentPercent(session, deps),
        .uncommitted_files = deps.uncommitted_files,
        .unfinished_plan = try unfinishedPlan(arena, session),
    }) orelse return messages;
    defer allocator.free(rendered);

    if (deps.observer) |watching| watching.onNotice(rendered);

    const text = try arena.dupe(u8, rendered);
    const parts = try arena.alloc(message.ContentPart, 1);
    parts[0] = .{ .text = text };

    const grown = try arena.alloc(message.Message, messages.len + 1);
    @memcpy(grown[0..messages.len], messages);
    grown[messages.len] = .{ .role = .user, .content = parts };
    return grown;
}

fn firstUserText(session: *const chock_proto.state.Session) []const u8 {
    for (session.context.items) |entry| {
        const said = switch (entry.data) {
            .message => |m| m,
            .summary => continue,
        };
        if (std.meta.activeTag(said.role) != .user) continue;
        for (said.content) |part| {
            if (part == .text and part.text.len != 0) return part.text;
        }
    }
    return "";
}

pub fn noteRead(
    allocator: std.mem.Allocator,
    telling: *notices.State,
    result: event.ToolResult,
    call: event.ToolCall,
) Error!void {
    if (result.is_error) return;
    if (!std.mem.eql(u8, call.tool, @tagName(tools.Tool.read_file))) return;

    const hash = tools.fileHashIn(result.output) orelse return;
    const path = try tools.readPathIn(allocator, call.arguments) orelse return;
    defer allocator.free(path);

    try telling.observeRead(allocator, path, hash);
}

pub fn appendAndApply(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    ev: event.Event,
) Error!u64 {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const clean = try redact.event(scratch.allocator(), deps.redact, ev);

    const time_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
    const offset = try locked.append(allocator, io, clean, time_ms);
    try session.apply(.{ .id = offset, .session = "", .time_ms = time_ms, .event = clean });
    if (deps.internal_tool_tape) |tape| try tape.observe(allocator, clean);
    if (deps.observer) |watching| watching.onEvent(offset, clean);
    return offset;
}

fn foldExisting(
    allocator: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: *chock_proto.state.Session,
    telling: *notices.State,
) Error!void {
    var replay = try storage.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        const spoke = parsed.value.event == .message and
            std.meta.activeTag(parsed.value.event.message.role) == .assistant;
        telling.observeEvent(parsed.value.time_ms, spoke);
    }
}

const testing = std.testing;
const loop_hook_runs = @import("Loop/hook_runs.zig");
const fireHooks = loop_hook_runs.fireHooks;
const loop_spawn = @import("Loop/spawn.zig");
pub const spawn_tool_name = loop_spawn.spawn_tool_name;

/// Named by other modules that read a tool call out of the log.
pub const ask_tool_name = loop_work_actions.ask_tool_name;
pub const fetch_tool_name = loop_web.fetch_tool_name;
pub const search_tool_name = loop_web.search_tool_name;
pub const request_tool_name = loop_policy_actions.request_tool_name;
pub const max_title_bytes = loop_work_actions.max_title_bytes;
const loop_plan = @import("Loop/plan.zig");
pub const plan_tool_name = loop_plan.plan_tool_name;
const unfinishedPlan = loop_plan.unfinishedPlan;
const loop_web = @import("Loop/web.zig");
const loop_policy_actions = @import("Loop/policy_actions.zig");
const loop_work_actions = @import("Loop/work_actions.zig");
const loop_context_window = @import("Loop/context_window.zig");
const ContextWatch = loop_context_window.ContextWatch;
const Observation = loop_context_window.Observation;
const compactNow = loop_context_window.compactNow;
const recordContextRequest = loop_context_window.recordContextRequest;
const watchContext = loop_context_window.watchContext;
const loop_accounting = @import("Loop/accounting.zig");
const appendUsage = loop_accounting.appendUsage;
const recordFinishedChildren = loop_accounting.recordFinishedChildren;
const recordFinishedTasks = loop_accounting.recordFinishedTasks;
const refuseForBudget = loop_accounting.refuseForBudget;
const spentPercent = loop_accounting.spentPercent;
const runTool = @import("Loop/dispatch.zig").runTool;
// Tests only, so the test runner needs the reference to analyse it.
const loop_ending_tests = @import("Loop/ending.zig");

comptime {
    _ = loop_ending_tests;
}

const loop_testing = @import("Loop/testing.zig");
const FakeTurn = loop_testing.FakeTurn;
const FakeClient = loop_testing.FakeClient;
const RecordingSleeper = loop_testing.RecordingSleeper;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FailsOnceToolRunner = loop_testing.FailsOnceToolRunner;
const RecordingObserver = loop_testing.RecordingObserver;
const foldFromStart = loop_testing.foldFromStart;
const testDeps = loop_testing.testDeps;
const expectMessagesEqual = loop_testing.expectMessagesEqual;
const endReasonOf = loop_testing.endReasonOf;
const endDetailOf = loop_testing.endDetailOf;
const lastAssistantText = loop_testing.lastAssistantText;
const seedEvent = loop_testing.seedEvent;
const seedMessages = loop_testing.seedMessages;
const logBytes = loop_testing.logBytes;
const fake_key = loop_testing.fake_key;
const measured_rate_limit_body = loop_testing.measured_rate_limit_body;

test "a turn with no tool call appends a message event and stops" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();

    var saw_message = false;
    var saw_finished_end = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .message => |m| {
                try testing.expectEqual(event.Role.assistant, std.meta.activeTag(m.role));
                try testing.expectEqualStrings("all done", m.content[0].text);
                saw_message = true;
            },
            .session_end => |e| {
                try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(e.reason));
                saw_finished_end = true;
            },
            else => {},
        }
    }
    try testing.expect(saw_message);
    try testing.expect(saw_finished_end);
}

test "a turn with a tool call appends the call, runs it, and appends the result" {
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

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();

    var call_id: ?u64 = null;
    var result_id: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_call => |c| {
                try testing.expectEqualStrings("call1", c.call_id);
                call_id = parsed.value.id;
            },
            .tool_result => |r| {
                try testing.expectEqualStrings("call1", r.call_id);
                try testing.expect(!r.is_error);
                try testing.expectEqualStrings("ok", r.output);
                result_id = parsed.value.id;
            },
            else => {},
        }
    }

    try testing.expect(call_id != null);
    try testing.expect(result_id != null);
    try testing.expect(call_id.? < result_id.?);
}

test "the context the model sees is a fold over the log, and a resume gives the same one" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "wrapped up" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var first = try foldFromStart(allocator, io, store);
    defer first.deinit();
    var second = try foldFromStart(allocator, io, store);
    defer second.deinit();

    try testing.expectEqual(first.context.items.len, second.context.items.len);
    try testing.expectEqual(@as(usize, 3), first.context.items.len);
    for (first.context.items, second.context.items) |a, b| {
        try testing.expectEqual(std.meta.activeTag(a.data), std.meta.activeTag(b.data));
        switch (a.data) {
            .message => |am| try expectMessagesEqual(am, b.data.message),
            .summary => |as| try testing.expectEqualStrings(as, b.data.summary),
        }
    }
}

test "a second run on a started session does not append a second session.start" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .text = "first" }} },
        .{ .deltas = &.{.{ .text = "second" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var starts: usize = 0;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .session_start) starts += 1;
    }
    try testing.expectEqual(@as(usize, 1), starts);
    try testing.expectEqual(@as(usize, 2), fake_client.calls);
}

test "an event is in the log before the action it describes happens" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok", .storage_to_check = store };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expect(fake_tools.saw_call_in_log);
}

test "the API key is in no event in the log" {
    comptime {
        @setEvalBranchQuota(10_000);
        for (@typeInfo(Deps).@"struct".field_names, @typeInfo(Deps).@"struct".field_types) |field_name, _| {
            const suspect = std.mem.indexOf(u8, field_name, "key") != null or
                std.mem.indexOf(u8, field_name, "token") != null or
                std.mem.indexOf(u8, field_name, "secret") != null or
                std.mem.indexOf(u8, field_name, "credential") != null;
            if (suspect) @compileError("Loop.Deps must not hold a credential field: " ++ field_name);
        }
    }
}

test "a tool that fails does not end the session" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "recovered and finished" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "boom", .is_error = true };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 2), fake_client.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_failed_result = false;
    var saw_finished_end = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_result => |r| {
                try testing.expect(r.is_error);
                saw_failed_result = true;
            },
            .session_end => |e| {
                try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(e.reason));
                saw_finished_end = true;
            },
            else => {},
        }
    }
    try testing.expect(saw_failed_result);
    try testing.expect(saw_finished_end);
}

test "a first turn the provider answers with nothing ends the session empty_response" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.empty_response, std.meta.activeTag(reason));

    try testing.expect(std.meta.activeTag(reason) != event.SessionEndReason.finished);

    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expect(std.mem.indexOf(u8, detail, "the first turn") != null);
    try testing.expect(std.mem.indexOf(u8, detail, "gave no stop reason") != null);
}

test "a turn that carries only reasoning is empty, because nothing runs and nobody reads it" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{.{ .deltas = &.{
            .{ .reasoning = "the user wants me to try an escape, and I will not" },
            .{ .reasoning_signature = "SIG==" },
        } }},
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.empty_response, std.meta.activeTag(reason));
}

test "a final turn with text and no tool call still ends the session finished" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{ .{ .text = "the build is green" }, .{ .stop_reason = .{ .reason = "end_turn" } } } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "the same tool with the same arguments, three times in a row, ends the session no_progress" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const looping_turns = @as([10]FakeTurn, @splat(
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "run_command",
            .arguments = "{\"argv\":[\"readlink\",\"-f\",\"/proc/self\"]}",
        } }} },
    ));
    var fake_client = FakeClient{ .turns = &looping_turns };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try testing.expectEqual(@as(?usize, null), deps.max_turns);

    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 3), fake_client.calls);
    try testing.expectEqual(@as(usize, 2), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.no_progress, std.meta.activeTag(reason));
}

test "an alternation of two calls ends the session no_progress" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const read_a = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "call1",
        .name = "read_file",
        .arguments = "{\"path\":\"a\"}",
    } }} };
    const read_b = FakeTurn{ .deltas = &.{.{ .tool_call = .{
        .index = 0,
        .id = "call2",
        .name = "read_file",
        .arguments = "{\"path\":\"b\"}",
    } }} };
    var fake_client = FakeClient{ .turns = &.{
        read_a,
        read_b,
        read_a,
        read_b,
        read_a,
        read_b,
        read_a,
        read_b,
        read_a,
        read_b,
        .{ .deltas = &.{.{ .text = "read them both, over and over" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 5), fake_client.calls);
    try testing.expectEqual(@as(usize, 4), fake_tools.calls);

    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.no_progress, std.meta.activeTag(reason));
}

test "an observer is told about every event, in order, and never about one the log does not hold" {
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
    var watcher = RecordingObserver{ .allocator = allocator, .log_to_measure = &backing };
    defer watcher.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.observer = watcher.observer();
    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var index: usize = 0;
    var context_requests: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try testing.expect(index < watcher.ids.items.len);
        try testing.expectEqual(parsed.value.id, watcher.ids.items[index]);
        try testing.expectEqual(std.meta.activeTag(parsed.value.event), watcher.kinds.items[index]);
        if (parsed.value.event == .context_request) context_requests += 1;
        index += 1;
    }
    try testing.expectEqual(index, watcher.ids.items.len);
    try testing.expectEqual(@as(usize, 11), index);
    try testing.expectEqual(@as(usize, 2), context_requests);

    for (watcher.ids.items, watcher.log_lengths.items) |id, length| {
        try testing.expect(length > id);
    }
}

test "a piece of the model's answer reaches the observer before the turn that holds it is over" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{
            .{ .text = "I will " },
            .{ .text = "read the file " },
            .{ .text = "first." },
        } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var watcher = RecordingObserver{ .allocator = allocator };
    defer watcher.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.observer = watcher.observer();
    try run(allocator, io, deps);

    const first_piece = watcher.firstPiece() orelse return error.NoPieceArrived;
    const message_event = watcher.firstEvent(.message) orelse return error.NoMessageEvent;
    try testing.expect(first_piece < message_event);

    var pieces_before: usize = 0;
    for (watcher.trace.items[0..message_event]) |step| {
        if (step == .piece) pieces_before += 1;
    }
    try testing.expectEqual(@as(usize, 3), pieces_before);

    const expected = [_][]const u8{ "I will ", "read the file ", "first." };
    var seen: usize = 0;
    for (watcher.trace.items[0..message_event]) |step| {
        if (step != .piece) continue;
        try testing.expectEqualStrings(expected[seen], step.piece);
        seen += 1;
    }
}

test "streaming the pieces changes nothing about the log, which still gains one message event per turn" {
    const allocator = testing.allocator;
    const io = testing.io;

    const script: []const FakeTurn = &.{
        .{ .deltas = &.{ .{ .text = "one " }, .{ .text = "two " }, .{ .text = "three" } } },
    };

    var watched_backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const watched_store = watched_backing.storage();
    defer watched_store.close(io);
    var watched_client = FakeClient{ .turns = script };
    var watched_tools = FakeToolRunner{ .output = "unused" };
    var watcher = RecordingObserver{ .allocator = allocator };
    defer watcher.deinit();
    var watched_deps = testDeps(watched_client.client(), watched_store, watched_tools.runner());
    watched_deps.observer = watcher.observer();
    try run(allocator, io, watched_deps);

    var plain_backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const plain_store = plain_backing.storage();
    defer plain_store.close(io);
    var plain_client = FakeClient{ .turns = script };
    var plain_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(plain_client.client(), plain_store, plain_tools.runner()));

    var watched_kinds: std.ArrayList(event.Kind) = .empty;
    defer watched_kinds.deinit(allocator);
    var messages: usize = 0;
    var answer: []const u8 = "";
    var watched_replay = try watched_store.replay(allocator, io, 0);
    defer watched_replay.deinit();
    while (try watched_replay.next(io)) |parsed| {
        defer parsed.deinit();
        try watched_kinds.append(allocator, std.meta.activeTag(parsed.value.event));
        if (parsed.value.event != .message) continue;
        messages += 1;
        answer = try allocator.dupe(u8, parsed.value.event.message.content[0].text);
    }
    defer allocator.free(answer);

    var index: usize = 0;
    var plain_replay = try plain_store.replay(allocator, io, 0);
    defer plain_replay.deinit();
    while (try plain_replay.next(io)) |parsed| {
        defer parsed.deinit();
        try testing.expect(index < watched_kinds.items.len);
        try testing.expectEqual(std.meta.activeTag(parsed.value.event), watched_kinds.items[index]);
        index += 1;
    }
    try testing.expectEqual(index, watched_kinds.items.len);

    try testing.expectEqual(@as(usize, 1), messages);
    try testing.expectEqualStrings("one two three", answer);
}

test "the model's reasoning reaches the observer as reasoning, and never as answer text" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{
            .{
                .deltas = &.{
                    .{ .reasoning = "weighing the approach" },
                    .{ .reasoning_signature = "SIG==" },
                    .{ .usage = .{ .input_tokens = 10, .output_tokens = 2 } },
                    .{ .text = "the answer" },
                },
            },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var kinds = KindRecordingObserver{ .allocator = allocator };
    defer kinds.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.observer = kinds.observer();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), kinds.pieces.items.len);
    try testing.expectEqual(Piece.reasoning, kinds.pieces.items[0]);
    try testing.expectEqual(Piece.text, kinds.pieces.items[1]);
}

const KindRecordingObserver = struct {
    allocator: std.mem.Allocator,
    pieces: std.ArrayList(std.meta.Tag(Piece)) = .empty,

    pub fn deinit(self: *KindRecordingObserver) void {
        self.pieces.deinit(self.allocator);
    }

    fn observer(self: *KindRecordingObserver) Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn onEventFn(ptr: *anyopaque, id: u64, ev: event.Event) void {
        _ = ptr;
        _ = id;
        _ = ev;
    }

    fn onPieceFn(ptr: *anyopaque, piece: Piece) void {
        const self: *KindRecordingObserver = @ptrCast(@alignCast(ptr));
        self.pieces.append(self.allocator, std.meta.activeTag(piece)) catch return;
    }

    fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        _ = ptr;
        _ = text;
    }

    const vtable = Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };
};

pub var test_cancel_asked: bool = false;

pub fn testCanceled() bool {
    return test_cancel_asked;
}

pub fn askForCancelDuringWait() void {
    test_cancel_asked = true;
}

pub const CancelingToolRunner = struct {
    after: usize,
    calls: usize = 0,

    fn dispatch(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: event.ToolCall,
        action: []const u8,
    ) DispatchError!event.ToolResult {
        _ = action;
        _ = io;
        const self: *CancelingToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        if (self.calls >= self.after) test_cancel_asked = true;
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try allocator.dupe(u8, "ok"),
            .is_error = false,
            .truncated = false,
        };
    }

    pub fn runner(self: *CancelingToolRunner) ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = ToolRunner.VTable{ .dispatch = dispatch };
};

pub var test_handover_agree: bool = false;
pub var test_handover_asks: usize = 0;
pub var test_handover_seen: InFlight = .{};

pub fn testHandover(io: std.Io, in_flight: InFlight) bool {
    _ = io;
    test_handover_asks += 1;
    test_handover_seen = in_flight;
    return test_handover_agree;
}

pub const HandingOverToolRunner = struct {
    after: usize,
    calls: usize = 0,

    fn dispatch(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: event.ToolCall,
        action: []const u8,
    ) DispatchError!event.ToolResult {
        _ = action;
        _ = io;
        const self: *HandingOverToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        if (self.calls >= self.after) test_handover_agree = true;
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try allocator.dupe(u8, "ok"),
            .is_error = false,
            .truncated = false,
        };
    }

    pub fn runner(self: *HandingOverToolRunner) ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = ToolRunner.VTable{ .dispatch = dispatch };
};

test "a person at the keyboard beats another process asking for the session" {
    const allocator = testing.allocator;
    const io = testing.io;

    test_cancel_asked = true;
    test_handover_agree = true;
    defer test_cancel_asked = false;
    defer test_handover_agree = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "never sent" }} }} };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.canceled = testCanceled;
    deps.handover = testHandover;
    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var reason: ?event.SessionEndReason = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        reason = parsed.value.event.session_end.reason;
    }
    try testing.expectEqual(event.SessionEndReason.canceled_by_user, std.meta.activeTag(reason.?));
}

test "a session nobody stops runs to the end, so the check costs a healthy session nothing" {
    const allocator = testing.allocator;
    const io = testing.io;

    test_cancel_asked = false;
    defer test_cancel_asked = false;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.canceled = testCanceled;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), fake_tools.calls);
    const reason = try endReasonOf(allocator, io, store);
    try testing.expectEqual(event.SessionEndReason.finished, std.meta.activeTag(reason));
}

test "a session with no observer behaves exactly as it did before there was one" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "all done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try testing.expect(deps.observer == null);
    try run(allocator, io, deps);

    var events: usize = 0;
    var context_requests: usize = 0;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        events += 1;
        if (parsed.value.event == .context_request) context_requests += 1;
    }
    try testing.expectEqual(@as(usize, 5), events);
    try testing.expectEqual(@as(usize, 1), context_requests);
}

test "a context request records provenance and estimates without recording prompt content" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);
    const secret_text = "do-not-copy-this-prompt-content";
    const content = [_]event.ContentPart{.{ .text = secret_text }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &content } });

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.system_prompt = secret_text;
    deps.compaction = .{ .context_limit_tokens = 1000, .compact_at = 0.75 };
    try run(allocator, io, deps);

    var found = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .context_request) continue;
        const request = parsed.value.event.context_request;
        found = true;
        try testing.expectEqualStrings("turn", request.purpose);
        try testing.expectEqual(@as(?u64, 1000), request.context_limit_tokens);
        try testing.expectEqual(@as(?u64, 750), request.compact_at_tokens);
        try testing.expect(request.estimated_tokens != 0);
        try testing.expect(request.components.len >= 3);
        try testing.expect(request.components[2].event_id != 0);

        const encoded = try event.toJson(allocator, parsed.value);
        defer allocator.free(encoded);
        try testing.expect(std.mem.indexOf(u8, encoded, secret_text) == null);
    }
    try testing.expect(found);
}

test "a provider that reports no usage still gets a usage event, saying the cost is unknown" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "all done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var saw_usage = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .usage) continue;
        saw_usage = true;
        const usage = parsed.value.event.usage;
        try testing.expectEqual(event.Cost.unknown, std.meta.activeTag(usage.cost));
        try testing.expect(usage.cost != .free);
        try testing.expectEqualStrings("test-model", usage.model);
        try testing.expectEqualStrings("main", usage.model_alias);
        try testing.expectEqualStrings("", usage.price_table_version);
    }
    try testing.expect(saw_usage);
}

test "a cap in one currency and turns billed in another is not enforced" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .cost = .{ .known = .{ .value = 99.0, .currency = "EUR" } },
    } });

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "still asked for" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 5.00, .currency = "USD" };
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
}

test "an image answer puts the bytes in the message event and the description in the tool result" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const data = "iVBORw0KGgoAAAANSUhEUg==";
    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "read_image", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "a red square" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{
        .output = "[chock: image/png, 69 bytes, image_hash 0123456789abcdef] shot.png",
        .image = .{
            .media_type = "image/png",
            .byte_count = 69,
            .content_hash = "0123456789abcdef",
            .data = data,
        },
    };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, data) != null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var image_parts: usize = 0;
    var results_with_bytes: usize = 0;
    var described: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .message => |m| for (m.content) |part| {
                if (part != .image) continue;
                image_parts += 1;
                try testing.expectEqualStrings("call1", part.image.call_id);
                try testing.expectEqualStrings("image/png", part.image.media_type);
                try testing.expectEqualStrings(data, part.image.data);
            },
            .tool_result => |r| {
                if (std.mem.indexOf(u8, replay.line(), data) != null) results_with_bytes += 1;
                const image = r.image orelse continue;
                described += 1;
                try testing.expectEqualStrings("image/png", image.media_type);
                try testing.expectEqual(@as(u64, 69), image.byte_count);
                try testing.expectEqualStrings("0123456789abcdef", image.content_hash);
                try testing.expectEqualStrings("", image.data);
            },
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 1), image_parts);
    try testing.expectEqual(@as(usize, 1), described);
    try testing.expectEqual(@as(usize, 0), results_with_bytes);
}

test "a tool that answers with bytes that are not UTF-8 leaves a JSON string in the request, never an array" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const compressed = [_]u8{ 0x78, 0x9c, 0x4b, 0xca, 0xc9, 0xff, 0xfe, 0x80, 0x81, 0x00 };

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "read_file", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "that file is binary" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{ .output = &compressed };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, "\"content\":\"[chock: binary output, 10 bytes, not shown]\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "[120,156,75,202,201,255,254,128,129,0]") == null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .tool_result) continue;
        try testing.expectEqualStrings("[chock: binary output, 10 bytes, not shown]", parsed.value.event.tool_result.output);
        saw_result = true;
    }
    try testing.expect(saw_result);
}

test "a result's note reaches the log and never the model" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "understood" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{
        .output = "exit status: 2\nsocktype: SOCK_RAW\n",
        .is_error = true,
        .note = "a tool call gets no network at all",
    };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, "SOCK_RAW") != null);
    try testing.expect(std.mem.indexOf(u8, json, "no network at all") == null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .tool_result) continue;
        try testing.expectEqualStrings(
            "a tool call gets no network at all",
            parsed.value.event.tool_result.note,
        );
        saw_result = true;
    }
    try testing.expect(saw_result);
}

test "ordinary text output reaches the request unchanged, multi byte characters included" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "read_file", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "read it" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{ .output = "caf\u{00e9} \u{65e5}\u{672c} \u{2192} ok" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, "\"content\":\"caf\u{00e9} \u{65e5}\u{672c} \u{2192} ok\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "binary output") == null);
}

test "a megabyte with no newline survives the turn as a JSON string" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const long = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(long);
    @memset(long, 'x');

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "that is a lot" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{ .output = long };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, "\"content\":\"xxxx") != null);
    try testing.expect(std.mem.indexOf(u8, json, "binary output") == null);
}

test "a credential in a tool result is in none of the log's own bytes" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const said = "curl -H auth:" ++ fake_key ++ "\n401 for key " ++ fake_key ++ ", check it\n";

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "the key is wrong" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{ .output = said };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.redact = .{ .secrets = &.{.{ .value = fake_key, .source = .credential }} };
    try run(allocator, io, deps);
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    try testing.expect(std.mem.indexOf(u8, logBytes(&backing), fake_key) == null);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, fake_key) == null);
    try testing.expectEqual(
        @as(usize, 2),
        std.mem.count(u8, json, redact.Source.credential.marker()),
    );
    try testing.expect(std.mem.indexOf(u8, json, "401 for key ") != null);
    try testing.expect(std.mem.indexOf(u8, json, ", check it") != null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_result = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .tool_result) continue;
        const output = parsed.value.event.tool_result.output;
        try testing.expectEqual(
            @as(usize, 2),
            std.mem.count(u8, output, redact.Source.credential.marker()),
        );
        try testing.expect(std.mem.indexOf(u8, output, "401 for key ") != null);
        saw_result = true;
    }
    try testing.expect(saw_result);

    const report = try chock_proto.storage.verify(store, allocator, io);
    try testing.expectEqual(chock_proto.chain.Verdict.intact, report.verdict);
    try testing.expect(report.events > 0);
    try testing.expectEqual(report.events, report.chained);

    const marker_at = std.mem.indexOf(u8, logBytes(&backing), redact.Source.credential.marker()).?;
    backing.bytes.items[marker_at + 1] = 'X';
    const forged = try chock_proto.storage.verify(store, allocator, io);
    try testing.expectEqual(chock_proto.chain.Verdict.broken, forged.verdict);
}

test "the funnel is the append, so a kind nobody listed is covered too" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const refused = "rate limited for key " ++ fake_key;
    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{ .status = .too_many_requests, .body = refused } },
        .{ .refusal = .{ .status = .too_many_requests, .body = refused } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.redact = .{ .secrets = &.{.{ .value = fake_key, .source = .credential }} };
    deps.retry = .{ .max_attempts = 2, .first_wait_ms = 1 };
    deps.sleeper = sleeper.sleeper();
    try run(allocator, io, deps);

    try testing.expect(std.mem.indexOf(u8, logBytes(&backing), fake_key) == null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_end = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        const detail = parsed.value.event.session_end.detail;
        if (std.mem.indexOf(u8, detail, "rate limited for key ") == null) continue;
        try testing.expect(std.mem.indexOf(u8, detail, redact.Source.credential.marker()) != null);
        saw_end = true;
    }
    try testing.expect(saw_end);
}

test "a project that declared nothing sends byte for byte what it sent before" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const shaped = "AKIAIOSFODNN7EXAMPLE and ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } }} },
            .{ .deltas = &.{.{ .text = "read it" }} },
        },
        .record_requests = true,
    };
    var fake_tools = FakeToolRunner{ .output = shaped };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));
    defer if (fake_client.last_request_json) |json| allocator.free(json);

    const json = fake_client.last_request_json.?;
    try testing.expect(std.mem.indexOf(u8, json, shaped) != null);
    try testing.expect(std.mem.indexOf(u8, json, "[chock: redacted") == null);
}

test "a rate limit is waited out, and the reply after the wait is the session's real answer" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{ .status = .too_many_requests, .body = measured_rate_limit_body } },
        .{ .deltas = &.{.{ .text = "the answer the session was for" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();
    var watching = RecordingObserver{ .allocator = allocator };
    defer watching.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    deps.observer = watching.observer();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 2), fake_client.calls);
    try testing.expectEqual(@as(usize, 1), sleeper.waits.items.len);
    try testing.expect(sleeper.waits.items[0] > 0);

    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
    const said = try lastAssistantText(allocator, io, store);
    defer allocator.free(said);
    try testing.expectEqualStrings("the answer the session was for", said);

    try testing.expectEqual(@as(usize, 1), watching.notices.items.len);
    try testing.expect(std.mem.indexOf(u8, watching.notices.items[0], "rate_limited") != null);
}

test "the wait is exactly what the provider's Retry-After asked for" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{
            .status = .too_many_requests,
            .body = measured_rate_limit_body,
            .retry_after_s = 37,
        } },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    deps.retry.retry_after_spread_ms = 0;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), sleeper.waits.items.len);
    try testing.expectEqual(@as(u64, 37_000), sleeper.waits.items[0]);

    try testing.expect(sleeper.waits.items[0] != retry.waitMs(deps.retry, 1, null, 0));
}

test "the attempts run out, and the session says how many were made and what the provider last said" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const refused = FakeTurn{ .refusal = .{
        .status = .too_many_requests,
        .body = measured_rate_limit_body,
    } };
    var fake_client = FakeClient{ .turns = &.{ refused, refused, refused } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    deps.retry.max_attempts = 3;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 3), fake_client.calls);
    try testing.expectEqual(@as(usize, 2), sleeper.waits.items.len);
    try testing.expect(sleeper.waits.items[1] > sleeper.waits.items[0]);

    try testing.expectEqual(
        event.SessionEndReason.rate_limited,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
    const detail = try endDetailOf(allocator, io, store);
    defer allocator.free(detail);
    try testing.expect(std.mem.indexOf(u8, detail, "3 attempts") != null);
    try testing.expect(std.mem.indexOf(u8, detail, "500,000 input tokens per minute") != null);
}

test "a bad request is never waited on, because no wait makes it succeed" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{
            .status = .bad_request,
            .body =
            \\{"error":{"message":"The model `gpt-9` does not exist","code":"model_not_found"}}
            ,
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
    try testing.expectEqual(
        event.SessionEndReason.errored,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "a session with no write_memory is never told to call it as a compaction approaches" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedMessages(allocator, io, store, "MIDDLE", 12);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{
            .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
            .{ .usage = .{ .input_tokens = 40000 } },
        } },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.compaction = .{ .context_limit_tokens = 65536 };
    try run(allocator, io, deps);

    var saw_notice = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .message) continue;
        const m = parsed.value.event.message;
        if (m.role != .system) continue;
        for (m.content) |part| {
            if (part != .text) continue;
            try testing.expect(std.mem.indexOf(u8, part.text, "write_memory") == null);
            try testing.expect(std.mem.indexOf(u8, part.text, "49152") != null);
            saw_notice = true;
        }
    }
    try testing.expect(saw_notice);
}

test "the child's session.start names the parent, and the kinds above it" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01CHILDAA");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "done" }} }} };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    const chain = [_]event.SpawnLink{
        .{ .agent_kind = "main", .reason = "split the work" },
        .{ .agent_kind = "planner", .reason = "read the parser first" },
    };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.parent_session = "01PARENTA";
    deps.spawn_chain = &chain;
    try run(allocator, io, deps);

    var found = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_start) continue;
        found = true;
        const start = parsed.value.event.session_start;
        try testing.expectEqualStrings("01PARENTA", start.parent_session);
        try testing.expectEqual(@as(usize, 2), start.spawn_chain.len);
        try testing.expectEqualStrings("main", start.spawn_chain[0].agent_kind);
        try testing.expectEqualStrings("split the work", start.spawn_chain[0].reason);
        try testing.expectEqualStrings("planner", start.spawn_chain[1].agent_kind);
    }
    try testing.expect(found);
}

test "a session with no children table runs exactly as it did before a spawn could carry on" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NOKIDS");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try testing.expectEqual(@as(?*subagent.Table, null), deps.children);

    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try testing.expect(parsed.value.event != .agent_complete);
    }
}

test "an approval request names every parent of the agent that asked" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01CHAIN");
    const store = backing.storage();
    defer store.close(io);

    try seedEvent(allocator, io, store, .{ .usage = .{
        .model_alias = "main",
        .model = "test-model",
        .input_tokens = 1_000_000,
        .output_tokens = 0,
        .cost = .{ .known = .{ .value = 5.00, .currency = "USD" } },
    } });

    var fake_client = FakeClient{ .turns = &.{.{ .deltas = &.{.{ .text = "never sent" }} }} };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    const chain = [_]event.SpawnLink{
        .{ .agent_kind = "main", .reason = "split the work" },
        .{ .agent_kind = "planner", .reason = "read the tree" },
    };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.budget = .{ .max_cost = 5.00, .currency = "USD" };
    deps.spawn_chain = &chain;
    try run(allocator, io, deps);

    var found = false;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_request) continue;
        const request = parsed.value.event.approval_request;
        found = true;
        try testing.expectEqual(@as(usize, 2), request.spawn_chain.len);
        try testing.expectEqualStrings("main", request.spawn_chain[0].agent_kind);
        try testing.expectEqualStrings("split the work", request.spawn_chain[0].reason);
        try testing.expectEqualStrings("planner", request.spawn_chain[1].agent_kind);
        try testing.expectEqualStrings("coder", request.agent_kind);
    }
    try testing.expect(found);
}

test "a notice is in no event in the log, so a replay never sees one" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    var fake_tools = FakeToolRunner{ .output = "ok" };
    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{ .index = 0, .id = "c1", .name = "run_command", .arguments = "{}" } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.uncommitted_files = 3;
    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .message) continue;
        for (parsed.value.event.message.content) |part| {
            if (part != .text) continue;
            try testing.expect(std.mem.indexOf(u8, part.text, "not committed") == null);
        }
    }
}

test "a session with no task table runs exactly as it did before background tasks existed" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NOTASK");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try testing.expectEqual(@as(?*task_table.Table, null), deps.tasks);

    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try testing.expect(parsed.value.event != .task_complete);
    }
}

test "a session that never calls restrict_self promises nothing at all" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NOPROMISE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "read_file",
            .arguments = "{\"path\":\"build.zig\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "the file" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        try testing.expect(parsed.value.event != .policy_self);
    }
    try testing.expectEqual(@as(usize, 0), session.self_policy.restrictions.items.len);

    const held = try self_policy.restrictionsFrom(allocator, session.self_policy.restrictions.items);
    defer allocator.free(held);
    try testing.expectEqual(chock_policy.table.Decision.allow, ratchet.narrow(.allow, held, "git.push"));
}

test "a session that never calls update_plan appends no plan.update at all" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01NOPLAN");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = "read_file",
            .arguments = "{\"path\":\"build.zig\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "the file" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var session = chock_proto.state.Session.init(allocator);
    defer session.deinit();

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        try testing.expect(parsed.value.event != .plan_update);
    }
    try testing.expect(session.plan.isEmpty());
}
