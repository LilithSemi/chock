//! How much of the context the model has left, and what the loop does when it
//! runs out. A compaction is a record in the log, so nothing is lost.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const context = @import("../context.zig");
const compaction = @import("../compaction.zig");
const notices = @import("../notices.zig");
const redact = @import("../redact.zig");
const event = chock_proto.event;
const message = chock_provider.message;
const retry = chock_provider.retry;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const appendAndApply = Loop.appendAndApply;
const appendUsage = @import("accounting.zig").appendUsage;
const no_progress_distinct = Loop.no_progress_distinct;
const no_progress_repeats = Loop.no_progress_repeats;
const refusalDetail = Loop.refusalDetail;
const run = Loop.run;
const sendPrepared = Loop.sendPrepared;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const RecordingSleeper = loop_testing.RecordingSleeper;
const endReasonOf = loop_testing.endReasonOf;
const expectMessagesEqual = loop_testing.expectMessagesEqual;
const foldFromStart = loop_testing.foldFromStart;
const lastAssistantText = loop_testing.lastAssistantText;
const measured_overflow_body = loop_testing.measured_overflow_body;
const seedEvent = loop_testing.seedEvent;
const seedMessages = loop_testing.seedMessages;
const testDeps = loop_testing.testDeps;

pub const ContextWatch = struct {
    warned: bool = false,
};

pub const Observation = struct {
    seen: usize,
    repeats: usize,
    distinct: usize,

    pub fn isLoop(self: Observation) bool {
        return self.repeats >= no_progress_repeats and self.distinct <= no_progress_distinct;
    }
};

pub fn recordContextRequest(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    request: message.Request,
    purpose: []const u8,
    attempt: u64,
) Error!void {
    var components: std.ArrayList(event.ContextComponent) = .empty;
    var total_bytes: u64 = 0;

    try appendContextComponent(arena, &components, &total_bytes, .{
        .kind = "system",
        .name = "effective system prompt",
        .bytes = @intCast(request.system.len),
    });

    const tools_json = try std.json.Stringify.valueAlloc(arena, request.tools, .{});
    try appendContextComponent(arena, &components, &total_bytes, .{
        .kind = "tools",
        .name = "tool definitions",
        .bytes = @intCast(tools_json.len),
    });

    const links_to_session = std.mem.eql(u8, purpose, "turn");
    for (request.messages, 0..) |one, index| {
        const encoded = try std.json.Stringify.valueAlloc(arena, one, .{});
        const entry = if (links_to_session and index < session.context.items.len)
            session.context.items[index]
        else
            null;
        try appendContextComponent(arena, &components, &total_bytes, .{
            .kind = if (entry) |held| switch (held.data) {
                .summary => "summary",
                .message => "message",
            } else if (links_to_session)
                "notice"
            else
                "compaction input",
            .name = one.role.wireName(),
            .event_id = if (entry) |held| held.id else 0,
            .bytes = @intCast(encoded.len),
        });
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .context_request = .{
        .purpose = purpose,
        .attempt = attempt,
        .model_alias = deps.model_alias,
        .components = components.items,
        .estimated_tokens = estimateTokens(total_bytes),
        .context_limit_tokens = deps.compaction.context_limit_tokens,
        .compact_at_tokens = compaction.thresholdTokens(deps.compaction, deps.compaction.compact_at),
    } });
}

pub fn appendContextComponent(
    arena: std.mem.Allocator,
    components: *std.ArrayList(event.ContextComponent),
    total_bytes: *u64,
    component: event.ContextComponent,
) std.mem.Allocator.Error!void {
    var with_estimate = component;
    with_estimate.estimated_tokens = estimateTokens(component.bytes);
    total_bytes.* +|= component.bytes;
    try components.append(arena, with_estimate);
}

pub fn estimateTokens(bytes: u64) u64 {
    return (bytes +| 3) / 4;
}

pub fn watchContext(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    watch: *ContextWatch,
    telling: *notices.State,
) Error!void {
    const used = session.last_input_tokens;
    if (used == 0) return;

    if (compaction.shouldCompact(deps.compaction, used)) {
        if (try compactNow(allocator, io, locked, session, deps, telling)) watch.warned = false;
        return;
    }

    if (!compaction.shouldWarn(deps.compaction, used) or watch.warned) return;

    const limit = deps.compaction.context_limit_tokens.?;
    const at = compaction.thresholdTokens(deps.compaction, deps.compaction.compact_at).?;
    const text = try compaction.noticeText(allocator, used, at, limit, offersMemory(deps));
    defer allocator.free(text);

    const parts = [_]event.ContentPart{.{ .text = text }};
    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .message = .{
        .role = .system,
        .content = &parts,
    } });
    watch.warned = true;
}

pub fn offersMemory(deps: Deps) bool {
    for (deps.tool_definitions) |definition| {
        if (std.mem.eql(u8, definition.name, @tagName(tools.Tool.write_memory))) return true;
    }
    return false;
}

pub fn compactNow(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    telling: *notices.State,
) Error!bool {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const folding = try compaction.plan(arena, session, deps.compaction) orelse return false;
    const rendered = try compaction.transcript(arena, folding.folded, deps.compaction);

    const asked = try askForSummary(allocator, arena, io, locked, session, deps, rendered);
    var summary: []const u8 = undefined;
    var wrote_it: []const u8 = "";
    if (asked.text.len != 0) {
        summary = asked.text;
        wrote_it = deps.model_alias;
    } else {
        summary = try compaction.harnessSummary(arena, folding.folded, deps.compaction);
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{
        .compaction = .{
            .summary = summary,
            .from_id = folding.from_id,
            .through_id = folding.through_id,
            .kept_ranges = folding.kept_ranges,
            .model_alias = wrote_it,
            .stand_in_reason = asked.stand_in_reason,
        },
    });

    telling.observeCompaction();
    return true;
}

pub const CompactionAnswer = struct {
    text: []const u8 = "",
    stand_in_reason: []const u8 = "",
};

pub fn askForSummary(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    rendered: []const u8,
) Error!CompactionAnswer {
    const asked = try compaction.summaryPrompt(arena, rendered);
    const parts = [_]message.ContentPart{.{ .text = asked }};
    const messages = [_]message.Message{.{ .role = .user, .content = &parts }};
    const request = message.Request{
        .model = deps.model,
        .system = compaction.summary_system,
        .messages = &messages,
    };

    const outbound = try redact.request(arena, deps.redact, request);
    try recordContextRequest(allocator, arena, io, locked, session, deps, outbound, "compaction", 1);

    const reply = sendPrepared(allocator, deps, outbound, null) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .stand_in_reason = try std.fmt.allocPrint(
            arena,
            "the compaction call did not reach the model backend: {s}",
            .{@errorName(err)},
        ) },
    };
    defer chock_provider.Client.freeUsage(allocator, reply.usage);
    try appendUsage(allocator, io, locked, session, deps, reply.usage);

    switch (reply.outcome) {
        .status_error => |status_error| {
            defer allocator.free(status_error.body);
            return .{ .stand_in_reason = try std.fmt.allocPrint(
                arena,
                "the model backend answered the compaction call with status {d}: {s}",
                .{ @backingInt(status_error.status), status_error.body },
            ) };
        },
        .failed => |failed| {
            chock_provider.Client.freeAssembledMessage(allocator, failed.partial);
            return .{ .stand_in_reason = try std.fmt.allocPrint(
                arena,
                "the reply to the compaction call did not complete: {s}",
                .{@errorName(failed.err)},
            ) };
        },
        .message => |reply_message| {
            defer chock_provider.Client.freeAssembledMessage(allocator, reply_message);
            if (reply.stop().isRefusal()) {
                const said = try refusalDetail(arena, reply.stop(), "the compaction call");
                return .{ .stand_in_reason = said };
            }
            var out: std.ArrayList(u8) = .empty;
            for (reply_message.content) |part| {
                if (part == .text) try out.appendSlice(arena, part.text);
            }
            const joined = try out.toOwnedSlice(arena);
            if (std.mem.trim(u8, joined, " \t\r\n").len == 0) {
                return .{ .stand_in_reason = try arena.dupe(
                    u8,
                    "the model backend answered the compaction call with no summary text",
                ) };
            }
            return .{ .text = joined };
        },
    }
}

pub const FoundCompaction = struct {
    id: u64,
    summary: []u8,
    from_id: u64,
    through_id: u64,
    kept_ranges: []event.EventRange,
    model_alias: []u8,
    stand_in_reason: []u8,

    pub fn deinit(self: *FoundCompaction, allocator: std.mem.Allocator) void {
        allocator.free(self.summary);
        allocator.free(self.kept_ranges);
        allocator.free(self.model_alias);
        allocator.free(self.stand_in_reason);
    }
};

pub fn firstCompaction(
    allocator: std.mem.Allocator,
    io: std.Io,
    store: chock_proto.storage.Storage,
) !?FoundCompaction {
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .compaction) continue;
        const found = parsed.value.event.compaction;
        return .{
            .id = parsed.value.id,
            .summary = try allocator.dupe(u8, found.summary),
            .from_id = found.from_id,
            .through_id = found.through_id,
            .kept_ranges = try allocator.dupe(event.EventRange, found.kept_ranges),
            .model_alias = try allocator.dupe(u8, found.model_alias),
            .stand_in_reason = try allocator.dupe(u8, found.stand_in_reason),
        };
    }
    return null;
}

pub fn contextText(allocator: std.mem.Allocator, session: *const chock_proto.state.Session) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (session.context.items) |entry| switch (entry.data) {
        .summary => |text| {
            try out.appendSlice(allocator, text);
            try out.append(allocator, '\n');
        },
        .message => |m| for (m.content) |part| {
            if (part != .text) continue;
            try out.appendSlice(allocator, part.text);
            try out.append(allocator, '\n');
        },
    };
    return out.toOwnedSlice(allocator);
}

test "a session that overflows its context compacts, takes the turn again, and does not end errored" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: make the parser accept tabs" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .refusal = .{ .body = measured_overflow_body } },
            .{ .deltas = &.{.{ .text = "the parser work is half done and the tab case is open" }} },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };

    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
    try testing.expectEqual(@as(usize, 3), fake_client.calls);

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);
    try testing.expectEqualStrings("the parser work is half done and the tab case is open", found.summary);
    try testing.expectEqualStrings("main", found.model_alias);
    try testing.expectEqual(@as(usize, 1), found.kept_ranges.len);
}

test "a compaction folds the middle and leaves the task and the recent turns word for word" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: make the parser accept tabs" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{ .body = measured_overflow_body } },
        .{ .deltas = &.{.{ .text = "SUMMARY OF THE MIDDLE" }} },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var session = try foldFromStart(allocator, io, store);
    defer session.deinit();
    const text = try contextText(allocator, &session);
    defer allocator.free(text);

    const task_at = std.mem.indexOf(u8, text, "TASK: make the parser accept tabs") orelse {
        try testing.expectEqualStrings("TASK: make the parser accept tabs", text);
        return error.TheUsersOwnTaskWasFoldedAway;
    };
    const summary_at = std.mem.indexOf(u8, text, "SUMMARY OF THE MIDDLE") orelse {
        try testing.expectEqualStrings("SUMMARY OF THE MIDDLE", text);
        return error.TheCompactionLeftNoSummary;
    };
    try testing.expect(task_at < summary_at);

    for (0..6) |i| {
        const recent = try std.fmt.allocPrint(allocator, "RECENT-{d}", .{i});
        defer allocator.free(recent);
        const at = std.mem.indexOf(u8, text, recent) orelse {
            try testing.expectEqualStrings(recent, text);
            return error.AKeptTurnDidNotSurviveTheCompaction;
        };
        try testing.expect(summary_at < at);
    }

    try testing.expect(std.mem.indexOf(u8, text, "MIDDLE-0") == null);
    try testing.expect(std.mem.indexOf(u8, text, "MIDDLE-4") == null);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var middles: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .message) continue;
        for (parsed.value.event.message.content) |part| {
            if (part == .text and std.mem.startsWith(u8, part.text, "MIDDLE-")) middles += 1;
        }
    }
    try testing.expectEqual(@as(usize, 5), middles);
}

test "two folds of a log holding a compaction build the same context, entry for entry" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: make the parser accept tabs" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{ .body = measured_overflow_body } },
        .{ .deltas = &.{.{ .text = "SUMMARY OF THE MIDDLE" }} },
        .{ .deltas = &.{.{ .text = "all done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);

    var first = try foldFromStart(allocator, io, store);
    defer first.deinit();
    var second = try foldFromStart(allocator, io, store);
    defer second.deinit();

    try testing.expectEqual(first.context.items.len, second.context.items.len);
    for (first.context.items, second.context.items) |a, b| {
        try testing.expectEqual(a.id, b.id);
        try testing.expectEqual(std.meta.activeTag(a.data), std.meta.activeTag(b.data));
        try testing.expectEqualStrings(a.model_alias, b.model_alias);
        switch (a.data) {
            .summary => |text| try testing.expectEqualStrings(text, b.data.summary),
            .message => |m| try expectMessagesEqual(m, b.data.message),
        }
    }

    try testing.expect(first.context.items.len < 12);
}

test "a rate limit ends the session and never compacts, however much its body says about tokens" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedMessages(allocator, io, store, "MIDDLE", 12);

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{
            .status = .too_many_requests,
            .body =
            \\{"error":{"message":"Rate limit reached on tokens per min (TPM): Limit 10000, Used 9999","type":"tokens"}}
            ,
        } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.retry.max_attempts = 1;
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expect(try firstCompaction(allocator, io, store) == null);
    try testing.expectEqual(
        event.SessionEndReason.rate_limited,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "a full context still compacts and is never waited on, and a rate limit never compacts" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    try seedMessages(allocator, io, store, "MIDDLE", 12);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .refusal = .{ .body = measured_overflow_body } },
            .{ .deltas = &.{.{ .text = "a summary of the work so far" }} },
            .{ .deltas = &.{.{ .text = "the turn, taken again on a smaller context" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var sleeper = RecordingSleeper{ .allocator = allocator };
    defer sleeper.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.sleeper = sleeper.sleeper();
    try run(allocator, io, deps);

    var folded = (try firstCompaction(allocator, io, store)).?;
    defer folded.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), sleeper.waits.items.len);
    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "a context that cannot be made shorter ends the session instead of compacting in a circle" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });

    var fake_client = FakeClient{ .turns = &.{
        .{ .refusal = .{ .body = measured_overflow_body } },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    try testing.expectEqual(@as(usize, 1), fake_client.calls);
    try testing.expect(try firstCompaction(allocator, io, store) == null);
    try testing.expectEqual(
        event.SessionEndReason.errored,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "a threshold Chock chose compacts before any provider refuses anything" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{
                .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
                .{ .usage = .{ .input_tokens = 60000, .output_tokens = 10 } },
            } },
            .{ .deltas = &.{.{ .text = "SUMMARY WRITTEN AT THE THRESHOLD" }} },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.compaction = .{ .context_limit_tokens = 65536 };
    try run(allocator, io, deps);

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);
    try testing.expectEqualStrings("SUMMARY WRITTEN AT THE THRESHOLD", found.summary);
    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "an approaching compaction asks the agent to save what it learned, and asks before it folds" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .deltas = &.{
                .{ .tool_call = .{ .index = 0, .id = "call1", .name = "run_command", .arguments = "{}" } },
                .{ .usage = .{ .input_tokens = 40000 } },
            } },
            .{ .deltas = &.{
                .{ .tool_call = .{ .index = 0, .id = "call2", .name = "run_command", .arguments = "{}" } },
                .{ .usage = .{ .input_tokens = 60000 } },
            } },
            .{ .deltas = &.{.{ .text = "SUMMARY" }} },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "ok" };

    const offered = [_]message.ToolDefinition{
        .{ .name = "run_command", .description = "", .parameters = .null },
        .{ .name = "write_memory", .description = "", .parameters = .null },
    };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.tool_definitions = &offered;
    deps.compaction = .{ .context_limit_tokens = 65536 };
    try run(allocator, io, deps);

    var notice_id: ?u64 = null;
    var warnings: usize = 0;
    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .message) continue;
        const m = parsed.value.event.message;
        if (m.role != .system) continue;
        for (m.content) |part| {
            if (part != .text) continue;
            try testing.expect(std.mem.indexOf(u8, part.text, "49152") != null);
            try testing.expect(std.mem.indexOf(u8, part.text, "65536") != null);
            try testing.expect(std.mem.indexOf(u8, part.text, "write_memory") != null);
            try testing.expect(std.mem.indexOf(u8, part.text, "dead ends") != null);
            warnings += 1;
            if (notice_id == null) notice_id = parsed.value.id;
        }
    }
    try testing.expectEqual(@as(usize, 1), warnings);

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);
    try testing.expect(notice_id.? < found.id);
}

test "a compaction whose summary call is refused still folds, and the event says no model wrote it" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .refusal = .{ .body = measured_overflow_body } },
            .{ .refusal = .{ .status = .internal_server_error, .body = "the summariser fell over" } },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);
    try testing.expectEqualStrings("", found.model_alias);
    try testing.expect(std.mem.startsWith(u8, found.summary, compaction.harness_summary_first_line));
    try testing.expectEqualStrings(
        "the model backend answered the compaction call with status 500: the summariser fell over",
        found.stand_in_reason,
    );
    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
}

test "a refused compaction call is written into the log, and the session carries on" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01LOOP");
    const store = backing.storage();
    defer store.close(io);

    const task = [_]event.ContentPart{.{ .text = "TASK: one thing" }};
    try seedEvent(allocator, io, store, .{ .message = .{ .role = .user, .content = &task } });
    try seedMessages(allocator, io, store, "MIDDLE", 5);
    try seedMessages(allocator, io, store, "RECENT", 6);

    var fake_client = FakeClient{
        .turns = &.{
            .{ .refusal = .{ .body = measured_overflow_body } },
            .{ .deltas = &.{
                .{ .text = "The session was about" },
                .{ .stop_reason = .{
                    .reason = "refusal",
                    .category = "cyber",
                    .explanation = "This request was declined because it could enable cyber harm.",
                } },
            } },
            .{ .deltas = &.{.{ .text = "all done" }} },
        },
    };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    try run(allocator, io, testDeps(fake_client.client(), store, fake_tools.runner()));

    var found = (try firstCompaction(allocator, io, store)).?;
    defer found.deinit(allocator);
    try testing.expectEqualStrings(
        "the model backend refused the compaction call, in the category cyber: This request was " ++
            "declined because it could enable cyber harm.",
        found.stand_in_reason,
    );

    try testing.expectEqualStrings("", found.model_alias);
    try testing.expect(std.mem.startsWith(u8, found.summary, compaction.harness_summary_first_line));
    try testing.expect(std.mem.indexOf(u8, found.summary, "The session was about") == null);

    try testing.expectEqual(
        event.SessionEndReason.finished,
        std.meta.activeTag(try endReasonOf(allocator, io, store)),
    );
    const said = try lastAssistantText(allocator, io, store);
    defer allocator.free(said);
    try testing.expectEqualStrings("all done", said);
}
