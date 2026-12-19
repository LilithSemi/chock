//! The fetch and search tools. A host is asked of the policy table, and a
//! session with no fetcher or searcher refuses rather than answers nothing.

const std = @import("std");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const fetch_mod = @import("../fetch.zig");
const search_mod = @import("../search.zig");
const self_policy = @import("../self_policy.zig");
const event = chock_proto.event;
const ratchet = chock_policy.ratchet;

const Loop = @import("../Loop.zig");
const ActionArbiter = @import("policy_actions.zig").ActionArbiter;
const Deps = Loop.Deps;
const Error = Loop.Error;
const restrict_tool_name = @import("policy_actions.zig").restrict_tool_name;
const run = Loop.run;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FakeTurn = loop_testing.FakeTurn;
const testDeps = loop_testing.testDeps;

pub const fetch_tool_name = @tagName(tools.Tool.fetch_url);

pub fn runFetch(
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
        tools.FetchUrlArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return fetchRefusal(allocator, call, try allocator.dupe(
        u8,
        fetch_tool_name ++ " needs a JSON object with one field, \"url\", holding the whole URL.",
    ));

    const fetcher = deps.fetcher orelse return fetchRefusal(
        allocator,
        call,
        try allocator.dupe(u8, fetch_mod.has_no_fetcher),
    );

    const HostAsker = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        locked: @TypeOf(locked),
        deps: Deps,
        call: event.ToolCall,

        fn permits(ptr: *anyopaque, host: []const u8, action: []const u8) fetch_mod.Error!bool {
            const me: *@This() = @ptrCast(@alignCast(ptr));
            const arbiter = me.deps.arbiter orelse return false;
            const summary = try std.fmt.allocPrint(
                me.allocator,
                "read a page from \"{s}\"",
                .{host},
            );
            defer me.allocator.free(summary);
            const answer = arbiter.decide(me.allocator, me.io, me.locked, .{
                .action = action,
                .summary = summary,
                .detail = action,
                .reason = "",
                .tool = me.call.tool,
                .tool_call_id = me.call.call_id,
            });
            return answer.permitted;
        }
    };
    var host_asker = HostAsker{
        .allocator = allocator,
        .io = io,
        .locked = locked,
        .deps = deps,
        .call = call,
    };

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    const answer = try fetcher.fetch(allocator, io, .{
        .url = parsed.value.url,
        .self_policy = held,
        .tool = call.tool,
        .ask_host = .{ .ptr = &host_asker, .call = HostAsker.permits },
    });
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = answer.text,
        .is_error = answer.is_error,
        .truncated = false,
        .note = answer.note,
    };
}

pub fn fetchRefusal(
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

pub const search_tool_name = @tagName(tools.Tool.web_search);

pub fn runSearch(
    allocator: std.mem.Allocator,
    io: std.Io,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(
        tools.WebSearchArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return fetchRefusal(allocator, call, try allocator.dupe(
        u8,
        search_tool_name ++ " needs a JSON object with one field, \"query\", holding the search terms.",
    ));

    const searcher = deps.searcher orelse return fetchRefusal(
        allocator,
        call,
        try allocator.dupe(u8, search_mod.has_no_searcher),
    );

    const held = try self_policy.restrictionsFrom(arena, session.self_policy.restrictions.items);
    const answer = try searcher.search(allocator, io, .{
        .query = parsed.value.query,
        .self_policy = held,
        .tool = call.tool,
    });
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = answer.text,
        .is_error = answer.is_error,
        .truncated = false,
        .note = answer.note,
    };
}

pub const FakeFetcher = struct {
    allocator: std.mem.Allocator,
    page: []const u8 = "the page",
    calls: usize = 0,
    url: []u8 = &.{},
    ceiling: chock_policy.table.Decision = .allow,
    promises: usize = 0,

    pub fn deinit(self: *FakeFetcher) void {
        self.allocator.free(self.url);
    }

    pub fn fetcher(self: *FakeFetcher) fetch_mod.Fetcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = fetch_mod.Fetcher.VTable{ .fetch = fetchFn };

    pub fn fetchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: fetch_mod.Ask,
    ) fetch_mod.Error!fetch_mod.Answer {
        _ = io;
        const self: *FakeFetcher = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.allocator.free(self.url);
        self.url = try self.allocator.dupe(u8, ask.url);
        self.promises = ask.self_policy.len;
        self.ceiling = ratchet.ceilingFor(ask.self_policy, "net.fetch");
        return .{ .text = try gpa.dupe(u8, self.page), .is_error = false };
    }
};

pub const FetchRun = struct {
    outputs: []const []const u8,
    refused: []const bool,
};

pub fn runFetchSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const struct { tool: []const u8, arguments: []const u8 },
    fetcher: ?fetch_mod.Fetcher,
) !FetchRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01FETCHRUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |one, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "fetch{d}", .{index}),
            .name = one.tool,
            .arguments = one.arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "that is what the page said" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.fetcher = fetcher;
    try run(allocator, io, deps);

    if (fake_tools.calls != 0) return error.FetchReachedTheToolRunner;

    const outputs = try arena.alloc([]const u8, calls.len);
    const refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "fetch")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingFetchResult;
    return .{ .outputs = outputs, .refused = refused };
}

test "a fetch_url call reaches the fetcher and the page comes back as the tool result" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeFetcher{ .allocator = allocator, .page = "the manual says so" };
    defer fake.deinit();

    const outcome = try runFetchSession(allocator, arena, io, &.{
        .{ .tool = fetch_tool_name, .arguments =
        \\{"url":"https://example.com/manual"}
        },
    }, fake.fetcher());

    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqualStrings("https://example.com/manual", fake.url);
    try testing.expect(!outcome.refused[0]);
    try testing.expectEqualStrings("the manual says so", outcome.outputs[0]);
}

test "a promise made earlier in the session reaches the fetcher" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeFetcher{ .allocator = allocator };
    defer fake.deinit();

    const outcome = try runFetchSession(allocator, arena, io, &.{
        .{ .tool = restrict_tool_name, .arguments =
        \\{"action":"net.fetch","ceiling":"deny","reason":"this task reads local files"}
        },
        .{ .tool = fetch_tool_name, .arguments =
        \\{"url":"https://example.com/manual"}
        },
    }, fake.fetcher());

    try testing.expect(!outcome.refused[0]);
    try testing.expectEqual(@as(usize, 1), fake.promises);
    try testing.expectEqual(chock_policy.table.Decision.deny, fake.ceiling);
}

test "a session with no fetcher reads nothing and says so" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outcome = try runFetchSession(allocator, arena, io, &.{
        .{ .tool = fetch_tool_name, .arguments =
        \\{"url":"https://example.com/manual"}
        },
        .{ .tool = fetch_tool_name, .arguments = "not json at all" },
    }, null);

    try testing.expect(outcome.refused[0]);
    try testing.expectEqualStrings(fetch_mod.has_no_fetcher, outcome.outputs[0]);
    try testing.expect(outcome.refused[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"url\"") != null);
}

pub const FakeSearcher = struct {
    allocator: std.mem.Allocator,
    result: []const u8 = "the results",
    calls: usize = 0,
    query: []u8 = &.{},

    pub fn deinit(self: *FakeSearcher) void {
        self.allocator.free(self.query);
    }

    pub fn searcher(self: *FakeSearcher) search_mod.Searcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = search_mod.Searcher.VTable{ .search = searchFn };

    pub fn searchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: search_mod.Ask,
    ) search_mod.Error!search_mod.Answer {
        _ = io;
        const self: *FakeSearcher = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.allocator.free(self.query);
        self.query = try self.allocator.dupe(u8, ask.query);
        return .{ .text = try gpa.dupe(u8, self.result), .is_error = false };
    }
};

test "a web_search call is gated live under the action web.search, and then reaches the searcher" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SEARCHGATE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = search_tool_name,
            .arguments = "{\"query\":\"zig 0.16 release notes\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "the sandboxed tool runner, never reached" };
    var judge = ActionArbiter{};
    var fake_searcher = FakeSearcher{ .allocator = allocator };
    defer fake_searcher.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    deps.searcher = fake_searcher.searcher();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqualStrings("web.search", judge.sawAt(0));
    try testing.expectEqual(@as(usize, 0), fake_tools.calls);
    try testing.expectEqual(@as(usize, 1), fake_searcher.calls);
    try testing.expectEqualStrings("zig 0.16 release notes", fake_searcher.query);
}

test "a web_search call the arbiter refuses never reaches the searcher" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SEARCHREFUSE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = search_tool_name,
            .arguments = "{\"query\":\"anything\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "never reached" };
    var judge = ActionArbiter{ .refuse_prefix = "web.search" };
    var fake_searcher = FakeSearcher{ .allocator = allocator };
    defer fake_searcher.deinit();

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    deps.searcher = fake_searcher.searcher();
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 1), judge.calls);
    try testing.expectEqual(@as(usize, 0), fake_searcher.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var saw_refusal = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(parsed.value.event.tool_result.is_error);
            saw_refusal = true;
        }
    }
    try testing.expect(saw_refusal);
}

test "a session with no searcher reads nothing and names where an engine is configured" {
    const allocator = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(allocator, "01SEARCHNONE");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = search_tool_name,
            .arguments = "{\"query\":\"anything\"}",
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "never reached" };

    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try run(allocator, io, deps);

    try testing.expectEqual(@as(usize, 0), fake_tools.calls);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .tool_result) {
            try testing.expect(parsed.value.event.tool_result.is_error);
            try testing.expectEqualStrings(search_mod.has_no_searcher, parsed.value.event.tool_result.output);
            found = true;
        }
    }
    try testing.expect(found);
}
