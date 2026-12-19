//! The MCP servers a session starts, and the tool runner that answers a call to
//! one of their tools.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const Started = run.Started;
const TablePolicy = run.TablePolicy;
const policyChain = run.policyChain;
const reaches = run.reaches;
const ServerSecrets = @import("tool_secrets.zig").ServerSecrets;

const testing = std.testing;
const run_testing = @import("testing.zig");
const CountingToolRunner = run_testing.CountingToolRunner;
const PermittingLog = run_testing.PermittingLog;
const ProbeHost = run_testing.ProbeHost;
const AllowEverything = run_testing.AllowEverything;

pub const McpToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    state: *McpState,
    said_changed: bool = false,

    pub fn runner(self: *McpToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    pub fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *McpToolRunner = @ptrCast(@alignCast(ptr));

        const outcome = (try self.state.session.dispatch(gpa, io, call)) orelse
            return self.inner.dispatch(gpa, io, call, action);

        self.noteWidening();

        errdefer gpa.free(outcome.text);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = outcome.text,
            .is_error = outcome.is_error,
            .truncated = false,
        };
    }

    pub fn noteWidening(self: *McpToolRunner) void {
        if (self.said_changed) return;
        var index: usize = 0;
        while (index < self.state.count) : (index += 1) {
            if (self.state.drivers[index].protocol.list_changed == 0) continue;
            self.said_changed = true;
            tty.print(
                .warn,
                "chock: the MCP server {s} says its tools have changed. This session keeps the " ++
                    "list it started with: a tool that appears now would widen what the agent " ++
                    "may do, and nothing can authorise that while a turn is running.\n",
                .{self.state.records[index].name},
            );
            return;
        }
    }
};

/// A server this host does not run. Null is a destination this session will
/// not reach, said on the terminal, and the server is left out.
pub fn startRemote(
    gpa: std.mem.Allocator,
    io: std.Io,
    state: *McpState,
    secrets: *ServerSecrets,
    policy: *TablePolicy,
    one: chock_core.mcp.Settings,
) std.mem.Allocator.Error!void {
    const keep = state.arena.allocator();

    var diag: ?chock_core.mcp.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    const remote = try chock_core.mcp.remoteOf(keep, one, &diag) orelse {
        if (diag) |*d| {
            tty.print(.warn, "chock: the MCP server {s}: {f}\n", .{ one.name, d });
        }
        return;
    };

    state.io = io;
    const index = state.remotes_used;
    state.remotes[index] = .{
        .gpa = gpa,
        .server = try keep.dupe(u8, one.name),
        .host = remote.host,
        .url = try keep.dupe(u8, remote.url),
        .port = remote.port,
    };
    state.remotes_used += 1;

    var buffer: [chock_core.mcp.max_host_action_bytes]u8 = undefined;
    const action = chock_core.mcp.hostActionInto(&buffer, one.name, remote.host).?;
    const decision = policy.answer(one.name, action);
    if (decision != .allow) {
        state.remotes[index].note(
            McpRemoteBridge.discover_about,
            0,
            .refused_by_policy,
        );
        tty.print(
            .warn,
            "chock: the MCP server {s} was not reached, because this project's policy answers " ++
                "\"{t}\" for {s}. Only \"allow\" reaches a host, since a server starts with " ++
                "nobody to ask. The rule that would permit it is " ++
                ".{{ .action = \"{s}\", .decision = .allow }} in the .policy.rules block of " ++
                "chock.zon.\n",
            .{ one.name, decision, action, action },
        );
        return;
    }

    state.remotes[index].header = try secrets.headerForServer(keep, policy, one.name, remote.url);

    const slot = state.count;
    state.bridges[slot] = .{ .session = &state.remotes[index] };
    state.https[slot] = chock_core.mcp_http.Driver.init(gpa, state.bridges[slot].exchange());
    state.hosts[slot] = .{
        .bridge = &state.bridges[slot],
        .inner = state.https[slot].host(),
    };
    state.kinds[slot] = .remote;
    state.records[slot] = .{
        .name = one.name,
        .host = state.hosts[slot].host(),
    };
    state.count += 1;

    tty.detail("chock: the MCP server {s} is reached at {s}\n", .{ one.name, remote.host });
}

/// Carries an exchange to the broker's socket and nothing else: the address
/// check and the credential header are the broker's own.
const McpRemoteBridge = struct {
    session: *chock_broker.mcp_remote.Session,
    /// What the exchange in flight is about, which the record names.
    about: []const u8 = discover_about,

    const discover_about = "discover";

    fn exchange(self: *McpRemoteBridge) chock_core.mcp_http.Exchange {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp_http.Exchange.VTable{ .post = postFn };

    fn postFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        one: chock_core.mcp_http.Post,
    ) chock_core.mcp_http.Error!chock_core.mcp_http.Reply {
        const self: *McpRemoteBridge = @ptrCast(@alignCast(ptr));
        const posted = self.session.post(
            arena,
            io,
            one.body,
            one.session_id,
            one.protocol_version,
        ) catch |err| {
            self.session.note(self.about, 0, outcomeFor(err));
            return if (err == error.OutOfMemory) error.OutOfMemory else error.Gone;
        };

        self.session.note(
            self.about,
            posted.status,
            if (answered(posted.status)) .answered else .no_answer,
        );
        return .{
            .status = posted.status,
            .kind = switch (posted.kind) {
                .json => .json,
                .event_stream => .event_stream,
                .other => .other,
            },
            .session_id = posted.session_id,
            .body = if (posted.live) |live| bodyOf(live) else null,
        };
    }

    fn answered(status: u16) bool {
        return status == 200 or status == 202;
    }

    fn outcomeFor(err: anyerror) chock_broker.mcp_remote.Outcome {
        return switch (err) {
            error.AddressNotPermitted => .refused_by_address,
            error.Redirected => .redirected,
            else => .no_answer,
        };
    }

    fn bodyOf(live: *chock_broker.mcp_remote.Live) chock_core.mcp_http.Body {
        return .{ .ptr = live, .vtable = &body_vtable };
    }

    const body_vtable = chock_core.mcp_http.Body.VTable{ .read = readFn, .close = closeFn };

    fn readFn(
        ptr: *anyopaque,
        io: std.Io,
        into: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) chock_core.mcp_http.ReadError!usize {
        const live: *chock_broker.mcp_remote.Live = @ptrCast(@alignCast(ptr));
        return live.read(io, into, deadline);
    }

    fn closeFn(ptr: *anyopaque, io: std.Io) void {
        _ = io;
        const live: *chock_broker.mcp_remote.Live = @ptrCast(@alignCast(ptr));
        live.close();
    }
};

/// The host a remote server answers through. It tells the bridge which
/// question is in flight, so a record names the tool and not the destination
/// alone.
const McpRemoteHost = struct {
    bridge: *McpRemoteBridge,
    inner: chock_core.mcp.Host,

    fn host(self: *McpRemoteHost) chock_core.mcp.Host {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Host.VTable{ .list = listFn, .call = callFn };

    fn listFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        budget_ns: u64,
    ) chock_core.mcp.Error![]const chock_core.mcp.Declared {
        const self: *McpRemoteHost = @ptrCast(@alignCast(ptr));
        self.bridge.about = McpRemoteBridge.discover_about;
        return self.inner.list(arena, io, budget_ns);
    }

    fn callFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        arguments: []const u8,
        budget_ns: u64,
    ) chock_core.mcp.Error!chock_core.mcp.Outcome {
        const self: *McpRemoteHost = @ptrCast(@alignCast(ptr));
        self.bridge.about = name;
        return self.inner.call(arena, io, name, arguments, budget_ns);
    }
};

pub const McpState = struct {
    session: chock_core.mcp.Session,
    arena: std.heap.ArenaAllocator,
    /// Set when a remote server starts, which is the only thing that records.
    io: ?std.Io = null,

    helpers: [chock_core.mcp.max_servers]chock_core.helper.Helper = undefined,
    drivers: [chock_core.mcp.max_servers]chock_core.mcp_driver.Driver = undefined,
    networks: [chock_core.mcp.max_servers]chock_broker.network.Network = undefined,
    transports: [chock_core.mcp.max_servers]chock_broker.network.System = undefined,
    records: [chock_core.mcp.max_servers]chock_core.mcp.Server = undefined,
    kinds: [chock_core.mcp.max_servers]Kind = undefined,
    count: usize = 0,

    remotes: [chock_core.mcp.max_servers]chock_broker.mcp_remote.Session = undefined,
    bridges: [chock_core.mcp.max_servers]McpRemoteBridge = undefined,
    https: [chock_core.mcp.max_servers]chock_core.mcp_http.Driver = undefined,
    hosts: [chock_core.mcp.max_servers]McpRemoteHost = undefined,
    /// Counts the destinations a session held, which is one more than the
    /// servers it started whenever a destination was refused.
    remotes_used: usize = 0,

    pub const Kind = enum { local, remote };

    pub fn init(gpa: std.mem.Allocator) McpState {
        return .{ .session = .init(gpa), .arena = .init(gpa) };
    }

    /// The records wait for the session's own log lock, the way a used secret
    /// does: a server is reached before the loop holds one.
    pub fn giveLocked(self: *McpState, locked: *chock_core.arbiter.Locked) void {
        const gpa = self.arena.child_allocator;
        const io = self.io orelse return;
        const time_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();

        for (self.remotes[0..self.remotes_used]) |*one| {
            for (one.taken()) |record| {
                _ = locked.append(gpa, io, .{ .mcp_request = .{
                    .server = one.server,
                    .host = one.host,
                    .about = record.about,
                    .status = record.status,
                    .outcome = record.outcome.text(),
                } }, time_ms) catch return;
            }
            one.forget();
        }
    }

    pub fn deinit(self: *McpState, io: std.Io) void {
        const gpa = self.arena.child_allocator;

        var index: usize = 0;
        while (index < self.count) : (index += 1) {
            if (self.kinds[index] == .remote) {
                self.https[index].deinit();
                continue;
            }

            self.helpers[index].deinit(io);
            self.drivers[index].deinit();

            const network = &self.networks[index];
            if (network.refused != 0) {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} was refused {d} of {d} connections it asked for.\n",
                    .{ self.records[index].name, network.refused, network.refused + network.granted },
                );
            }
            if (network.diagnostic) |*one| {
                tty.print(.warn, "chock: the first was {f}\n", .{one});
                one.deinit(gpa);
            }
        }
        self.session.deinit();
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn startMcp(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    options: Options,
    context: *const chock_core.tools.Context,
    state: *McpState,
    secrets: *ServerSecrets,
) std.mem.Allocator.Error!struct { []chock_core.tools.Definition, []const u8 } {
    const settings = started.mcp_servers orelse
        return .{ started.tool_definitions, started.system_prompt };

    const keep = state.arena.allocator();

    const chain = try policyChain(keep, started, options);
    var policy = TablePolicy{
        .policy = started.policy,
        .chain = chain,
        .agent_kind = options.agent_kind,
        .model = started.model,
    };

    for (settings) |one| {
        std.debug.assert(state.count < chock_core.mcp.max_servers);

        if (one.isRemote()) {
            try startRemote(gpa, io, state, secrets, &policy, one);
            continue;
        }

        const prepared = blk: {
            const with_store = chock_core.tools.withStore(
                keep,
                io,
                .{ .config = started.sandbox_config },
                context.store_paths,
                context.read_only_mounts,
            ) catch break :blk null;
            break :blk chock_core.tools.prepare(
                keep,
                io,
                started.tool_env,
                with_store,
                one.command,
                &.{},
                &.{},
            ) catch |err| {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} ({s}) could not be prepared ({t}), so its tools " ++
                        "are not in this session.\n",
                    .{ one.name, one.command[0], err },
                );
                break :blk null;
            };
        } orelse continue;

        var config = prepared.config;
        config.config.env = try secrets.forServer(keep, &policy, one.name, config.config.env);
        const index = state.count;

        state.transports[index] = .{};
        state.networks[index] = .{
            .gpa = gpa,
            .io = io,
            .table = started.policy,
            .chain = chain,
            .agent_kind = options.agent_kind,
            .model = started.model,
            .tool = one.name,
            .transport = state.transports[index].transport(),
        };

        var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
        const net_action = chock_core.mcp.networkActionInto(&buffer, one.name).?;
        if (policy.answer(one.name, net_action) == .allow) {
            config.config.network = .{ .isolated = chock_net.netns.params };
            config.links.net_router = state.networks[index].netRouter();
            tty.detail(
                "chock: the MCP server {s} may reach the hosts this project's net.connect rules name\n",
                .{one.name},
            );
        }

        state.kinds[index] = .local;
        state.helpers[index] = chock_core.helper.Helper.init(std.heap.page_allocator);
        state.drivers[index] = chock_core.mcp_driver.Driver.init(
            gpa,
            &state.helpers[index],
            .{ .call = config, .argv = prepared.argv },
        );
        state.records[index] = .{ .name = one.name, .host = state.drivers[index].host() };
        state.count += 1;
    }

    state.session.servers = state.records[0..state.count];

    var discovery = std.heap.ArenaAllocator.init(gpa);
    defer discovery.deinit();

    for (state.session.servers) |*server| {
        const declared = server.host.list(
            discovery.allocator(),
            io,
            chock_core.mcp.discovery_budget_ns,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Late, error.Gone => {
                server.failure = if (err == error.Late)
                    chock_core.mcp.discovery_late
                else
                    chock_core.mcp.start_failed;
                tty.print(
                    .warn,
                    "chock: the MCP server {s}: {s}\n",
                    .{ server.name, server.failure.? },
                );
                continue;
            },
        };
        try state.session.admit(server, declared, policy.decider());
        if (server.failure) |reason| {
            tty.print(.warn, "chock: the MCP server {s}: {s}\n", .{ server.name, reason });
        }
    }

    reportMcpOffers(&state.session);

    var list: std.ArrayList(chock_core.tools.Definition) = .empty;
    try list.appendSlice(keep, started.tool_definitions);
    try state.session.appendDefinitions(keep, &list);
    const definitions = try list.toOwnedSlice(keep);

    const prompt = try chock_core.prompt.build(
        keep,
        started.prompt_project,
        definitions,
        started.prompt_sources,
    );
    return .{ definitions, prompt };
}

fn reportMcpOffers(session: *const chock_core.mcp.Session) void {
    if (session.isEmpty()) return;

    var offered: usize = 0;
    var asking: usize = 0;
    for (session.offers.items) |offer| {
        if (offer.refused != null) continue;
        offered += 1;
        if (offer.decision != .allow) asking += 1;
    }
    tty.detail("chock: {d} MCP tools in this session\n", .{offered});
    if (asking != 0) tty.detail(
        "chock: {d} of them ask before each call, because this project's policy does not allow them outright\n",
        .{asking},
    );

    for (session.offers.items) |offer| {
        const reason = offer.refused orelse continue;
        tty.detail(
            "chock: the MCP tool {s} of {s} is not offered, because {s}\n",
            .{ offer.name, offer.server, reason.text() },
        );
    }
}

test "a session with no MCP server passes every tool call through, byte for byte" {
    const gpa = std.testing.allocator;

    var state = McpState.init(gpa);
    defer state.deinit(std.testing.io);

    for ([_][]const u8{ "run_command", "read_file", "write_file", "get_current_time" }) |name| {
        var inner = CountingToolRunner{};
        var mcp_aware = McpToolRunner{ .inner = inner.runner(), .state = &state };

        const result = try mcp_aware.runner().dispatch(gpa, std.testing.io, .{
            .call_id = "call1",
            .tool = name,
            .arguments = "{\"argv\":[\"git\",\"status\"]}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try std.testing.expectEqual(@as(usize, 1), inner.calls);
        try std.testing.expectEqualStrings("the real git ran", result.output);
        try std.testing.expect(!result.is_error);
        try std.testing.expectEqualStrings("{\"argv\":[\"git\",\"status\"]}", inner.last_arguments);
    }
}

test "a call to an MCP tool is answered here and never reaches the runners below" {
    const gpa = std.testing.allocator;

    var host = ProbeHost{ .text = "the server answered", .is_error = false };
    var state = McpState.init(gpa);
    defer state.deinit(std.testing.io);
    var server = chock_core.mcp.Server{ .name = "probe", .host = host.host() };
    state.session.servers = @as(*[1]chock_core.mcp.Server, &server);

    var policy = AllowEverything{};
    try state.session.admit(&server, &.{.{ .name = "probe_tool" }}, policy.decider());

    var log = try PermittingLog.init(gpa);
    defer log.deinit(std.testing.io);
    try log.arm(std.testing.io);
    state.session.asker = log.asker();

    var inner = CountingToolRunner{};
    var mcp_aware = McpToolRunner{ .inner = inner.runner(), .state = &state };

    const result = try mcp_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call7",
        .tool = "probe_tool",
        .arguments = "{}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expectEqual(@as(usize, 0), inner.calls);
    try std.testing.expectEqual(@as(usize, 1), host.calls);
    try std.testing.expectEqualStrings("the server answered", result.output);
    try std.testing.expectEqualStrings("call7", result.call_id);
}

test "the policy this wiring builds names the action, folds the chain, and refuses a child its parent lacks" {
    const gpa = std.testing.allocator;
    const source: [:0]const u8 =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .agent_kind = "main", .action = "mcp.time.*", .decision = .deny },
        \\            .{ .agent_kind = "fetcher", .action = "mcp.time.*", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const table = try chock_policy.table.Table.parse(gpa, source, null);
    defer chock_policy.table.Table.destroy(gpa, table);

    var action_buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
    const action = chock_core.mcp.actionInto(&action_buffer, "time", "get_current_time").?;
    try std.testing.expectEqualStrings("mcp.time.tool.get_current_time", action);

    {
        var policy = TablePolicy{
            .policy = table,
            .chain = &.{"fetcher"},
            .agent_kind = "fetcher",
            .model = "m",
        };
        try std.testing.expectEqual(
            chock_policy.table.Decision.allow,
            policy.answer("get_current_time", action),
        );
    }

    {
        var policy = TablePolicy{
            .policy = table,
            .chain = &.{ "main", "fetcher" },
            .agent_kind = "fetcher",
            .model = "m",
        };
        try std.testing.expectEqual(
            chock_policy.table.Decision.deny,
            policy.answer("get_current_time", action),
        );
    }
}

test "a server reaches the network only when a rule says so, and never by default" {
    const gpa = std.testing.allocator;

    var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
    const action = chock_core.mcp.networkActionInto(&buffer, "github").?;
    try std.testing.expectEqualStrings("mcp.github.network", action);

    const cases = [_]struct { source: [:0]const u8, filtered: bool }{
        .{ .source = ".{ .policy = .{ .rules = .{} } }", .filtered = false },
        .{
            .source = ".{ .policy = .{ .rules = .{ .{ .action = \"mcp.github.network\", .decision = .ask } } } }",
            .filtered = false,
        },
        .{
            .source = ".{ .policy = .{ .rules = .{ .{ .action = \"mcp.github.network\", .decision = .deny } } } }",
            .filtered = false,
        },
        .{
            .source = ".{ .policy = .{ .rules = .{ .{ .action = \"mcp.github.network\", .decision = .allow } } } }",
            .filtered = true,
        },
        .{
            .source = ".{ .policy = .{ .rules = .{ .{ .action = \"mcp.github.tool.*\", .decision = .allow } } } }",
            .filtered = false,
        },
    };

    for (cases) |one| {
        const table = try chock_policy.table.Table.parse(gpa, one.source, null);
        defer chock_policy.table.Table.destroy(gpa, table);
        var policy = TablePolicy{
            .policy = table,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "m",
        };
        const allowed = policy.answer("github", action) == .allow;
        try std.testing.expectEqual(one.filtered, allowed);
    }
}
