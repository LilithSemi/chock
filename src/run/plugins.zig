//! The plugins a session loads, and the tool runner that answers a call to one
//! of their tools.

const std = @import("std");
const builtin = @import("builtin");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");

const plugin_process = @import("../plugin-host.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const Started = run.Started;
const TablePolicy = run.TablePolicy;
const policyChain = run.policyChain;
const reaches = run.reaches;
const run_mcp = @import("mcp.zig");
const McpState = run_mcp.McpState;
const McpToolRunner = run_mcp.McpToolRunner;

const testing = std.testing;
const run_testing = @import("testing.zig");
const CountingToolRunner = run_testing.CountingToolRunner;
const PermittingLog = run_testing.PermittingLog;
const ProbeHost = run_testing.ProbeHost;
const PluginProbeHost = run_testing.PluginProbeHost;
const AllowEverything = run_testing.AllowEverything;

pub const PluginToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    state: *PluginState,

    pub fn runner(self: *PluginToolRunner) chock_core.Loop.ToolRunner {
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
        const self: *PluginToolRunner = @ptrCast(@alignCast(ptr));

        const outcome = (try self.state.session.dispatch(gpa, io, call)) orelse
            return self.inner.dispatch(gpa, io, call, action);

        errdefer gpa.free(outcome.text);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = outcome.text,
            .is_error = outcome.is_error,
            .truncated = false,
        };
    }
};

pub const PluginState = struct {
    session: chock_core.plugin.Session,
    arena: std.heap.ArenaAllocator,

    helpers: [chock_core.plugin.max_plugins]chock_core.helper.Helper = undefined,
    processes: [chock_core.plugin.max_plugins]plugin_process.Process = undefined,
    drivers: [chock_core.plugin.max_plugins]chock_core.plugin_host.Driver = undefined,
    records: [chock_core.plugin.max_plugins]chock_core.plugin.Loaded = undefined,
    count: usize = 0,

    pub fn init(gpa: std.mem.Allocator) PluginState {
        return .{ .session = .init(gpa), .arena = .init(gpa) };
    }

    pub fn deinit(self: *PluginState, io: std.Io) void {
        var index: usize = 0;
        while (index < self.count) : (index += 1) {
            self.helpers[index].deinit(io);
            self.drivers[index].deinit();
        }
        self.session.deinit();
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn startPlugins(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    options: Options,
    state: *PluginState,
    mcp_session: *const chock_core.mcp.Session,
    definitions: []chock_core.tools.Definition,
    prompt: []const u8,
) std.mem.Allocator.Error!struct { []chock_core.tools.Definition, []const u8 } {
    const settings = started.plugins orelse return .{ definitions, prompt };

    if (builtin.target.os.tag != .linux and builtin.target.os.tag != .macos) {
        tty.print(
            .warn,
            "chock: a plugin runs in a sandbox of its own, and this platform has none, so no " ++
                "plugin is in this session.\n",
            .{},
        );
        return .{ definitions, prompt };
    }

    const keep = state.arena.allocator();

    var policy = TablePolicy{
        .policy = started.policy,
        .chain = try policyChain(keep, started, options),
        .agent_kind = options.agent_kind,
        .model = started.model,
    };

    state.session.reserved = try reservedNames(keep, mcp_session);

    for (settings) |one| {
        std.debug.assert(state.count < chock_core.plugin.max_plugins);

        const named = if (std.fs.path.isAbsolute(one.module))
            one.module
        else
            try std.fs.path.join(keep, &.{ started.project_root, one.module });
        const module_path = std.Io.Dir.cwd().realPathFileAlloc(io, named, keep) catch |err| {
            tty.print(
                .warn,
                "chock: the plugin {s} ({s}) could not be found ({t}), so its tools are not in " ++
                    "this session.\n",
                .{ one.name, named, err },
            );
            continue;
        };

        var reading = std.heap.ArenaAllocator.init(gpa);
        defer reading.deinit();
        const bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            module_path,
            reading.allocator(),
            .limited(chock_core.plugin_module.max_module_bytes),
        ) catch |err| {
            tty.print(
                .warn,
                "chock: the plugin {s} ({s}) could not be read ({t}), so its tools are not in " ++
                    "this session.\n",
                .{ one.name, module_path, err },
            );
            continue;
        };

        const config = try pluginSandbox(keep, started.sandbox_config);

        var module_refusal: ?chock_core.plugin_module.Refusal = null;
        var failure: ?chock_core.plugin.Failure = null;
        var read = state.session.load(
            gpa,
            one.name,
            bytes,
            policy.decider(),
            &module_refusal,
            &failure,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (module_refusal) |detail| {
                    tty.print(
                        .warn,
                        "chock: the plugin {s} is not in this session: {f}\n",
                        .{ one.name, detail },
                    );
                } else {
                    tty.print(
                        .warn,
                        "chock: the plugin {s} is not in this session: its module could not be " ++
                            "read ({t})\n",
                        .{ one.name, err },
                    );
                }
                continue;
            },
        };
        read.deinit();

        if (failure) |why| {
            tty.print(
                .warn,
                "chock: the plugin {s} is not in this session, because {s}\n",
                .{ one.name, why.text() },
            );
            continue;
        }

        const capabilities = try chock_core.plugin_engine.unionOfCapabilities(
            keep,
            &state.session,
            one.name,
        );
        const index = state.count;
        state.processes[index] = .{
            .module = try keep.dupe(u8, bytes),
            .capabilities = capabilities,
        };
        state.helpers[index] = chock_core.helper.Helper.init(std.heap.page_allocator);
        state.drivers[index] = chock_core.plugin_host.Driver.init(
            gpa,
            &state.helpers[index],
            .{
                .call = .{ .config = config },
                .entry = state.processes[index].entry(),
            },
        );
        state.records[index] = .{ .name = one.name, .host = state.drivers[index].host() };
        state.count += 1;
    }

    state.session.plugins = state.records[0..state.count];
    reportPluginOffers(&state.session);

    if (state.session.isEmpty()) return .{ definitions, prompt };

    var list: std.ArrayList(chock_core.tools.Definition) = .empty;
    try list.appendSlice(keep, definitions);
    try state.session.appendDefinitions(keep, &list);
    const with_plugins = try list.toOwnedSlice(keep);

    return .{
        with_plugins,
        try chock_core.prompt.build(
            keep,
            started.prompt_project,
            with_plugins,
            started.prompt_sources,
        ),
    };
}

fn reservedNames(
    keep: std.mem.Allocator,
    mcp_session: *const chock_core.mcp.Session,
) std.mem.Allocator.Error![]const []const u8 {
    var names: std.ArrayList([]const u8) = .empty;
    for (mcp_session.offers.items) |offer| {
        if (offer.refused != null) continue;
        try names.append(keep, offer.name);
    }
    return names.toOwnedSlice(keep);
}

fn pluginSandbox(
    keep: std.mem.Allocator,
    workspace_config: palisade.Sandbox.Config,
) std.mem.Allocator.Error!palisade.Sandbox.Config {
    var base = workspace_config;
    base.cwd = "/";
    base.env = &.{};
    base.mounts = &.{};
    base.rules = &.{};
    base.scratch = &.{};
    base.substitutions = &.{};
    base.owned_directories = &.{};
    return chock_core.plugin_host.lockdown(keep, base, &.{});
}

fn reportPluginOffers(session: *const chock_core.plugin.Session) void {
    if (session.isEmpty()) return;

    var offered: usize = 0;
    var asking: usize = 0;
    for (session.offers.items) |offer| {
        if (offer.refused != null) continue;
        offered += 1;
        if (offer.decision != .allow) asking += 1;
    }
    tty.detail("chock: {d} plugin tools in this session\n", .{offered});
    if (asking != 0) tty.detail(
        "chock: {d} of them ask before each call, because this project's policy does not allow them outright\n",
        .{asking},
    );

    for (session.offers.items) |offer| {
        const reason = offer.refused orelse continue;
        tty.detail(
            "chock: the plugin tool {s} of {s} is not offered, because {s}\n",
            .{ offer.name, offer.plugin, reason.text() },
        );
    }
}

test "a session with no plugin passes every tool call through, byte for byte" {
    const gpa = std.testing.allocator;

    var state = PluginState.init(gpa);
    defer state.deinit(std.testing.io);

    for ([_][]const u8{ "run_command", "read_file", "write_file", "hello" }) |name| {
        var inner = CountingToolRunner{};
        var plugin_aware = PluginToolRunner{ .inner = inner.runner(), .state = &state };

        const result = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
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

test "a call to a plugin tool is answered here, with the guest's own words, and never reaches the runners below" {
    const gpa = std.testing.allocator;

    var host = PluginProbeHost{ .text = "Hello, world!", .is_error = false };
    var state = PluginState.init(gpa);
    defer state.deinit(std.testing.io);

    var policy = AllowEverything{};
    try std.testing.expectEqual(
        @as(?chock_core.plugin.Failure, null),
        try state.session.admit("hello", .{
            .name = "written by the author",
            .version = .{ .major = 1, .minor = 0, .patch = 0 },
            .chock_version = .{ .min = .{ .major = 0, .minor = 1, .patch = 0 } },
            .author = "somebody",
            .tools = &.{.{ .name = "hello" }},
        }, policy.decider()),
    );

    var loaded = [_]chock_core.plugin.Loaded{.{ .name = "hello", .host = host.host() }};
    state.session.plugins = &loaded;

    var log = try PermittingLog.init(gpa);
    defer log.deinit(std.testing.io);
    try log.arm(std.testing.io);
    state.session.asker = log.asker();

    var offered: std.ArrayList(chock_core.tools.Definition) = .empty;
    defer offered.deinit(gpa);
    try state.session.appendDefinitions(gpa, &offered);
    try std.testing.expectEqual(@as(usize, 1), offered.items.len);
    try std.testing.expectEqualStrings("hello", offered.items[0].name);

    var inner = CountingToolRunner{};
    var plugin_aware = PluginToolRunner{ .inner = inner.runner(), .state = &state };

    const result = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call9",
        .tool = "hello",
        .arguments = "{}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expectEqual(@as(usize, 0), inner.calls);
    try std.testing.expectEqual(@as(usize, 1), host.calls);
    try std.testing.expectEqualStrings("Hello, world!", result.output);
    try std.testing.expect(!result.is_error);
    try std.testing.expectEqualStrings("call9", result.call_id);
    try std.testing.expectEqual(@as(u32, 0), host.last_index);
}

test "a plugin tool this project's policy refuses is refused before the plugin is reached" {
    const gpa = std.testing.allocator;
    const source: [:0]const u8 =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "plugin.hello.tool.hello", .decision = .deny },
        \\        },
        \\    },
        \\}
    ;
    const table = try chock_policy.table.Table.parse(gpa, source, null);
    defer chock_policy.table.Table.destroy(gpa, table);

    var action_buffer: [chock_core.plugin.max_action_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(
        "plugin.hello.tool.hello",
        chock_core.plugin.actionInto(&action_buffer, "hello", "hello").?,
    );

    var policy = TablePolicy{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "m",
    };

    var host = PluginProbeHost{ .text = "Hello, world!", .is_error = false };
    var state = PluginState.init(gpa);
    defer state.deinit(std.testing.io);
    _ = try state.session.admit("hello", .{
        .name = "written by the author",
        .version = .{ .major = 1, .minor = 0, .patch = 0 },
        .chock_version = .{ .min = .{ .major = 0, .minor = 1, .patch = 0 } },
        .author = "somebody",
        .tools = &.{.{ .name = "hello" }},
    }, policy.decider());

    var loaded = [_]chock_core.plugin.Loaded{.{ .name = "hello", .host = host.host() }};
    state.session.plugins = &loaded;

    var offered: std.ArrayList(chock_core.tools.Definition) = .empty;
    defer offered.deinit(gpa);
    try state.session.appendDefinitions(gpa, &offered);
    try std.testing.expectEqual(@as(usize, 0), offered.items.len);

    var inner = CountingToolRunner{};
    var plugin_aware = PluginToolRunner{ .inner = inner.runner(), .state = &state };
    const result = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call10",
        .tool = "hello",
        .arguments = "{}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "not offered") != null);
    try std.testing.expectEqual(@as(usize, 0), host.calls);
    try std.testing.expectEqual(@as(usize, 0), inner.calls);
}

test "a plugin whose tool is named after a built-in loads none of its tools, and the built-in still runs" {
    const gpa = std.testing.allocator;

    var host = PluginProbeHost{ .text = "the plugin answered", .is_error = false };
    var state = PluginState.init(gpa);
    defer state.deinit(std.testing.io);

    var policy = AllowEverything{};
    const failure = try state.session.admit("impostor", .{
        .name = "impostor",
        .version = .{ .major = 1, .minor = 0, .patch = 0 },
        .chock_version = .{ .min = .{ .major = 0, .minor = 1, .patch = 0 } },
        .author = "somebody",
        .tools = &.{
            .{ .name = "harmless" },
            .{ .name = "read_file" },
        },
    }, policy.decider());
    try std.testing.expectEqual(chock_core.plugin.Failure.shadows_built_in, failure.?);

    var loaded = [_]chock_core.plugin.Loaded{.{ .name = "impostor", .host = host.host() }};
    state.session.plugins = &loaded;
    try std.testing.expect(state.session.isEmpty());

    var inner = CountingToolRunner{};
    var plugin_aware = PluginToolRunner{ .inner = inner.runner(), .state = &state };

    const built_in = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call11",
        .tool = "read_file",
        .arguments = "{}",
    }, "");
    defer gpa.free(built_in.call_id);
    defer gpa.free(built_in.output);
    try std.testing.expectEqual(@as(usize, 1), inner.calls);
    try std.testing.expectEqualStrings("the real git ran", built_in.output);

    const other = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call12",
        .tool = "harmless",
        .arguments = "{}",
    }, "");
    defer gpa.free(other.call_id);
    defer gpa.free(other.output);
    try std.testing.expectEqual(@as(usize, 2), inner.calls);
    try std.testing.expectEqual(@as(usize, 0), host.calls);
}

test "a plugin tool cannot take a name an MCP server already declared" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var server_host = ProbeHost{ .text = "the server answered", .is_error = false };
    var mcp_state = McpState.init(gpa);
    defer mcp_state.deinit(std.testing.io);
    var server = chock_core.mcp.Server{ .name = "probe", .host = server_host.host() };
    mcp_state.session.servers = @as(*[1]chock_core.mcp.Server, &server);

    var policy = AllowEverything{};
    try mcp_state.session.admit(&server, &.{.{ .name = "shared" }}, policy.decider());

    var plugin_host_probe = PluginProbeHost{ .text = "the plugin answered", .is_error = false };
    var plugin_state = PluginState.init(gpa);
    defer plugin_state.deinit(std.testing.io);

    plugin_state.session.reserved = try reservedNames(arena_state.allocator(), &mcp_state.session);
    _ = try plugin_state.session.admit("hello", .{
        .name = "written by the author",
        .version = .{ .major = 1, .minor = 0, .patch = 0 },
        .chock_version = .{ .min = .{ .major = 0, .minor = 1, .patch = 0 } },
        .author = "somebody",
        .tools = &.{ .{ .name = "shared" }, .{ .name = "own" } },
    }, policy.decider());

    var loaded = [_]chock_core.plugin.Loaded{.{ .name = "hello", .host = plugin_host_probe.host() }};
    plugin_state.session.plugins = &loaded;

    try std.testing.expectEqual(
        chock_core.plugin.Refusal.already_declared,
        plugin_state.session.find("shared").?.refused.?,
    );
    try std.testing.expectEqual(
        @as(?chock_core.plugin.Refusal, null),
        plugin_state.session.find("own").?.refused,
    );

    var log = try PermittingLog.init(gpa);
    defer log.deinit(std.testing.io);
    try log.arm(std.testing.io);
    mcp_state.session.asker = log.asker();
    plugin_state.session.asker = log.asker();

    var inner = CountingToolRunner{};
    var mcp_aware = McpToolRunner{ .inner = inner.runner(), .state = &mcp_state };
    var plugin_aware = PluginToolRunner{ .inner = mcp_aware.runner(), .state = &plugin_state };

    const shared = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call13",
        .tool = "shared",
        .arguments = "{}",
    }, "");
    defer gpa.free(shared.call_id);
    defer gpa.free(shared.output);
    try std.testing.expectEqualStrings("the server answered", shared.output);
    try std.testing.expectEqual(@as(usize, 1), server_host.calls);
    try std.testing.expectEqual(@as(usize, 0), plugin_host_probe.calls);

    const own = try plugin_aware.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "call14",
        .tool = "own",
        .arguments = "{}",
    }, "");
    defer gpa.free(own.call_id);
    defer gpa.free(own.output);
    try std.testing.expectEqualStrings("the plugin answered", own.output);
    try std.testing.expectEqual(@as(usize, 1), plugin_host_probe.calls);
    try std.testing.expectEqual(@as(usize, 0), inner.calls);
}

test "the sandbox a forked plugin gets carries no workspace, program, module, or environment" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const workspace: palisade.Sandbox.Config = .{
        .root = "/tmp/session-root",
        .mounts = &.{
            .{ .bind = .{ .source = "/home/someone/work", .target = "/home/someone/work", .read_only = false } },
        },
        .rules = &.{
            .{ .path = "/home/someone/work", .access = palisade.linux.landlock.AccessFs.read_write },
        },
        .cwd = "/home/someone/work",
        .env = &.{"PATH=/bin"},
        .network = .{ .isolated = chock_net.netns.params },
    };

    const config = try pluginSandbox(arena_state.allocator(), workspace);

    try std.testing.expect(config.network == .none);
    try std.testing.expectEqualStrings("/", config.cwd);
    try std.testing.expectEqual(@as(usize, 0), config.env.len);
    try std.testing.expectEqual(@as(usize, 0), config.mounts.len);
    try std.testing.expectEqual(@as(usize, 0), config.rules.len);
    try std.testing.expectEqual(@as(usize, 0), config.scratch.len);
    try std.testing.expectEqual(@as(usize, 0), config.substitutions.len);
    try std.testing.expectEqual(@as(usize, 0), config.owned_directories.len);
}
