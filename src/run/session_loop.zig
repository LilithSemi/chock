//! Running a session that is already built. The interface is opened, the log is
//! replayed into it, and each turn is driven until the session ends.
//!
//! What `start` builds is in `src/run.zig`. This file only runs it.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const chock_workspace = @import("chock-workspace");
const palisade = @import("palisade");
const subagent = chock_core.subagent;

const approval = @import("../approval.zig");
const clock = @import("../clock.zig");
const handover = @import("../handover.zig");
const interrupt = @import("../interrupt.zig");
const trust = @import("../trust.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const Exit = @import("../exit.zig").Exit;

const run = @import("../run.zig");
const Options = run.Options;
const Started = run.Started;
const agentRole = run.agentRole;
const languageServerPermitted = run.languageServerPermitted;
const policyChain = run.policyChain;
const start = run.start;

const run_apply = @import("apply.zig");
const SessionHandback = run_apply.SessionHandback;
const bounded_mode_fmt = run_apply.bounded_mode_fmt;
const run_approvals = @import("approvals.zig");
const DisplayAsker = run_approvals.DisplayAsker;
const DisplayPump = run_approvals.DisplayPump;
const GiveLockedToAll = run_approvals.GiveLockedToAll;
const QuestionConsole = run_approvals.QuestionConsole;
const SessionArbiter = run_approvals.SessionArbiter;
const ToolNetwork = run_approvals.ToolNetwork;
const run_audit_events = @import("audit_events.zig");
const logSupervisorAudit = run_audit_events.logSupervisorAudit;
const logSyscallAudit = run_audit_events.logSyscallAudit;
const DiagnosticToolRunner = @import("diagnostics.zig").DiagnosticToolRunner;
const run_fold = @import("fold.zig");
const noteTurnFault = run.noteTurnFault;
const finalEnding = run_fold.finalEnding;
const finalExit = run_fold.finalExit;
const keepAsking = run_fold.keepAsking;
const reconcileChildReceipts = run_fold.reconcileChildReceipts;
const reconcileTaskReceipts = run_fold.reconcileTaskReceipts;
const replayInto = run_fold.replayInto;
const run_git_credentials = @import("git_credentials.zig");
const GitCredentials = run_git_credentials.GitCredentials;
const GitToolRunner = run_git_credentials.GitToolRunner;
const run_guest = @import("guest.zig");
const GuestLink = run_guest.GuestLink;
const OwnGuest = run_guest.OwnGuest;
const attachGuest = run_guest.attachGuest;
const guestShares = run_guest.guestShares;
const readyOwnGuest = run_guest.readyOwnGuest;
const run_layers = @import("layers.zig");
const sandboxLayers = run_layers.sandboxLayers;
const witnessLayers = run_layers.witnessLayers;
const run_mcp = @import("mcp.zig");
const McpState = run_mcp.McpState;
const McpToolRunner = run_mcp.McpToolRunner;
const startMcp = run_mcp.startMcp;
const run_nix_build = @import("nix_build.zig");
const NixBuildToolRunner = run_nix_build.NixBuildToolRunner;
const ProvisionToolRunner = run_nix_build.ProvisionToolRunner;
const SessionMounts = run_nix_build.SessionMounts;
const NixEvalToolRunner = @import("nix_eval.zig").NixEvalToolRunner;
const ForkRequest = @import("options.zig").ForkRequest;
const run_plugins = @import("plugins.zig");
const PluginState = run_plugins.PluginState;
const PluginToolRunner = run_plugins.PluginToolRunner;
const startPlugins = run_plugins.startPlugins;
const run_printer = @import("printer.zig");
const JsonLineObserver = run_printer.JsonLineObserver;
const Printer = run_printer.Printer;
const run_redaction = @import("redaction.zig");
const sessionSecretSlots = run_redaction.sessionSecretSlots;
const toolSecretSlots = run_redaction.toolSecretSlots;
const run_serve_ports = @import("serve_ports.zig");
const ServePortRunner = run_serve_ports.ServePortRunner;
const mayServe = run_serve_ports.mayServe;
const publishPorts = run_serve_ports.publishPorts;
const run_sinks = @import("sinks.zig");
const Exporter = run_sinks.Exporter;
const ShippingReport = run_sinks.ShippingReport;
const Sinks = run_sinks.Sinks;
const run_style = @import("style.zig");
const StyleState = run_style.StyleState;
const startStyle = run_style.startStyle;
const run_subagents = @import("subagents.zig");
const SubagentSpawner = run_subagents.SubagentSpawner;
const promisesFor = run_subagents.promisesFor;
const run_tool_secrets = @import("tool_secrets.zig");
const ServerSecrets = run_tool_secrets.ServerSecrets;
const ToolSecrets = run_tool_secrets.ToolSecrets;
const run_web = @import("web.zig");
const SessionFetcher = run_web.SessionFetcher;
const SessionSearcher = run_web.SessionSearcher;

const testing = std.testing;

/// These tests read this file to prove one call happens before another, so they
/// survive a line moving and fail when the call itself leaves.
const own_source = @embedFile("session_loop.zig");

fn callAt(pattern: []const u8) error{CallIsGone}!usize {
    return std.mem.indexOf(u8, own_source, pattern) orelse error.CallIsGone;
}

pub fn runSession(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
    take_up: *?[]const u8,
    fork_request: *?ForkRequest,
    shipped: *ShippingReport,
    streamed_event: *?u64,
    install_signals: bool,
) !Exit {
    const previous_driver = chock_core.tools.driverNow();
    chock_core.tools.useDriver(chock_net.Driver.native_driver);
    defer chock_core.tools.useDriver(previous_driver);

    var provider_proxy: ?chock_auth.ProviderProxy = if (started.provider_proxy) |url|
        try chock_auth.ProviderProxy.init(gpa, started.base_url, url)
    else
        null;
    defer if (provider_proxy) |*proxy| proxy.deinit();
    const provider_io = if (provider_proxy) |*proxy| proxy.io() else io;

    var http = switch (started.adapter) {
        .openai_compatible => chock_provider.Client.HttpClient.init(gpa, provider_io, started.base_url, started.credential.token),
        .openai_responses => chock_provider.Client.HttpClient.initOpenAi(gpa, provider_io, started.base_url, started.credential.token),
        .anthropic => chock_provider.Client.HttpClient.initAnthropic(gpa, provider_io, started.base_url, started.credential.token),
    };
    defer http.deinit();
    if (std.Uri.parse(started.base_url)) |uri| {
        try chock_auth.check.prepareHttpTrust(&http.http, uri);
    } else |_| {}

    var supervisor_audit: palisade.Sandbox.SupervisorAudit = .{};
    defer logSupervisorAudit(gpa, io, started.storage, &supervisor_audit);

    var syscall_audit: palisade.Sandbox.SyscallAudit = .{};
    defer logSyscallAudit(gpa, io, started.storage, &syscall_audit);

    var serve = chock_broker.serve.Serve{};
    defer serve.deinit();

    var context = chock_core.tools.Context{
        .devices = if (started.device_source) |host| host.deviceSource() else null,
        .device_tree = started.device_tree,
        .supervisor_audit = &supervisor_audit,
        .syscall_audit = &syscall_audit,
        .memory_dir = started.memory_dir,
        .cache_dir = started.cache_dir,
        .scratch_dir = started.scratch_dir,
        .workspace_dir = started.workspace.workPath(),
        .session_id = started.session_id,
    };
    context.store_paths = started.toolchain.store_paths;
    context.skills = started.skills.skills;
    context.guidance = started.guidance.pieces;
    context.read_only_mounts = started.read_only_mounts;
    context.provisioning = started.provisioning != null;
    context.role = agentRole(options);
    if (mayServe(started.policy, options.agent_kind, started.model)) {
        if (chock_broker.serve.supported) {
            serve.init(io) catch {};
            if (serve.epoll_fd >= 0) {
                context.serve = serve.source();
                _ = publishPorts(&serve, started.policy, options.agent_kind, started.model);
            }
        } else {
            tty.print(
                .warn,
                "chock: a published port needs a network namespace, and this platform has " ++
                    "none, so no port is open in this session.\n",
                .{},
            );
        }
    }

    var guest_arena = std.heap.ArenaAllocator.init(gpa);
    defer guest_arena.deinit();

    var guest_link: ?*GuestLink = null;
    defer if (started.own_guest) |one| one.stop(io, fork_request.* != null);

    const guest_socket: ?[]const u8 = options.guest orelse socket: {
        const one = started.own_guest orelse break :socket null;
        break :socket one.socket;
    };

    if (guest_socket) |socket_path| {
        const room = guest_arena.allocator();
        const shares = try guestShares(room, io, started);
        if (started.own_guest != null) try readyOwnGuest(room, io, started, shares);
        guest_link = try attachGuest(room, io, socket_path, shares);
        // The pointer has to name the copy that lives on, not the temporary.
        if (started.own_guest) |own| guest_link.?.guest.stop_vmm = .{ .ptr = own, .run = OwnGuest.killNow };
        chock_core.tools.useDriver(.{ .guest = &guest_link.?.guest });
        tty.print(.plain, "chock: tool calls run in a microVM guest\n", .{});
    }
    defer if (guest_link) |link| link.close(io);

    var table: ?chock_core.tasks.Table = if (started.tasks_dir) |dir| .{
        .gpa = std.heap.page_allocator,
        .dir = dir,
        .runner = chock_core.tools.backgroundRunner(),
    } else null;
    defer if (table) |*one| {
        chock_core.tools.cancelRunningTool();
        one.deinit();
    };
    if (table) |*one| {
        try one.adopt(gpa, io);
        reconcileTaskReceipts(gpa, io, started.storage, one);
    }
    if (table) |*one| context.tasks = one;

    var tool_runner = chock_core.Loop.SandboxToolRunner{
        .env = started.tool_env,
        .sandbox_config = .{ .config = started.sandbox_config },
        .context = context,
    };

    var tool_secrets = ToolSecrets{
        .inner = tool_runner.runner(),
        .gpa = gpa,
        .io = io,
        .store = started.store,
        .block = started.secrets,
        .slots = toolSecretSlots(started.redact, started.secrets.entries.len),
    };
    defer tool_secrets.deinit();

    tool_runner.context.secrets = tool_secrets.seam();

    var git_aware = GitToolRunner{ .inner = tool_secrets.runner() };

    var language_server = chock_core.lsp.Session{};

    var server_helper = chock_core.helper.Helper.init(std.heap.page_allocator);
    defer server_helper.deinit(io);

    var server_driver: ?chock_core.lsp_driver.Driver = null;
    defer if (server_driver) |*one| one.deinit();

    var server_arena = std.heap.ArenaAllocator.init(gpa);
    defer server_arena.deinit();

    const server_settings: ?chock_core.lsp_driver.Settings = if (started.language_server) |settings|
        (if (try languageServerPermitted(
            gpa,
            started.policy,
            started.spawn_chain,
            options.agent_kind,
            started.model,
            settings.command,
        )) settings else null)
    else
        null;

    if (server_settings) |settings| {
        const prepared = blk: {
            const with_store = chock_core.tools.withStore(
                server_arena.allocator(),
                io,
                .{ .config = started.sandbox_config },
                context.store_paths,
                context.read_only_mounts,
            ) catch break :blk null;
            break :blk chock_core.tools.prepare(
                server_arena.allocator(),
                io,
                started.tool_env,
                with_store,
                settings.command,
                &.{},
                &.{},
            ) catch |err| {
                tty.print(
                    .warn,
                    "chock: the language server {s} could not be prepared ({t}), so nothing " ++
                        "checks this session's edits.\n",
                    .{ settings.command[0], err },
                );
                break :blk null;
            };
        };

        if (prepared) |ready| {
            server_driver = .{
                .gpa = gpa,
                .process = &server_helper,
                .request = .{ .call = ready.config, .argv = ready.argv },
                .work_root = started.workspace.workPath(),
                .sandbox_root = started.sandbox_config.cwd,
            };
            language_server = .{
                .program = settings.command[0],
                .suffixes = settings.suffixes,
                .server = server_driver.?.server(),
            };
        }
    }

    var diagnosing = DiagnosticToolRunner{
        .inner = git_aware.runner(),
        .session = &language_server,
    };

    var provision_arena = std.heap.ArenaAllocator.init(gpa);
    defer provision_arena.deinit();

    var nix_eval = NixEvalToolRunner{
        .inner = diagnosing.runner(),
        .settings = .{
            .workspace_root = started.workspace.workPath(),
            .caps = started.nix_caps,
            .sandbox = started.sandbox_config,
        },
    };

    var session_mounts = SessionMounts{
        .arena = provision_arena.allocator(),
        .context = &tool_runner.context,
        .tool_env = started.tool_env,
    };
    try session_mounts.start(context.store_paths);
    for (started.packages) |one| try session_mounts.adopt(one);

    var nix_build = NixBuildToolRunner{
        .inner = nix_eval.runner(),
        .settings = started.nix_build,
        .arena = provision_arena.allocator(),
        .host_env = env,
        .environ = environ,
        .mounts = &session_mounts,
        .session_call = .{ .config = started.sandbox_config },
        .internal_proxy = started.internal_proxy,
    };

    var store_daemon: run_nix_build.StoreDaemon = .{};
    defer store_daemon.deinit(io);
    store_daemon.start(&nix_build, io) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => return err,
        else => tty.detail("chock: session Nix daemon is unavailable ({t})\n", .{err}),
    };
    if (store_daemon.socket.len != 0) nix_build.store_daemon_socket = store_daemon.socket;

    var nix_env: ?std.process.Environ.Map = if (started.internal_proxy != null) try env.clone(gpa) else null;
    defer if (nix_env) |*scoped| scoped.deinit();
    if (nix_env) |*scoped| try chock_nix.inputs.setProxy(scoped, started.internal_proxy.?);
    var provisioning = ProvisionToolRunner{
        .inner = nix_build.runner(),
        .nix_builder = &nix_build,
        .settings = started.provisioning,
        .arena = provision_arena.allocator(),
        .host_env = if (nix_env) |*scoped| scoped else env,
        .environ = environ,
        .mounts = &session_mounts,
    };

    var mcp_state = McpState.init(gpa);
    defer mcp_state.deinit(io);

    var server_secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = started.store,
        .block = started.secrets,
        .ca = trust.fromEnv(env),
        .slots = sessionSecretSlots(started.redact, started.secrets.entries.len),
    };

    const mcp_definitions, const mcp_prompt = try startMcp(
        gpa,
        io,
        started,
        options,
        &context,
        &mcp_state,
        &server_secrets,
    );

    var style_state = StyleState.init(gpa);
    defer style_state.deinit(io);
    try startStyle(gpa, io, started, options, &context, &style_state);

    var plugin_state = PluginState.init(gpa);
    defer plugin_state.deinit(io);

    const tool_definitions, const system_prompt = try startPlugins(
        gpa,
        io,
        started,
        options,
        &plugin_state,
        &mcp_state.session,
        mcp_definitions,
        mcp_prompt,
    );

    var serving = ServePortRunner{
        .inner = provisioning.runner(),
        .serve = if (context.serve == null) null else &serve,
    };

    var mcp_aware = McpToolRunner{
        .inner = serving.runner(),
        .state = &mcp_state,
    };

    var plugin_aware = PluginToolRunner{
        .inner = mcp_aware.runner(),
        .state = &plugin_state,
    };

    var subagent_spawner = SubagentSpawner{
        .gpa = gpa,
        .environ = environ,
        .env = env,
        .started = started,
        .agent_kind = options.agent_kind,
    };

    var children = chock_core.subagent.Table{
        .gpa = std.heap.page_allocator,
        .spawner = subagent_spawner.spawner(),
        .dir = started.tasks_dir,
    };
    defer children.deinit();
    reconcileChildReceipts(gpa, io, started.storage, &children);

    defer {
        if (children.takeLost()) |lost| tty.print(.warn, "chock: {f}\n", .{lost});
        if (table) |*one| {
            if (one.takeLost()) |lost| tty.print(.warn, "chock: {f}\n", .{lost});
        }
    }

    var printer = Printer.init(gpa, io);
    printer.paint = tty.stdoutPainter();
    defer printer.deinit();
    var json_lines = JsonLineObserver{
        .gpa = gpa,
        .io = io,
        .storage = started.storage,
        .session_id = started.session_id,
        .last_event_id = streamed_event,
    };

    const lent: ?*ui.Ui = if (options.display) |wanted| wanted.screen else null;
    var screen: ?*ui.Ui = lent;
    defer if (screen) |one| if (lent == null) one.deinit();

    const layer_witness = witnessLayers(gpa, palisade.Sandbox.guarantees);

    if (options.display) |wanted| if (lent == null) {
        screen = ui.startUi(gpa, io, env, wanted.attach) catch |err| open_failed: {
            tty.print(
                .warn,
                "chock: the display could not start ({s}), printing plainly instead.\n",
                .{@errorName(err)},
            );
            break :open_failed null;
        };
    };

    const layers = sandboxLayers(
        palisade.Sandbox.guarantees,
        layer_witness,
        started.sandbox_config.network,
        switch (started.workspace.kind) {
            .worktree => "worktree",
            .overlay => "overlay",
        },
    );

    if (screen) |one| {
        printer.paint = .off;
        printer.out = .{ .buffer = .{ .gpa = gpa, .bytes = &one.transcript } };
        one.wrap(printer.observer());
        if (table) |*one_table| one.tasks = one_table;
        one.describe(.{
            .project = std.fs.path.basename(started.project_root),
            .workspace = switch (started.workspace.kind) {
                .worktree => "worktree",
                .overlay => "overlay",
            },
            .model = started.model,
            .provider = started.model_alias,
            .layers = &layers,
        });
        one.resumable(started.paths.dir, started.session_id);
        replayInto(gpa, io, started.storage, one);
        if (started.apply_mode.mode == null) one.note(
            bounded_mode_fmt,
            .{
                started.apply_mode.asked_for.wireName(),
                started.apply_mode.decision,
                chock_policy.apply.integrate_action,
            },
        );
        if (started.first_message.len != 0) one.prime(started.first_message);
    }

    const wall = clock.Real{
        .io = io,
        .offset_minutes = clock.localOffsetMinutes(
            gpa,
            io,
            std.Io.Timestamp.now(io, .real).toMilliseconds(),
        ),
    };

    if (install_signals) interrupt.install();

    const previous_handover = handover.use(started.handovers);
    defer _ = handover.use(previous_handover);

    var session_arbiter = SessionArbiter{
        .gpa = gpa,
        .environ = environ,
        .env = env,
        .started = started,
        .options = options,
        .screen = screen,
    };
    defer session_arbiter.deinit();

    const tool_network_chain = try policyChain(gpa, started, options);
    defer gpa.free(tool_network_chain);
    const internal_proxy = if (started.internal_proxy) |url| try chock_net.SocksProxy.parse(url) else null;

    var tool_network = ToolNetwork{
        .gpa = gpa,
        .io = io,
        .started = started,
        .screen = screen,
        .session = .init(gpa),
        .transport = .{ .proxy = internal_proxy },
        .network = .{
            .gpa = gpa,
            .io = io,
            .table = started.policy,
            .chain = tool_network_chain,
            .agent_kind = options.agent_kind,
            .model = started.model,
            .tool = "",
            .transport = undefined,
        },
    };
    tool_network.network.transport = tool_network.transport.transport();
    defer tool_network.deinit();
    if (internal_proxy != null) nix_build.build_network = tool_network.seam();

    if (std.meta.activeTag(started.sandbox_config.network) == .isolated) {
        tool_runner.context.net = tool_network.seam();
    }
    tool_runner.context.approval_wait_ns = &tool_network.approval_wait_ns;

    mcp_state.session.asker = .{ .arbiter = session_arbiter.arbiter() };
    plugin_state.session.asker = .{ .arbiter = session_arbiter.arbiter() };

    git_aware.asker = .{ .arbiter = session_arbiter.arbiter() };

    tool_secrets.asker = .{ .arbiter = session_arbiter.arbiter() };

    nix_build.asker = .{ .arbiter = session_arbiter.arbiter() };
    nix_build.rule = .{
        .policy = started.policy,
        .chain = try policyChain(provision_arena.allocator(), started, options),
        .agent_kind = options.agent_kind,
        .model = started.model,
    };

    const credential_dir = try std.fmt.allocPrint(
        gpa,
        "{s}/{s}.cred",
        .{ started.paths.dir, started.session_id },
    );
    defer gpa.free(credential_dir);
    defer std.Io.Dir.cwd().deleteTree(io, credential_dir) catch {};

    const credential_helper = std.Io.Dir.realPathFileAlloc(
        .cwd(),
        io,
        started.exe_path,
        gpa,
    ) catch try gpa.dupeSentinel(u8, "", 0);
    defer gpa.free(credential_helper);

    const credential_chain = try policyChain(gpa, started, options);
    defer gpa.free(credential_chain);

    var writable_dirs: std.ArrayList([]const u8) = .empty;
    defer writable_dirs.deinit(gpa);
    try writable_dirs.appendSlice(gpa, &.{
        started.sandbox_config.root,
        started.sandbox_config.cwd,
        started.workspace.sandboxRoot(),
        started.project_root,
        started.state_dir,
        credential_dir,
        started.tool_env.get("TMPDIR") orelse "/tmp",
    });
    switch (started.workspace.kind) {
        .worktree => |one| try writable_dirs.append(gpa, one.path),
        else => {},
    }
    if (started.scratch_dir) |one| try writable_dirs.append(gpa, one);
    if (started.cache_dir) |one| try writable_dirs.append(gpa, one);

    var git_credentials = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = credential_dir,
        .tool_path = started.tool_env.get("PATH") orelse "",
        .writable = writable_dirs.items,
        .helper = credential_helper,
        .secrets = .{
            .io = io,
            .screen = screen,
            .at_terminal = approval.hasTerminal(io) and screen == null,
        },
        .asker = .{
            .table = started.policy,
            .chain = credential_chain,
            .agent_kind = options.agent_kind,
            .model = started.model,
        },
        // A daemon-hosted turn acts for somebody at a browser on another
        // machine, so the agent in the daemon's own environment belongs to the
        // operator and never to them.
        .host_agent = if (options.daemon_hosted) "" else env.get(chock_broker.agentproxy.env_socket) orelse "",
        .live = if (started.redact.secrets.len != 0)
            &@constCast(started.redact.secrets)[started.redact.secrets.len - 1]
        else
            null,
    };
    defer git_credentials.disarm(gpa, io);

    git_aware.credentials = &git_credentials;
    git_aware.project_root = started.project_root;
    tool_runner.context.credentials = git_credentials.seam();

    var give_locked = GiveLockedToAll{
        .network = &tool_network,
        .mcp = &mcp_state,
        .style = &style_state,
        .io = io,
        .plugins = &plugin_state.session,
        .git = &git_aware,
        .nix = &nix_build,
        .secrets = &tool_secrets,
        .server_secrets = &server_secrets,
    };

    var session_handback = SessionHandback{
        .environ = environ,
        .env = env,
        .started = started,
        .options = options,
        .screen = screen,
    };

    var fetch_arena = std.heap.ArenaAllocator.init(gpa);
    defer fetch_arena.deinit();

    const provider_search: ?chock_provider.message.ProviderSearch = provider: {
        if (!started.adapter.features().provider_search) break :provider null;
        const search_key = chock_policy.table.Key{
            .agent_kind = options.agent_kind,
            .model = started.model,
            .tool = chock_core.Loop.search_tool_name,
            .action = "web.search",
        };
        if (started.policy.evaluateChain(tool_network_chain, search_key, null) != .allow) {
            break :provider null;
        }
        var fetch_key = search_key;
        fetch_key.action = "";
        const domains = try started.policy.allowedFetchDomains(
            fetch_arena.allocator(),
            tool_network_chain,
            fetch_key,
            100,
        );
        if (domains.len == 0) break :provider null;
        break :provider .{ .allowed_domains = domains };
    };

    var fetcher = SessionFetcher{
        .gpa = gpa,
        .session = .{
            .gpa = gpa,
            .table = started.policy,
            .chain = try policyChain(fetch_arena.allocator(), started, options),
            .agent_kind = options.agent_kind,
            .model = started.model,
            .tool = chock_core.Loop.fetch_tool_name,
            .env = env,
            .proxy = internal_proxy,
        },
        .ancestors = ancestors: {
            var above = chock_proto.state.Session.init(gpa);
            defer above.deinit();
            break :ancestors promisesFor(
                gpa,
                fetch_arena.allocator(),
                io,
                started.paths.dir,
                options.parent_session,
                &above,
            ) catch &.{};
        },
    };
    defer fetcher.deinit();

    var searcher: ?SessionSearcher = if (started.search.kind) |kind| about: {
        const base = started.search.base_url orelse break :about null;
        break :about SessionSearcher{ .session = .{
            .kind = kind,
            .base_url = base,
            .provider = started.search.provider,
            .credential = started.search_credential,
            .clean = chock_core.mcp.textForModel,
        } };
    } else null;

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, options, started.audit_sinks, started.session_id, started.audit_login);

    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = started.storage,
        .inner = if (screen) |one|
            one.observer()
        else if (options.output == .jsonl)
            json_lines.observer()
        else
            printer.observer(),
        .sinks = sinks.slice(),
    };
    defer if (sinks.count != 0) exporter.finish(shipped);

    if (sinks.anyRequired()) exporter.probe();

    var question_console = QuestionConsole{};
    var question_prompt = chock_core.ask.Prompt{
        .console = question_console.console(),
        .at_terminal = approval.hasTerminal(io) and screen == null,
        .stop = interrupt.requested,
    };
    var display_asker = DisplayAsker{
        .screen = screen orelse undefined,
        .agent_kind = options.agent_kind,
    };

    var pump = DisplayPump{
        .screen = screen orelse undefined,
        .io = io,
        .network = &tool_network,
    };
    if (screen != null) {
        http.idle = pump.providerIdle();
        tool_runner.context.idle = pump.coreIdle();
    }

    var eval_fixture_arena = std.heap.ArenaAllocator.init(gpa);
    defer eval_fixture_arena.deinit();
    const fixture_allocator = eval_fixture_arena.allocator();

    var fixture_replay: ?chock_core.eval_fixture.Replay = if (options.eval_replay) |path| replay: {
        const payload = chock_core.eval_fixture.load(fixture_allocator, io, path) catch |err| {
            tty.print(.err, "chock run: the evaluation fixture at {s} could not be verified: {t}\n", .{ path, err });
            return .audit_gap;
        };
        break :replay .{ .payload = payload };
    } else null;
    var fixture_recorder: ?chock_core.eval_fixture.Recorder = if (options.eval_record != null) .{
        .arena = fixture_allocator,
        .policy = started.redact,
    } else null;
    var recording_provider: ?chock_core.eval_fixture.RecordingProvider = if (fixture_recorder) |*one|
        one.provider(http.client())
    else
        null;
    var recording_tools: ?chock_core.eval_fixture.RecordingTools = if (fixture_recorder) |*one|
        one.tools(plugin_aware.runner())
    else
        null;

    const eval_client = if (fixture_replay) |*one|
        one.client()
    else if (recording_provider) |*one|
        one.client()
    else
        http.client();
    const eval_tools = if (fixture_replay) |*one|
        one.runner()
    else if (recording_tools) |*one|
        one.runner()
    else
        plugin_aware.runner();
    const eval_internal_tape: ?chock_core.Loop.InternalToolTape = if (fixture_replay) |*one|
        one.internalTape()
    else if (fixture_recorder) |*one|
        one.internalTape()
    else
        null;

    var deps = chock_core.Loop.Deps{
        .client = eval_client,
        .storage = started.storage,
        .tool_runner = eval_tools,
        .internal_tool_tape = eval_internal_tape,
        .give_locked = give_locked.giveLocked(),
        .tool_definitions = tool_definitions,
        .provider_search = provider_search,
        .model = started.model,
        .model_alias = started.model_alias,
        .agent_kind = options.agent_kind,
        .role = agentRole(options),
        .system_prompt = system_prompt,
        .skills = started.skills.skills,
        .observer = if (sinks.count != 0) exporter.observer() else exporter.inner,
        .canceled = interrupt.requested,
        .handover = handover.requested,
        .budget = started.budget,
        .billing = started.billing,
        .subagents = started.subagents,
        .spawn_chain = started.spawn_chain,
        .config = started.session_config,
        .parent_session = options.parent_session,
        .spawner = subagent_spawner.spawner(),
        .children = &children,
        .compaction = started.context_policy,
        .notices = .{
            .enabled = !options.no_notices,
            .clock = wall.clock(),
        },
        .uncommitted_files = started.uncommitted_files,
        .tasks = if (table) |*one| one else null,
        .arbiter = session_arbiter.arbiter(),
        .project_root = started.sandbox_config.cwd,
        .store_closure = started.toolchain.store_paths,
        .handback = session_handback.handback(),
        .fetcher = fetcher.fetcher(),
        .searcher = if (searcher) |*one| one.searcher() else null,
        .asker = options.worker_asker orelse if (screen != null) display_asker.asker() else question_prompt.asker(),
        .redact = started.redact,
        .hooks = started.hooks,
        .session_id = started.session_id,
    };
    deps.max_turns = options.max_turns;
    session_arbiter.observer = deps.observer;

    var turns: usize = 0;
    while (true) {
        if (screen) |one| {
            switch (try one.askForMessage(gpa)) {
                .done => break,
                .message => |next| {
                    defer gpa.free(next);
                    try appendUserMessage(gpa, io, started.storage, next, null);
                },
                .take_up => |id| {
                    take_up.* = id;
                    break;
                },
                .fork => |at| {
                    fork_request.* = .{ .at = at };
                    break;
                },
                .review => {
                    one.say(.chock, "workspace review opens after this session is idle; detach or finish it, then use the session review button");
                    one.endLine();
                    continue;
                },
            }
        }

        chock_core.Loop.run(gpa, io, deps) catch |err| switch (err) {
            error.ReplayExhausted, error.ReplayMismatch => {
                tty.print(.err, "chock run: deterministic replay stopped: {s}\n", .{
                    if (fixture_replay) |*one| one.mismatch else @errorName(err),
                });
                return .audit_gap;
            },
            else => |one| {
                // A fault is the end of the turn. It is the end of the program
                // only when nobody is there to read it, which is `chock run`.
                const watching = screen orelse return one;
                turns += 1;
                noteTurnFault(gpa, io, started.storage, one) catch |kept| {
                    tty.print(.warn, "chock: the fault could not be written to the log: {t}\n", .{kept});
                };
                watching.sayFmt(.chock, "this turn ended early: {s}", .{@errorName(one)});
                watching.endLine();
                if (interrupt.requested()) break;
                continue;
            },
        };
        const ending = try finalEnding(gpa, io, started.storage);
        _ = chock_workspace.checkpoint.save(
            gpa,
            io,
            &started.workspace,
            started.paths.work,
            ending.event,
        ) catch |err| checkpoint: {
            tty.print(
                .warn,
                "chock: the workspace checkpoint for this turn could not be saved: {s}\n",
                .{@errorName(err)},
            );
            break :checkpoint false;
        };
        turns += 1;
        if (screen == null) break;

        if (!keepAsking(ending.exit, interrupt.requested())) break;
    }

    if (turns == 0 and fork_request.* == null) return .usage;

    if (fixture_replay) |*one| {
        if (!one.complete()) {
            tty.print(.err, "chock run: deterministic replay did not consume the whole fixture: {s}\n", .{
                if (one.mismatch.len != 0) one.mismatch else "captured exchanges remain",
            });
            return .audit_gap;
        }
    }
    if (options.eval_record) |path| {
        chock_core.eval_fixture.save(fixture_allocator, io, path, fixture_recorder.?.payload()) catch |err| {
            tty.print(.err, "chock run: the evaluation fixture could not be written to {s}: {t}\n", .{ path, err });
            return .faulted;
        };
    }

    const exit = try finalExit(gpa, io, started.storage);
    if (exit == .handed_over) {
        if (table) |*one| one.handOver();
        children.handOver();
    }
    return exit;
}

pub fn appendUserMessage(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    text: []const u8,
    author_identity_id: ?[]const u8,
) !void {
    var locked = try storage.lock(io);
    defer locked.unlock(io) catch {};
    const content = [_]chock_proto.event.ContentPart{.{ .text = text }};
    _ = try locked.append(
        gpa,
        io,
        .{ .message = .{
            .role = .user,
            .content = &content,
            .author_id = author_identity_id orelse "",
        } },
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    );
}

test "the line about a mode the policy took away is said again once the display is up" {
    // The line is printed where the mode is resolved, in run/apply.zig, and again
    // by the display once it is up.
    const resolving = @embedFile("apply.zig");
    _ = std.mem.indexOf(
        u8,
        resolving,
        "if (bounded == null) tty.print(.warn, \"chock: \" ++ bounded_mode_fmt",
    ) orelse return error.CallIsGone;

    const opened = try callAt("\n        screen = ui.startUi(gpa, io, env, wanted.attach) catch |err|");
    const said_again = try callAt("\n        if (started.apply_mode.mode == null) one.note(");
    try testing.expect(opened < said_again);
}

test "the display is told what the session is, then filled from the log, then asked for a message" {
    const described = try callAt("\n        one.describe(.{");
    const replayed = try callAt("\n        replayInto(gpa, io, started.storage, one);");
    const primed = try callAt("\n        if (started.first_message.len != 0) one.prime(");

    try testing.expect(described < replayed);
    try testing.expect(replayed < primed);
}
