//! `chock run`: one agent session against the project in the current directory, from the command line, with no interface.
//! The run has three phases, each using the `std.Io` its own job needs.

const std = @import("std");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");
const oauth_openai = @import("oauth-openai");
const chock_broker = @import("chock-broker");
const chock_container = @import("chock-container");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_cost = @import("chock-cost");
const chock_nix = @import("chock-nix");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const chock_workspace = @import("chock-workspace");
const palisade = @import("palisade");
const chock_net = @import("chock-net");

const subagent = chock_core.subagent;

const approval = @import("approval.zig");
const audit_sink = @import("audit_sink.zig");
const directory_help = @import("directory_help.zig");
const org_bundle_fetch = @import("org_bundle.zig");
const sessions_cmd = @import("sessions.zig");
const trust = @import("trust.zig");
const tty = @import("tty.zig");
const interrupt = @import("interrupt.zig");
const handover = @import("handover.zig");
const session_paths = @import("session.zig");
const ui = @import("ui.zig");
const Exit = @import("exit.zig").Exit;

const GitToolRunner = @import("run/git_credentials.zig").GitToolRunner;
const ToolSecrets = @import("run/tool_secrets.zig").ToolSecrets;
const run_mcp = @import("run/mcp.zig");
const McpState = run_mcp.McpState;
const McpToolRunner = run_mcp.McpToolRunner;
const run_plugins = @import("run/plugins.zig");
const PluginState = run_plugins.PluginState;
const PluginToolRunner = run_plugins.PluginToolRunner;
const run_nix_fetch = @import("run/nix_fetch.zig");
const fetchFlakeInputs = run_nix_fetch.fetchFlakeInputs;
/// Public for `test/nix/ephemeral.zig`, which drives a real nix through the
/// phases. That suite needs the built binary's path, which only a test root of
/// its own can be given.
pub const run_nix_build = @import("run/nix_build.zig");
const NixBuild = run_nix_build.NixBuild;
const NixBuildToolRunner = run_nix_build.NixBuildToolRunner;
const Provisioning = run_nix_build.Provisioning;
const SessionMounts = run_nix_build.SessionMounts;
const buildNamedPackages = run_nix_build.buildNamedPackages;
const nixBuildFor = run_nix_build.nixBuildFor;
const packageRequest = run_nix_build.packageRequest;
const provisioningFor = run_nix_build.provisioningFor;
const run_audit_events = @import("run/audit_events.zig");
const run_binds = @import("run/binds.zig");
const attachBinds = run_binds.attachBinds;
const workspaceBinds = run_binds.workspaceBinds;
const run_approvals = @import("run/approvals.zig");
const Advised = run_approvals.Advised;
const asksHere = run_approvals.asksHere;
const giveLockedToAskers = run_approvals.giveLockedToAskers;
const run_subagents = @import("run/subagents.zig");
const run_printer = @import("run/printer.zig");
const run_guest = @import("run/guest.zig");
const OwnGuest = run_guest.OwnGuest;
const forkOwnGuest = run_guest.forkOwnGuest;
const ownGuestSnapshotPath = run_guest.ownGuestSnapshotPath;
const refuseGuestOverChockOwn = run_guest.refuseGuestOverChockOwn;
const sandboxChoice = run_guest.sandboxChoice;
const run_toolchain = @import("run/toolchain.zig");
const Toolchain = run_toolchain.Toolchain;
const imageSandboxEnvironment = run_toolchain.imageSandboxEnvironment;
const imageToolEnvironment = run_toolchain.imageToolEnvironment;
const loadImage = run_toolchain.loadImage;
const toolchainFor = run_toolchain.toolchainFor;
pub const host_toolchain_candidates = run_toolchain.host_toolchain_candidates;
pub const hostToolchainPaths = run_toolchain.hostToolchainPaths;
pub const chockOwnInProject = run_toolchain.chockOwnInProject;
pub const projectGrantDir = run_toolchain.projectGrantDir;
pub const ChockOwnHeld = run_toolchain.ChockOwnHeld;
pub const ChockOwnError = run_toolchain.ChockOwnError;
const run_sinks = @import("run/sinks.zig");
const PlannedSink = run_sinks.PlannedSink;
const ShippingReport = run_sinks.ShippingReport;
const SinkLogin = run_sinks.SinkLogin;
const auditSinks = run_sinks.auditSinks;
const reportShipping = run_sinks.reportShipping;
const run_options = @import("run/options.zig");
pub const Options = run_options.Options;
const Output = run_options.Output;
const ForkRequest = run_options.ForkRequest;
const max_stdin_bytes = run_options.max_stdin_bytes;
pub const parseOptions = run_options.parseOptions;
pub const readOptions = run_options.readOptions;
const run_style = @import("run/style.zig");
const run_guidance = @import("run/guidance.zig");
const expandCommand = run_guidance.expandCommand;
const guidanceFor = run_guidance.guidanceFor;
const placeSkills = run_guidance.placeSkills;
const projectDirs = run_guidance.projectDirs;
const projectHooks = run_guidance.projectHooks;
const projectNamedInstructions = run_guidance.projectNamedInstructions;
const reportGuidance = run_guidance.reportGuidance;
const reportHooks = run_guidance.reportHooks;
const reportInstructions = run_guidance.reportInstructions;
const reportNotes = run_guidance.reportNotes;
const reportSkills = run_guidance.reportSkills;
const skillsFor = run_guidance.skillsFor;
const run_session_config = @import("run/session_config.zig");
pub const Started = run_session_config.Started;
pub const sessionConfig = run_session_config.sessionConfig;
pub const contextPolicy = run_session_config.contextPolicy;
pub const contextSources = run_session_config.contextSources;
pub const loadPolicyUnder = run_session_config.loadPolicyUnder;
pub const refuseProviderAndModel = run_session_config.refuseProviderAndModel;
pub const handoverEndpoint = run_session_config.handoverEndpoint;
pub const approvalEndpoint = run_session_config.approvalEndpoint;
pub const PushSource = run_session_config.PushSource;
pub const pushSource = run_session_config.pushSource;
pub const ruleNamesPush = run_session_config.ruleNamesPush;
pub const reportPushDecision = run_session_config.reportPushDecision;
pub const reportGivenRules = run_session_config.reportGivenRules;
const run_apply = @import("run/apply.zig");
const ApplyMode = run_apply.ApplyMode;
const applyModeFor = run_apply.applyModeFor;
const applyWork = run_apply.applyWork;
const handleUncommitted = run_apply.handleUncommitted;
const loadIdentity = run_apply.loadIdentity;
const warnUnmeasurableBudget = run_apply.warnUnmeasurableBudget;
const run_limits = @import("run/limits.zig");
const applyLimits = run_limits.applyLimits;
const resolveLimits = run_limits.resolveLimits;
const resolveNixCaps = run_limits.resolveNixCaps;
const run_devices = @import("run/devices.zig");
const recordDevices = run_devices.recordDevices;
const devicesFor = run_devices.devicesFor;
const run_layers = @import("run/layers.zig");
const layer_names = run_layers.layer_names;
const writeRunResult = @import("run/result.zig").writeRunResult;
const run_org = @import("run/org.zig");
const budgetUnderOrg = run_org.budgetUnderOrg;
const loadOrgBundle = run_org.loadOrgBundle;
const subagentsUnderOrg = run_org.subagentsUnderOrg;
const run_fold = @import("run/fold.zig");
const foldSession = run_fold.foldSession;
const run_workspace_setup = @import("run/workspace_setup.zig");
const devShellDirFor = run_workspace_setup.devShellDirFor;
const devShellStagingDirFor = run_workspace_setup.devShellStagingDirFor;
const loadDevShell = run_workspace_setup.loadDevShell;
const prepareCache = run_workspace_setup.prepareCache;
const prepareScratchpad = run_workspace_setup.prepareScratchpad;
const resolvedForSandbox = run_workspace_setup.resolvedForSandbox;
const sandboxEnvironment = run_workspace_setup.sandboxEnvironment;
const toolEnvironment = run_workspace_setup.toolEnvironment;
pub const toolStagingDir = run_workspace_setup.toolStagingDir;
const run_serve_ports = @import("run/serve_ports.zig");
const mayServe = run_serve_ports.mayServe;
const run_web = @import("run/web.zig");
const loadSearchCredential = run_web.loadSearchCredential;
const resolveSearch = run_web.resolveSearch;
const run_handover = @import("run/workspace_handover.zig");
const cleanupFor = run_handover.cleanupFor;
const handedOver = run_handover.handedOver;
const recordSandbox = run_handover.recordSandbox;
const recordWorkspace = run_handover.recordWorkspace;
const releaseOnFailure = run_handover.releaseOnFailure;
const takeDownWorkspace = run_handover.takeDownWorkspace;
const takenOver = run_handover.takenOver;
const run_redaction = @import("run/redaction.zig");
const brokerRedaction = run_redaction.brokerRedaction;
const redactionFor = run_redaction.redactionFor;
const refuseProviderSecrets = run_redaction.refuseProviderSecrets;
const resolveSecrets = run_redaction.resolveSecrets;
pub const tool_secret_slots = run_redaction.tool_secret_slots;
const run_session_loop = @import("run/session_loop.zig");
const runSession = run_session_loop.runSession;
const appendUserMessage = run_session_loop.appendUserMessage;
const run_testing = @import("run/testing.zig");
const CountingToolRunner = run_testing.CountingToolRunner;
const CountingArbiter = run_testing.CountingArbiter;
const PermittingLog = run_testing.PermittingLog;
const driveGitRunner = run_testing.driveGitRunner;
const RecordingObserver = run_testing.RecordingObserver;
const ProbeHost = run_testing.ProbeHost;
const PluginProbeHost = run_testing.PluginProbeHost;
const AllowEverything = run_testing.AllowEverything;

pub const shown_result_bytes: usize = 800;

pub const Display = struct {
    attach: ui.Attach,
    first_message: []const u8 = "",
    /// An interface already open. The caller that made it frees it.
    screen: ?*ui.Ui = null,
};

/// A provider selected by the authenticated daemon control plane. Its token is
/// already resolved within the daemon's credential boundary and is zeroed by
/// the worker after this run completes.
pub const DaemonProvider = struct {
    name: []const u8,
    kind: chock_auth.config.Kind,
    base_url: []const u8,
    token: []const u8,
    model: []const u8,
    context_tokens: ?u64 = null,
    capabilities: chock_auth.config.Capabilities = .{},
};

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const environ = init.minimal.environ;

    // Session setup is torn down before fork, and the session runtime cannot
    // own worker threads that would be stranded in the child.
    return mainWith(arena, gpa, environ, exe_path, args, null, true, false, null, null, null);
}

/// Run one daemon-owned turn in the calling worker. The daemon owns process
/// signals; cancellation reaches this thread through interrupt's scoped flag.
pub fn mainForDaemon(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    return mainWith(arena, gpa, environ, exe_path, args, null, false, true, null, null, null);
}

/// Run a daemon turn whose initial message came from a resolved authenticated
/// identity. The author is never accepted from command-line input.
pub fn mainForDaemonAs(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
    author_identity_id: []const u8,
) !u8 {
    return mainWith(arena, gpa, environ, exe_path, args, null, false, true, author_identity_id, null, null);
}

pub fn mainForDaemonWithProviderAs(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
    author_identity_id: []const u8,
    provider: DaemonProvider,
) !u8 {
    return mainWith(arena, gpa, environ, exe_path, args, null, false, true, author_identity_id, provider, null);
}

/// Run a locally hosted turn with an optional worker ask channel. A null
/// channel keeps the normal local terminal asker; approvals remain governed
/// by the session's existing approval flow and policy.
pub fn mainForClientWorker(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
    asker: ?chock_core.ask.Asker,
) !u8 {
    return mainWith(arena, gpa, environ, exe_path, args, null, false, false, null, null, asker);
}

pub fn mainWithInterface(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
    attach: ui.Attach,
    first_message: []const u8,
    screen: ?*ui.Ui,
) !u8 {
    return mainWith(arena, gpa, environ, exe_path, args, .{
        .attach = attach,
        .first_message = first_message,
        .screen = screen,
    }, true, false, null, null, null);
}

fn mainWith(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    exe_path: []const u8,
    args: []const []const u8,
    display: ?Display,
    install_signals: bool,
    daemon_hosted: bool,
    author_identity_id: ?[]const u8,
    daemon_provider: ?DaemonProvider,
    worker_asker: ?chock_core.ask.Asker,
) !u8 {
    var options = (try readOptions(arena, args)) orelse return Exit.usage.code();
    if (options.help_wanted) return Exit.finished.code();
    options.display = display;
    options.author_identity_id = author_identity_id;
    options.daemon_hosted = daemon_hosted;
    options.daemon_provider = daemon_provider;
    options.worker_asker = worker_asker;
    const machine = options.output != .human;
    if (machine) tty.setHumanOut(false);
    defer if (machine) tty.setHumanOut(true);

    if (options.display) |*wanted| {
        if (options.message_words.len != 0) {
            wanted.first_message = try std.mem.join(arena, " ", options.message_words);
        }
    }

    var env = try environ.createMap(arena);

    var setup_threaded = std.Io.Threaded.init(arena, .{ .environ = environ });
    const setup_io = setup_threaded.io();

    var started = start(arena, gpa, setup_io, &env, exe_path, options) catch |err| switch (err) {
        error.Reported => {
            setup_threaded.deinit();
            if (machine) writeRunResult(arena, gpa, null, null, .usage, .failed, options.output, null);
            return Exit.usage.code();
        },
        else => |e| {
            setup_threaded.deinit();
            return e;
        },
    };
    setup_threaded.deinit();

    // `fork` carries only the calling thread, so this `Io` uses a failing allocator: a thread here would deadlock the forked child.
    var take_up: ?[]const u8 = null;
    var fork_request: ?ForkRequest = null;
    var shipped: ShippingReport = .{};
    var streamed_event: ?u64 = null;

    const outcome = phase: {
        var session_threaded = std.Io.Threaded.init(std.mem.Allocator.failing, .{ .environ = environ });
        defer session_threaded.deinit();
        break :phase runSession(
            gpa,
            session_threaded.io(),
            environ,
            &env,
            &started,
            options,
            &take_up,
            &fork_request,
            &shipped,
            &streamed_event,
            install_signals,
        );
    };

    var teardown_threaded = std.Io.Threaded.init(arena, .{ .environ = environ });
    defer teardown_threaded.deinit();
    const teardown_io = teardown_threaded.io();

    const gave_away = handedOver(outcome);
    const applied = if (gave_away) Applied.nothing_to_apply else applyWork(
        gpa,
        teardown_io,
        environ,
        &env,
        &started,
        options,
    ) catch |err| blk: {
        tty.print(.err, "chock run: the session's work could not be applied: {s}\n", .{@errorName(err)});
        break :blk Applied.failed;
    };

    reportNotes(teardown_io, &started);

    reportShipping(&shipped);

    if (started.approvals) |endpoint| endpoint.close(teardown_io);

    started.storage.close(teardown_io);

    handover.disarm();
    if (started.handovers) |endpoint| endpoint.close(teardown_io);

    const session_exit: ?Exit = if (outcome) |value| value else |_| null;
    takeDownWorkspace(
        &started.workspace,
        cleanupFor(session_exit, applied),
        arena,
        teardown_io,
        &env,
        started.paths.work,
    );

    if (started.scratch_owned and !gave_away) {
        if (started.scratch_dir) |dir| chock_core.scratchpad.remove(teardown_io, dir);
    }

    if (started.dev_shell) |*shell| shell.deinit();
    if (started.device_source) |source| source.deinit();
    if (started.image) |*one| one.deinit(teardown_io);

    const result = outcome catch |err| {
        // `Busy` means another process already holds the log's lock, not a fault here.
        if (err == error.Busy) {
            tty.print(.err, "chock run: {s}\n", .{busy_detail});
            if (machine) writeRunResult(
                arena,
                gpa,
                teardown_io,
                &started,
                .usage,
                applied,
                options.output,
                streamed_event,
            );
            return Exit.usage.code();
        }
        tty.print(.err, "chock run: the session failed: {s}\n", .{@errorName(err)});
        if (machine) writeRunResult(
            arena,
            gpa,
            teardown_io,
            &started,
            .faulted,
            applied,
            options.output,
            streamed_event,
        );
        return Exit.faulted.code();
    };

    if (take_up) |id| {
        defer gpa.free(id);
        return takeUp(teardown_io, &env, started.exe_path, started.project_root, id, options.output);
    }

    if (fork_request) |request| {
        const source_snapshot = if (started.own_guest != null)
            try ownGuestSnapshotPath(arena, started.state_dir, started.session_id)
        else
            null;

        var forked: sessions_cmd.Forked = undefined;
        const code = try sessions_cmd.forkSession(
            arena,
            teardown_io,
            &env,
            started.paths.dir,
            started.project_root,
            started.session_id,
            request.at,
            &forked,
        );
        if (code != Exit.finished.code()) {
            if (machine) writeRunResult(
                arena,
                gpa,
                teardown_io,
                &started,
                .faulted,
                applied,
                options.output,
                streamed_event,
            );
            return code;
        }
        if (forked.latest and forked.workspace) {
            if (source_snapshot) |from| {
                const to = try ownGuestSnapshotPath(arena, started.state_dir, &forked.id);
                std.Io.Dir.copyFileAbsolute(from, to, teardown_io, .{}) catch |err| {
                    std.Io.Dir.deleteFileAbsolute(teardown_io, to) catch {};
                    tty.print(
                        .warn,
                        "chock: the microVM checkpoint could not be copied to the fork: {t}\n",
                        .{err},
                    );
                };
            }
        }
        return takeFork(teardown_io, &env, started.exe_path, started.project_root, &forked.id, options.output);
    }

    const final_exit = exitWithApply(result, applied, &shipped);
    if (machine) writeRunResult(
        arena,
        gpa,
        teardown_io,
        &started,
        final_exit,
        applied,
        options.output,
        streamed_event,
    );
    return final_exit.code();
}

fn takeUp(
    io: std.Io,
    env: *const std.process.Environ.Map,
    exe_path: []const u8,
    project_root: []const u8,
    id: []const u8,
    output: Output,
) !u8 {
    const human_argv = [_][]const u8{
        exe_path,
        "run",
        "--project",
        project_root,
        "--session",
        id,
        "--adopt",
    };
    const machine_argv = human_argv ++ [_][]const u8{ "--output", @tagName(output) };

    var child = std.process.spawn(io, .{
        .argv = if (output != .human) &machine_argv else &human_argv,
        .environ_map = env,
    }) catch |err| {
        tty.print(
            .err,
            "chock: session {s} could not be taken up ({s}). It was not started, and this one " ++
                "has ended. `chock run --session {s} --adopt` is what this would have run.\n",
            .{ id, @errorName(err), id },
        );
        return Exit.faulted.code();
    };
    return switch (try child.wait(io)) {
        .exited => |code| code,
        else => Exit.faulted.code(),
    };
}

fn takeFork(
    io: std.Io,
    env: *const std.process.Environ.Map,
    exe_path: []const u8,
    project_root: []const u8,
    id: []const u8,
    output: Output,
) !u8 {
    const human_argv = [_][]const u8{
        exe_path,
        "--project",
        project_root,
        "--session",
        id,
        "--adopt",
    };
    const machine_argv = [_][]const u8{
        exe_path,
        "run",
        "--project",
        project_root,
        "--session",
        id,
        "--adopt",
        "--output",
        @tagName(output),
    };

    var child = std.process.spawn(io, .{
        .argv = if (output != .human) &machine_argv else &human_argv,
        .environ_map = env,
    }) catch |err| {
        tty.print(
            .err,
            "chock: forked session {s}, but it could not be started ({s}). Continue with " ++
                "`chock --session {s} --adopt`.\n",
            .{ id, @errorName(err), id },
        );
        return Exit.faulted.code();
    };
    return switch (try child.wait(io)) {
        .exited => |code| code,
        else => Exit.faulted.code(),
    };
}

pub const Applied = enum {
    nothing_to_apply,
    uncommitted,
    landed,
    refused,
    failed,
};

pub fn exitWithApply(session_exit: Exit, applied: Applied, shipped: *const ShippingReport) Exit {
    if (session_exit != .finished) return session_exit;
    const landed: Exit = switch (applied) {
        .nothing_to_apply, .landed => .finished,
        .refused => .refused,
        .uncommitted, .failed => .faulted,
    };
    return exitWithAudit(landed, shipped);
}

pub fn exitWithAudit(session_exit: Exit, report: *const ShippingReport) Exit {
    if (session_exit != .finished) return session_exit;
    return if (report.requiredGap()) .audit_gap else .finished;
}

pub const StartError = error{Reported} || std.mem.Allocator.Error;

pub fn start(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    exe_path: []const u8,
    options: Options,
) StartError!Started {
    const project_root = try resolveProject(arena, io, options);

    const config_dir = chock_auth.paths.configDir(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("run", .config);
            return error.Reported;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    // The message is read and a command in it expanded before any session
    // state exists, so a name that is not a command costs no workspace. An
    // interface takes the same expansion, so `/review` typed there means what
    // it means on the command line.
    const display_first = if (options.display) |one|
        try expandCommand(arena, io, config_dir, project_root, one.first_message)
    else
        "";

    const first_message: ?[]const u8 = if (options.adopt or options.display != null) null else blk: {
        const typed = try readMessage(arena, io, options);
        if (typed.len == 0) {
            tty.print(.err, "chock run: the message is empty, so there is nothing to ask.\n", .{});
            return error.Reported;
        }
        break :blk try expandCommand(arena, io, config_dir, project_root, typed);
    };
    const data_dir = chock_auth.paths.dataDir(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("run", .data);
            return error.Reported;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    const sandbox_choice = try sandboxChoice(arena, io, config_dir);
    const state_dir = chock_auth.paths.stateDir(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("run", .state);
            return error.Reported;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    const stack_id = try chooseSessionId(arena, io, env, project_root, options);
    const id = try arena.dupe(u8, &stack_id);

    const paths = session_paths.pathsFor(arena, env, project_root, id) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("run", .state);
            return error.Reported;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    if (options.adopt) try refuseAdoptWithNothingToAdopt(gpa, io, paths.log, id);

    session_paths.create(io, paths) catch return error.Reported;
    session_paths.markProject(io, paths, project_root);

    // The guest is forked here, before the credential is read, so its copied memory never holds the token.
    var own_guest: ?*OwnGuest = null;
    errdefer if (own_guest) |one| one.stop(io, false);
    if (sandbox_choice.chosen() == .microvm) {
        try refuseGuestOverChockOwn(arena, io, env, project_root);
        if (options.guest == null) {
            own_guest = try forkOwnGuest(arena, io, state_dir, sandbox_choice, paths.dir, id);
        }
    }

    var config_diag: ?chock_auth.config.Diagnostic = null;
    defer if (config_diag) |*d| d.deinit(arena);
    var config: chock_auth.config.Config = if (options.daemon_provider) |provider| blk: {
        const instances = try gpa.alloc(chock_auth.config.Instance, 1);
        instances[0] = .{
            .name = provider.name,
            .kind = provider.kind,
            .base_url = provider.base_url,
            .credential = .{ .token = provider.token },
            .context_tokens = provider.context_tokens,
            .capabilities = provider.capabilities,
        };
        break :blk .{
            .gpa = gpa,
            .providers_arena = std.heap.ArenaAllocator.init(gpa),
            .defaults_arena = std.heap.ArenaAllocator.init(gpa),
            .providers = &.{},
            .credential_store = .file,
            .defaults = .{},
            .instances = instances,
            .default_provider = provider.name,
            .default_model = provider.model,
        };
    } else chock_auth.config.load(arena, io, config_dir, &config_diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoConfigFile => {
            tty.print(
                .err,
                "chock run: there is no configuration at {s}/{s}; " ++
                    "run `chock config init` to write a starter, then edit its provider and model\n",
                .{ config_dir, chock_auth.config.file_name },
            );
            return error.Reported;
        },
        else => {
            if (config_diag) |*d| {
                tty.print(.err, "chock run: the configuration could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the configuration could not be read: {s}\n", .{@errorName(err)});
            }
            return error.Reported;
        },
    };

    const instance = pick: {
        if (options.provider) |name| {
            break :pick config.find(name) orelse {
                tty.print(
                    .err,
                    "chock run: the configuration names no provider called \"{s}\". It names {d}:\n",
                    .{ name, config.instances.len },
                );
                for (config.instances) |candidate| {
                    tty.print(.err, "  {s} ({s})\n", .{ candidate.name, candidate.kind.wireName() });
                }
                return error.Reported;
            };
        }
        break :pick config.defaultInstance() orelse {
            tty.print(
                .err,
                "chock run: the configuration names {d} providers and no default. " ++
                    "Name one with --provider, or set .defaults.provider in {s}/{s}.\n",
                .{ config.instances.len, config_dir, chock_auth.config.file_name },
            );
            return error.Reported;
        };
    };

    const model = options.model orelse config.default_model orelse {
        tty.print(
            .err,
            "chock run: no model was named. Give --model, or set .defaults.model in {s}/{s}.\n",
            .{ config_dir, chock_auth.config.file_name },
        );
        return error.Reported;
    };

    const driver = try arena.create(chock_auth.store.Driver);
    driver.* = .{
        .data_dir = data_dir,
        .store = config.credential_store,
        .env = env,
    };
    const store = chock_auth.store.Store{ .data_dir = data_dir, .secrets = driver.secrets() };

    // The org's own policy is read after it is fetched, so a ceiling the
    // organization moved binds this session rather than the next one. A
    // subagent reads the installed copy, the same file its parent read, and a
    // named file is the one the person asked for.
    if (options.parent_chain.len == 0 and options.org_bundle == null) {
        org_bundle_fetch.refresh(arena, gpa, io, env, driver.secrets(), data_dir);
    }
    const org_bundle = try loadOrgBundle(arena, io, data_dir, options);

    // A commit of this session is signed only when the organization's policy
    // is bound, which is what makes the signature mean anything: the key, the
    // name and the address all come from the platform that issued that policy.
    const signing = if (options.parent_chain.len == 0)
        org_bundle_fetch.signing(arena, gpa, io, env, driver.secrets(), data_dir, org_bundle != null)
    else
        null;

    // OpenAI rotates the refresh token. Serialize the read, optional refresh,
    // and replacement so two sessions cannot both spend the same token.
    var openai_lock: ?chock_auth.lock.Held = null;
    defer if (openai_lock) |*held| held.release(io);
    if (instance.kind == .openai) {
        var lock_diag: ?chock_auth.store.Diagnostic = null;
        defer if (lock_diag) |*d| d.deinit(arena);
        chock_auth.store.ensureDir(io, data_dir, &lock_diag) catch |err| {
            if (lock_diag) |*d| {
                tty.print(.err, "chock run: the OpenAI renewal lock could not be prepared: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the OpenAI renewal lock could not be prepared: {t}\n", .{err});
            }
            return error.Reported;
        };
        openai_lock = switch (chock_auth.lock.take(io, data_dir, "openai-refresh.lock", .{
            .wait_ns = 30 * std.time.ns_per_s,
        })) {
            .held => |held| held,
            .busy => {
                tty.print(.err, "chock run: another session is renewing the OpenAI login. Try again.\n", .{});
                return error.Reported;
            },
            .unusable => |err| {
                tty.print(.err, "chock run: the OpenAI renewal lock could not be used: {t}\n", .{err});
                return error.Reported;
            },
        };
    }
    var credential_diag: ?chock_auth.lookup.Diagnostic = null;
    defer if (credential_diag) |*d| d.deinit(arena);
    var credential = chock_auth.lookup.resolve(
        arena,
        io,
        instance,
        config_dir,
        store,
        &credential_diag,
    ) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (credential_diag) |*d| {
            tty.print(
                .err,
                "chock run: the credential for the provider {s} could not be read: {f}\n",
                .{ instance.name, d },
            );
        } else {
            tty.print(
                .err,
                "chock run: the credential for the provider {s} could not be read: {s}\n",
                .{ instance.name, @errorName(err) },
            );
        }
        return error.Reported;
    };

    if (chock_auth.lookup.credentialIsMissing(instance, credential.source)) {
        tty.print(
            .err,
            "chock run: the provider {s} has no credential. It talks to {s}, which refuses a " ++
                "request that carries none, so this session would fail on its first turn.\n",
            .{ instance.name, instance.base_url },
        );
        tty.print(
            .err,
            "  Run: chock login --provider {s} --name {s}\n",
            .{ instance.kind.wireName(), instance.name },
        );
        tty.print(
            .err,
            "  Or give that provider .token_file in {s}/{s}, which is how sops-nix and agenix " ++
                "work. See docs/operate/credentials.md.\n",
            .{ config_dir, chock_auth.config.file_name },
        );
        return error.Reported;
    }

    if (instance.kind == .openai and credential.token.len != 0) {
        var stored_openai = chock_auth.openai_oauth.Credential.parse(arena, credential.token) catch {
            tty.print(
                .err,
                "chock run: the credential for {s} is not an OpenAI web-login credential. " ++
                    "Run: chock login --provider openai --name {s} --replace\n",
                .{ instance.name, instance.name },
            );
            return error.Reported;
        };
        defer stored_openai.deinit();
        var current = stored_openai.value;
        if (!current.hasInferenceScope()) {
            tty.print(
                .err,
                "chock run: the OpenAI login for {s} did not grant ChatGPT plan use. " ++
                    "Run: chock login --provider openai --name {s} --replace\n",
                .{ instance.name, instance.name },
            );
            return error.Reported;
        }
        const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
        var renewed_set: ?oauth.TokenSet = null;
        defer if (renewed_set) |*held| held.deinit();
        if (current.expires_at <= now + 300) {
            if (credential.source != .login_store) {
                tty.print(
                    .err,
                    "chock run: the OpenAI web credential for {s} needs renewal, but it did not " ++
                        "come from the login store. Run: chock login --provider openai --name {s} --replace\n",
                    .{ instance.name, instance.name },
                );
                return error.Reported;
            }
            var zurl_transport: oauth.ZurlTransport = .init(io);
            zurl_transport.ca = trust.fromEnv(env);
            renewed_set = oauth.refresh(arena, .{
                .transport = zurl_transport.transport(),
                .endpoints = oauth_openai.endpoints,
                .client = .{ .id = current.client_id },
                .extra = oauth_openai.token_extra,
            }, current.refresh_token) catch |err| {
                tty.print(
                    .err,
                    "chock run: the OpenAI login for {s} could not be renewed ({t}). " ++
                        "Run: chock login --provider openai --name {s} --replace\n",
                    .{ instance.name, err, instance.name },
                );
                return error.Reported;
            };
            const renewed = renewed_set.?.value();
            // The server's own refresh hint, stored and never read back, so a
            // value Chock cannot parse must not end the session.
            const extension = renewed_set.?.extension(arena, oauth_openai.Extension) catch |err| switch (err) {
                error.MalformedResponse => oauth_openai.Extension{},
                error.OutOfMemory => return error.OutOfMemory,
            };
            current = current.renewed(.{
                .access_token = renewed.access_token,
                .token_type = renewed.token_type,
                .expires_at = now + (renewed.expires_in orelse 3600),
                .id_token = renewed.id_token,
                .refresh_token = renewed.refresh_token,
                .scope = renewed.scope,
                .earliest_refresh_at = extension.earliest_refresh_at,
            });
            const serialized = try current.serialize(arena);
            var refresh_diag: ?chock_auth.store.Diagnostic = null;
            defer if (refresh_diag) |*d| d.deinit(arena);
            store.put(arena, io, .{
                .name = instance.name,
                .kind = .openai,
                .base_url = instance.base_url,
                .token = serialized,
                .stored_ms = std.Io.Timestamp.now(io, .real).toMilliseconds(),
            }, &refresh_diag) catch |err| {
                if (refresh_diag) |*d| {
                    tty.print(.err, "chock run: the renewed OpenAI login could not be stored: {f}\n", .{d});
                } else {
                    tty.print(.err, "chock run: the renewed OpenAI login could not be stored: {t}\n", .{err});
                }
                return error.Reported;
            };
        }
        const access_token = try arena.dupe(u8, current.access_token);
        std.crypto.secureZero(u8, credential.token);
        arena.free(credential.token);
        credential.token = access_token;
    }

    // Both resolved before the redaction below, because that step must know every value to keep out of the log.
    const search = try resolveSearch(arena, io, config_dir, org_bundle);
    const search_credential = try loadSearchCredential(arena, io, store, search);

    const project_secrets = try resolveSecrets(arena, io, project_root);
    try refuseProviderSecrets(arena, io, store, project_secrets);
    const project_style = try resolveStyle(arena, io, project_root);

    const redaction = try redactionFor(
        arena,
        instance.name,
        credential.token,
        config.instances,
        search_credential,
        project_secrets.entries.len,
    );

    const resuming = options.adopt or options.continue_newest or options.session != null;
    const taken = if (resuming) takenOver(gpa, io, arena, paths.log, paths.work) else null;

    const policy = try loadPolicyUnder(arena, io, project_root, org_bundle, options.policy_rules);
    reportGivenRules(options.policy_rules);
    reportPushDecision(policy, options.agent_kind, model);

    const declared_binds = try workspaceBinds(
        arena,
        io,
        policy,
        spawnChain(options),
        options.agent_kind,
        model,
        project_root,
    );

    const attempt = if (taken) |one| one.attempt else session_paths.newId(io);
    var open_diag: ?chock_workspace.Diagnostic = null;
    var workspace = if (taken) |one| chock_workspace.Workspace.adoptExistingAndDenied(
        arena,
        io,
        env,
        project_root,
        paths.work,
        &attempt,
        one.kind,
        one.base_commit,
        if (org_bundle) |bundle| bundle.deny_read else &.{},
        &open_diag,
    ) catch |err| {
        if (open_diag) |*fault| {
            tty.print(
                .err,
                "chock run: the workspace of session {s} could not be taken over: {f}\n",
                .{ id, fault },
            );
        } else {
            tty.print(
                .err,
                "chock run: the workspace of session {s} could not be taken over: {s}\n",
                .{ id, @errorName(err) },
            );
        }
        tty.print(
            .err,
            "chock run: that session was handed over and left its work at {s}/{s}. It is still " ++
                "there. `chock workspace` lists it and removes it.\n",
            .{ paths.work, &attempt },
        );
        return error.Reported;
    } else (if (options.base_commit) |base_commit|
        chock_workspace.Workspace.openAtAndDenied(
            arena,
            io,
            env,
            project_root,
            paths.work,
            &attempt,
            base_commit,
            if (org_bundle) |bundle| bundle.deny_read else &.{},
            &open_diag,
        )
    else
        chock_workspace.Workspace.openAndDenied(
            arena,
            io,
            env,
            project_root,
            paths.work,
            &attempt,
            if (org_bundle) |bundle| bundle.deny_read else &.{},
            &open_diag,
        )) catch |err| {
        if (open_diag) |*fault| {
            tty.print(
                .err,
                "chock run: the workspace for {s} could not be built: {f}\n",
                .{ project_root, fault },
            );
        } else {
            tty.print(
                .err,
                "chock run: the workspace for {s} could not be built: {s}\n",
                .{ project_root, @errorName(err) },
            );
        }
        switch (err) {
            error.ScratchOnAnotherVolume => tty.print(
                .err,
                "chock run: {s} and the scratch directory {s} are on different volumes, " ++
                    "and a clone cannot cross one. Give Chock a scratch directory on the " ++
                    "project's own volume.\n",
                .{ project_root, paths.work },
            ),
            error.ScratchAlreadyExists => tty.print(
                .err,
                "chock run: the clone destination under {s} already exists, usually from a " ++
                    "session that ended abnormally. Remove it and try again.\n",
                .{paths.work},
            ),
            error.NoOverlayFilesystem => tty.print(
                .err,
                "chock run: the volume that holds {s} has no copy on write clone, so a " ++
                    "workspace cannot be built on it.\n",
                .{project_root},
            ),
            error.ChockZonNotValid, error.DenyBlockNotValid, error.ChockZonTooLarge => tty.print(
                .err,
                "chock run: that file is {s}/chock.zon. docs/configure/configuration.md holds a complete " ++
                    "one, and docs/configure/policy.md holds the policy block.\n",
                .{project_root},
            ),
            else => {},
        }
        return error.Reported;
    };
    errdefer switch (releaseOnFailure(taken != null)) {
        .keep => workspace.keep(arena),
        .remove => workspace.close(arena, io, env, null) catch {},
        .hand_on => unreachable,
    };

    const restored_workspace = if (taken == null)
        chock_workspace.checkpoint.restore(arena, io, &workspace, paths.work) catch |err| {
            tty.print(
                .err,
                "chock run: the forked workspace could not be restored: {s}\n",
                .{@errorName(err)},
            );
            return error.Reported;
        }
    else
        false;
    if (restored_workspace) tty.print(.plain, "chock: restored the workspace at the fork point\n", .{});

    try attachBinds(arena, io, &workspace, declared_binds, taken == null and !restored_workspace);

    const identity = loadIdentity(arena, io, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Reported => return error.Reported,
    };
    // A signed commit carries the name and address the platform issued, which
    // is the only identity its signature verifies against.
    const commit_identity = if (signing) |one| one.identity else identity;
    try workspace.useIdentity(arena, commit_identity);

    var sandbox_config = workspace.sandboxConfig(arena, paths.root) catch |err| {
        tty.print(.err, "chock run: the sandbox could not be described: {s}\n", .{@errorName(err)});
        return error.Reported;
    };

    const backing = try arena.create(chock_proto.storage.JsonLines);
    backing.* = .{ .log = chock_proto.log.Log.open(io, paths.log, id) catch |err| {
        tty.print(.err, "chock run: the session log {s} could not be opened: {s}\n", .{ paths.log, @errorName(err) });
        return error.Reported;
    } };
    const storage = backing.storage();

    tty.print(.plain, "chock: session {s}, model {s} via {s}\n", .{ id, model, instance.name });
    tty.detail("chock: log {s}\n", .{paths.log});
    tty.detail("chock: provider {s} ({s}), {s}\n", .{
        instance.name,
        instance.base_url,
        credential.source.describe(),
    });

    recordWorkspace(gpa, io, storage, &workspace, &attempt) catch |err| {
        if (err == error.Busy) {
            tty.print(.err, "chock run: {s}\n", .{busy_detail});
        } else {
            tty.print(
                .err,
                "chock run: the workspace could not be written to the log: {s}. Without that, a " ++
                    "handover of this session would lose the work in it.\n",
                .{@errorName(err)},
            );
        }
        return error.Reported;
    };
    const approvals = approvalEndpoint(arena, io, paths.dir, id);

    const handovers = handoverEndpoint(arena, io, paths.dir, id);

    const dev_shell_dir = try devShellDirFor(arena, io, env, project_root);

    const staging_dir = try devShellStagingDirFor(arena, io, env, project_root);

    const nix_caps = try resolveNixCaps(arena, io, project_root, config_dir, org_bundle);
    const dev_shell_name = options.dev_shell orelse nix_caps.dev_shell;
    const nix_env = if (config.proxy.internal) |url| scoped: {
        const scoped = try arena.create(std.process.Environ.Map);
        scoped.* = try env.clone(arena);
        try chock_nix.inputs.setProxy(scoped, url);
        break :scoped scoped;
    } else env;

    const flake_inputs = try fetchFlakeInputs(
        arena,
        io,
        env,
        policy,
        project_root,
        spawnChain(options),
        options.agent_kind,
        model,
        config.proxy.internal,
    );

    var image = try loadImage(gpa, arena, io, env, project_root);
    errdefer if (image) |*one| one.deinit(io);

    var dev_shell = if (image != null)
        null
    else
        try loadDevShell(gpa, io, env, project_root, dev_shell_dir, dev_shell_name, staging_dir, config.proxy.internal);
    errdefer if (dev_shell) |*shell| shell.deinit();

    const tool_env = if (image) |*one|
        try imageToolEnvironment(arena, one)
    else
        try toolEnvironment(arena, env, dev_shell);

    if (image) |*one| {
        sandbox_config.env = try imageSandboxEnvironment(arena, sandbox_config.env, one);
    } else if (dev_shell) |shell| {
        sandbox_config.env = try sandboxEnvironment(arena, sandbox_config.env, shell);
    }

    const toolchain = try toolchainFor(
        arena,
        io,
        project_root,
        dev_shell,
        if (image) |*one| one else null,
        sandbox_config.mounts,
    );

    if ((taken != null or restored_workspace) and options.allow_dirty) {
        tty.print(
            .err,
            "chock run: session {s} carries on in the workspace its last owner left, and " ++
                "--allow-dirty copies your uncommitted files over the files in it. Those are the " ++
                "agent's own edits. Run this without --allow-dirty.\n",
            .{id},
        );
        return error.Reported;
    }
    const uncommitted_files = if (taken != null or restored_workspace)
        0
    else
        try handleUncommitted(gpa, io, env, &workspace, options);

    const write_execute = try hardeningDecision(
        arena,
        policy,
        spawnChain(options),
        options.agent_kind,
        model,
    );
    sandbox_config.seccomp_options.strict_wx = write_execute.rule == .strict;

    sandbox_config.network = if (policy.wantsRouter()) .{ .isolated = chock_net.netns.params } else .none;

    if (try resolveLimits(arena, io, project_root, config_dir, org_bundle)) |resolved| {
        applyLimits(&sandbox_config, resolved);
        if (resolved.processes_from_org) {
            tty.print(
                .warn,
                "chock run: the org policy bundle holds this session to {d} processes.\n",
                .{resolved.processes},
            );
        }
        if (resolved.memory_from_org) {
            tty.print(
                .warn,
                "chock run: the org policy bundle holds this session to {d} MiB of memory.\n",
                .{resolved.memory_bytes >> 20},
            );
        }
    }

    try recordSandbox(gpa, io, storage, &attempt, write_execute);

    var devices_diag: ?chock_core.devices.Diagnostic = null;
    defer if (devices_diag) |*d| d.deinit(arena);
    const declared_devices = chock_core.devices.load(arena, io, project_root, &devices_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (devices_diag) |*d| {
            tty.print(.err, "chock run: the devices block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the devices block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    const device_wiring = try devicesFor(
        arena,
        gpa,
        io,
        policy,
        spawnChain(options),
        options.agent_kind,
        model,
        declared_devices,
    );
    try recordDevices(gpa, io, storage, &attempt, device_wiring.seam);
    const device_source: ?*chock_core.devices.HostSource = device_wiring.host;

    const apply_mode = try applyModeFor(
        arena,
        io,
        project_root,
        policy,
        spawnChain(options),
        options.agent_kind,
        model,
    );

    try refuseProviderAndModel(arena, policy, spawnChain(options), options, instance.name, model);

    var budget_diag: ?chock_cost.budget.Diagnostic = null;
    defer if (budget_diag) |*d| d.deinit(arena);
    const from_file = chock_cost.budget.load(arena, io, project_root, &budget_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (budget_diag) |*d| {
            tty.print(.err, "chock run: the budget in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the budget in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    const budget = try budgetUnderOrg(arena, from_file, options, org_bundle);
    const billing = chock_cost.prices.billingFor(instance.base_url);
    warnUnmeasurableBudget(budget, billing, instance.name, model);

    var subagents_diag: ?chock_policy.subagents.Diagnostic = null;
    defer if (subagents_diag) |*d| d.deinit(arena);
    const limits_from_file = chock_policy.subagents.load(arena, io, project_root, &subagents_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (subagents_diag) |*d| {
            tty.print(.err, "chock run: the subagents block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the subagents block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    const subagent_limits = subagentsUnderOrg(limits_from_file, org_bundle);

    var context_diag: ?chock_policy.context.Diagnostic = null;
    defer if (context_diag) |*d| d.deinit(arena);
    const context_settings = chock_policy.context.load(arena, io, project_root, &context_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (context_diag) |*d| {
            tty.print(.err, "chock run: the context block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the context block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    const context_policy = contextPolicy(context_settings, instance.context_tokens);

    var language_server_diag: ?chock_core.lsp_driver.Diagnostic = null;
    defer if (language_server_diag) |*d| d.deinit(arena);
    const language_server = chock_core.lsp_driver.load(
        arena,
        io,
        project_root,
        &language_server_diag,
    ) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (language_server_diag) |*d| {
            tty.print(.err, "chock run: the language_servers block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the language_servers block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    var mcp_diag: ?chock_core.mcp.Diagnostic = null;
    defer if (mcp_diag) |*d| d.deinit(arena);
    const mcp_servers = chock_core.mcp.load(arena, io, project_root, &mcp_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (mcp_diag) |*d| {
            tty.print(.err, "chock run: the mcp_servers block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the mcp_servers block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    var plugins_diag: ?chock_core.plugin.Diagnostic = null;
    defer if (plugins_diag) |*d| d.deinit(arena);
    const plugins = chock_core.plugin.load(arena, io, project_root, &plugins_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (plugins_diag) |*d| {
            tty.print(.err, "chock run: the plugins block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the plugins block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const adapter: chock_provider.Client.Adapter = switch (instance.kind) {
        .anthropic => .anthropic,
        .openai => .openai_responses,
        .aiand, .openai_compat => .openai_compatible,
    };

    const memory_dir = session_paths.memoryDir(arena, env, project_root) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("run", .data);
            return error.Reported;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    const memory_ready = if (session_paths.createMemoryDir(io, memory_dir)) true else |_| ready: {
        tty.print(
            .warn,
            "chock run: the knowledgebase directory {s} could not be made, so this session " ++
                "keeps no notes.\n",
            .{memory_dir},
        );
        break :ready false;
    };

    const cache_dir = try resolvedForSandbox(
        arena,
        io,
        try prepareCache(arena, gpa, io, env, project_root),
    );

    const scratch_dir = try resolvedForSandbox(
        arena,
        io,
        try prepareScratchpad(arena, gpa, io, env, id, options),
    );
    const tasks_dir: ?[]const u8 = if (scratch_dir) |dir|
        std.fs.path.join(arena, &.{ dir, chock_core.tasks.host_leaf }) catch return error.OutOfMemory
    else
        null;

    if (try toolStagingDir(arena, scratch_dir)) |dir| {
        try tool_env.put("TMPDIR", dir);
    }

    const chain = spawnChain(options);
    const provisioning = try provisioningFor(
        arena,
        io,
        env,
        policy,
        options,
        chain,
        model,
        dev_shell_dir,
        nix_caps,
    );

    const nix_build = try nixBuildFor(
        arena,
        io,
        env,
        dev_shell_dir,
        workspace.workPath(),
        paths.work,
        nix_caps,
        sandbox_choice.chosen(),
        flake_inputs,
    );

    const named_packages = try buildNamedPackages(
        arena,
        io,
        nix_env,
        options.packages,
        nix_caps,
        dev_shell_dir,
    );

    const project_hooks = try projectHooks(arena, io, project_root);
    reportHooks(project_hooks);

    const found_skills = try skillsFor(arena, io, config_dir, project_root, toolchain.store_paths);
    const found_guidance = try guidanceFor(arena, io, project_root);
    const skill_mounts = try placeSkills(
        arena,
        found_skills.skills,
        project_root,
        workspace.sandboxRoot(),
    );
    const read_only_mounts = try std.mem.concat(
        arena,
        chock_core.tools.ToolchainMount,
        &.{ toolchain.mounts, skill_mounts },
    );
    reportSkills(found_skills);
    reportGuidance(found_guidance);

    const support = chock_core.tools.Support{
        .adapter = adapter,
        .provider = .{ .images = instance.capabilities.images },
        .memory = memory_ready,
        .provisioning = provisioning != null,
        .serve = chock_broker.serve.supported and mayServe(policy, options.agent_kind, model),
        .nix_build = nix_build != null,
        .skills = found_skills.skills.len != 0,
        .nix_eval = true,
        .role = agentRole(options),
    };

    const project_named = try projectNamedInstructions(arena, io, project_root);

    var given_diag: chock_core.instructions.GivenDiagnostic = .{};
    var project_named_diag: chock_core.instructions.ProjectNamedDiagnostic = .{};
    const loaded_instructions = chock_core.instructions.load(
        arena,
        io,
        config_dir,
        project_root,
        options.instructions,
        &given_diag,
        project_named,
        &project_named_diag,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.GivenFileUnreadable => {
            tty.print(
                .err,
                "chock run: the instructions file {s} could not be read. A file named with " ++
                    "--instructions is one this session was asked for, so it does not start " ++
                    "without it.\n",
                .{given_diag.path},
            );
            return error.Reported;
        },
        error.ProjectNamedFileUnreadable => {
            tty.print(
                .err,
                "chock run: the instruction {s} named in chock.zon could not be read. A file " ++
                    "the project's own instructions block names is one this session was asked " ++
                    "for, so it does not start without it. A link is not followed.\n",
                .{project_named_diag.path},
            );
            return error.Reported;
        },
    };
    reportInstructions(loaded_instructions);

    const notes = chock_core.memory.list(arena, io, memory_dir) catch return error.OutOfMemory;
    const note_index = chock_core.memory.indexOf(arena, notes) catch return error.OutOfMemory;
    if (notes.len != 0) {
        tty.detail("chock: {d} notes from earlier sessions ({s})\n", .{ notes.len, memory_dir });
    }

    const tool_definitions = chock_core.tools.Registry.definitions(arena, support) catch return error.OutOfMemory;
    const prompt_project = projectKind(io, project_root);
    const prompt_sources = chock_core.prompt.Sources{
        .instructions = loaded_instructions,
        .guidance = chock_core.guidance.indexEntries(arena) catch return error.OutOfMemory,
        .project_guidance = chock_core.guidance.projectIndexEntries(arena, found_guidance.pieces) catch return error.OutOfMemory,
        .skills = found_skills.skills,
        .memory = note_index,
    };
    const system_prompt = chock_core.prompt.build(
        arena,
        prompt_project,
        tool_definitions,
        prompt_sources,
    ) catch return error.OutOfMemory;

    if (first_message) |text| {
        appendUserMessage(gpa, io, storage, text, options.author_identity_id) catch |err| {
            tty.print(.err, "chock run: the message could not be written to the log: {s}\n", .{@errorName(err)});
            return error.Reported;
        };
    }

    // The configuration names the sink for every session, and the flag names
    // one for this session alone.
    var with_sinks = options;
    if (with_sinks.export_url == null) {
        if (config.audit_sink) |url| {
            audit_sink.checkUrl(url) catch |err| {
                tty.print(
                    .err,
                    "chock run: the audit sink in the configuration {s}.\n",
                    .{audit_sink.reasonFor(err)},
                );
                return error.Reported;
            };
            with_sinks.export_url = url;
        }
    }

    const started: Started = .{
        .exe_path = exe_path,
        .project_root = project_root,
        .first_message = display_first,
        .paths = paths,
        .session_id = id,
        .workspace = workspace,
        .policy = policy,
        .sandbox_config = sandbox_config,
        .dev_shell = dev_shell,
        .image = image,
        .sandbox_choice = sandbox_choice,
        .state_dir = state_dir,
        .own_guest = own_guest,
        .toolchain = toolchain,
        .read_only_mounts = read_only_mounts,
        .skills = found_skills,
        .guidance = found_guidance,
        .hooks = project_hooks,
        .tool_env = tool_env,
        .packages = named_packages,
        .provisioning = provisioning,
        .nix_build = nix_build,
        .nix_caps = nix_caps,
        .search = search,
        .secrets = project_secrets,
        .style = project_style,
        .store = store,
        .search_credential = search_credential,
        .backing = backing,
        .storage = storage,
        .base_url = instance.base_url,
        .provider_proxy = config.proxy.provider,
        .internal_proxy = config.proxy.internal,
        .adapter = adapter,
        .credential = credential,
        .budget = budget,
        .billing = billing,
        .subagents = subagent_limits,
        .apply_mode = apply_mode,
        .identity = commit_identity,
        .signing = if (signing) |one| one.material else null,
        .language_server = language_server,
        .device_source = device_source,
        .device_tree = if (device_source == null) null else device_wiring.device_tree,
        .mcp_servers = mcp_servers,
        .plugins = plugins,
        .prompt_project = prompt_project,
        .prompt_sources = prompt_sources,
        .spawn_chain = chain,
        .session_config = try sessionConfig(
            arena,
            options,
            policy,
            dev_shell_name,
            instance.context_tokens,
            sandbox_config,
            sandbox_choice.chosen(),
            loaded_instructions.files,
            try contextSources(arena, prompt_project, prompt_sources),
            context_settings,
        ),
        .model = model,
        .model_alias = instance.name,
        .system_prompt = system_prompt,
        .tool_definitions = tool_definitions,
        .memory_dir = if (memory_ready) memory_dir else null,
        .notes_at_start = notes.len,
        .cache_dir = cache_dir,
        .scratch_dir = scratch_dir,
        .scratch_owned = options.scratchpad.len == 0,
        .tasks_dir = tasks_dir,
        .context_tokens = instance.context_tokens,
        .context_policy = context_policy,
        .uncommitted_files = uncommitted_files,
        .approvals = approvals,
        .handovers = handovers,
        .attempt = try arena.dupe(u8, &attempt),
        .audit_sinks = try auditSinks(arena, io, with_sinks, org_bundle, id),
        .audit_login = .{
            .gpa = gpa,
            .data_dir = data_dir,
            .secrets = driver.secrets(),
            .env = env,
        },
        .redact = redaction,
        .redact_values = try brokerRedaction(arena, redaction),
    };
    if (restored_workspace) chock_workspace.checkpoint.discardRestore(arena, io, paths.work);
    return started;
}

fn makeDirAll(io: std.Io, path: []const u8) !void {
    if (path.len == 0) return;
    if (!std.fs.path.isAbsolute(path)) return error.NotAbsolute;
    std.Io.Dir.createDirAbsolute(io, path, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => return,
        error.FileNotFound => {
            const parent = std.fs.path.dirname(path) orelse return err;
            try makeDirAll(io, parent);
            std.Io.Dir.createDirAbsolute(io, path, .default_dir) catch |second| switch (second) {
                error.PathAlreadyExists => return,
                else => return second,
            };
        },
        else => return err,
    };
}

pub fn absoluteDir(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
) std.mem.Allocator.Error![]const u8 {
    if (std.fs.path.isAbsolute(dir)) return dir;

    var here = std.Io.Dir.cwd().openDir(io, ".", .{}) catch return dir;
    defer here.close(io);
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = here.realPath(io, &buffer) catch return dir;

    return std.fs.path.resolve(arena, &.{ buffer[0..length], dir });
}

pub fn dropPathIn(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    session_id: []const u8,
) std.mem.Allocator.Error![]const u8 {
    makeDirAll(io, dir) catch {};
    return try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ dir, session_id });
}

fn resolveStyle(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError!chock_policy.style.Block {
    var diag: ?chock_policy.style.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    return chock_policy.style.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the style block could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the style block could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
}
pub fn spawnChain(options: Options) []const chock_proto.event.SpawnLink {
    return options.parent_chain;
}

pub fn agentRole(options: Options) chock_core.tools.Role {
    return if (chock_broker.review.isArbitrator(options.agent_kind)) .arbitrator else .worker;
}

pub fn languageServerPermitted(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    command: []const []const u8,
) std.mem.Allocator.Error!bool {
    var buffer: [chock_core.lsp_driver.max_action_bytes]u8 = undefined;
    const action = chock_core.lsp_driver.actionInto(&buffer, command) orelse {
        tty.print(
            .warn,
            "chock run: the language server is off: its program cannot be one label of a policy " ++
                "rule, so no rule could have permitted it. The last part of the path has to be " ++
                "letters, digits, hyphen and underscore.\n",
            .{},
        );
        return false;
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.evaluateChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = chock_core.lsp_driver.policy_tool,
        .action = action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    if (decision == .allow) return true;
    tty.detail(
        "chock: the language server is off, because this project's policy answers {t} for {s}\n",
        .{ decision, action },
    );
    return false;
}

pub const Hardening = struct {
    decision: chock_policy.table.Decision,
    rule: chock_policy.hardening.WriteExecute,
};

fn hardeningDecision(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) std.mem.Allocator.Error!Hardening {
    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.evaluateChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = chock_broker.actions.self_asked_tool,
        .action = chock_policy.hardening.jit_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    const rule = chock_policy.hardening.writeExecuteFor(decision);
    if (rule == .relaxed) tty.print(
        .warn,
        "chock: the write and execute rule is off for this session, because this project's " ++
            "policy answers allow for {s}. A page can be writable and executable at the same " ++
            "time, which a run time with a just in time compiler needs. Every other layer is " ++
            "unchanged.\n",
        .{chock_policy.hardening.jit_action},
    );
    return .{ .decision = decision, .rule = rule };
}

comptime {
    var seen = palisade.Sandbox.Guarantees.empty;
    for (layer_names) |named| {
        if (seen.contains(named.guarantee)) @compileError(
            "chock run: two header layers name the same sandbox guarantee",
        );
        seen.insert(named.guarantee);
    }
    if (seen.count() != @typeInfo(palisade.Sandbox.Guarantee).@"enum".field_names.len) @compileError(
        "chock run: a sandbox guarantee has no layer in the header",
    );
}

pub fn reaches(pattern: []const u8, namespace: []const u8) bool {
    return chock_policy.table.patternCovers(pattern, namespace) or
        chock_policy.table.patternCovers(namespace, pattern);
}

pub const TablePolicy = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,

    pub fn decider(self: *TablePolicy) chock_core.mcp.Decider {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Decider.VTable{ .decide = decideFn };

    fn decideFn(ptr: *anyopaque, tool: []const u8, action: []const u8) chock_policy.table.Decision {
        const self: *TablePolicy = @ptrCast(@alignCast(ptr));
        return self.answer(tool, action);
    }

    pub fn answer(
        self: *TablePolicy,
        tool: []const u8,
        action: []const u8,
    ) chock_policy.table.Decision {
        var fault: ?chock_policy.table.ChainFault = null;
        const decision = self.policy.evaluateChain(self.chain, .{
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
        return decision;
    }
};

pub fn policyChain(
    keep: std.mem.Allocator,
    started: *const Started,
    options: Options,
) std.mem.Allocator.Error![]const []const u8 {
    const chain = try keep.alloc([]const u8, started.spawn_chain.len + 1);
    for (started.spawn_chain, chain[0..started.spawn_chain.len]) |link, *slot| {
        slot.* = link.agent_kind;
    }
    chain[started.spawn_chain.len] = options.agent_kind;
    return chain;
}

/// Write the fault into the session log. A turn that threw appended no ending
/// of its own, and a log that stops in the middle of a turn says nothing about
/// why the next message starts a new one.
pub fn noteTurnFault(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    err: anyerror,
) !void {
    var locked = try storage.lock(io);
    defer locked.unlock(io) catch {};
    const detail = try std.fmt.allocPrint(gpa, "the turn ended with {s}", .{@errorName(err)});
    defer gpa.free(detail);
    _ = try locked.append(
        gpa,
        io,
        .{ .session_end = .{ .reason = .errored, .detail = detail } },
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    );
}

fn readMessage(arena: std.mem.Allocator, io: std.Io, options: Options) StartError![]const u8 {
    if (options.message_words.len != 0) {
        return std.mem.join(arena, " ", options.message_words);
    }

    var buffer: [4096]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &buffer);
    const text = reader.interface.allocRemaining(arena, .limited(max_stdin_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => {
            tty.print(
                .err,
                "chock run: the message on standard input is larger than {d} bytes.\n",
                .{max_stdin_bytes},
            );
            return error.Reported;
        },
        error.ReadFailed => {
            tty.print(.err, "chock run: standard input could not be read.\n", .{});
            return error.Reported;
        },
    };
    return std.mem.trim(u8, text, " \t\r\n");
}

fn resolveProject(arena: std.mem.Allocator, io: std.Io, options: Options) StartError![]const u8 {
    if (options.project) |given| {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        var dir = std.Io.Dir.cwd().openDir(io, given, .{}) catch |err| {
            tty.print(.err, "chock run: {s} could not be opened: {s}\n", .{ given, @errorName(err) });
            return error.Reported;
        };
        defer dir.close(io);
        const length = dir.realPath(io, &buffer) catch |err| {
            tty.print(.err, "chock run: {s} has no real path: {s}\n", .{ given, @errorName(err) });
            return error.Reported;
        };
        return arena.dupe(u8, buffer[0..length]);
    }
    return std.process.currentPathAlloc(io, arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(.err, "chock run: the current directory could not be read: {s}\n", .{@errorName(err)});
            return error.Reported;
        },
    };
}

fn chooseSessionId(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    project_root: []const u8,
    options: Options,
) StartError![session_paths.id_length]u8 {
    if (options.session) |given| {
        if (!session_paths.isValidId(given)) {
            tty.print(.err, "chock run: \"{s}\" is not a session identifier.\n", .{given});
            return error.Reported;
        }
        return given[0..session_paths.id_length].*;
    }
    if (options.continue_newest) {
        const newest = session_paths.newestId(arena, io, env, project_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                tty.print(.err, "chock run: the newest session could not be found: {s}\n", .{@errorName(err)});
                return error.Reported;
            },
        };
        return newest orelse {
            tty.print(.err, "chock run: this project has no session to continue.\n", .{});
            return error.Reported;
        };
    }
    return session_paths.newId(io);
}

fn refuseAdoptWithNothingToAdopt(
    gpa: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    id: []const u8,
) StartError!void {
    switch (sessions_cmd.readinessOf(gpa, io, log_path, id)) {
        .ready => return,
        .no_such_session => tty.print(
            .err,
            "chock run: this project has no session {s} to adopt. `chock sessions` lists the " ++
                "sessions it does have.\n",
            .{id},
        ),
        .nothing_to_carry_on => tty.print(
            .err,
            "chock run: session {s} holds nothing to carry on from, so there is no conversation " ++
                "to adopt. Start it with a message instead.\n",
            .{id},
        ),
        .running => tty.print(
            .err,
            "chock run: session {s} is running now. The process that holds its log's lock owns " ++
                "it, and ownership is not taken from a session that is still using it.\n",
            .{id},
        ),
        .unknown => tty.print(
            .err,
            "chock run: session {s} could not be read, or its lock could not be tested, so it " ++
                "was not adopted.\n",
            .{id},
        ),
    }
    return error.Reported;
}

pub const busy_detail = "another process took the session's log lock first, so it owns that session " ++
    "now. Nothing was lost: the log is whole, and `chock sessions` says who is running.";

fn projectKind(io: std.Io, project_root: []const u8) chock_core.prompt.Project {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const build_zig = std.fmt.bufPrint(&buffer, "{s}/build.zig", .{project_root}) catch return .{};
    _ = std.Io.Dir.cwd().statFile(io, build_zig, .{}) catch return .{};
    return .{ .kind = "Zig", .build_command = "zig build test" };
}

const testing = std.testing;

test "project configuration readers preserve allocation failure" {
    const gpa = testing.allocator;

    var instructions_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        projectNamedInstructions(instructions_allocator.allocator(), testing.io, "/project"),
    );

    var hooks_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        projectHooks(hooks_allocator.allocator(), testing.io, "/project"),
    );

    var dirs_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        projectDirs(dirs_allocator.allocator(), testing.io, "/project", .skills),
    );
}

test "--adopt takes over a session that exists, and refuses every shape that is not that" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try testing.expect(!(try parseOptions(arena, &.{"a message"})).adopt);
    try testing.expect((try parseOptions(arena, &.{ "--adopt", "--session", id })).adopt);
    try testing.expect((try parseOptions(arena, &.{ "--adopt", "--continue" })).adopt);
    try testing.expectEqual(
        @as(usize, 0),
        (try parseOptions(arena, &.{ "--adopt", "--session", id })).message_words.len,
    );

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--adopt"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--session") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "--continue") != null);

    said.clear();
    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--adopt", "--session", id, "and", "also", "this" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "takes no message") != null);
    try testing.expectEqualStrings("", said.out());
}

test "--base-commit only starts a clean new session" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = try parseOptions(arena, &.{ "--base-commit", "abc123", "do it" });
    try testing.expectEqualStrings("abc123", parsed.base_commit.?);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(arena, &.{ "--base-commit", "abc123", "--allow-dirty", "do it" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "starts a clean new session") != null);
}

test "a session that finished but whose work was refused does not exit zero" {
    const quiet = ShippingReport{};
    try testing.expectEqual(Exit.refused, exitWithApply(.finished, .refused, &quiet));
    try testing.expectEqual(Exit.faulted, exitWithApply(.finished, .failed, &quiet));

    try testing.expectEqual(Exit.faulted, exitWithApply(.finished, .uncommitted, &quiet));

    try testing.expectEqual(Exit.finished, exitWithApply(.finished, .nothing_to_apply, &quiet));
    try testing.expectEqual(Exit.finished, exitWithApply(.finished, .landed, &quiet));

    for ([_]Exit{ .faulted, .budget, .no_progress, .turn_limit, .refused }) |session_exit| {
        for ([_]Applied{ .nothing_to_apply, .landed, .refused, .failed, .uncommitted }) |applied| {
            try testing.expectEqual(session_exit, exitWithApply(session_exit, applied, &quiet));
        }
    }

    var lost = ShippingReport{};
    lost.add(.{ .name = "/var/audit/chock/01JQ.jsonl", .required = true, .health = .{
        .delivered = 2,
        .faults = 1,
        .first_fault = error.ConnectionRefused,
        .stalled_at = 96,
    } });
    try testing.expectEqual(Exit.audit_gap, exitWithApply(.finished, .landed, &lost));
    try testing.expectEqual(Exit.audit_gap, exitWithApply(.finished, .nothing_to_apply, &lost));
    try testing.expectEqual(Exit.refused, exitWithApply(.finished, .refused, &lost));
    try testing.expectEqual(Exit.faulted, exitWithApply(.faulted, .landed, &lost));
}

test "the question a git subcommand asks names the act, the tool that ran it, and the effect" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arbitrator = CountingArbiter{ .permitted = false };
    var inner = CountingToolRunner{};
    const result = try driveGitRunner(
        gpa,
        io,
        &arbitrator,
        &inner,
        "{\"argv\":[\"git\",\"push\",\"origin\",\"main\"]}",
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqual(@as(usize, 1), arbitrator.asks);
    try testing.expectEqualStrings("git.push", arbitrator.action.read());
    try testing.expectEqualStrings("run_command", arbitrator.tool.read());
    try testing.expectEqualStrings("git", arbitrator.source.read());
    try testing.expect(std.mem.indexOf(
        u8,
        arbitrator.detail.read(),
        "real git runs inside the sandbox",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "git.push") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "refused_by_user") != null);
    try testing.expectEqual(@as(usize, 0), inner.calls);
}

test "an approved networked git command that cannot identify or arm its remote is refused" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"fetch\",\"origin\"]}",
        "{\"argv\":[\"git\",\"pull\"]}",
        "{\"argv\":[\"git\",\"clone\",\"https://example.invalid/x.git\"]}",
        "{\"argv\":[\"git\",\"-C\",\"sub\",\"fetch\"]}",
        "{\"argv\":[\"git\",\"-C\",\"x\",\"push\"]}",
        "{\"argv\":[\"git\",\"--git-dir=x/.git\",\"ls-remote\",\"origin\"]}",
        "{\"argv\":[\"git\",\"push\",\"--repo=ssh://h/o.git\",\"origin\"]}",
        "{\"argv\":[\"git\",\"push\",\"--receive-pack=cmd\",\"origin\"]}",
        "{\"argv\":[\"git\",\"fetch\",\"--upload-pack=cmd\",\"origin\"]}",
    }) |arguments| {
        var arbitrator = CountingArbiter{ .permitted = true };
        var inner = CountingToolRunner{};
        const result = try driveGitRunner(gpa, io, &arbitrator, &inner, arguments);
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 1), arbitrator.asks);
        try testing.expectEqual(@as(usize, 0), inner.calls);
        try testing.expect(result.is_error);
        try testing.expect(std.mem.indexOf(u8, result.output, "not run") != null);
        try testing.expect(std.mem.indexOf(u8, result.output, "has no network") == null);
    }
}

test "an approved push with no way to hold a credential is refused loudly, never run" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arbitrator = CountingArbiter{ .permitted = true };
    var inner = CountingToolRunner{};
    const result = try driveGitRunner(
        gpa,
        io,
        &arbitrator,
        &inner,
        "{\"argv\":[\"git\",\"push\",\"origin\",\"main\"]}",
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqual(@as(usize, 1), arbitrator.asks);
    try testing.expectEqual(@as(usize, 0), inner.calls);
    try testing.expect(result.is_error);
    try testing.expect(std.mem.indexOf(u8, result.output, "no way to hold a credential") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "not a refusal") != null);
}

test "an approved workspace subcommand reaches the real git, git commit included" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"add\",\"-A\"]}",
        "{\"argv\":[\"git\",\"commit\",\"-m\",\"the work\"]}",
        "{\"argv\":[\"git\",\"checkout\",\"-b\",\"topic\"]}",
        "{\"argv\":[\"git\",\"branch\",\"-D\",\"topic\"]}",
    }) |arguments| {
        var arbitrator = CountingArbiter{ .permitted = true };
        var inner = CountingToolRunner{};
        const result = try driveGitRunner(gpa, io, &arbitrator, &inner, arguments);
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 1), arbitrator.asks);
        try testing.expectEqual(@as(usize, 1), inner.calls);
        try testing.expect(!result.is_error);
    }
}

test "a project with no chock.zon answers allow for git commit and ask for a push" {
    const gpa = testing.allocator;

    const empty: [:0]const u8 = ".{}";
    const policy = try chock_policy.table.Table.parse(gpa, empty, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    const key = struct {
        fn of(action: []const u8) chock_policy.table.Key {
            return .{
                .agent_kind = "main",
                .model = "test-model",
                .tool = "run_command",
                .action = action,
            };
        }
    };

    for ([_][]const u8{
        "git.add",
        "git.commit",
        "git.checkout",
        "git.branch",
        "git.branch.delete",
        "git.merge",
        "git.rebase",
        "git.reset",
        "git.stash",
        "git.worktree",
    }) |action| {
        try testing.expectEqual(
            chock_policy.table.Decision.allow,
            policy.evaluateKindAlone(key.of(action)),
        );
    }

    try testing.expectEqual(
        chock_policy.table.Decision.deny,
        policy.evaluateKindAlone(key.of("git.push")),
    );

    for ([_][]const u8{
        "git.clone",
        "git.fetch",
        "git.pull",
        "git.ls-remote",
        chock_broker.git_shim.unreadable_action,
        "git.frobnicate",
    }) |action| {
        try testing.expectEqual(
            chock_policy.table.Decision.ask,
            policy.evaluateKindAlone(key.of(action)),
        );
    }

    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        policy.evaluateKindAlone(key.of("call.write_file")),
    );
    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        policy.evaluateKindAlone(key.of("call.edit_file")),
    );
    try testing.expectEqual(
        chock_policy.table.Decision.ask,
        policy.evaluateKindAlone(key.of("file.write")),
    );
}

const own_source = @embedFile("run.zig");

fn callAt(pattern: []const u8) error{CallIsGone}!usize {
    return std.mem.indexOf(u8, own_source, pattern) orelse error.CallIsGone;
}

test "the guest is forked before the provider configuration is read" {
    const forked = try callAt("forkOwnGuest(");
    const credential = try callAt("chock_auth.config.load(");
    try testing.expect(forked < credential);

    const checked = try callAt("try refuseGuestOverChockOwn(");
    try testing.expect(checked < forked);
}

test "the write and execute rule is on unless this project's policy says allow" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expectEqualStrings("sandbox.jit", chock_policy.hardening.jit_action);

    var said: tty.Capture = undefined;
    said.start(std.testing.io, gpa);
    defer said.stop(std.testing.io);

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);
    const kept = try hardeningDecision(arena, empty, &.{}, "main", "a-model");
    try std.testing.expectEqual(chock_policy.table.Decision.ask, kept.decision);
    try std.testing.expectEqual(chock_policy.hardening.WriteExecute.strict, kept.rule);
    try std.testing.expectEqualStrings("", said.err());

    const allowed = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "sandbox.jit", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allowed);
    const given_up = try hardeningDecision(arena, allowed, &.{}, "main", "a-model");
    try std.testing.expectEqual(chock_policy.hardening.WriteExecute.relaxed, given_up.rule);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "sandbox.jit") != null);
    try std.testing.expectEqualStrings("", said.out());

    said.clear();
    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = chock_policy.hardening.jit_action, .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "sandbox.jit", .decision = .allow },
        \\} } }
    , &org_rules, null);
    defer chock_policy.table.Table.destroy(arena, under_org);
    const refused = try hardeningDecision(arena, under_org, &.{}, "main", "a-model");
    try std.testing.expectEqual(chock_policy.table.Decision.deny, refused.decision);
    try std.testing.expectEqual(chock_policy.hardening.WriteExecute.strict, refused.rule);
    try std.testing.expectEqualStrings("", said.err());

    const child_only = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .agent_kind = "reviewer", .action = "sandbox.jit", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, child_only);
    const chain = [_]chock_proto.event.SpawnLink{.{ .agent_kind = "main", .reason = "review it" }};
    const child = try hardeningDecision(arena, child_only, &chain, "reviewer", "a-model");
    try std.testing.expectEqual(chock_policy.hardening.WriteExecute.strict, child.rule);
}

test "a promise the session made reaches the end of session approval, out of the log" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allows_the_apply = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "workspace.apply", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allows_the_apply);

    var backing = try chock_proto.storage.Memory.init(gpa, "01PROMISE");
    const storage = backing.storage();
    defer storage.close(io);
    {
        var writing = try storage.lock(io);
        _ = try writing.append(gpa, io, .{ .policy_self = .{ .restrictions = &.{.{
            .action = "workspace.apply",
            .ceiling = .deny,
            .reason = "the user asked me to read this project and change nothing",
        }} } }, 1);
        _ = try writing.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 2);
        try writing.unlock(io);
    }

    var session = chock_proto.state.Session.init(gpa);
    defer session.deinit();
    foldSession(gpa, io, storage, &session);
    try std.testing.expectEqual(@as(usize, 1), session.self_policy.restrictions.items.len);

    const promised = try chock_core.self_policy.restrictionsFrom(
        arena,
        session.self_policy.restrictions.items,
    );

    var locked = try storage.lock(io);
    defer locked.unlock(io) catch {};
    const broker = chock_broker.Broker{
        .policy = allows_the_apply,
        .waiter = chock_broker.Broker.SystemWaiter.waiter(),
    };
    const ask = chock_broker.Broker.Request{
        .action = "workspace.apply",
        .summary = "move 3 objects and the ref refs/chock/01PROMISE",
        .detail = "a1b2c3 the change\n",
        .reason = "the session made a commit",
        .agent_kind = "main",
        .model_alias = "main",
        .tool = "request_action",
        .tool_call_id = "",
        .timeout_ms = 0,
        .self_policy = promised,
    };

    const outcome = try broker.request(gpa, io, storage, &locked, ask, null);
    try std.testing.expectEqual(chock_broker.Broker.Outcome.denied_by_policy, outcome);
    try std.testing.expect(!outcome.permits());

    var without = ask;
    without.self_policy = &.{};
    try std.testing.expectEqual(
        chock_broker.Broker.Outcome.allowed_by_policy,
        try broker.request(gpa, io, storage, &locked, without, null),
    );
}

test "the end of session approval waits for a person, and agent_then_human can therefore run" {
    try std.testing.expect(approval.timeoutMs(true) > 0);
    try std.testing.expectEqual(chock_broker.Broker.default_timeout_ms, approval.timeoutMs(true));

    try std.testing.expectEqual(@as(i64, 0), approval.timeoutMs(false));
}

test "a session with a display asks in it, and never at the prompt as well" {
    try std.testing.expectEqual(.display, asksHere(true, true));
    try std.testing.expectEqual(.display, asksHere(true, false));
    try std.testing.expectEqual(.terminal, asksHere(false, true));
    try std.testing.expectEqual(.nobody, asksHere(false, false));

    try std.testing.expect(chock_broker.socket.timeoutMs(true, 0) > 0);
    try std.testing.expectEqual(@as(i64, 0), chock_broker.socket.timeoutMs(false, 0));
}

test "a package is named by its flake and its attribute, or by an attribute alone" {
    const nixpkgs = packageRequest("nixpkgs#zig_0_17", .{}).?;
    try testing.expectEqualStrings("nixpkgs", nixpkgs.registry);
    try testing.expectEqualStrings("zig_0_17", nixpkgs.program);

    const bare = packageRequest("ripgrep", .{}).?;
    try testing.expectEqualStrings(chock_nix.provision.default_registry, bare.registry);
    try testing.expectEqualStrings("ripgrep", bare.program);

    const remote = packageRequest("github:NixOS/nixpkgs#zig", .{}).?;
    try testing.expectEqualStrings("github:NixOS/nixpkgs", remote.registry);
    try testing.expectEqualStrings("zig", remote.program);

    try testing.expectEqual(@as(?chock_nix.provision.Request, null), packageRequest("#zig", .{}));
    try testing.expectEqual(@as(?chock_nix.provision.Request, null), packageRequest("nixpkgs#", .{}));
}

test "--with is repeatable and adds to what the project names" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const asked = (try readOptions(arena, &.{
        "--with",      "nixpkgs#zig_0_17",
        "--with",      "ripgrep",
        "--dev-shell", "ci",
        "--",          "do the thing",
    })).?;
    try testing.expectEqual(@as(usize, 2), asked.packages.len);
    try testing.expectEqualStrings("nixpkgs#zig_0_17", asked.packages[0]);
    try testing.expectEqualStrings("ripgrep", asked.packages[1]);
    try testing.expectEqualStrings("ci", asked.dev_shell.?);

    const quiet = (try readOptions(arena, &.{ "--", "nothing named" })).?;
    try testing.expectEqual(@as(usize, 0), quiet.packages.len);
}

test "the advice for a policy deny reaches the observer once per action, however often it is refused" {
    const gpa = testing.allocator;
    var recording = RecordingObserver{ .gpa = gpa };
    defer recording.deinit();
    var advised = Advised{};
    defer advised.deinit(gpa);

    const watching = recording.observer();
    advised.tell(gpa, watching, "git.push");
    advised.tell(gpa, watching, "git.push");
    advised.tell(gpa, watching, "git.push");
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, recording.said.items, "notice "));
    try testing.expect(std.mem.indexOf(u8, recording.said.items, "--policy-rule git.push=ask") != null);

    advised.tell(gpa, watching, "git.gc");
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, recording.said.items, "notice "));
}

test "an org bundle can stop every project starting a language server" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const zls: []const []const u8 = &.{"/nix/store/aaa/bin/zls"};

    const own = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, own);
    try testing.expect(try languageServerPermitted(arena, own, &.{}, "main", "a-model", zls));

    const bundle: []const chock_policy.table.Rule = &.{
        .{ .action = "lsp.*", .decision = .deny },
    };
    const under = try chock_policy.table.Table.parseUnder(arena, ".{}", bundle, null);
    defer chock_policy.table.Table.destroy(arena, under);
    try testing.expect(!try languageServerPermitted(arena, under, &.{}, "main", "a-model", zls));

    const only_zls: []const chock_policy.table.Rule = &.{
        .{ .action = "lsp.*", .decision = .deny },
        .{ .action = "lsp.zls", .decision = .allow },
    };
    const picked = try chock_policy.table.Table.parseUnder(arena, ".{}", only_zls, null);
    defer chock_policy.table.Table.destroy(arena, picked);
    try testing.expect(try languageServerPermitted(arena, picked, &.{}, "main", "a-model", zls));
    try testing.expect(!try languageServerPermitted(
        arena,
        picked,
        &.{},
        "main",
        "a-model",
        &.{"/usr/bin/rust-analyzer"},
    ));
}

test "a language server whose program cannot be named in a rule does not start" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const own = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, own);

    try testing.expect(!try languageServerPermitted(
        arena,
        own,
        &.{},
        "main",
        "a-model",
        &.{"/opt/weird/node.js"},
    ));
    try testing.expect(std.mem.indexOf(u8, said.err(), "cannot be one label") != null);
}

test "a pattern reaches a server's namespace from either side, and another's from neither" {
    var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
    const github = chock_core.mcp.namespaceInto(&buffer, "github").?;

    try testing.expect(reaches("mcp.*", github));
    try testing.expect(reaches("mcp.github.*", github));
    try testing.expect(reaches("mcp.github.tool.create_issue", github));

    try testing.expect(!reaches("mcp.time.*", github));
    try testing.expect(!reaches("exec.path.gh", github));
    try testing.expect(!reaches("exec.*", github));
}

test "a relative path reaching makeDirAll is refused by name and never asserted" {
    try testing.expectError(error.NotAbsolute, makeDirAll(testing.io, "relative/path"));
    try testing.expectError(error.NotAbsolute, makeDirAll(testing.io, "."));

    try makeDirAll(testing.io, "");
}

test "one locked handle reaches every asker, and one that missed it runs nothing" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var server_host = ProbeHost{ .text = "the server answered", .is_error = false };
    var mcp_state = McpState.init(gpa);
    defer mcp_state.deinit(io);
    var server = chock_core.mcp.Server{ .name = "probe", .host = server_host.host() };
    mcp_state.session.servers = @as(*[1]chock_core.mcp.Server, &server);

    var plugin_probe = PluginProbeHost{ .text = "the plugin answered", .is_error = false };
    var plugin_state = PluginState.init(gpa);
    defer plugin_state.deinit(io);

    var policy = AllowEverything{};
    try mcp_state.session.admit(&server, &.{.{ .name = "server_tool" }}, policy.decider());
    _ = try plugin_state.session.admit("hello", .{
        .name = "written by the author",
        .version = .{ .major = 1, .minor = 0, .patch = 0 },
        .chock_version = .{ .min = .{ .major = 0, .minor = 1, .patch = 0 } },
        .author = "somebody",
        .tools = &.{.{ .name = "plugin_tool" }},
    }, policy.decider());
    var loaded = [_]chock_core.plugin.Loaded{.{ .name = "hello", .host = plugin_probe.host() }};
    plugin_state.session.plugins = &loaded;

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    mcp_state.session.asker = .{ .arbiter = log.asker().arbiter };
    plugin_state.session.asker = .{ .arbiter = log.asker().arbiter };

    var inner = CountingToolRunner{};
    var tool_secrets = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = undefined,
        .block = .{},
        .asker = .{ .arbiter = log.asker().arbiter },
    };
    var git_aware = GitToolRunner{ .inner = tool_secrets.runner(), .asker = .{ .arbiter = log.asker().arbiter } };
    var mcp_aware = McpToolRunner{ .inner = git_aware.runner(), .state = &mcp_state };
    var plugin_aware = PluginToolRunner{ .inner = mcp_aware.runner(), .state = &plugin_state };

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var context = chock_core.tools.Context{};
    var mounts = SessionMounts{ .arena = gpa, .context = &context, .tool_env = &tool_env };
    var nix_build = NixBuildToolRunner{
        .inner = inner.runner(),
        .settings = null,
        .arena = gpa,
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
        .session_call = .{ .config = .{
            .root = "/",
            .cwd = "/",
            .env = &.{},
            .mounts = &.{},
            .rules = &.{},
        } },
        .asker = .{ .arbiter = log.asker().arbiter },
    };

    for ([_][]const u8{ "server_tool", "plugin_tool" }) |name| {
        const early = try plugin_aware.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = name,
            .arguments = "{}",
        }, "");
        defer gpa.free(early.call_id);
        defer gpa.free(early.output);
        try std.testing.expect(early.is_error);
        try std.testing.expect(std.mem.indexOf(
            u8,
            early.output,
            chock_core.arbiter.not_asked.outcome,
        ) != null);
    }
    {
        const early = try plugin_aware.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = "run_command",
            .arguments = "{\"argv\":[\"git\",\"add\",\"-A\"]}",
        }, "");
        defer gpa.free(early.call_id);
        defer gpa.free(early.output);
        try std.testing.expect(early.is_error);
        try std.testing.expect(std.mem.indexOf(
            u8,
            early.output,
            chock_core.arbiter.not_asked.outcome,
        ) != null);
    }
    try std.testing.expectEqual(@as(usize, 0), server_host.calls);
    try std.testing.expectEqual(@as(usize, 0), plugin_probe.calls);
    try std.testing.expectEqual(@as(usize, 0), inner.calls);

    try std.testing.expect(nix_build.asker.?.locked == null);
    try std.testing.expect(tool_secrets.asker.?.locked == null);

    giveLockedToAskers(
        &mcp_state,
        &plugin_state.session,
        &git_aware,
        &nix_build,
        &tool_secrets,
        &log.locked,
    );
    try std.testing.expect(nix_build.asker.?.locked != null);
    try std.testing.expect(tool_secrets.asker.?.locked != null);

    const from_server = try plugin_aware.runner().dispatch(gpa, io, .{
        .call_id = "call2",
        .tool = "server_tool",
        .arguments = "{}",
    }, "");
    defer gpa.free(from_server.call_id);
    defer gpa.free(from_server.output);
    try std.testing.expectEqualStrings("the server answered", from_server.output);

    const from_plugin = try plugin_aware.runner().dispatch(gpa, io, .{
        .call_id = "call3",
        .tool = "plugin_tool",
        .arguments = "{}",
    }, "");
    defer gpa.free(from_plugin.call_id);
    defer gpa.free(from_plugin.output);
    try std.testing.expectEqualStrings("the plugin answered", from_plugin.output);

    const from_git = try plugin_aware.runner().dispatch(gpa, io, .{
        .call_id = "call4",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"git\",\"add\",\"-A\"]}",
    }, "");
    defer gpa.free(from_git.call_id);
    defer gpa.free(from_git.output);
    try std.testing.expect(!from_git.is_error);
    try std.testing.expectEqualStrings("the real git ran", from_git.output);

    try std.testing.expectEqual(@as(usize, 1), server_host.calls);
    try std.testing.expectEqual(@as(usize, 1), plugin_probe.calls);
    try std.testing.expectEqual(@as(usize, 1), inner.calls);
}
