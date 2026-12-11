//! `chock run`: one agent session against the project in the current directory, from the command line, with no interface.
//! The run has three phases, each using the `std.Io` its own job needs.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");
const oauth_mcp = @import("oauth-mcp");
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
const vmm = @import("chock-vmm");

const subagent = chock_core.subagent;

const approval = @import("approval.zig");
const audit_sink = @import("audit_sink.zig");
const ast_engine = @import("ast_engine.zig");
const clock = @import("clock.zig");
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
const exitFor = @import("main.zig").exitFor;
const plugin_process = @import("plugin-host.zig");
const guest_limits = @import("guest_limits.zig");

const usage_text =
    \\Usage: chock run [options] [message...]
    \\
    \\With no message on the command line, the message is read from standard input.
    \\
    \\Options:
    \\  --provider <name>   The provider instance to talk to, by its name in the
    \\                      configuration. Defaults to .defaults.provider, or to the
    \\                      only instance when the configuration has exactly one.
    \\  --model <id>        The model on the wire. Defaults to .defaults.model.
    \\  --project <dir>     The project. Defaults to the current directory.
    \\  --base-commit <id>  Start a new Git workspace at this exact commit.
    \\  --allow-dirty       Copy the project's uncommitted work into the workspace.
    \\                      Without this the agent sees the committed state.
    \\  --dev-shell <name>  The devShells attribute the tool environment comes
    \\                      from, for this run. A name that holds a flake of its
    \\                      own, such as nixpkgs#zig_0_17, is taken as it is and
    \\                      needs no flake.nix in the project. Defaults to
    \\                      .nix.dev_shell, and to what `nix develop` takes when
    \\                      neither names one.
    \\  --with <package>    Put this package in the session's toolchain, as
    \\                      nixpkgs#zig_0_17 or a bare name in the default
    \\                      registry. It is built with nix before the session
    \\                      starts. Repeatable, and added to .nix.packages.
    \\  --policy-rule <r>   One policy rule, written <action>=<decision>. It
    \\                      answers instead of the project's chock.zon, and the
    \\                      org bundle still holds it. Repeatable.
    \\  --continue          Continue the newest session of this project.
    \\  --session <id>      Continue this session.
    \\  --adopt             Become the owner of a session that already exists and
    \\                      carry on from what its log holds, with no new message.
    \\                      Needs --session or --continue. This is what
    \\                      `chock detach` asks the daemon to do.
    \\  --agent-kind <kind> The agent kind that selects the policy. Defaults to "main".
    \\  --instructions <path>
    \\                      Read this file and put it in the prompt as instructions
    \\                      for this session. Give it more than once for more than
    \\                      one file. The agent is told a person named the file on
    \\                      the command line, so it weighs it as your own words and
    \\                      not as the project's. It adds to AGENTS.md rather than
    \\                      replacing it, and a file that cannot be read stops the
    \\                      session.
    \\  --org-bundle <path> Use this org policy bundle instead of the one this
    \\                      installation holds. The bundle is the layer above
    \\                      chock.zon, and chock.zon may only narrow it. A bundle
    \\                      that has already expired is refused here; one already
    \\                      installed keeps binding whatever its date says.
    \\  --max-turns <n>     Stop after this many turns. Off by default: a session
    \\                      runs until the agent is done, and stops on its own when
    \\                      it repeats the same call over and over.
    \\  --no-notices        Do not tell the agent what the harness knows: the time,
    \\                      the task restated, a call it has already made, a file it
    \\                      has already read, the budget, and the work it cannot see.
    \\                      For measuring whether any of that helps.
    \\  --export-dir <dir>  Ship the session log into this directory as it is
    \\                      written, one file per session. The file is byte for byte
    \\                      the log, so `chock sessions verify` reads it there too.
    \\  --export-syslog <path>
    \\                      Ship each line of the log to this unix datagram socket as
    \\                      an RFC 5424 message. Usually /dev/log on Linux and
    \\                      /var/run/syslog on Darwin. A syslog message is not a copy
    \\                      of the log: use --export-dir for one that verifies.
    \\  --export-url <url>  Ship each line of the log to this platform as it is written,
    \\                      with the token of the login this machine holds there. The
    \\                      address must be https, and the platform keeps what it took,
    \\                      so a session that stops is sent only what is missing.
    \\                      An org policy bundle can require a sink of any of these kinds.
    \\                      These options add to what it requires and can remove
    \\                      none of it. A required sink that this machine cannot
    \\                      reach does not stop the session; it is said at the start
    \\                      and again at the end, and a gap that is still open when
    \\                      the session ends exits 9.
    \\  --output <format>   Write human output (the default), one versioned JSON
    \\                      result, or live JSONL events followed by that result.
    \\                      JSON modes never prompt and fail closed.
    \\  --eval-record <path>
    \\                      Record redacted provider and tool exchanges for replay.
    \\  --eval-replay <path>
    \\                      Use only the captured exchanges; any mismatch fails closed.
    \\
++ tty.options_text;

const max_stdin_bytes: usize = 4 * 1024 * 1024;

const shown_result_bytes: usize = 800;

const Options = struct {
    provider: ?[]const u8 = null,
    model: ?[]const u8 = null,
    project: ?[]const u8 = null,
    base_commit: ?[]const u8 = null,
    session: ?[]const u8 = null,
    agent_kind: []const u8 = "main",
    org_bundle: ?[]const u8 = null,
    instructions: []const []const u8 = &.{},
    max_turns: ?usize = null,
    dev_shell: ?[]const u8 = null,
    packages: []const []const u8 = &.{},
    policy_rules: []const chock_policy.table.Rule = &.{},
    continue_newest: bool = false,
    adopt: bool = false,
    guest: ?[]const u8 = null,
    allow_dirty: bool = false,
    no_notices: bool = false,
    output: Output = .human,
    export_dir: ?[]const u8 = null,
    export_syslog: ?[]const u8 = null,
    export_url: ?[]const u8 = null,
    eval_record: ?[]const u8 = null,
    eval_replay: ?[]const u8 = null,
    parent_session: []const u8 = "",
    parent_chain: []const chock_proto.event.SpawnLink = &.{},
    scratchpad: []const u8 = "",
    max_cost: ?f64 = null,
    currency: []const u8 = "",
    message_words: []const []const u8 = &.{},
    /// Set only by the daemon after resolving an authenticated login token.
    author_identity_id: ?[]const u8 = null,
    /// A turn the daemon runs for somebody at a browser, rather than one a
    /// person started on this machine.
    daemon_hosted: bool = false,
    /// Replaces the host user's config only for an ACL-authorized daemon turn.
    daemon_provider: ?DaemonProvider = null,
    /// A client-hosted worker may obtain agent questions from a remote session
    /// channel instead of this process's terminal.
    worker_asker: ?chock_core.ask.Asker = null,
    display: ?Display = null,
    help_wanted: bool = false,
};

const Output = enum { human, json, jsonl };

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

const ForkRequest = struct { at: ?u64 };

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

pub fn readOptions(arena: std.mem.Allocator, args: []const []const u8) !?Options {
    return parseOptions(arena, args) catch |err| switch (err) {
        error.HelpWanted => help: {
            tty.out(.plain, "{s}", .{usage_text});
            var asked = Options{};
            asked.help_wanted = true;
            break :help asked;
        },
        error.BadArguments => null,
        else => |e| return e,
    };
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

const Applied = enum {
    nothing_to_apply,
    uncommitted,
    landed,
    refused,
    failed,
};

const RunResultUsage = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    cache_creation_input_tokens: u64 = 0,
    cache_read_input_tokens: u64 = 0,
    turns: u64 = 0,
    cost: ?f64 = null,
    currency: ?[]const u8 = null,
};

const RunResultWorkspace = struct {
    outcome: Applied,
    changed_files: []const []const u8 = &.{},
};

const RunResultApprovals = struct {
    requested: u64 = 0,
    approved: u64 = 0,
    refused: u64 = 0,
    unanswered: u64 = 0,
};

const RunResult = struct {
    schema: []const u8 = "chock.run-result",
    version: u32 = 1,
    session_id: ?[]const u8,
    status: Exit,
    exit_code: u8,
    final_answer: ?[]const u8,
    usage: RunResultUsage = .{},
    approvals: RunResultApprovals = .{},
    workspace: RunResultWorkspace,
    audit_log: ?[]const u8,
};

const RunResultFold = struct {
    answer: ?[]const u8 = null,
    usage: RunResultUsage = .{},
    approvals: RunResultApprovals = .{},
    changed_files: []const []const u8 = &.{},
};

fn writeRunResult(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: ?std.Io,
    started: ?*const Started,
    exit: Exit,
    applied: Applied,
    output: Output,
    streamed_event: ?u64,
) void {
    if (output == .jsonl and io != null and started != null) {
        finishRunEvents(gpa, io.?, started.?, streamed_event);
    }
    const folded = if (io != null and started != null)
        foldRunResult(arena, gpa, io.?, started.?.paths.log, started.?.session_id) catch RunResultFold{}
    else
        RunResultFold{};
    const result = RunResult{
        .session_id = if (started) |one| one.session_id else null,
        .status = exit,
        .exit_code = exit.code(),
        .final_answer = folded.answer,
        .usage = folded.usage,
        .approvals = folded.approvals,
        .workspace = .{
            .outcome = applied,
            .changed_files = folded.changed_files,
        },
        .audit_log = if (started) |one| one.paths.log else null,
    };
    const encoded = std.json.Stringify.valueAlloc(arena, result, .{}) catch return;
    _ = tty.writeMachineOut(encoded);
    _ = tty.writeMachineOut("\n");
}

fn foldRunResult(
    arena: std.mem.Allocator,
    scratch: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    session_id: []const u8,
) !RunResultFold {
    var log = try chock_proto.log.Log.open(io, log_path, session_id);
    defer log.close(io);
    var replay = try log.replayFrom(scratch, io, 0);
    defer replay.deinit();

    var answer: ?[]const u8 = null;
    var spend = chock_proto.state.Spend{};
    var approvals = RunResultApprovals{};
    var files: std.ArrayList([]const u8) = .empty;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .message => |message| if (message.role == .assistant) {
                var text: std.ArrayList(u8) = .empty;
                for (message.content) |part| switch (part) {
                    .text => |one| try text.appendSlice(arena, one),
                    else => {},
                };
                if (text.items.len != 0) answer = try arena.dupe(u8, text.items);
            },
            .usage => |usage| {
                var owned = usage;
                if (usage.cost == .known) owned.cost = .{ .known = .{
                    .value = usage.cost.known.value,
                    .currency = try arena.dupe(u8, usage.cost.known.currency),
                } };
                spend.add(owned);
            },
            .approval_request => approvals.requested += 1,
            .approval_response => |response| {
                switch (response.decision) {
                    .allowed_by_policy,
                    .approved_by_user,
                    .approved_by_user_for_session,
                    .approved_by_review,
                    => approvals.approved += 1,
                    .denied_by_policy,
                    .refused_by_user,
                    .expired,
                    .refused_by_review,
                    .review_unavailable,
                    .unknown,
                    => approvals.refused += 1,
                }
            },
            .diff => |diff| {
                var seen = false;
                for (files.items) |path| {
                    if (std.mem.eql(u8, path, diff.path)) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) try files.append(arena, try arena.dupe(u8, diff.path));
            },
            else => {},
        }
    }
    std.mem.sort([]const u8, files.items, {}, struct {
        fn lessThan(_: void, left: []const u8, right: []const u8) bool {
            return std.mem.order(u8, left, right) == .lt;
        }
    }.lessThan);
    const answered = approvals.approved + approvals.refused;
    approvals.unanswered = approvals.requested -| answered;
    return .{
        .answer = answer,
        .usage = .{
            .input_tokens = spend.input_tokens,
            .output_tokens = spend.output_tokens,
            .cache_creation_input_tokens = spend.cache_creation_input_tokens,
            .cache_read_input_tokens = spend.cache_read_input_tokens,
            .turns = spend.turns,
            .cost = if (spend.enforceable()) spend.amount else null,
            .currency = if (spend.enforceable() and spend.currency.len != 0) spend.currency else null,
        },
        .approvals = approvals,
        .changed_files = try files.toOwnedSlice(arena),
    };
}

const Cleanup = enum {
    remove,
    keep,
    hand_on,
};

fn cleanupFor(session_exit: ?Exit, applied: Applied) Cleanup {
    const ended = session_exit orelse return .keep;
    if (ended == .handed_over) return .hand_on;
    if (ended != .finished) return .keep;
    return switch (applied) {
        .nothing_to_apply, .landed => .remove,
        .uncommitted, .refused, .failed => .keep,
    };
}

fn releaseOnFailure(adopted: bool) Cleanup {
    return if (adopted) .keep else .remove;
}

fn handedOver(outcome: anyerror!Exit) bool {
    const ended = outcome catch return false;
    return ended == .handed_over;
}

fn takeDownWorkspace(
    workspace: *chock_workspace.Workspace,
    cleanup: Cleanup,
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    scratch_path: []const u8,
) void {
    var close_diag: ?chock_workspace.Diagnostic = null;
    switch (cleanup) {
        .remove => workspace.close(arena, io, env, &close_diag) catch |err| {
            if (close_diag) |*fault| {
                tty.print(.err, "chock run: the workspace at {s} could not be removed: {f}\n", .{
                    scratch_path,
                    fault,
                });
            } else {
                tty.print(.err, "chock run: the workspace at {s} could not be removed: {s}\n", .{
                    scratch_path,
                    @errorName(err),
                });
            }
        },
        .keep => {
            reportKeptWorkspace(workspace.workPath());
            workspace.keep(arena);
        },
        .hand_on => {
            tty.detail("chock run: the workspace stays for the next owner: {s}\n", .{workspace.workPath()});
            workspace.keep(arena);
        },
    }
}

fn reportKeptWorkspace(path: []const u8) void {
    tty.print(
        .warn,
        "chock run: this session did not end cleanly, so its workspace is kept:\n" ++
            "           {s}\n" ++
            "chock run: whatever the agent wrote is still there. `chock workspace` lists every\n" ++
            "           kept workspace of this project with its size, and `chock workspace clear`\n" ++
            "           removes them.\n",
        .{path},
    );
}

fn exitWithApply(session_exit: Exit, applied: Applied, shipped: *const ShippingReport) Exit {
    if (session_exit != .finished) return session_exit;
    const landed: Exit = switch (applied) {
        .nothing_to_apply, .landed => .finished,
        .refused => .refused,
        .uncommitted, .failed => .faulted,
    };
    return exitWithAudit(landed, shipped);
}

fn exitWithAudit(session_exit: Exit, report: *const ShippingReport) Exit {
    if (session_exit != .finished) return session_exit;
    return if (report.requiredGap()) .audit_gap else .finished;
}

const Started = struct {
    exe_path: []const u8,
    project_root: []const u8,
    /// The first message an interface is primed with, with a command already
    /// expanded. A session with no interface takes its message another way.
    first_message: []const u8 = "",
    paths: session_paths.Paths,
    session_id: []const u8,
    workspace: chock_workspace.Workspace,
    policy: *const chock_policy.table.Table,
    sandbox_config: palisade.Sandbox.Config,
    dev_shell: ?chock_nix.DevShell,
    image: ?chock_container.Image,
    toolchain: Toolchain,
    sandbox_choice: chock_policy.sandbox.Block,
    state_dir: []const u8,
    own_guest: ?*OwnGuest,
    read_only_mounts: []const chock_core.tools.ToolchainMount,
    skills: chock_core.skills.Found,
    guidance: chock_core.guidance.Found,
    hooks: []const chock_core.hooks.Hook,
    tool_env: *std.process.Environ.Map,
    /// The packages a person named, already built. Every session mounts them
    /// and puts their bin directories on the tool PATH.
    packages: []const chock_nix.provision.Provided = &.{},
    provisioning: ?Provisioning,
    nix_build: ?NixBuild,
    nix_caps: chock_policy.nix.Resolved,
    search: chock_policy.search.Search,
    secrets: chock_policy.secrets.Block,
    style: chock_policy.style.Block,
    store: chock_auth.store.Store,
    search_credential: ?[]const u8,
    backing: *chock_proto.storage.JsonLines,
    storage: chock_proto.storage.Storage,
    base_url: []const u8,
    adapter: chock_provider.Client.Adapter,
    budget: ?chock_cost.budget.Budget,
    billing: chock_cost.prices.Billing,
    subagents: chock_policy.subagents.Limits,
    apply_mode: ApplyMode,
    identity: chock_policy.identity.Identity,
    /// What this session signs its commits with, when the org policy is bound
    /// and the platform issued this login a key.
    signing: ?chock_broker.git_write.Signing,
    language_server: ?chock_core.lsp_driver.Settings,
    device_source: ?*chock_core.devices.HostSource,
    device_tree: ?chock_net.DeviceTree,
    mcp_servers: ?[]const chock_core.mcp.Settings,
    plugins: ?[]const chock_core.plugin.Settings,
    prompt_project: chock_core.prompt.Project,
    prompt_sources: chock_core.prompt.Sources,
    spawn_chain: []const chock_proto.event.SpawnLink,
    session_config: chock_proto.event.SessionConfig,
    credential: chock_auth.lookup.Resolved,
    model: []const u8,
    model_alias: []const u8,
    system_prompt: []const u8,
    tool_definitions: []chock_core.tools.Definition,
    memory_dir: ?[]const u8,
    notes_at_start: usize,
    cache_dir: ?[]const u8,
    scratch_dir: ?[]const u8,
    scratch_owned: bool,
    tasks_dir: ?[]const u8,
    context_tokens: ?u64,
    context_policy: chock_core.compaction.Policy = .{},
    uncommitted_files: usize,
    approvals: ?*chock_broker.socket.Endpoint,
    handovers: ?*chock_broker.handover.Endpoint,
    attempt: []const u8,
    audit_sinks: []const PlannedSink,
    /// Where a url audit sink borrows a token from.
    audit_login: ?SinkLogin,
    redact: chock_core.redact.Policy,
    redact_values: []const []const u8,
};

const StartError = error{Reported} || std.mem.Allocator.Error;

fn loadOrgBundle(
    arena: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    options: Options,
) StartError!?*const chock_policy.org.Bundle {
    const named = options.org_bundle;

    if (named != null and options.parent_chain.len != 0) {
        tty.print(
            .err,
            "chock run: --org-bundle names a file for this session alone, and a subagent takes " ++
                "its org policy from the installation, the same file its parent read. Install " ++
                "the bundle instead of naming it.\n",
            .{},
        );
        return error.Reported;
    }

    const path = named orelse
        try std.fs.path.join(arena, &.{ data_dir, chock_policy.org.file_name });

    var diag: ?chock_policy.org.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const bundle = chock_policy.org.load(arena, io, path, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoBundleFile => {
            if (named) |asked| {
                tty.print(.err, "chock run: there is no org policy bundle at {s}.\n", .{asked});
                return error.Reported;
            }
            return null;
        },
        else => {
            if (diag) |*d| {
                tty.print(.err, "chock run: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the org policy bundle at {s} could not be read: {t}\n", .{ path, err });
            }
            return error.Reported;
        },
    };

    const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();

    if (named) |asked| try refuseUninstallableBundle(bundle, now_ms, asked);
    reportOrgBundle(bundle, now_ms);
    return bundle;
}

fn refuseUninstallableBundle(
    bundle: *const chock_policy.org.Bundle,
    now_ms: i64,
    path: []const u8,
) StartError!void {
    const why = chock_policy.org.refusalForInstall(bundle, now_ms) orelse return;
    tty.print(.err, "chock run: {s}\n", .{why});
    tty.print(.err, "  the bundle is {s}\n", .{path});
    return error.Reported;
}

fn reportOrgBundle(bundle: *const chock_policy.org.Bundle, now_ms: i64) void {
    if (bundle.subject.len != 0) {
        tty.print(.plain, "chock: org policy for {s}", .{bundle.subject});
        if (bundle.issuer.len != 0) tty.print(.plain, ", issued by {s}", .{bundle.issuer});
        tty.print(.plain, ", {d} rule{s}\n", .{
            bundle.rules.len,
            if (bundle.rules.len == 1) "" else "s",
        });
    }

    if (orgBudgetCeiling(bundle)) |ceiling| {
        tty.print(.plain, "chock: org policy budget ceiling {d} {s}\n", .{
            ceiling.max_cost,
            ceiling.currency,
        });
    }

    const stale_ms = bundle.expiredForMs(now_ms) orelse return;
    const days = daysIn(stale_ms);
    tty.print(
        .warn,
        "chock: this org policy bundle expired {d} day{s} ago. It still binds this session, " ++
            "because dropping it could only widen what the session may do. Ask whoever issued " ++
            "it for a current one.\n",
        .{ days, if (days == 1) "" else "s" },
    );
}

fn daysIn(span_ms: i64) i64 {
    return @divFloor(span_ms, std.time.ms_per_day);
}

fn sessionConfig(
    arena: std.mem.Allocator,
    options: Options,
    policy: *const chock_policy.table.Table,
    dev_shell_name: ?[]const u8,
    context_tokens: ?u64,
    sandbox_config: palisade.Sandbox.Config,
    sandbox_driver: chock_policy.sandbox.Driver,
    read_instructions: []const chock_core.instructions.ReadFile,
    context_sources: []const []const u8,
    context_settings: chock_policy.context.Settings,
) std.mem.Allocator.Error!chock_proto.event.SessionConfig {
    var rules: std.ArrayList([]const u8) = .empty;
    for (options.policy_rules) |rule| {
        try rules.append(arena, try std.fmt.allocPrint(arena, "{s}={s}", .{
            rule.action orelse "*",
            @tagName(rule.decision),
        }));
    }

    var files: std.ArrayList([]const u8) = .empty;
    for (read_instructions) |one| {
        try files.append(arena, try std.fmt.allocPrint(arena, "{t} {s} sha256:{s}", .{
            one.layer,
            one.path,
            one.hash,
        }));
    }

    return .{
        .config_hash = if (policy.hasFile())
            try std.fmt.allocPrint(arena, "{x}", .{policy.sourceHash()})
        else
            null,
        .sandbox_hash = try std.fmt.allocPrint(arena, "{x}", .{chock_net.shapeHash(sandbox_config)}),
        .sandbox_driver = sandbox_driver.wireName(),
        .instructions = options.instructions,
        .instruction_files = files.items,
        .context_sources = context_sources,
        .policy_rules = rules.items,
        .dev_shell = dev_shell_name orelse "",
        .allow_dirty = options.allow_dirty,
        .context_limit_tokens = context_tokens,
        .context_policy = .{
            .warn_at_percent = context_settings.warn_at_percent,
            .compact_at_percent = context_settings.compact_at_percent,
            .keep_recent_entries = context_settings.keep_recent_entries,
            .keep_recent_kib = context_settings.keep_recent_kib,
            .summary_max_kib = context_settings.summary_max_kib,
        },
    };
}

fn contextPolicy(
    settings: chock_policy.context.Settings,
    context_limit_tokens: ?u64,
) chock_core.compaction.Policy {
    return .{
        .context_limit_tokens = context_limit_tokens,
        .compact_at = @as(f64, @floatFromInt(settings.compact_at_percent)) / 100.0,
        .warn_at = @as(f64, @floatFromInt(settings.warn_at_percent)) / 100.0,
        .keep_recent_entries = settings.keep_recent_entries,
        .keep_recent_max_bytes = @as(usize, settings.keep_recent_kib) * 1024,
        .summary_max_bytes = @as(usize, settings.summary_max_kib) * 1024,
    };
}

fn contextSources(
    arena: std.mem.Allocator,
    project: chock_core.prompt.Project,
    sources: chock_core.prompt.Sources,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    try out.append(arena, "harness chock");
    try out.append(arena, "constitution chock");
    if (project.kind.len != 0) {
        try out.append(arena, try std.fmt.allocPrint(arena, "project {s}", .{project.kind}));
    }
    for (sources.instructions.files) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "instruction {t} {s}", .{ one.layer, one.path }));
    }
    for (sources.instructions.subtrees) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "instruction subtree {s}", .{one.name}));
    }
    for (sources.guidance) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "guidance {s}", .{one.name}));
    }
    for (sources.project_guidance) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "project guidance {s}", .{one.name}));
    }
    for (sources.skills) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "skill {t} {s}", .{ one.layer, one.name }));
    }
    for (sources.memory) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "memory {s}", .{one.name}));
    }
    return out.toOwnedSlice(arena);
}

/// Whether this project could ever publish a port, which decides both whether
/// the tool that asks for one is offered and whether a background call carries
/// the channel a port needs. An existence question and never a permission: the
/// gate still answers each port on its own.
fn mayServe(
    policy: *const chock_policy.table.Table,
    agent_kind: []const u8,
    model: []const u8,
) bool {
    return policy.permitsSomethingUnder(.{
        .agent_kind = agent_kind,
        .model = model,
        .tool = @tagName(chock_core.tools.Tool.serve_port),
        .action = chock_policy.table.serve_action_prefix,
    });
}

/// Opens a listener for each port this project published and says where each
/// one is. Answers how many are open, because a session with none needs no
/// helper inside the sandbox at all.
fn publishPorts(
    serve: *chock_broker.serve.Serve,
    policy: *const chock_policy.table.Table,
    agent_kind: []const u8,
    model: []const u8,
) usize {
    var wanted: [chock_broker.serve.max_ports]u16 = undefined;
    const ports = policy.servedPorts(.{
        .agent_kind = agent_kind,
        .model = model,
        // A server runs in a background command, so that is the tool a rule
        // has to answer for.
        .tool = "run_command",
        .action = "",
    }, &wanted);
    if (ports.len == 0) return 0;

    var open: usize = 0;
    for (ports) |port| {
        switch (serve.publish(port)) {
            .opened => {
                open += 1;
                tty.print(
                    .plain,
                    "chock: http://127.0.0.1:{d} reaches port {d} of a background command\n",
                    .{ port, port },
                );
            },
            .already => {},
            .refused => |fault| {
                var text: [256]u8 = undefined;
                const said = chock_broker.serve.explain(&text, fault) catch
                    "a published port could not be opened";
                tty.print(.warn, "chock: {s}\n", .{said});
            },
        }
    }
    return open;
}

fn reportGivenRules(rules: []const chock_policy.table.Rule) void {
    for (rules) |rule| {
        tty.print(
            .warn,
            "chock run: --policy-rule answers {s} for {s}, above this project's chock.zon.\n",
            .{ @tagName(rule.decision), rule.action orelse "*" },
        );
    }
}

const PushSource = enum {
    org_bundle,
    policy_rule_flag,
    project_file,
    shipped_default,

    fn text(self: PushSource) []const u8 {
        return switch (self) {
            .org_bundle => "an org bundle",
            .policy_rule_flag => "--policy-rule",
            .project_file => "this project's chock.zon",
            .shipped_default => "the shipped default",
        };
    }
};

fn ruleNamesPush(rules: []const chock_policy.table.Rule) bool {
    for (rules) |rule| {
        if (rule.action != null and chock_policy.table.patternMatches(rule.action, "git.push")) return true;
    }
    return false;
}

/// Names the layer that answers `git.push`, by the layer order the table reads.
fn pushSource(
    policy: *const chock_policy.table.Table,
    effective: chock_policy.table.Decision,
) PushSource {
    for (policy.org) |rule| {
        if (rule.action != null and chock_policy.table.patternMatches(rule.action, "git.push") and
            rule.decision == effective) return .org_bundle;
    }
    if (ruleNamesPush(policy.given)) return .policy_rule_flag;
    if (ruleNamesPush(policy.policy.rules)) return .project_file;
    return .shipped_default;
}

fn reportPushDecision(
    policy: *const chock_policy.table.Table,
    agent_kind: []const u8,
    model: []const u8,
) void {
    const effective = policy.evaluateKindAlone(.{
        .agent_kind = agent_kind,
        .model = model,
        .tool = "run_command",
        .action = "git.push",
    });
    tty.print(
        .plain,
        "chock run: git.push is {s}, from {s}.\n",
        .{ @tagName(effective), pushSource(policy, effective).text() },
    );
}

fn loadPolicyUnder(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
    given: []const chock_policy.table.Rule,
) StartError!*const chock_policy.table.Table {
    const org_rules: []const chock_policy.table.Rule =
        if (org_bundle) |bundle| bundle.rules else &.{};
    const layers = chock_policy.table.Table.Layers{ .given = given, .org = org_rules };

    var policy_diag: ?chock_policy.table.Diagnostic = null;
    defer if (policy_diag) |*d| d.deinit(arena);
    return chock_policy.table.Table.loadLayered(
        arena,
        io,
        project_root,
        layers,
        &policy_diag,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoPolicyFile => chock_policy.table.Table.parseLayered(arena, ".{}", layers, null) catch
            return error.OutOfMemory,
        else => {
            if (policy_diag) |*d| {
                tty.print(.err, "chock run: the policy in chock.zon could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the policy in chock.zon could not be read: {t}\n", .{err});
            }
            return error.Reported;
        },
    };
}

fn refuseProviderAndModel(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    options: Options,
    instance_name: []const u8,
    model: []const u8,
) StartError!void {
    const rows = chock_policy.access.rowsFor(instance_name, model) catch |err| {
        tty.print(
            .err,
            "chock run: the provider {s} and the model {s} cannot be named in a policy rule: {t}. " ++
                "A provider name and a model id are short names, and neither may hold a \"*\".\n",
            .{ instance_name, model, err },
        );
        return error.Reported;
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = options.agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = chock_policy.access.ceiling(policy, .{
        .chain = chain,
        .agent_kind = options.agent_kind,
        .model_alias = instance_name,
    }, &rows, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    if (!chock_policy.access.refusalNeeded(decision)) return;

    tty.print(
        .err,
        "chock run: this session may not use the model {s} at the provider {s}. " ++
            "The policy answers {t} for {s} and {s}.\n",
        .{ model, instance_name, decision, rows.instance(), rows.model() },
    );
    if (chain.len > 1) {
        tty.print(
            .err,
            "  The answer is folded over the whole spawn chain, so an agent holds no model its " ++
                "parent lacks.\n",
            .{},
        );
    }
    return error.Reported;
}

fn start(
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

    const flake_inputs = try fetchFlakeInputs(
        arena,
        io,
        env,
        policy,
        project_root,
        spawnChain(options),
        options.agent_kind,
        model,
    );

    var image = try loadImage(gpa, arena, io, env, project_root);
    errdefer if (image) |*one| one.deinit(io);

    var dev_shell = if (image != null)
        null
    else
        try loadDevShell(gpa, io, env, project_root, dev_shell_dir, dev_shell_name, staging_dir);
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
        nix_caps,
        flake_inputs,
    );

    const named_packages = try buildNamedPackages(
        arena,
        io,
        env,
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

fn redactionFor(
    arena: std.mem.Allocator,
    instance_name: []const u8,
    token: []const u8,
    instances: []const chock_auth.config.Instance,
    search_key: ?[]const u8,
    session_slots: usize,
) std.mem.Allocator.Error!chock_core.redact.Policy {
    const Named = struct { name: []const u8, value: []const u8 };

    var named: std.ArrayList(Named) = .empty;
    if (token.len != 0) try named.append(arena, .{ .name = instance_name, .value = token });

    if (search_key) |key_value| {
        if (key_value.len != 0) try named.append(arena, .{ .name = "the search engine", .value = key_value });
    }

    for (instances) |one| {
        const inline_token = switch (one.credential) {
            .token => |value| value,
            .token_file, .absent => continue,
        };
        if (inline_token.len == 0) continue;
        var already = false;
        for (named.items) |seen| {
            if (std.mem.eql(u8, seen.value, inline_token)) already = true;
        }
        if (already) continue;
        try named.append(arena, .{ .name = one.name, .value = inline_token });
    }

    const reserved = 2 * session_slots + tool_secret_slots + 1;
    const secrets = try arena.alloc(chock_core.redact.Secret, named.items.len + reserved);
    for (named.items, secrets[0..named.items.len]) |one, *slot| {
        slot.* = .{ .value = one.value, .source = .credential };
    }
    for (secrets[named.items.len..]) |*slot| slot.* = .{ .value = "", .source = .credential };

    for (named.items) |one| {
        if (one.value.len >= chock_core.redact.min_secret_bytes) continue;
        tty.print(
            .warn,
            "chock run: the credential for {s} is shorter than {d} bytes. It is not kept out of " ++
                "this session's log, and it is not kept out of what this session sends to the " ++
                "provider. A value that short appears inside ordinary words, so matching it would " ++
                "replace half of every request.\n",
            .{ one.name, chock_core.redact.min_secret_bytes },
        );
    }

    return .{ .secrets = secrets };
}

pub const tool_secret_slots: usize = 8;

/// The tool region holds one slot for each name the secrets block can grant
/// beside the fixed few, because a session keeps every value it gave out.
fn toolSecretSlots(policy: chock_core.redact.Policy, count: usize) []chock_core.redact.Secret {
    const size = count + tool_secret_slots;
    const total = policy.secrets.len;
    if (total < size + 1) return &.{};
    return @constCast(policy.secrets)[total - size - 1 .. total - 1];
}

fn sessionSecretSlots(policy: chock_core.redact.Policy, count: usize) []chock_core.redact.Secret {
    const reserved = 2 * count + tool_secret_slots + 1;
    if (count == 0 or policy.secrets.len < reserved) return &.{};
    const first = policy.secrets.len - reserved;
    return @constCast(policy.secrets)[first .. first + count];
}

fn brokerRedaction(
    arena: std.mem.Allocator,
    policy: chock_core.redact.Policy,
) std.mem.Allocator.Error![]const []const u8 {
    var values: std.ArrayList([]const u8) = .empty;
    for (policy.secrets) |secret| {
        if (secret.value.len < chock_core.redact.min_secret_bytes) continue;
        try values.append(arena, secret.value);
    }
    return values.toOwnedSlice(arena);
}

const PlannedSink = struct {
    kind: Kind,
    /// The directory, the socket, or the address.
    path: []const u8,
    required: bool = false,

    /// A url sink comes from a flag or the configuration. An issuer sink comes
    /// from a bundle and carries the issuer that signed it.
    const Kind = enum { directory, syslog, url, issuer };

    fn kindOf(wanted: chock_policy.org.RequiredSink.Kind) Kind {
        return switch (wanted) {
            .directory => .directory,
            .syslog => .syslog,
            .issuer => .issuer,
        };
    }
};

fn auditSinks(
    arena: std.mem.Allocator,
    io: std.Io,
    options: Options,
    org_bundle: ?*const chock_policy.org.Bundle,
    session_id: []const u8,
) std.mem.Allocator.Error![]const PlannedSink {
    var planned: std.ArrayList(PlannedSink) = .empty;

    if (org_bundle) |bundle| for (bundle.sinks) |one| {
        try addPlannedSink(arena, &planned, .{
            .kind = PlannedSink.kindOf(one.kind),
            .path = switch (one.kind) {
                .directory => try dropPathIn(arena, io, one.path, session_id),
                .syslog => one.path,
                .issuer => bundle.issuer,
            },
            .required = true,
        });
    };

    if (options.export_dir) |dir| try addPlannedSink(arena, &planned, .{
        .kind = .directory,
        .path = try dropPathIn(arena, io, try absoluteDir(arena, io, dir), session_id),
    });
    if (options.export_syslog) |path| try addPlannedSink(arena, &planned, .{
        .kind = .syslog,
        .path = path,
    });
    if (options.export_url) |url| try addPlannedSink(arena, &planned, .{
        .kind = .url,
        .path = url,
    });

    return planned.toOwnedSlice(arena);
}

fn addPlannedSink(
    arena: std.mem.Allocator,
    planned: *std.ArrayList(PlannedSink),
    one: PlannedSink,
) std.mem.Allocator.Error!void {
    for (planned.items) |held| {
        if (held.kind == one.kind and std.mem.eql(u8, held.path, one.path)) return;
    }
    try planned.append(arena, one);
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

fn absoluteDir(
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

fn dropPathIn(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    session_id: []const u8,
) std.mem.Allocator.Error![]const u8 {
    makeDirAll(io, dir) catch {};
    return try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ dir, session_id });
}

fn takenOver(
    gpa: std.mem.Allocator,
    io: std.Io,
    arena: std.mem.Allocator,
    log_path: [:0]const u8,
    work_path: []const u8,
) ?struct {
    attempt: [session_paths.id_length]u8,
    kind: chock_workspace.KindTag,
    base_commit: []const u8,
} {
    _ = std.Io.Dir.cwd().statFile(io, log_path, .{}) catch return null;
    const log = chock_proto.log.Log.open(io, log_path, "") catch return null;
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var replay = store.replay(gpa, io, 0) catch return null;
    defer replay.deinit();

    var handed_over = false;
    var ended_at: u64 = 0;
    var opened_at: ?u64 = null;
    var attempt: [session_paths.id_length]u8 = undefined;
    var kind: chock_workspace.KindTag = .worktree;
    var base_buffer: [128]u8 = undefined;
    var base_len: usize = 0;

    while (replay.next(io) catch null) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_end => |end| {
                handed_over = end.reason == .handed_over;
                ended_at = parsed.value.id;
            },
            .workspace_open => |opened| {
                if (opened.attempt.len != session_paths.id_length) continue;
                if (!session_paths.isValidId(opened.attempt)) continue;
                if (opened.base_commit.len > base_buffer.len) continue;
                @memcpy(&attempt, opened.attempt);
                kind = switch (opened.kind) {
                    .worktree => .worktree,
                    .overlay => .overlay,
                    .unknown => {
                        opened_at = null;
                        continue;
                    },
                };
                @memcpy(base_buffer[0..opened.base_commit.len], opened.base_commit);
                base_len = opened.base_commit.len;
                opened_at = parsed.value.id;
            },
            else => {},
        }
    }

    if (!handed_over) return null;
    const opened = opened_at orelse return null;
    if (opened > ended_at) return null;

    const path = switch (kind) {
        .worktree => std.fs.path.join(arena, &.{ work_path, &attempt }) catch return null,
        // Overlay backings use the session work directory itself. The attempt
        // identifier belongs to the log, but unlike a Git worktree it is not
        // another path component.
        .overlay => std.fs.path.join(arena, &.{ work_path, "upper" }) catch return null,
    };
    var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return null;
    dir.close(io);

    const base_commit = arena.dupe(u8, base_buffer[0..base_len]) catch return null;
    return .{ .attempt = attempt, .kind = kind, .base_commit = base_commit };
}

fn recordWorkspace(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    workspace: *const chock_workspace.Workspace,
    attempt: []const u8,
) !void {
    var locked = try storage.lock(io);
    defer locked.unlock(io) catch {};
    _ = try locked.append(gpa, io, .{
        .workspace_open = .{
            .kind = switch (workspace.kind) {
                .worktree => .worktree,
                .overlay => .overlay,
            },
            .attempt = attempt,
            .path = workspace.workPath(),
            .base_commit = switch (workspace.kind) {
                .worktree => |wt| wt.base_commit,
                .overlay => "",
            },
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds());
}

fn recordSandbox(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    attempt: []const u8,
    hardening: Hardening,
) StartError!void {
    var locked = storage.lock(io) catch |err| return reportSandboxRecord(err);
    defer locked.unlock(io) catch {};
    _ = locked.append(gpa, io, .{
        .sandbox_open = .{
            .attempt = attempt,
            .write_execute = switch (hardening.rule) {
                .strict => .strict,
                .relaxed => .relaxed,
            },
            .decision = @tagName(hardening.decision),
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| return reportSandboxRecord(err);
}

fn reportSandboxRecord(err: anyerror) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (err == error.Busy) {
        tty.print(.err, "chock run: {s}\n", .{busy_detail});
        return error.Reported;
    }
    tty.print(
        .err,
        "chock run: the sandbox this run built could not be written to the log: {s}. A session " ++
            "that cannot say which layers it ran with is one nobody can audit afterwards.\n",
        .{@errorName(err)},
    );
    return error.Reported;
}

fn recordDevices(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    attempt: []const u8,
    seam: ?*const DevicePolicySeam,
) StartError!void {
    const table = seam orelse return;
    if (table.declared.len == 0) return;

    var locked = storage.lock(io) catch |err| return reportDevicesRecord(err);
    defer locked.unlock(io) catch {};
    for (table.declared) |one| {
        const decision = table.decisionFor(one.action);
        _ = locked.append(gpa, io, .{
            .device_exposed = .{
                .attempt = attempt,
                .action = one.action,
                .decision = @tagName(decision),
                .enforced = decision == .allow and palisade.Sandbox.expresses.device_passthrough,
            },
        }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| return reportDevicesRecord(err);

        if (decision != .allow) tty.print(
            .warn,
            "chock: {s} is not exposed to this session, because this project's policy answers " ++
                "{t} for it. Write a rule under .policy.rules in chock.zon that answers allow for " ++
                "{s} to expose it.\n",
            .{ one.action, decision, one.action },
        );
    }
}

fn reportDevicesRecord(err: anyerror) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (err == error.Busy) {
        tty.print(.err, "chock run: {s}\n", .{busy_detail});
        return error.Reported;
    }
    tty.print(
        .err,
        "chock run: the devices this run declared could not be written to the log: {s}. A " ++
            "session that cannot say what it exposed is one nobody can audit afterwards.\n",
        .{@errorName(err)},
    );
    return error.Reported;
}

fn handoverEndpoint(
    arena: std.mem.Allocator,
    io: std.Io,
    session_dir: []const u8,
    id: []const u8,
) ?*chock_broker.handover.Endpoint {
    const paths = chock_broker.handover.pathsFor(arena, session_dir, id) catch return null;
    const endpoint = arena.create(chock_broker.handover.Endpoint) catch return null;
    var socket_diag: ?chock_broker.Diagnostic = null;
    endpoint.* = chock_broker.handover.Endpoint.open(io, paths, &socket_diag) catch |err| {
        if (socket_diag) |*fault| {
            tty.print(
                .warn,
                "chock run: this session has no handover socket ({f}), so `chock detach` cannot " ++
                    "take it while it runs. Stop it first.\n",
                .{fault},
            );
        } else {
            tty.print(
                .warn,
                "chock run: this session has no handover socket ({s}), so `chock detach` cannot " ++
                    "take it while it runs. Stop it first.\n",
                .{@errorName(err)},
            );
        }
        return null;
    };
    tty.detail("chock: handover {s}\n", .{paths.socket});
    return endpoint;
}

fn approvalEndpoint(
    arena: std.mem.Allocator,
    io: std.Io,
    session_dir: []const u8,
    id: []const u8,
) ?*chock_broker.socket.Endpoint {
    const paths = chock_broker.socket.pathsFor(arena, session_dir, id) catch return null;
    const endpoint = arena.create(chock_broker.socket.Endpoint) catch return null;
    var socket_diag: ?chock_broker.Diagnostic = null;
    endpoint.* = chock_broker.socket.Endpoint.open(io, paths, &socket_diag) catch |err| {
        if (socket_diag) |*fault| {
            tty.print(
                .warn,
                "chock run: this session has no approval socket ({f}), so only a person at this " ++
                    "terminal can answer a question it asks.\n",
                .{fault},
            );
        } else {
            tty.print(
                .warn,
                "chock run: this session has no approval socket ({s}), so only a person at this " ++
                    "terminal can answer a question it asks.\n",
                .{@errorName(err)},
            );
        }
        return null;
    };
    tty.detail("chock: approvals {s}\n", .{paths.socket});
    return endpoint;
}

fn orgBudgetCeiling(
    org_bundle: ?*const chock_policy.org.Bundle,
) ?chock_cost.budget.Budget {
    const bundle = org_bundle orelse return null;
    const ceiling = bundle.budget orelse return null;
    return .{
        .max_cost = ceiling.max_cost,
        .currency = if (ceiling.currency.len != 0)
            ceiling.currency
        else
            chock_cost.budget.default_currency,
    };
}

fn subagentsUnderOrg(
    from_file: chock_policy.subagents.Limits,
    org_bundle: ?*const chock_policy.org.Bundle,
) chock_policy.subagents.Limits {
    const bundle = org_bundle orelse return from_file;
    return chock_policy.subagents.underCeiling(from_file, bundle.subagents);
}

fn resolveLimits(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!?chock_policy.limits.Resolved {
    var diag: ?chock_policy.limits.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const project = chock_policy.limits.load(arena, io, project_root, &diag) catch |err|
        return reportLimits(err, &diag);
    const operator = chock_policy.limits.loadOperator(arena, io, config_dir, &diag) catch |err|
        return reportLimits(err, &diag);

    const machine = chock_policy.limits.Machine.read() catch {
        tty.print(
            .warn,
            "chock run: this machine's cpu count and memory could not be read, so the sandbox " ++
                "keeps the built in limits rather than limits sized to it.\n",
            .{},
        );
        return null;
    };

    const ceiling = if (org_bundle) |bundle| bundle.limits else null;
    return chock_policy.limits.foldLayers(project, operator, ceiling, machine);
}

fn applyLimits(config: *palisade.Sandbox.Config, resolved: chock_policy.limits.Resolved) void {
    config.limits.processes = resolved.processes;
    config.limits.memory_bytes = resolved.memory_bytes;
}

fn resolveNixCaps(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!chock_policy.nix.Resolved {
    var diag: ?chock_policy.nix.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const project = chock_policy.nix.load(arena, io, project_root, &diag) catch |err|
        return reportNixCaps(err, &diag);
    const operator = chock_policy.nix.loadOperator(arena, io, config_dir, &diag) catch |err|
        return reportNixCaps(err, &diag);

    const ceiling = if (org_bundle) |bundle| bundle.nix else null;
    return chock_policy.nix.foldLayers(project, operator, ceiling);
}

fn applyNixCaps(driver: *chock_nix.backend.Driver, resolved: chock_policy.nix.Resolved) void {
    driver.max_object_bytes = std.math.cast(usize, resolved.max_object_bytes) orelse
        std.math.maxInt(usize);
}

fn reportNixCaps(err: anyerror, diag: *?chock_policy.nix.Diagnostic) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (diag.*) |*d| {
        tty.print(.err, "chock run: the nix block could not be read: {f}\n", .{d});
    } else {
        tty.print(.err, "chock run: the nix block could not be read: {t}\n", .{err});
    }
    return error.Reported;
}

fn reportLimits(err: anyerror, diag: *?chock_policy.limits.Diagnostic) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (diag.*) |*d| {
        tty.print(.err, "chock run: the limits block could not be read: {f}\n", .{d});
    } else {
        tty.print(.err, "chock run: the limits block could not be read: {t}\n", .{err});
    }
    return error.Reported;
}

fn loadSearchCredential(
    arena: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    search: chock_policy.search.Search,
) StartError!?[]const u8 {
    const name = search.credential orelse return null;

    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const held = chock_auth.search.load(arena, io, store.secrets, name, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the search key could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the search key could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    if (held == null) {
        tty.print(
            .warn,
            "chock run: the search block names the credential \"{s}\" and the credential store " ++
                "holds nothing under it. A search will be refused until you run:\n" ++
                "  chock login --search {s}\n",
            .{ name, name },
        );
    }
    return held;
}

fn resolveSecrets(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError!chock_policy.secrets.Block {
    var diag: ?chock_policy.secrets.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    return chock_policy.secrets.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the secrets block could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the secrets block could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
}

fn refuseProviderSecrets(
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
) StartError!void {
    for (block.entries) |entry| {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);
        const refused = store.holdsProviderLogin(gpa, io, entry.name, &diag) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (diag) |*d| {
                tty.print(.err, "chock run: the credential store could not be checked for the secret \"{s}\": {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock run: the credential store could not be checked for the secret \"{s}\": {t}\n", .{ entry.name, err });
            }
            return error.Reported;
        };
        if (refused or chock_auth.store.nameIsReserved(entry.name)) {
            tty.print(
                .err,
                "chock run: the secrets block names \"{s}\", which is a provider login. " ++
                    "Store the secret under another name and name that one.\n",
                .{entry.name},
            );
            return error.Reported;
        }
    }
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
fn resolveSearch(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!chock_policy.search.Search {
    var diag: ?chock_policy.search.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const operator = chock_policy.search.loadOperator(arena, io, config_dir, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the search block could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the search block could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const ceiling = if (org_bundle) |bundle| bundle.search else null;
    return chock_policy.search.foldLayers(operator, ceiling, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the org bundle does not permit this search engine: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the org bundle does not permit this search engine: {t}\n", .{err});
        }
        return error.Reported;
    };
}

test "the limits a project and an operator name reach the sandbox this run builds" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .processes = 300 } }");
    }
    {
        var file = try config_tmp.dir.createFile(io, chock_policy.limits.operator_file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .memory = \"1GiB\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = (try resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    )).?;
    try testing.expectEqual(@as(u64, 300), resolved.processes);
    try testing.expectEqual(@as(u64, 1 << 30), resolved.memory_bytes);

    var config = testConfig();
    applyLimits(&config, resolved);
    try testing.expectEqual(@as(?u64, 300), config.limits.processes);
    try testing.expectEqual(@as(?u64, 1 << 30), config.limits.memory_bytes);
}

test "a machine nobody configured still gets a number sized to it, and never a smaller one" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = (try resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    )).?;
    try testing.expect(resolved.processes >= chock_policy.limits.default_processes);
    try testing.expect(resolved.memory_bytes >= chock_policy.limits.default_memory_bytes);
    try testing.expect(!resolved.processes_from_org);

    var config = testConfig();
    applyLimits(&config, resolved);
    try testing.expectEqual(@as(?u64, resolved.processes), config.limits.processes);
    try testing.expectEqual(@as(?u64, resolved.memory_bytes), config.limits.memory_bytes);
}

test "a limits block that does not parse stops the session rather than sizing it wrongly" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .processes = \"200%\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    try testing.expectError(error.Reported, resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    ));

    try testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "processes") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "200%") != null);
}

fn testConfig() palisade.Sandbox.Config {
    return .{
        .root = "/",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    };
}

fn budgetUnderOrg(
    gpa: std.mem.Allocator,
    from_file: ?chock_cost.budget.Budget,
    options: Options,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!?chock_cost.budget.Budget {
    const asked: ?chock_cost.budget.Budget = asked: {
        const slice = options.max_cost orelse break :asked from_file;
        const currency = if (options.currency.len != 0)
            options.currency
        else if (from_file) |file| file.currency else chock_cost.budget.default_currency;

        const file_cap = from_file orelse break :asked .{
            .max_cost = slice,
            .currency = currency,
        };
        if (!std.mem.eql(u8, file_cap.currency, currency)) {
            break :asked .{ .max_cost = slice, .currency = currency };
        }
        break :asked .{
            .max_cost = @min(file_cap.max_cost, slice),
            .currency = currency,
        };
    };

    var diag: ?chock_cost.budget.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    return chock_cost.budget.underCeiling(
        asked,
        orgBudgetCeiling(org_bundle),
        &diag,
    ) catch {
        if (diag) |*d| {
            tty.print(.err, "chock run: {f}\n", .{d});
        } else {
            tty.print(
                .err,
                "chock run: the budget is above the ceiling this installation's org policy " ++
                    "bundle sets.\n",
                .{},
            );
        }
        return error.Reported;
    };
}

fn spawnChain(options: Options) []const chock_proto.event.SpawnLink {
    return options.parent_chain;
}

fn agentRole(options: Options) chock_core.tools.Role {
    return if (chock_broker.review.isArbitrator(options.agent_kind)) .arbitrator else .worker;
}

fn prepareScratchpad(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    id: []const u8,
    options: Options,
) std.mem.Allocator.Error!?[]const u8 {
    if (options.scratchpad.len != 0) {
        var diag: ?chock_core.Diagnostic = null;
        defer if (diag) |*fault| fault.deinit(gpa);
        chock_core.scratchpad.makeLayout(
            io,
            options.scratchpad,
            chock_core.scratchpad.sinkOf(gpa, &diag),
        ) catch {
            if (diag) |fault| {
                tty.print(
                    .warn,
                    "chock run: the scratchpad {s} this session was given could not be built ({f}), " ++
                        "so it runs with the TMPDIR it was given and can start no command in the " ++
                        "background.\n",
                    .{ options.scratchpad, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock run: the scratchpad {s} this session was given could not be built, so it " ++
                        "runs with the TMPDIR it was given and can start no command in the background.\n",
                    .{options.scratchpad},
                );
            }
            return null;
        };
        return options.scratchpad;
    }

    const dir = try session_paths.scratchpadDir(arena, env, id);

    var made_diag: ?chock_core.Diagnostic = null;
    defer if (made_diag) |*fault| fault.deinit(gpa);
    chock_core.scratchpad.makeLayout(io, dir, chock_core.scratchpad.sinkOf(gpa, &made_diag)) catch {
        if (made_diag) |fault| tty.print(.warn, "chock run: {f}\n", .{fault});
        tty.print(
            .warn,
            "chock run: the scratchpad {s} could not be made, so this session runs with the " ++
                "TMPDIR it was given and can start no command in the background.\n",
            .{dir},
        );
        return null;
    };
    return dir;
}

fn resolvedForSandbox(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: ?[]const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const path = dir orelse return null;
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const resolved = palisade.Sandbox.resolvedPath(io, path, &buffer);
    if (std.mem.eql(u8, resolved, path)) return path;
    return try arena.dupe(u8, resolved);
}

fn prepareCache(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.cacheDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock run: the toolchain cache directory is unknown, so tool calls have " ++
                    "nowhere but the workspace to write.\n",
                .{},
            );
            return null;
        },
    };

    var diag: ?chock_core.Diagnostic = null;
    defer if (diag) |*fault| fault.deinit(gpa);
    const is_new = session_paths.createCacheDir(
        io,
        dir,
        chock_core.cache.sinkOf(gpa, &diag),
    ) catch {
        if (diag) |fault| {
            tty.print(
                .warn,
                "chock run: the toolchain cache {s} could not be made ({f}), so a compiler in " ++
                    "this session has nowhere but the workspace to write.\n",
                .{ dir, fault },
            );
        } else {
            tty.print(
                .warn,
                "chock run: the toolchain cache {s} could not be made, so a compiler in this " ++
                    "session has nowhere but the workspace to write.\n",
                .{dir},
            );
        }
        return null;
    };

    if (is_new) {
        tty.print(
            .plain,
            "chock: this project has no toolchain cache yet, so one is made at {s}. " ++
                "`chock cache clear` empties it.\n",
            .{dir},
        );
        return dir;
    }

    const size = chock_core.cache.measure(arena, io, dir, chock_core.cache.max_bytes);
    if (chock_core.cache.verdictFor(size) == .empty) {
        const went = chock_core.cache.clear(arena, io, dir, chock_core.cache.sinkOf(gpa, &diag)) catch {
            if (diag) |fault| {
                tty.print(
                    .warn,
                    "chock: the toolchain cache {s} is over its bound and could not be emptied ({f})\n",
                    .{ dir, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock: the toolchain cache {s} is over its bound and could not be emptied\n",
                    .{dir},
                );
            }
            return dir;
        };
        tty.print(
            .warn,
            "chock: the toolchain cache {s} held {d} MiB, over the bound of {d} MiB, so it was " ++
                "emptied. This session builds from nothing.\n",
            .{ dir, went.bytes / (1024 * 1024), chock_core.cache.max_bytes / (1024 * 1024) },
        );
        return dir;
    }
    if (size.files != 0) {
        tty.detail("chock: toolchain cache {d} MiB in {d} files ({s})\n", .{
            size.bytes / (1024 * 1024),
            size.files,
            dir,
        });
    }
    return dir;
}

fn loadDevShell(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    cache_dir: ?[]const u8,
    shell_name: ?[]const u8,
    staging_dir: ?[]const u8,
) StartError!?chock_nix.DevShell {
    const dir = cache_dir orelse return null;

    if (shell_name) |name| {
        tty.detail("chock: the dev shell is the {s} attribute of this flake\n", .{name});
    }

    var diag: ?chock_nix.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    const loaded = chock_nix.DevShell.load(gpa, io, .{
        .project_root = project_root,
        .cache_dir = dir,
        .shell_name = shell_name,
        .host_env = env,
        .on_evaluate = reportEvaluatingDevShell,
        .staging_dir = staging_dir,
        .diag = &diag,
    }) catch |err| loaded: {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*fault| {
            tty.print(.err, "chock: this project's dev shell could not be read: {f}\n", .{fault});
        } else {
            tty.print(.err, "chock: this project's dev shell could not be read ({t})\n", .{err});
        }
        if (shell_name) |name| {
            const installable = chock_nix.dev_env.installableFor(gpa, project_root, name) catch name;
            tty.print(
                .err,
                "chock: nothing named {s} could be read, so this session stops. " ++
                    "`nix develop {s}` says the same thing.\n",
                .{ name, installable },
            );
            return error.Reported;
        }
        break :loaded null;
    };

    // A session that was told which toolchain to use never falls back to this
    // machine's own programs. That is how a different compiler gets in.
    if (loaded == null) {
        if (shell_name) |name| {
            tty.print(
                .err,
                "chock: the dev shell {s} was asked for and {s} has no flake.nix to read it " ++
                    "from, so this session stops. Name the flake it comes from, as in " ++
                    "nixpkgs#zig_0_17, or write a flake.nix that holds a {s} dev shell.\n",
                .{ name, project_root, name },
            );
            return error.Reported;
        }
    }

    if (loaded != null) {
        if (diag) |*notice| tty.print(.warn, "chock: {f}\n", .{notice});
    }

    if (loaded) |shell| {
        tty.detail("chock: dev shell {s}: {d} variables, {d} store paths mounted\n", .{
            if (shell.evaluated) "evaluated" else "cached",
            shell.variables.len,
            shell.store_paths.len,
        });
    }
    return loaded;
}

fn devShellDirFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.devShellDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock: the dev shell directory is unknown, so this session has no dev shell\n",
                .{},
            );
            return null;
        },
    };
    session_paths.createDevShellDir(io, dir) catch return null;
    return dir;
}

fn devShellStagingDirFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.devShellStagingDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock: the dev shell staging directory is unknown, so nix picks its own\n",
                .{},
            );
            return null;
        },
    };
    session_paths.createDevShellStagingDir(io, dir) catch return null;
    return dir;
}

fn reportEvaluatingDevShell(project_root: []const u8) void {
    tty.print(.plain, "chock: reading the dev shell of {s} with nix\n", .{project_root});
}

const Toolchain = struct {
    store_paths: []const []const u8 = &.{},
    mounts: []const chock_core.tools.ToolchainMount = &.{},
    which: Which,

    const Which = enum { dev_shell, image, host };
};

pub const host_toolchain_candidates = guest_limits.host_toolchain_candidates;

pub fn hostToolchainPaths(
    arena: std.mem.Allocator,
    io: std.Io,
) std.mem.Allocator.Error![]const []const u8 {
    if (pathIsDirectory(io, host_toolchain_candidates[0])) {
        return arena.dupe([]const u8, host_toolchain_candidates[0..1]);
    }

    var found: std.ArrayList([]const u8) = .empty;
    for (host_toolchain_candidates[1..]) |path| {
        if (!pathIsDirectory(io, path)) continue;
        try found.append(arena, path);
    }
    return found.toOwnedSlice(arena);
}

fn pathIsDirectory(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .directory;
}

pub const ChockOwnHeld = struct {
    project: []const u8,
    own: []const u8,
};

pub const ChockOwnError = std.mem.Allocator.Error || chock_auth.paths.DirError;

pub fn projectGrantDir(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) std.mem.Allocator.Error![]const u8 {
    const git_dir = try std.fs.path.join(arena, &.{ project_root, ".git" });
    return if (pathIsDirectory(io, git_dir)) git_dir else project_root;
}

pub fn chockOwnInProject(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) ChockOwnError!?ChockOwnHeld {
    var resolved: [std.fs.max_path_bytes]u8 = undefined;
    const root = root: {
        var dir = std.Io.Dir.cwd().openDir(io, project_root, .{}) catch break :root project_root;
        defer dir.close(io);
        const length = dir.realPath(io, &resolved) catch break :root project_root;
        break :root resolved[0..length];
    };

    const granted = try projectGrantDir(arena, io, root);
    const chock_own = [_][]const u8{
        try chock_auth.paths.configDir(arena, env),
        try chock_auth.paths.dataDir(arena, env),
        try chock_auth.paths.stateDir(arena, env),
    };
    for (chock_own) |own| {
        if (!vmm.shareCovers(own, granted)) continue;
        return .{ .project = try arena.dupe(u8, granted), .own = own };
    }
    return null;
}

fn imageToolchainMounts(
    arena: std.mem.Allocator,
    image: *const chock_container.Image,
    sandbox_mounts: []const palisade.linux.namespace.Mount,
) std.mem.Allocator.Error!ImageMounts {
    var kept: std.ArrayList(chock_core.tools.ToolchainMount) = .empty;
    var dropped: std.ArrayList([]const u8) = .empty;

    for (image.mounts) |one| {
        if (isAboveAMount(one.target, sandbox_mounts)) {
            try dropped.append(arena, one.target);
            continue;
        }
        try kept.append(arena, .{
            .source = one.source,
            .target = one.target,
            .kind = switch (one.kind) {
                .directory => .directory,
                .file => .file,
            },
        });
    }

    return .{
        .mounts = try kept.toOwnedSlice(arena),
        .dropped = try dropped.toOwnedSlice(arena),
    };
}

const ImageMounts = struct {
    mounts: []const chock_core.tools.ToolchainMount,
    dropped: []const []const u8,
};

fn isAboveAMount(target: []const u8, mounts: []const palisade.linux.namespace.Mount) bool {
    for (mounts) |mount| {
        const other = switch (mount) {
            .bind => |b| b.target,
            .overlay => |o| o.target,
            .proc => |p| p.target,
            .deny => |d| d.target,
        };
        if (other.len <= target.len) continue;
        if (!std.mem.startsWith(u8, other, target)) continue;
        if (other[target.len] != '/') continue;
        return true;
    }
    return false;
}

fn imageToolEnvironment(
    arena: std.mem.Allocator,
    image: *const chock_container.Image,
) std.mem.Allocator.Error!*std.process.Environ.Map {
    const map = try arena.create(std.process.Environ.Map);
    map.* = std.process.Environ.Map.init(arena);

    for (image.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (equals == 0) continue;
        const key = record[0..equals];
        const value = record[equals + 1 ..];
        if (!std.mem.eql(u8, key, "PATH")) {
            try map.put(key, value);
            continue;
        }
        try map.put(key, try hostSearchPath(arena, image.rootfs, value));
    }
    return map;
}

fn hostSearchPath(
    arena: std.mem.Allocator,
    rootfs: []const u8,
    search: []const u8,
) std.mem.Allocator.Error![]const u8 {
    var built: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, search, ':');
    while (it.next()) |entry| {
        if (entry.len == 0 or entry[0] != '/') continue;
        if (built.items.len != 0) try built.append(arena, ':');
        try built.appendSlice(arena, rootfs);
        try built.appendSlice(arena, entry);
    }
    return built.toOwnedSlice(arena);
}

fn imageSandboxEnvironment(
    arena: std.mem.Allocator,
    workspace_env: []const []const u8,
    image: *const chock_container.Image,
) std.mem.Allocator.Error![]const []const u8 {
    var entries: std.ArrayList([]const u8) = .empty;
    try entries.appendSlice(arena, workspace_env);

    for (image.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        const key = record[0..equals];
        if (key.len == 0) continue;
        if (namesKey(workspace_env, key)) continue;
        try entries.append(arena, record);
    }

    return entries.toOwnedSlice(arena);
}

fn loadImage(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) StartError!?chock_container.Image {
    const named = switch (chock_container.config.load(arena, io, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(
                .err,
                "chock run: the container block of this project's chock.zon could not be read ({t}). " ++
                    "Fix the file, or remove the block to use this machine's own toolchain.\n",
                .{err},
            );
            return error.Reported;
        },
    }) {
        .none => return null,
        .refused => |text| {
            tty.print(.err, "chock run: {s}\n", .{text});
            return error.Reported;
        },
        .named => |reference| reference,
    };

    var diag: ?chock_container.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const sink = chock_container.sinkOf(arena, &diag);

    const found = switch (chock_container.Runtime.detect(arena, io, env, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(
                .err,
                "chock run: this project names the image {s} and its runtime could not be run ({t}).\n",
                .{ named, err },
            );
            return error.Reported;
        },
    }) {
        .not_installed => {
            tty.print(
                .err,
                "chock run: this project names the image {s}, and {s}\n",
                .{ named, try chock_container.Runtime.notInstalledText(arena) },
            );
            return error.Reported;
        },
        .refused => |refusal| {
            tty.print(.err, "chock run: {s}\n", .{refusal.text});
            return error.Reported;
        },
        .ready => |value| value,
    };

    const dir_name = try chock_container.reference.directoryName(arena, named);
    const cache_dir = session_paths.imageDir(arena, env, dir_name) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            directory_help.report("run", .state);
            return error.Reported;
        },
    };
    session_paths.createImageDir(io, cache_dir) catch |err| {
        tty.print(
            .err,
            "chock run: the directory {s} could not be made ({t}), so the image {s} cannot be read.\n",
            .{ cache_dir, err, named },
        );
        return error.Reported;
    };

    var host = found.host(env, sink);
    const answer = chock_container.Image.load(gpa, io, .{
        .reference = named,
        .cache_dir = cache_dir,
        .kind = found.kind,
        .trust = found.trust,
        .runner = host.runner(),
        .on_extract = reportExtractingImage,
        .on_wait = reportWaitingForImage,
        .diag = sink,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (diag) |*fault| {
                tty.print(.err, "chock run: the image {s} could not be read: {f}\n", .{ named, fault });
            } else {
                tty.print(.err, "chock run: the image {s} could not be read ({t})\n", .{ named, err });
            }
            return error.Reported;
        },
    };

    switch (answer) {
        .refused => |text| {
            defer gpa.free(text);
            tty.print(.err, "chock run: {s}\n", .{text});
            return error.Reported;
        },
        .provided => |image| {
            if (diag) |*notice| tty.print(.warn, "chock: {f}\n", .{notice});
            return image;
        },
    }
}

test "the one act an agent may ask for is spelled the same in all three places" {
    try std.testing.expectEqualStrings(
        chock_broker.actions.Kind.workspace_apply.wireName(),
        chock_core.handback.apply_action,
    );
    try std.testing.expectEqualStrings(
        chock_broker.actions.self_asked_tool,
        chock_core.Loop.request_tool_name,
    );
}

test "a machine with a nix store gets only that, and one without gets its own system directories" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const paths = try hostToolchainPaths(arena, std.testing.io);

    if (pathIsDirectory(std.testing.io, "/nix/store")) {
        try std.testing.expectEqual(@as(usize, 1), paths.len);
        try std.testing.expectEqualStrings("/nix/store", paths[0]);
        return;
    }

    try std.testing.expect(paths.len != 0);
    for (paths) |path| try std.testing.expect(!std.mem.eql(u8, path, "/nix/store"));
}

test "every host candidate is absolute, so a session's mount set cannot depend on a working directory" {
    for (host_toolchain_candidates) |path| {
        try std.testing.expect(std.fs.path.isAbsolute(path));
    }
}

test "an image's own PATH is rewritten to the tree on the host" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const built = try hostSearchPath(arena, "/state/images/alpine-3-20/rootfs", "/usr/bin:/bin");
    try std.testing.expectEqualStrings(
        "/state/images/alpine-3-20/rootfs/usr/bin:/state/images/alpine-3-20/rootfs/bin",
        built,
    );

    const filtered = try hostSearchPath(arena, "/tree", "/usr/bin:.:bin");
    try std.testing.expectEqualStrings("/tree/usr/bin", filtered);

    const empty = try hostSearchPath(arena, "/tree", "");
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "an image's mount kinds carry through, because landlock refuses a directory right over a file" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mounts = [_]chock_container.Image.Mount{
        .{ .source = "/tree/usr", .target = "/usr", .kind = .directory },
        .{ .source = "/tree/.dockerenv", .target = "/.dockerenv", .kind = .file },
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .docker,
        .trust = .root_daemon,
        .reference = "debian:stable-slim",
        .digest = "sha256:aaa",
        .variables = &.{},
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &mounts,
        .extracted = false,
        .in_use = undefined,
    };

    const built = try imageToolchainMounts(arena, &image, &.{});
    try std.testing.expectEqual(@as(usize, 2), built.mounts.len);
    try std.testing.expectEqual(@as(usize, 0), built.dropped.len);
    try std.testing.expectEqual(chock_core.tools.ToolchainMount.Kind.directory, built.mounts[0].kind);
    try std.testing.expectEqual(chock_core.tools.ToolchainMount.Kind.file, built.mounts[1].kind);
    try std.testing.expectEqualStrings("/tree/usr", built.mounts[0].source);
    try std.testing.expectEqualStrings("/usr", built.mounts[0].target);
}

test "an image entry above a mount the sandbox makes itself is left out and said out loud" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const image_mounts = [_]chock_container.Image.Mount{
        .{ .source = "/tree/home", .target = "/home", .kind = .directory },
        .{ .source = "/tree/usr", .target = "/usr", .kind = .directory },
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .podman,
        .trust = .user_only,
        .reference = "alpine:3.20",
        .digest = "sha256:ccc",
        .variables = &.{},
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &image_mounts,
        .extracted = false,
        .in_use = undefined,
    };

    const sandbox_mounts = [_]palisade.linux.namespace.Mount{.{ .bind = .{
        .source = "/state/01.work/wt",
        .target = "/home/somebody/project",
        .read_only = false,
    } }};

    const built = try imageToolchainMounts(arena, &image, &sandbox_mounts);
    try std.testing.expectEqual(@as(usize, 1), built.mounts.len);
    try std.testing.expectEqualStrings("/usr", built.mounts[0].target);
    try std.testing.expectEqual(@as(usize, 1), built.dropped.len);
    try std.testing.expectEqualStrings("/home", built.dropped[0]);

    try std.testing.expect(!isAboveAMount("/ho", &sandbox_mounts));
    try std.testing.expect(!isAboveAMount("/home/somebody/project", &sandbox_mounts));
}

test "an image session keeps the workspace's own variables and carries the image's PATH" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const workspace_env = [_][]const u8{ "GIT_OBJECT_DIRECTORY=/run/chock/git/objects", "KEEP=me" };
    const variables = [_][]const u8{
        "GIT_OBJECT_DIRECTORY=/somewhere/an/image/chose",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "LANG=C.UTF-8",
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .podman,
        .trust = .user_only,
        .reference = "alpine:3.20",
        .digest = "sha256:bbb",
        .variables = &variables,
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &.{},
        .extracted = true,
        .in_use = undefined,
    };

    const built = try imageSandboxEnvironment(arena, &workspace_env, &image);
    try std.testing.expectEqual(@as(usize, 4), built.len);
    try std.testing.expectEqualStrings("GIT_OBJECT_DIRECTORY=/run/chock/git/objects", built[0]);
    try std.testing.expectEqualStrings("KEEP=me", built[1]);
    try std.testing.expectEqualStrings("PATH=/usr/local/bin:/usr/bin:/bin", built[2]);
    try std.testing.expectEqualStrings("LANG=C.UTF-8", built[3]);

    const tool_env = try imageToolEnvironment(arena, &image);
    try std.testing.expectEqualStrings("/tree/usr/local/bin:/tree/usr/bin:/tree/bin", tool_env.get("PATH").?);
    try std.testing.expectEqualStrings("C.UTF-8", tool_env.get("LANG").?);
}

fn reportExtractingImage(reference: []const u8) void {
    tty.print(.plain, "chock: writing the files of {s} to disk, once\n", .{reference});
}

fn reportWaitingForImage(reference: []const u8) void {
    tty.print(
        .plain,
        "chock: another session is writing the files of {s} to disk. Waiting for it\n",
        .{reference},
    );
}

fn toolchainFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    dev_shell: ?chock_nix.DevShell,
    image: ?*const chock_container.Image,
    sandbox_mounts: []const palisade.linux.namespace.Mount,
) !Toolchain {
    if (image) |one| {
        const built = try imageToolchainMounts(arena, one, sandbox_mounts);
        tty.detail("chock: image {s}: {s}, {d} variables, {d} paths mounted\n", .{
            one.reference,
            if (one.extracted) "extracted" else "already on disk",
            one.variables.len,
            built.mounts.len,
        });
        for (built.dropped) |target| {
            tty.print(
                .warn,
                "chock: the image's own {s} is not mounted, because this session puts its own " ++
                    "directories under it. It is empty in a base image.\n",
                .{target},
            );
        }
        if (one.trust.isPrivileged()) {
            tty.print(
                .warn,
                "chock: {s} unpacked this image and {s}. The sandbox a tool call runs in is " ++
                    "unchanged.\n",
                .{ one.kind.displayName(), one.trust.text() },
            );
        }
        return .{ .mounts = built.mounts, .which = .image };
    }

    if (dev_shell) |shell| {
        return .{ .store_paths = shell.store_paths, .which = .dev_shell };
    }

    const paths = try hostToolchainPaths(arena, io);
    if (paths.len == 0) {
        tty.print(
            .err,
            "chock run: this machine has no directory a tool call could run a program from. " ++
                "None of the usual system directories is there, this project states no dev shell, " ++
                "and its chock.zon names no container image. A session would start and every tool " ++
                "call in it would fail, so it does not start. Give the project a flake.nix with a " ++
                "dev shell, or a chock.zon holding .container = .{{ .image = \"...\" }}.\n",
            .{},
        );
        return error.Reported;
    }

    tty.print(
        .warn,
        "chock: {s} states no toolchain, so tool calls use this machine's own programs and the " ++
            "sandbox mounts {d} of its system directories, read only. Narrow it with a flake.nix " ++
            "dev shell, or with .container = .{{ .image = \"...\" }} in chock.zon.\n",
        .{ project_root, paths.len },
    );
    return .{ .store_paths = paths, .which = .host };
}

const Provisioning = struct {
    nix_program: []const u8,
    nix_store_program: ?[]const u8,
    registry: []const u8,
    root_dir: ?[]const u8,
    provenance: chock_nix.provenance.Expectation = .{},
};

const provision_action = chock_broker.actions.Kind.nix_build.wireName();

fn provisionDecision(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) std.mem.Allocator.Error!chock_policy.table.Decision {
    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.evaluateChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = @tagName(chock_core.tools.Tool.provide_tool),
        .action = provision_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
    return decision;
}

fn languageServerPermitted(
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

const DevicePolicySeam = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,
    declared: []const chock_core.devices.Settings,

    fn seam(self: *DevicePolicySeam) chock_core.devices.PolicySeam {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.devices.PolicySeam.VTable{ .permitted = permittedFn };

    fn permittedFn(ptr: *anyopaque, action: []const u8) bool {
        const self: *DevicePolicySeam = @ptrCast(@alignCast(ptr));
        return self.decisionFor(action) == .allow;
    }

    fn decisionFor(self: *const DevicePolicySeam, action: []const u8) chock_policy.table.Decision {
        var named = false;
        for (self.declared) |one| {
            if (std.mem.eql(u8, one.action, action)) {
                named = true;
                break;
            }
        }
        if (!named) return .ask;

        var fault: ?chock_policy.table.ChainFault = null;
        const decision = self.policy.evaluateChain(self.chain, .{
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = chock_policy.devices.policy_tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
        return decision;
    }
};

const DeviceWiring = struct {
    seam: ?*DevicePolicySeam = null,
    host: ?*chock_core.devices.HostSource = null,
    device_tree: ?chock_net.DeviceTree = null,
};

fn devicesFor(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    declared: ?[]const chock_core.devices.Settings,
) std.mem.Allocator.Error!DeviceWiring {
    const list = declared orelse return .{};

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    for (chain_links, chain[0 .. chain.len - 1]) |link, *slot| slot.* = link.agent_kind;
    chain[chain.len - 1] = agent_kind;

    const seam = try arena.create(DevicePolicySeam);
    seam.* = .{
        .policy = policy,
        .chain = chain,
        .agent_kind = agent_kind,
        .model = model,
        .declared = list,
    };

    if (!palisade.Sandbox.expresses.device_passthrough) return .{ .seam = seam };

    const host = try arena.create(chock_core.devices.HostSource);
    host.* = chock_core.devices.HostSource.init(gpa, io, seam.seam());
    return .{
        .seam = seam,
        .host = host,
        .device_tree = .{ .host = "/dev", .inside = "/.chock-device-tree" },
    };
}

fn workspaceBinds(
    arena: std.mem.Allocator,
    io: std.Io,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    project_root: []const u8,
) StartError![]chock_policy.workspace.Resolved {
    const block_mod = chock_policy.workspace;

    var diag: ?block_mod.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const block = block_mod.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the workspace block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the workspace block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    if (block.binds.len == 0) return &.{};

    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = std.Io.Dir.cwd().realPathFile(io, project_root, &root_buffer) catch |err| {
        tty.print(.err, "chock run: {s} could not be resolved: {t}\n", .{ project_root, err });
        return error.Reported;
    };
    const root = root_buffer[0..length];

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    for (chain_links, chain[0 .. chain.len - 1]) |link, *slot| slot.* = link.agent_kind;
    chain[chain.len - 1] = agent_kind;

    var out: std.ArrayList(chock_policy.workspace.Resolved) = .empty;
    for (block.binds) |bind| {
        const action = try bind.actionName(arena);
        var fault: ?chock_policy.table.ChainFault = null;
        const table_says = policy.evaluateChain(chain, .{
            .agent_kind = agent_kind,
            .model = model,
            .tool = chock_broker.actions.self_asked_tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

        if (table_says == .deny) {
            tty.print(
                .warn,
                "chock run: the bind {s} is not made, because this session's policy denies {s}.\n",
                .{ bind.name, action },
            );
            continue;
        }

        const matches = try matchesFor(arena, io, root, bind.name);
        if (matches.len == 0) {
            if (bind.isRequired()) {
                tty.print(
                    .err,
                    "chock run: the bind {s} matches nothing under {s}, and a bind that names a " ++
                        "path is required. Write `.required = false` on it to carry on without it.\n",
                    .{ bind.name, project_root },
                );
                return error.Reported;
            }
            tty.detail("chock: the bind {s} matched nothing, and is not required.\n", .{bind.name});
            continue;
        }

        const permitted = narrower(table_says, decisionOf(bind.write));
        for (matches) |relative| {
            var resolved = block_mod.resolve(arena, io, root, bind, relative, &diag) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                if (diag) |*d| {
                    tty.print(.err, "chock run: {f}\n", .{d});
                } else {
                    tty.print(.err, "chock run: the bind {s} could not be resolved: {t}\n", .{ bind.name, err });
                }
                return error.Reported;
            };
            resolved.read_only = bind.mode != .write or permitted != .allow;
            resolved.write_back = bind.mode == .copy and permitted != .deny;
            try out.append(arena, resolved);

            tty.print(.plain, "chock: bind {s}, mode {t}, from {s}\n", .{
                resolved.relative,
                resolved.mode,
                resolved.host_path,
            });
        }
        sayWhatTheWriteDoes(bind, permitted, action);
    }
    return out.toOwnedSlice(arena);
}

fn decisionOf(write: chock_policy.workspace.Write) chock_policy.table.Decision {
    return switch (write) {
        .allow => .allow,
        .ask => .ask,
        .deny => .deny,
    };
}

fn narrower(a: chock_policy.table.Decision, b: chock_policy.table.Decision) chock_policy.table.Decision {
    return if (a.rank() <= b.rank()) a else b;
}

fn sayWhatTheWriteDoes(
    bind: chock_policy.workspace.Bind,
    permitted: chock_policy.table.Decision,
    action: []const u8,
) void {
    switch (bind.mode) {
        .read_only, .temp_copy => {},
        .write => if (permitted != .allow) tty.print(
            .warn,
            "chock run: the bind {s} is read only, because nothing has permitted {s} yet. " ++
                "A policy row for that action which answers allow makes it writable.\n",
            .{ bind.name, action },
        ),
        .copy => switch (permitted) {
            .allow => tty.print(
                .plain,
                "chock run: the bind {s} is written back over your own files when this " ++
                    "session's work applies.\n",
                .{bind.name},
            ),
            .deny => tty.print(
                .warn,
                "chock run: the bind {s} is never written back, because this session's policy " ++
                    "denies {s}. Its copies stay in the workspace.\n",
                .{ bind.name, action },
            ),
            else => tty.print(
                .plain,
                "chock run: the bind {s} is written back only if you permit the apply that " ++
                    "asks about it.\n",
                .{bind.name},
            ),
        },
    }
}

const bind_max_depth: usize = 16;

fn matchesFor(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    name: []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;

    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(arena);
    var walker = std.mem.tokenizeScalar(u8, name, '/');
    while (walker.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        try parts.append(arena, part);
    }

    try descend(arena, io, root, "", parts.items, &out);
    std.mem.sort([]const u8, out.items, {}, lessThanPath);
    return out.toOwnedSlice(arena);
}

fn lessThanPath(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn descend(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    prefix: []const u8,
    parts: []const []const u8,
    out: *std.ArrayList([]const u8),
) std.mem.Allocator.Error!void {
    if (out.items.len >= chock_policy.workspace.max_binds) return;
    if (parts.len == 0) {
        if (prefix.len != 0) try out.append(arena, prefix);
        return;
    }
    if (std.mem.count(u8, prefix, "/") + 1 > bind_max_depth) return;

    const part = parts[0];
    const rest = parts[1..];

    if (!chock_policy.workspace.hasGlob(part)) {
        const next = try joinUnder(arena, prefix, part);
        const whole = try std.fs.path.join(arena, &.{ root, next });
        _ = std.Io.Dir.cwd().statFile(io, whole, .{}) catch return;
        return descend(arena, io, root, next, rest, out);
    }

    const any_depth = std.mem.eql(u8, part, "**");
    if (any_depth) try descend(arena, io, root, prefix, rest, out);

    const here = try std.fs.path.join(arena, &.{ root, prefix });
    var dir = std.Io.Dir.cwd().openDir(io, here, .{ .iterate = true }) catch return;
    defer dir.close(io);

    var entries = dir.iterate();
    while (entries.next(io) catch null) |entry| {
        if (out.items.len >= chock_policy.workspace.max_binds) return;
        if (std.mem.eql(u8, entry.name, ".git")) continue;
        const next = try joinUnder(arena, prefix, entry.name);
        if (any_depth) {
            if (entry.kind == .directory) try descend(arena, io, root, next, parts, out);
            continue;
        }
        if (!chock_core.tools.matchGlob(part, entry.name)) continue;
        try descend(arena, io, root, next, rest, out);
    }
}

fn joinUnder(
    arena: std.mem.Allocator,
    prefix: []const u8,
    name: []const u8,
) std.mem.Allocator.Error![]const u8 {
    if (prefix.len == 0) return arena.dupe(u8, name);
    return std.fs.path.join(arena, &.{ prefix, name });
}

fn attachBinds(
    arena: std.mem.Allocator,
    io: std.Io,
    workspace: *chock_workspace.Workspace,
    resolved: []const chock_policy.workspace.Resolved,
    copy_in: bool,
) StartError!void {
    if (resolved.len == 0) return;

    var report = chock_workspace.worktree.ImportReport{};
    defer report.deinit(arena);
    workspace.attachBinds(arena, io, resolved, copy_in, &report) catch |err| {
        tty.print(.err, "chock run: the workspace binds could not be brought in: {t}\n", .{err});
        return error.Reported;
    };
    for (report.skipped.items) |skip| {
        tty.print(.warn, "chock run: {s} was not brought across: {s}\n", .{ skip.path, skip.reason });
    }
}

test "a pattern matching nothing is fine, a literal name matching nothing stops the session" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const table = try chock_policy.table.Table.parseUnder(arena, ".{}", &.{}, null);

    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{ .{ .name = "generated_*", .mode = .read_only } } } }
    );
    const nothing = try workspaceBinds(arena, io, table, &.{}, "main", "a-model", root);
    try testing.expectEqual(@as(usize, 0), nothing.len);

    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{ .{ .name = "generated", .mode = .read_only } } } }
    );
    try testing.expectError(
        error.Reported,
        workspaceBinds(arena, io, table, &.{}, "main", "a-model", root),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "generated") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "required") != null);
}

test "required overrides the derived answer in both directions" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const table = try chock_policy.table.Table.parseUnder(arena, ".{}", &.{}, null);

    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{
        \\    .{ .name = "generated", .mode = .read_only, .required = false },
        \\} } }
    );
    const carried_on = try workspaceBinds(arena, io, table, &.{}, "main", "a-model", root);
    try testing.expectEqual(@as(usize, 0), carried_on.len);

    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{
        \\    .{ .name = "generated_*", .mode = .read_only, .required = true },
        \\} } }
    );
    try testing.expectError(
        error.Reported,
        workspaceBinds(arena, io, table, &.{}, "main", "a-model", root),
    );
}

test "the four modes decide what is bound read only and what is written back" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();

    {
        var file = try project.dir.createFile(io, "config.local.json", .{});
        defer file.close(io);
        try file.writeStreamingAll(io, "CONFIG_X=y\n");
    }
    try project.dir.symLink(io, "config.local.json", "config.local.json-alias", .{});
    try project.dir.createDirPath(io, "scripts/release");
    try project.dir.createDirPath(io, "vendor/cache");
    try project.dir.createDirPath(io, "out");

    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{
        \\    .{ .name = "config.local.*", .mode = .read_only },
        \\    .{ .name = "scripts/release", .mode = .copy, .write = .allow },
        \\    .{ .name = "vendor/cache", .mode = .temp_copy },
        \\    .{ .name = "out", .mode = .write, .write = .allow },
        \\} } }
    );

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const table = try chock_policy.table.Table.parseUnder(arena,
        \\.{ .policy = .{ .rules = .{ .{ .action = "workspace.bind.*", .decision = .allow } } } }
    , &.{}, null);

    const resolved = try workspaceBinds(arena, io, table, &.{}, "main", "a-model", root);
    try testing.expectEqual(@as(usize, 5), resolved.len);

    for (resolved[0..2]) |one| {
        try testing.expectEqual(chock_policy.workspace.Mode.read_only, one.mode);
        try testing.expect(one.read_only);
        try testing.expect(!one.write_back);
        try testing.expect(std.mem.endsWith(u8, one.host_path, "/config.local.json"));
    }
    try testing.expectEqualStrings("config.local.json", resolved[0].relative);
    try testing.expectEqualStrings("config.local.json-alias", resolved[1].relative);

    try testing.expectEqual(chock_policy.workspace.Mode.copy, resolved[2].mode);
    try testing.expect(resolved[2].write_back);
    try testing.expect(resolved[2].is_directory);

    try testing.expectEqual(chock_policy.workspace.Mode.temp_copy, resolved[3].mode);
    try testing.expect(!resolved[3].write_back);

    try testing.expectEqual(chock_policy.workspace.Mode.write, resolved[4].mode);
    try testing.expect(!resolved[4].read_only);
}

test "write = .deny on a write bind makes it read only and says so" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();
    try project.dir.createDirPath(io, "out");
    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{
        \\    .{ .name = "out", .mode = .write, .write = .deny },
        \\} } }
    );

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const table = try chock_policy.table.Table.parseUnder(arena,
        \\.{ .policy = .{ .rules = .{ .{ .action = "workspace.bind.*", .decision = .allow } } } }
    , &.{}, null);

    const resolved = try workspaceBinds(arena, io, table, &.{}, "main", "a-model", root);
    try testing.expectEqual(@as(usize, 1), resolved.len);
    try testing.expect(resolved[0].read_only);
    try testing.expect(std.mem.indexOf(u8, said.err(), "read only") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "workspace.bind.out") != null);
}

test "a bind the policy table denies is not made at all" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();
    try project.dir.createDirPath(io, "out");
    try writeChockZon(io, project.dir,
        \\.{ .workspace = .{ .binds = .{ .{ .name = "out", .mode = .read_only } } } }
    );

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const org = [_]chock_policy.table.Rule{
        .{ .action = "workspace.bind.*", .decision = .deny },
    };
    const table = try chock_policy.table.Table.parseUnder(arena, ".{}", &org, null);

    const resolved = try workspaceBinds(arena, io, table, &.{}, "main", "a-model", root);
    try testing.expectEqual(@as(usize, 0), resolved.len);
    try testing.expect(std.mem.indexOf(u8, said.err(), "workspace.bind.out") != null);
}

test "a name matches against the project directory, and never against git's own" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project = testing.tmpDir(.{});
    defer project.cleanup();
    try project.dir.createDirPath(io, ".git");
    try project.dir.createDirPath(io, "scripts/release/deep");
    for ([_][]const u8{ "config.local.toml", "config.local.json", "other" }) |name| {
        var file = try project.dir.createFile(io, name, .{});
        defer file.close(io);
    }

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try project.dir.realPath(io, &buffer);
    const root = buffer[0..length];

    const sorted = try matchesFor(arena, io, root, "config.local.*");
    try testing.expectEqual(@as(usize, 2), sorted.len);
    try testing.expectEqualStrings("config.local.json", sorted[0]);
    try testing.expectEqualStrings("config.local.toml", sorted[1]);

    const literal = try matchesFor(arena, io, root, "scripts/release");
    try testing.expectEqual(@as(usize, 1), literal.len);
    try testing.expectEqualStrings("scripts/release", literal[0]);

    const deep = try matchesFor(arena, io, root, "scripts/**/deep");
    try testing.expectEqual(@as(usize, 1), deep.len);
    try testing.expectEqualStrings("scripts/release/deep", deep[0]);

    const everything = try matchesFor(arena, io, root, "*");
    for (everything) |one| try testing.expect(!std.mem.eql(u8, one, ".git"));
}

fn writeChockZon(io: std.Io, dir: std.Io.Dir, source: []const u8) !void {
    var file = try dir.createFile(io, chock_policy.workspace.file_name, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, source);
}

const Hardening = struct {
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

const ApplyMode = struct {
    mode: ?chock_policy.apply.Mode = .merge,
    decision: chock_policy.table.Decision = .allow,
    asked_for: chock_policy.apply.Mode = .merge,
    claimed_identity_in_message: bool = false,
};

fn loadIdentity(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) error{ OutOfMemory, Reported }!chock_policy.identity.Identity {
    var diag: ?chock_policy.identity.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    return chock_policy.identity.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the identity block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the identity block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
}

const bounded_mode_fmt = "this session's work would land as {s}, and the policy answers {t} " ++
    "for {s}, so the work waits at its ref and no branch of yours moves.";

fn applyModeFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) StartError!ApplyMode {
    var apply_diag: ?chock_policy.apply.Diagnostic = null;
    defer if (apply_diag) |*d| d.deinit(arena);
    const settings = chock_policy.apply.load(arena, io, project_root, &apply_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (apply_diag) |*d| {
            tty.print(.err, "chock run: the apply block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the apply block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.ceilingChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = chock_broker.actions.self_asked_tool,
        .action = chock_policy.apply.integrate_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    const bounded = chock_policy.apply.boundBy(settings.mode, decision);
    if (bounded == null) tty.print(.warn, "chock: " ++ bounded_mode_fmt ++ "\n", .{
        settings.mode.wireName(),
        decision,
        chock_policy.apply.integrate_action,
    });
    return .{
        .mode = bounded,
        .decision = decision,
        .asked_for = settings.mode,
        .claimed_identity_in_message = settings.claimed_identity_in_message,
    };
}

const FlakeInputs = struct {
    store_paths: []const []const u8 = &.{},
    missing: []const u8 = "",
    wanted: []const chock_nix.fetch.Fetch = &.{},
};

const NixTableReader = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,
    tool: []const u8,

    fn decide(
        self: NixTableReader,
        names: chock_broker.network.NixActions,
    ) chock_policy.table.Decision {
        if (self.answer(names.phase)) |settled| return settled;
        return self.answer(names.either_phase) orelse .ask;
    }

    fn answer(self: NixTableReader, action: []const u8) ?chock_policy.table.Decision {
        var fault: ?chock_policy.table.ChainFault = null;
        const answered = self.policy.decideChain(self.chain, .{
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = self.tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
        return if (answered.named) answered.decision else null;
    }
};

const StartupFetchGate = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,

    fn gate(self: *StartupFetchGate) chock_nix.fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.fetch.Gate.VTable{
        .permit_all = permitAllFn,
        .permit_opaque = permitOpaqueFn,
        .rule_for = ruleForFn,
        .permit_site = permitSiteFn,
    };

    fn reader(self: *const StartupFetchGate) NixTableReader {
        return .{
            .policy = self.policy,
            .chain = self.chain,
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = @tagName(chock_core.tools.Tool.nix_build),
        };
    }

    fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        for (wanted) |one| {
            switch (try permitFn(ptr, allocator, one)) {
                .permitted => {},
                .refused => |why| return .{ .refused = why },
            }
        }
        return .permitted;
    }

    fn permitOpaqueFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: []const []const u8,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        return .{ .refused = "a flake input is fetched by host and never without one" };
    }

    fn permitSiteFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: chock_nix.fetch.MirrorSite,
        _: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        return .{ .refused = "a flake input names no mirror set" };
    }

    fn permitFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *StartupFetchGate = @ptrCast(@alignCast(ptr));

        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = chock_broker.network.nixActionsInto(
            &scoped,
            &either,
            phase,
            one.host,
            one.port,
        ) orelse return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} would be fetched from \"{s}\", which is not a host name a rule can be " ++
                "written for",
            .{ one.subject, one.host },
        ) };

        const decision = self.reader().decide(names);
        if (decision == .allow) return .permitted;

        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "the input {s} comes from {s}, and this project's policy answers {t} for {s}.",
            .{ one.subject, one.host, decision, names.phase },
        ) };
    }

    fn ruleForFn(ptr: *anyopaque, one: chock_nix.fetch.Fetch) chock_nix.fetch.RuleAnswer {
        const self: *StartupFetchGate = @ptrCast(@alignCast(ptr));
        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = chock_broker.network.nixActionsInto(
            &scoped,
            &either,
            phase,
            one.host,
            one.port,
        ) orelse return .unsettled;
        return ruleAnswerOf(self.reader().decide(names));
    }

    const phase: chock_broker.network.NixPhase = .eval;
};

fn ruleAnswerOf(decision: chock_policy.table.Decision) chock_nix.fetch.RuleAnswer {
    return switch (decision) {
        .allow => .allow,
        .deny => .deny,
        .ask, .agent_review, .agent_then_human => .unsettled,
    };
}

fn fetchFlakeInputs(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    policy: *const chock_policy.table.Table,
    project_root: []const u8,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) std.mem.Allocator.Error!FlakeInputs {
    const lock_bytes = (try readProjectLock(arena, io, project_root)) orelse return .{};

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse return .{
        .missing = "nix is not on this machine's PATH, so no flake input was fetched",
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    const wanted = switch (try chock_nix.inputs.wantsOf(arena, lock_bytes)) {
        .hosts => |list| list,
        else => &.{},
    };

    var gate = StartupFetchGate{
        .policy = policy,
        .chain = chain,
        .agent_kind = agent_kind,
        .model = model,
    };
    var diag: ?chock_nix.Diagnostic = null;
    var fetch_env = try chock_nix.inputs.fetchEnv(arena, env);
    var host = chock_nix.provision.Host{ .nix_program = nix_program, .env = &fetch_env, .diag = &diag };

    const answer = chock_nix.inputs.fetchAll(
        arena,
        io,
        host.runner(),
        gate.gate(),
        project_root,
        lock_bytes,
    ) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
        return .{
            .wanted = wanted,
            .missing = "the flake inputs could not be fetched, because nix could not be run",
        };
    };

    switch (answer) {
        .fetched => |paths| {
            if (paths.len != 0) {
                tty.detail("chock: {d} flake input paths are in the store\n", .{paths.len});
            }
            return .{ .store_paths = paths, .wanted = wanted };
        },
        .refused => |why| {
            tty.print(.warn, "chock: {s}\n", .{why});
            return .{ .missing = why, .wanted = wanted };
        },
    }
}

fn readProjectLock(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const path = try std.fs.path.join(arena, &.{ project_root, "flake.lock" });
    return std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        arena,
        .limited(chock_nix.inputs.max_lock_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

test "project lock discovery preserves allocation failures" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        readProjectLock(failing.allocator(), testing.io, "/project"),
    );
}

/// The installables a person named, with `--with` or in `.nix.packages`, built
/// before the session starts. The policy for `provide_tool` does not answer
/// here: that rule is for what the agent may add on its own.
fn buildNamedPackages(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    given: []const []const u8,
    caps: chock_policy.nix.Resolved,
    root_dir: ?[]const u8,
) StartError![]const chock_nix.provision.Provided {
    const named = try std.mem.concat(arena, []const u8, &.{ given, caps.packages orelse &.{} });
    if (named.len == 0) return &.{};

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.print(
            .err,
            "chock run: {d} packages were named and nix is not on this machine's PATH, so " ++
                "none of them can be built. Install nix, or run chock from a shell that has it.\n",
            .{named.len},
        );
        return error.Reported;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");

    var built: std.ArrayList(chock_nix.provision.Provided) = .empty;
    for (named) |installable| {
        const request = packageRequest(installable, provenanceWanted(caps)) orelse {
            tty.print(
                .err,
                "chock run: --with {s} names no package. Write it as nixpkgs#zig_0_17, or as " ++
                    "a bare name in the default registry.\n",
                .{installable},
            );
            return error.Reported;
        };

        tty.print(.plain, "chock: building {s} with nix, which can take some time\n", .{installable});

        var diag: ?chock_nix.Diagnostic = null;
        var host = chock_nix.provision.Host{ .nix_program = nix_program, .env = env, .diag = &diag };
        const answer = chock_nix.provision.resolve(arena, io, host.runner(), request) catch |err| {
            if (diag) |*fault| tty.print(.err, "chock run: {f}\n", .{fault});
            tty.print(
                .err,
                "chock run: {s} could not be built ({t}), so this session stops.\n",
                .{ installable, err },
            );
            return error.Reported;
        };

        const provided = switch (answer) {
            .refused => |text| {
                tty.print(.err, "chock run: {s} was not built: {s}\n", .{ installable, text });
                return error.Reported;
            },
            .provided => |one| one,
        };

        rootNamedPackage(arena, io, env, nix_store_program, root_dir, provided);
        try built.append(arena, provided);

        tty.print(
            .plain,
            "chock: {s} is in this session's toolchain, {d} store paths\n",
            .{ provided.installable, provided.store_paths.len },
        );
    }

    return built.toOwnedSlice(arena);
}

/// The registry and the attribute in `nixpkgs#zig_0_17`. A name with no flake
/// of its own is an attribute of the default registry.
fn packageRequest(
    installable: []const u8,
    wanted: chock_nix.provenance.Expectation,
) ?chock_nix.provision.Request {
    const at = std.mem.indexOfScalar(u8, installable, '#') orelse return .{
        .program = installable,
        .provenance = wanted,
    };
    if (at == 0 or at + 1 == installable.len) return null;
    return .{
        .program = installable[at + 1 ..],
        .registry = installable[0..at],
        .provenance = wanted,
    };
}

/// Hold the built paths against the garbage collector, the way a provisioned
/// program is held. A session whose toolchain is collected under it fails every
/// call after that.
fn rootNamedPackage(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    nix_store_program: ?[]const u8,
    root_dir: ?[]const u8,
    provided: chock_nix.provision.Provided,
) void {
    const program = nix_store_program orelse return;
    const dir = root_dir orelse return;

    var diag: ?chock_nix.Diagnostic = null;
    const prefix = providedRootPrefix(arena, dir, provided.program) catch return;
    chock_nix.store.addRoots(
        arena,
        io,
        program,
        env,
        prefix,
        provided.store_paths,
        &diag,
    ) catch {
        tty.print(
            .warn,
            "chock: {s} could not be held against the garbage collector. A nix-collect-garbage " ++
                "during this session can break it.\n",
            .{provided.program},
        );
    };
}

fn provisioningFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    policy: *const chock_policy.table.Table,
    options: Options,
    chain_links: []const chock_proto.event.SpawnLink,
    model: []const u8,
    dev_shell_dir: ?[]const u8,
    caps: chock_policy.nix.Resolved,
) std.mem.Allocator.Error!?Provisioning {
    const decision = try provisionDecision(arena, policy, chain_links, options.agent_kind, model);
    if (decision != .allow) {
        tty.detail(
            "chock: provide_tool is off, because this project's policy answers {t} for {s}\n",
            .{ decision, provision_action },
        );
        return null;
    }

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.detail("chock: provide_tool is off, because nix is not on this machine's PATH\n", .{});
        return null;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");
    if (nix_store_program == null or dev_shell_dir == null) {
        tty.print(
            .warn,
            "chock: a provisioned program cannot be held against nix-collect-garbage in this " ++
                "session, so one that runs during it can break the toolchain.\n",
            .{},
        );
    }

    const wanted = provenanceWanted(caps);
    if (!wanted.asksNothing()) {
        tty.detail(
            "chock: a provisioned program is checked against this project's provenance " ++
                "block before it is mounted\n",
            .{},
        );
    }

    return .{
        .nix_program = nix_program,
        .nix_store_program = nix_store_program,
        .registry = chock_nix.provision.default_registry,
        .root_dir = dev_shell_dir,
        .provenance = wanted,
    };
}

/// The nix block's own words, as the reader of a store path's provenance wants
/// them. The two structs are checked against each other by a test below, so a
/// field added to one cannot be dropped here without the suite saying so.
fn provenanceWanted(caps: chock_policy.nix.Resolved) chock_nix.provenance.Expectation {
    const held = caps.provenance orelse return .{};
    return .{
        .required = held.required,
        .from = held.from,
        .built_by = held.built_by,
    };
}

test "what the nix block asks of a tool's provenance is what the reader is given" {
    const fields = @typeInfo(chock_policy.nix.Provenance).@"struct".field_names;
    const wanted = @typeInfo(chock_nix.provenance.Expectation).@"struct".field_names;
    try testing.expectEqual(wanted.len, fields.len);
    inline for (fields, wanted) |one, other| try testing.expectEqualStrings(other, one);

    const asked = provenanceWanted(.{
        .max_object_bytes = 1,
        .max_session_bytes = 2,
        .provenance = .{ .required = true, .from = &.{"https://cache.nixos.org"} },
    });
    try testing.expect(asked.required);
    try testing.expectEqualStrings("https://cache.nixos.org", asked.from[0]);
    try testing.expect(!asked.asksNothing());

    const nothing = provenanceWanted(.{ .max_object_bytes = 1, .max_session_bytes = 2 });
    try testing.expect(nothing.asksNothing());
}

pub fn toolStagingDir(
    arena: std.mem.Allocator,
    scratch_dir: ?[]const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = scratch_dir orelse return null;
    return try chock_core.scratchpad.stageDir(arena, dir);
}

test "the directory a tool call stages into is inside the scratchpad and built with it" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);

    const scratch = try std.fs.path.join(arena, &.{ where[0..length], "chock", "01SESSION" });
    try chock_core.scratchpad.makeLayout(io, scratch, null);

    const staging = (try toolStagingDir(arena, scratch)).?;
    try testing.expect(std.mem.startsWith(u8, staging, scratch));
    try testing.expect(pathIsDirectory(io, staging));

    const mounted = try std.fs.path.join(arena, &.{ scratch, chock_core.scratchpad.scratch_leaf });
    try testing.expect(!std.mem.startsWith(u8, staging, mounted));

    try testing.expectEqual(@as(?[]const u8, null), try toolStagingDir(arena, null));
}

fn toolEnvironment(
    arena: std.mem.Allocator,
    host_env: *std.process.Environ.Map,
    dev_shell: ?chock_nix.DevShell,
) std.mem.Allocator.Error!*std.process.Environ.Map {
    const shell = dev_shell orelse {
        const copy = try arena.create(std.process.Environ.Map);
        copy.* = try host_env.clone(arena);
        return copy;
    };

    const map = try arena.create(std.process.Environ.Map);
    map.* = std.process.Environ.Map.init(arena);
    for (shell.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (equals == 0) continue;
        try map.put(record[0..equals], record[equals + 1 ..]);
    }
    return map;
}

fn sandboxEnvironment(
    arena: std.mem.Allocator,
    workspace_env: []const []const u8,
    shell: chock_nix.DevShell,
) std.mem.Allocator.Error![]const []const u8 {
    var entries: std.ArrayList([]const u8) = .empty;
    try entries.appendSlice(arena, workspace_env);

    for (shell.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        const key = record[0..equals];
        if (key.len == 0) continue;
        if (namesKey(workspace_env, key)) continue;
        try entries.append(arena, record);
    }

    return entries.toOwnedSlice(arena);
}

fn namesKey(entries: []const []const u8, key: []const u8) bool {
    for (entries) |entry| {
        const equals = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        if (std.mem.eql(u8, entry[0..equals], key)) return true;
    }
    return false;
}

test "the sandbox environment keeps the workspace's own variables and carries the dev shell's PATH" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const workspace_env = [_][]const u8{ "GIT_OBJECT_DIRECTORY=/run/chock/git/objects", "KEEP=me" };
    const variables = [_][]const u8{
        "GIT_OBJECT_DIRECTORY=/somewhere/a/flake/chose",
        "PATH=/nix/store/aaa/bin",
        "ZIG_GLOBAL_CACHE_DIR=/nix/store/bbb-cache",
    };
    const shell = chock_nix.DevShell{
        .arena = undefined,
        .variables = &variables,
        .store_paths = &.{},
        .evaluated = true,
    };

    const built = try sandboxEnvironment(arena, &workspace_env, shell);

    try std.testing.expectEqual(@as(usize, 4), built.len);
    try std.testing.expectEqualStrings("GIT_OBJECT_DIRECTORY=/run/chock/git/objects", built[0]);
    try std.testing.expectEqualStrings("KEEP=me", built[1]);
    try std.testing.expectEqualStrings("PATH=/nix/store/aaa/bin", built[2]);
    try std.testing.expectEqualStrings("ZIG_GLOBAL_CACHE_DIR=/nix/store/bbb-cache", built[3]);

    try std.testing.expect(namesKey(built, "PATH"));
}

test "the tool environment is the dev shell's own, and the host's when there is none" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var host = std.process.Environ.Map.init(allocator);
    defer host.deinit();
    try host.put("PATH", "/host/bin");

    const without = try toolEnvironment(arena, &host, null);
    try std.testing.expectEqualStrings("/host/bin", without.get("PATH").?);

    const variables = [_][]const u8{"PATH=/nix/store/aaa-zig/bin"};
    const shell = chock_nix.DevShell{
        .arena = undefined,
        .variables = &variables,
        .store_paths = &.{},
        .evaluated = true,
    };
    const with = try toolEnvironment(arena, &host, shell);
    try std.testing.expectEqualStrings("/nix/store/aaa-zig/bin", with.get("PATH").?);
}

fn reportNotes(io: std.Io, started: *const Started) void {
    const dir = started.memory_dir orelse return;
    const now = chock_core.memory.count(io, dir);
    if (now == 0) return;
    if (now > started.notes_at_start) {
        tty.print(.plain, "chock: {d} new notes, {d} in all ({s})\n", .{
            now - started.notes_at_start,
            now,
            dir,
        });
        return;
    }
    tty.print(.plain, "chock: {d} notes ({s}). Read or clear them with: chock memory\n", .{ now, dir });
}

fn projectNamedInstructions(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const []const u8 {
    var diag: ?chock_policy.instructions.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const block = chock_policy.instructions.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const resolved = try arena.alloc([]const u8, block.files.len);
    for (block.files, 0..) |name, index_of| {
        resolved[index_of] = chock_policy.instructions.resolve(arena, io, project_root, name, &diag) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (diag) |*d| {
                tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {t}\n", .{err});
            }
            return error.Reported;
        };
    }
    return resolved;
}

fn skillsFor(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
    store_paths: []const []const u8,
) StartError!chock_core.skills.Found {
    var roots: std.ArrayList(chock_core.skills.Root) = .empty;

    if (config_dir) |dir| try roots.append(arena, .{
        .layer = .operator,
        .path = try std.fs.path.join(arena, &.{ dir, chock_core.skills.operator_dir_name }),
    });

    for (try projectSkillDirs(arena, io, project_root)) |path| {
        try roots.append(arena, .{ .layer = .project, .path = path });
    }

    for (try chock_core.skills.packagedRootsIn(arena, io, store_paths)) |one| {
        try roots.append(arena, one);
    }

    return chock_core.skills.discover(arena, io, roots.items);
}

fn guidanceFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError!chock_core.guidance.Found {
    return chock_core.guidance.discoverProject(
        arena,
        io,
        try projectDirs(arena, io, project_root, .guidance),
    );
}

fn reportGuidance(found: chock_core.guidance.Found) void {
    for (found.refused) |one| tty.print(.warn, "chock: {s} is not project guidance: {s}\n", .{
        one.path,
        one.fault.sentence(),
    });
    if (found.left_out != 0) tty.print(.warn, "chock: {d} more project guidance documents were not listed\n", .{found.left_out});
    if (found.pieces.len != 0) tty.print(.plain, "chock: {d} guidance document{s} from this project\n", .{
        found.pieces.len,
        if (found.pieces.len == 1) "" else "s",
    });
}

/// The hooks a project declared, read the way every other block of its
/// `chock.zon` is read. A file that cannot be read stops the session, because
/// a hook that was meant to refuse something and is quietly absent is the
/// worst of the three outcomes.
fn projectHooks(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const chock_core.hooks.Hook {
    var diag: ?chock_core.hooks.Diagnostic = null;
    defer if (diag) |*one| one.deinit(arena);

    const block = chock_core.hooks.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*one| {
            tty.print(.err, "chock run: the hooks block in chock.zon could not be read: {f}\n", .{one});
        } else {
            tty.print(.err, "chock run: the hooks block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    return block.hooks;
}

fn reportHooks(hooks: []const chock_core.hooks.Hook) void {
    for (hooks) |one| {
        tty.detail("chock: hook {s} at {s}, output {s}\n", .{
            one.name,
            one.trigger.wireName(),
            one.output.wireName(),
        });
    }
    if (hooks.len != 0) {
        tty.print(.plain, "chock: {d} hook{s} from this project\n", .{
            hooks.len,
            if (hooks.len == 1) "" else "s",
        });
    }
}

fn commandsFor(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
) StartError!chock_core.commands.Found {
    var roots: std.ArrayList(chock_core.commands.Root) = .empty;

    if (config_dir) |dir| try roots.append(arena, .{
        .layer = .operator,
        .path = try std.fs.path.join(arena, &.{ dir, chock_core.commands.operator_dir_name }),
    });

    for (try projectDirs(arena, io, project_root, .commands)) |path| {
        try roots.append(arena, .{ .layer = .project, .path = path });
    }

    return chock_core.commands.discover(arena, io, roots.items);
}

/// A message that names a command becomes that command's text. Every other
/// message is the person's own words and reaches the model unchanged, so a
/// session that uses no command reads no command directory either.
fn expandCommand(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
    typed: []const u8,
) StartError![]const u8 {
    const named = chock_core.commands.invocationIn(typed) orelse return typed;

    const found = try commandsFor(arena, io, config_dir, project_root);
    for (found.refused) |one| {
        tty.print(.warn, "chock: {s} is not a command: {s}\n", .{ one.path, one.fault.sentence() });
    }

    const one = chock_core.commands.findIn(found.commands, named.name) orelse {
        tty.print(.err, "chock run: there is no command named {s}.\n", .{named.name});
        reportCommandNames(found.commands);
        return error.Reported;
    };

    // The path reads as a person wrote it, under the project, rather than as
    // the absolute path the block resolved to.
    const shown = underneath(one.path, project_root) orelse one.path;
    tty.print(.plain, "chock: command {s} ({t}, {s})\n", .{ one.name, one.layer, shown });
    return chock_core.commands.expand(arena, one, named.rest) catch return error.OutOfMemory;
}

fn reportCommandNames(commands: []const chock_core.commands.Command) void {
    if (commands.len == 0) {
        tty.print(.plain, "chock: this project and your own configuration hold no commands.\n", .{});
        return;
    }
    tty.print(.plain, "chock: the commands you have are", .{});
    for (commands, 0..) |one, at| {
        tty.print(.plain, "{s} {s}", .{ if (at == 0) "" else ",", one.name });
    }
    tty.print(.plain, "\n", .{});
}

fn placeSkills(
    arena: std.mem.Allocator,
    found: []chock_core.skills.Skill,
    project_root: []const u8,
    sandbox_root: []const u8,
) std.mem.Allocator.Error![]const chock_core.tools.ToolchainMount {
    var mounts: std.ArrayList(chock_core.tools.ToolchainMount) = .empty;

    for (found) |*one| {
        switch (one.layer) {
            .packaged => one.inside = one.dir,
            .project => one.inside = if (underneath(one.dir, project_root)) |rest|
                try std.fs.path.join(arena, &.{ sandbox_root, rest })
            else
                "",
            .operator => {
                const target = try std.fs.path.join(
                    arena,
                    &.{ chock_core.skills.inside_root, one.name },
                );
                one.inside = target;
                try mounts.append(arena, .{
                    .source = one.dir,
                    .target = target,
                    .kind = .directory,
                });
            },
        }
    }

    return mounts.toOwnedSlice(arena);
}

fn underneath(path: []const u8, root: []const u8) ?[]const u8 {
    if (root.len == 0) return null;
    if (!std.mem.startsWith(u8, path, root)) return null;
    if (path.len <= root.len or path[root.len] != '/') return null;
    return path[root.len + 1 ..];
}

fn projectSkillDirs(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const []const u8 {
    return projectDirs(arena, io, project_root, .skills);
}

/// The directories one block of `chock.zon` names, each resolved to its real
/// path under the project. A block that names none gets an empty list.
fn projectDirs(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    which: chock_policy.dirs.Which,
) StartError![]const []const u8 {
    var diag: ?chock_policy.dirs.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const block = chock_policy.dirs.load(arena, io, project_root, which, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        reportBlockFault(which, if (diag) |*one| one else null, err);
        return error.Reported;
    };

    const resolved = try arena.alloc([]const u8, block.dirs.len);
    for (block.dirs, 0..) |name, at| {
        resolved[at] = chock_policy.dirs.resolve(
            arena,
            io,
            project_root,
            which,
            name,
            &diag,
        ) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            reportBlockFault(which, if (diag) |*one| one else null, err);
            return error.Reported;
        };
    }
    return resolved;
}

fn reportBlockFault(
    which: chock_policy.dirs.Which,
    diag: ?*const chock_policy.dirs.Diagnostic,
    err: anyerror,
) void {
    if (diag) |one| {
        tty.print(.err, "chock run: the {s} block in chock.zon could not be read: {f}\n", .{
            which.blockName(),
            one,
        });
    } else {
        tty.print(.err, "chock run: the {s} block in chock.zon could not be read: {t}\n", .{
            which.blockName(),
            err,
        });
    }
}

fn reportSkills(found: chock_core.skills.Found) void {
    if (found.skills.len != 0) {
        tty.print(.plain, "chock: skills", .{});
        for (found.skills, 0..) |one, at| {
            tty.print(.plain, "{s} {s} ({t})", .{ if (at == 0) "" else ",", one.name, one.layer });
        }
        tty.print(.plain, "\n", .{});
    }
    for (found.skills) |one| {
        tty.detail("chock: skill {s} ({t}, {s})\n", .{ one.name, one.layer, one.dir });
    }
    for (found.refused) |one| {
        tty.print(.warn, "chock: {s} is not a skill: {s}\n", .{ one.dir, one.fault.sentence() });
    }
    if (found.left_out != 0) {
        tty.print(
            .warn,
            "chock: {d} more skills were found and are not listed to the agent\n",
            .{found.left_out},
        );
    }
}

fn reportInstructions(loaded: chock_core.instructions.Loaded) void {
    if (loaded.files.len != 0) {
        tty.print(.plain, "chock: instructions", .{});
        for (loaded.files, 0..) |file, index| {
            tty.print(.plain, "{s} {s}", .{ if (index == 0) "" else ",", file.path });
        }
        tty.print(.plain, "\n", .{});
    }
    for (loaded.files) |file| {
        tty.detail("chock: instructions {s} ({t}, {d} bytes)\n", .{ file.path, file.layer, file.bytes });
    }
    for (loaded.refused) |one| {
        tty.print(
            .warn,
            "chock: {s} is a link or not a regular file, so it is not read. A project file is " ++
                "read in place only. Copy the file into the project to use it\n",
            .{one.name},
        );
    }
    if (loaded.subtrees_left_out != 0) {
        tty.print(
            .warn,
            "chock: {d} more instruction files are in this project and are not listed to the agent\n",
            .{loaded.subtrees_left_out},
        );
    }
}

fn shortId(id: []const u8) []const u8 {
    return if (id.len > 7) id[0..7] else id;
}

fn applyRef(gpa: std.mem.Allocator, session_id: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "refs/chock/{s}", .{session_id});
}

const landing_options = [_][]const u8{ "merge", "rebase", "squash" };

const landing_text =
    "How should this session's work land? " ++
    "merge, rebase and squash each carry it onto the branch you have checked out. " ++
    "Anything else keeps the work at the ref, and no branch of yours moves.";

const landing_question =
    \\
    \\chock: this project asks you how the session's work should land.
    \\
    \\  merge   merge it into the branch you have checked out.
    \\  rebase  replay it on top of the branch you have checked out.
    \\  squash  put all of it on the branch you have checked out, as one commit.
    \\
    \\Anything else keeps the work at the ref, and no branch of yours moves.
    \\You are asked to approve the apply after this.
    \\Which? [merge/rebase/squash] 
;

fn landingFor(answer: chock_core.ask.Answer) ?chock_policy.apply.Landing {
    return switch (answer) {
        .answered => |said| chock_policy.apply.Mode.fromAnswer(said),
        .declined, .nobody, .timed_out, .stopped => null,
    };
}

fn chosenLanding(
    gpa: std.mem.Allocator,
    io: std.Io,
    mode: ?chock_policy.apply.Mode,
    screen: ?*ui.Ui,
) chock_broker.integrate.Wanted {
    const asked = mode orelse return .{ .none = .policy_refused };
    if (asked.settled()) |landing| return .{ .land = landing };
    if (screen) |up| {
        var display = DisplayAsker{ .screen = up };
        const answer = display.ask(gpa, io, .{
            .text = landing_text,
            .options = &landing_options,
        }) catch return .{ .none = .nobody_answered };
        defer if (answer == .answered) gpa.free(answer.answered);
        if (landingFor(answer)) |landing| return .{ .land = landing };
        return .{ .none = .nobody_answered };
    }
    if (!approval.hasTerminal(io)) return .{ .none = .nobody_answered };

    const stdin = approval.Stdin{};
    const console = stdin.console();
    console.write(io, landing_question);

    var buffer: [approval.max_answer_bytes]u8 = undefined;
    const said = switch (console.read(io, &buffer, @intCast(chock_broker.Broker.default_timeout_ms))) {
        .bytes => |count| buffer[0..count],
        .idle, .ended, .canceled => {
            console.write(io, "\n");
            return .{ .none = .nobody_answered };
        },
    };
    if (chock_policy.apply.Mode.fromAnswer(said)) |landing| return .{ .land = landing };
    return .{ .none = .nobody_answered };
}

fn sandboxLayers(
    given: palisade.Sandbox.Guarantees,
    witness: LayerWitness,
    network: palisade.Sandbox.Network,
    workspace: []const u8,
) [layer_names.len]ui.Layer {
    std.debug.assert(witness.unavailable.subsetOf(witness.probed));

    var built: [layer_names.len]ui.Layer = undefined;
    for (layer_names, &built) |named, *slot| {
        const note: []const u8 = switch (named.guarantee) {
            // Chock's own word for the mode, not palisade's tag for it.
            .network_isolated => switch (network) {
                .none => "none",
                .isolated => "filtered",
                .host => "host",
            },
            .bind_mounts => workspace,
            else => "",
        };
        const state: ui.Layer.State = if (!given.contains(named.guarantee))
            .unsupported
        else if (witness.unavailable.contains(named.guarantee))
            .unavailable
        else if (named.guarantee == .network_isolated and network == .host)
            .off
        else
            .on;
        slot.* = .{ .name = named.name, .note = note, .state = state };
    }
    return built;
}

const LayerWitness = struct {
    probed: palisade.Sandbox.Guarantees = palisade.Sandbox.Guarantees.empty,
    unavailable: palisade.Sandbox.Guarantees = palisade.Sandbox.Guarantees.empty,

    fn saw(self: *LayerWitness, guarantee: palisade.Sandbox.Guarantee, available: bool) void {
        self.probed.insert(guarantee);
        if (!available) self.unavailable.insert(guarantee);
    }
};

fn witnessLayers(
    gpa: std.mem.Allocator,
    given: palisade.Sandbox.Guarantees,
) LayerWitness {
    var out = LayerWitness{};
    if (builtin.target.os.tag != .linux) return out;

    if (given.contains(.path_restricted)) {
        if (palisade.linux.landlock.probeAbi()) |_| {
            out.saw(.path_restricted, true);
        } else |_| {
            out.saw(.path_restricted, false);
        }
    }

    const namespaces = palisade.linux.namespace.probeAvailability();
    if (namespaces != .unknown) {
        for ([_]palisade.Sandbox.Guarantee{
            .signal_isolated,
            .ipc_isolated,
            .network_isolated,
        }) |guarantee| {
            if (given.contains(guarantee)) out.saw(guarantee, namespaces.available());
        }
    }

    if (given.contains(.syscall_restricted)) {
        // No trap set here: a user notification with no listener behind it makes the kernel answer every call with ENOSYS.
        if (palisade.linux.seccomp.build(gpa, .{})) |insns| {
            defer gpa.free(insns);
            switch (palisade.linux.seccomp.probeInstall(palisade.linux.bpf.Prog.init(insns))) {
                .ok => out.saw(.syscall_restricted, true),
                .refused => out.saw(.syscall_restricted, false),
                .unknown => {},
            }
        } else |_| {}
    }

    return out;
}

const layer_names = [_]struct {
    name: []const u8,
    guarantee: palisade.Sandbox.Guarantee,
}{
    .{ .name = "net", .guarantee = .network_isolated },
    .{ .name = "fs", .guarantee = .bind_mounts },
    .{ .name = "pid", .guarantee = .signal_isolated },
    .{ .name = "ipc", .guarantee = .ipc_isolated },
    .{ .name = "seccomp", .guarantee = .syscall_restricted },
    .{ .name = "landlock", .guarantee = .path_restricted },
};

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

fn asksHere(has_display: bool, at_terminal: bool) enum { display, terminal, nobody } {
    if (has_display) return .display;
    if (at_terminal) return .terminal;
    return .nobody;
}

const Approvers = struct {
    stdin: approval.Stdin,
    terminal: approval.Terminal,
    display: approval.Display,
    socket: chock_broker.socket.Waiter,
    pair: chock_broker.socket.Pair,
    at_terminal: bool,
    has_display: bool,
    has_socket: bool,
    attached: usize,

    fn init(
        self: *Approvers,
        gpa: std.mem.Allocator,
        io: std.Io,
        started: *Started,
        locked: *ApprovalLock,
        screen: ?*ui.Ui,
    ) void {
        self.at_terminal = approval.hasTerminal(io);
        self.stdin = .{};
        self.terminal = .{
            .gpa = gpa,
            .storage = started.storage,
            .locked = locked,
            .console = self.stdin.console(),
        };

        self.has_display = screen != null;
        if (screen) |one| {
            self.display = .{
                .gpa = gpa,
                .storage = started.storage,
                .locked = locked,
                .screen = one,
                .owner = std.Thread.getCurrentId(),
            };
        }

        self.has_socket = started.approvals != null;
        self.attached = 0;
        if (started.approvals) |endpoint| {
            endpoint.acceptPending(io);
            self.attached = endpoint.attached();
            self.socket = .{
                .gpa = gpa,
                .storage = started.storage,
                .locked = locked,
                .endpoint = endpoint,
                .stop = interrupt.requested,
            };
        }
    }

    fn waiter(self: *Approvers) chock_broker.Broker.Waiter {
        const here: ?chock_broker.Broker.Waiter = switch (asksHere(self.has_display, self.at_terminal)) {
            .display => self.display.waiter(),
            .terminal => self.terminal.waiter(),
            .nobody => null,
        };

        if (here) |one| {
            if (!self.has_socket) return one;
            self.pair = .{ .first = one, .second = self.socket.waiter() };
            return self.pair.waiter();
        }
        if (self.has_socket) return self.socket.waiter();
        return chock_broker.Broker.SystemWaiter.waiter();
    }

    fn timeoutMs(self: *const Approvers) i64 {
        return chock_broker.socket.timeoutMs(self.at_terminal or self.has_display, self.attached);
    }

    fn failed(self: *const Approvers) ?anyerror {
        if (self.has_display) {
            if (self.display.failed) |err| return err;
        }
        if (self.terminal.failed) |err| return err;
        if (self.has_socket) {
            if (self.socket.failed) |err| return err;
        }
        return null;
    }
};

const QuestionConsole = struct {
    stdin: approval.Stdin = .{},

    fn console(self: *QuestionConsole) chock_core.ask.Console {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.ask.Console.VTable{ .write = writeFn, .read = readFn };

    fn writeFn(ptr: *anyopaque, io: std.Io, bytes: []const u8) void {
        const self: *QuestionConsole = @ptrCast(@alignCast(ptr));
        self.stdin.console().write(io, bytes);
    }

    fn readFn(
        ptr: *anyopaque,
        io: std.Io,
        buffer: []u8,
        budget_ms: u64,
    ) chock_core.ask.Console.Read {
        const self: *QuestionConsole = @ptrCast(@alignCast(ptr));
        return switch (self.stdin.console().read(io, buffer, budget_ms)) {
            .idle => .idle,
            .bytes => |count| .{ .bytes = count },
            .ended => .ended,
            .canceled => .canceled,
        };
    }
};

const DisplayPump = struct {
    screen: *ui.Ui,
    io: std.Io,
    network: ?*ToolNetwork = null,

    fn coreIdle(self: *DisplayPump) chock_core.idle.Idle {
        return .{ .ptr = self, .vtable = &core_vtable };
    }

    fn providerIdle(self: *DisplayPump) chock_provider.Client.Idle {
        return .{ .ptr = self, .vtable = &provider_vtable };
    }

    const core_vtable = chock_core.idle.Idle.VTable{ .step = toolStepFn };
    const provider_vtable = chock_provider.Client.Idle.VTable{ .step = stepFn };

    fn stepFn(ptr: *anyopaque) void {
        const self: *DisplayPump = @ptrCast(@alignCast(ptr));
        self.screen.pumpStep();
    }

    /// A tool call is the one time another thread asks for an approval, so
    /// this step puts up what the network router logged before it paints.
    fn toolStepFn(ptr: *anyopaque) void {
        const self: *DisplayPump = @ptrCast(@alignCast(ptr));
        if (self.asking()) return;
        self.screen.pumpStep();
    }

    fn asking(self: *DisplayPump) bool {
        const net = self.network orelse return false;
        const display = net.display() orelse return false;
        _ = display.step(self.io, ui.Ui.look_ms);
        return display.shown != null;
    }
};

const DisplayAsker = struct {
    screen: *ui.Ui,
    stop: *const fn () bool = interrupt.requested,
    timeout_ms: i64 = chock_core.ask.default_timeout_ms,
    now: *const fn (io: std.Io) i64 = nowMs,
    agent_kind: []const u8 = "",

    fn asker(self: *DisplayAsker) chock_core.ask.Asker {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.ask.Asker.VTable{ .ask = askFn };

    fn askFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        question: chock_core.ask.Question,
    ) chock_core.ask.Error!chock_core.ask.Answer {
        const self: *DisplayAsker = @ptrCast(@alignCast(ptr));
        return self.ask(gpa, io, question);
    }

    pub fn ask(
        self: *DisplayAsker,
        gpa: std.mem.Allocator,
        io: std.Io,
        question: chock_core.ask.Question,
    ) chock_core.ask.Error!chock_core.ask.Answer {
        if (self.stop()) return .stopped;

        self.screen.showQuestion(.{
            .agent_kind = self.agent_kind,
            .text = question.text,
            .options = question.options,
            .left_ms = self.timeout_ms,
        });
        defer self.screen.clearQuestion();

        const deadline = self.now(io) + self.timeout_ms;
        while (true) {
            if (self.stop()) return .stopped;

            const left = deadline - self.now(io);
            if (left <= 0) return .timed_out;
            self.screen.questionLeft(left);

            const budget: u64 = @min(
                @as(u64, @intCast(left)),
                chock_core.ask.poll_interval_ms,
            );
            switch (self.screen.awaitText(budget)) {
                .waiting => continue,
                .canceled => return .stopped,
                .declined => return .declined,
                .answered => |said| {
                    const words = chock_core.ask.chosen(said, question.options) orelse said;
                    return .{ .answered = try gpa.dupe(u8, words) };
                },
            }
        }
    }

    fn nowMs(io: std.Io) i64 {
        return std.Io.Timestamp.now(io, .real).toMilliseconds();
    }
};

const ApprovalLock = @typeInfo(
    @typeInfo(@TypeOf(chock_proto.storage.Storage.lock)).@"fn".return_type.?,
).error_union.payload;

/// The actions whose policy deny a person has already been told how to allow.
/// A deny repeats on every refused call, and the advice is only worth reading once.
const Advised = struct {
    actions: std.StringHashMapUnmanaged(void) = .empty,

    fn deinit(self: *Advised, gpa: std.mem.Allocator) void {
        var keys = self.actions.keyIterator();
        while (keys.next()) |key| gpa.free(key.*);
        self.actions.deinit(gpa);
    }

    fn tell(self: *Advised, gpa: std.mem.Allocator, watching: chock_core.Loop.Observer, action: []const u8) void {
        if (self.actions.contains(action)) return;
        const key = gpa.dupe(u8, action) catch return;
        self.actions.putNoClobber(gpa, key, {}) catch {
            gpa.free(key);
            return;
        };
        const text = chock_core.arbiter.denialAdvice(gpa, action) catch return;
        defer gpa.free(text);
        watching.onNotice(text);
    }
};

const SessionArbiter = struct {
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
    screen: ?*ui.Ui = null,
    folded: ?chock_proto.state.PolicyFold = null,
    folded_at: u64 = 0,
    /// Where the advice for a person goes: the same notice line the screen or the
    /// printer shows for a rate limit wait.
    observer: ?chock_core.Loop.Observer = null,
    advised: Advised = .{},

    fn arbiter(self: *SessionArbiter) chock_core.arbiter.Arbiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn deinit(self: *SessionArbiter) void {
        if (self.folded) |*session| session.deinit();
        self.advised.deinit(self.gpa);
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        const self: *SessionArbiter = @ptrCast(@alignCast(ptr));

        if (self.folded == null) self.folded = chock_proto.state.PolicyFold.init(self.gpa);
        const session = &self.folded.?;
        foldSessionSince(gpa, io, self.started.storage, session, &self.folded_at);

        var review_child = reviewChild(self.gpa, self.environ, self.env, self.started, self.options);
        var review_spawner = reviewerFor(review_child.spawner(), self.started, session);

        review_spawner.locked = locked;

        var approvers: Approvers = undefined;
        approvers.init(gpa, io, self.started, locked, self.screen);

        const broker = chock_broker.Broker{
            .policy = self.started.policy,
            .waiter = approvers.waiter(),
            .reviewer = review_spawner.reviewer(),
            .redaction = self.started.redact_values,
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const promised = promisesFor(
            gpa,
            arena,
            io,
            self.started.paths.dir,
            self.options.parent_session,
            session,
        ) catch &.{};

        var broker_diag: ?chock_broker.Diagnostic = null;
        defer if (broker_diag) |*d| d.deinit(session.arena.allocator());
        const outcome = broker.request(session.arena.allocator(), io, self.started.storage, locked, .{
            .action = ask.action,
            .summary = ask.summary,
            .detail = ask.detail,
            .reason = ask.reason,
            .agent_kind = self.options.agent_kind,
            .model_alias = self.started.model_alias,
            .tool = ask.tool,
            .tool_call_id = ask.tool_call_id,
            .source = ask.source,
            .spawn_chain = self.started.spawn_chain,
            .self_policy = promised,
            .timeout_ms = approvers.timeoutMs(),
        }, &broker_diag) catch |err| {
            if (broker_diag) |*fault| {
                tty.print(
                    .warn,
                    "chock: the request for {s} could not be decided: {f}\n",
                    .{ ask.action, fault },
                );
                return .{ .permitted = false, .outcome = "the question could not be put to anybody" };
            }
            tty.print(
                .warn,
                "chock: the request for {s} could not be decided: {t}\n",
                .{ ask.action, err },
            );
            return .{ .permitted = false, .outcome = "the question could not be put to anybody" };
        };

        if (approvers.failed()) |err| {
            tty.print(
                .warn,
                "chock: the approval of {s} could not be shown or recorded: {t}\n",
                .{ ask.action, err },
            );
        }

        if (outcome == .denied_by_policy) {
            if (self.observer) |watching| self.advised.tell(self.gpa, watching, ask.action);
        }

        return .{
            .permitted = outcome.permits(),
            .outcome = @tagName(outcome),
            .review_text = if (outcome.reviewOutcome()) |review|
                chock_broker.review.requesterText(review)
            else
                "",
        };
    }
};

const ToolNetwork = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    screen: ?*ui.Ui,

    network: chock_broker.network.Network,
    transport: chock_broker.network.System = .{},
    background_nets: [chock_core.tasks.max_tasks]BackgroundNet = @splat(.{}),
    background_used: usize = 0,
    approval_wait_ns: std.atomic.Value(u64) = .init(0),

    session: chock_proto.state.PolicyFold,
    folded_at: u64 = 0,
    approvers: Approvers = undefined,
    broker: chock_broker.Broker = undefined,
    /// Set once the loop has handed over a log lock, which it keeps for the
    /// whole of a tool call.
    lock_given: bool = false,

    fn seam(self: *ToolNetwork) chock_core.tools.NetSeam {
        return .{ .ptr = self, .vtable = &seam_vtable };
    }

    const seam_vtable = chock_core.tools.NetSeam.VTable{
        .router = routerFn,
        .background_router = backgroundRouterFn,
    };

    const BackgroundNet = struct {
        network: chock_broker.network.Network = undefined,
        id: [64]u8 = undefined,
        id_len: usize = 0,
    };

    fn backgroundRouterFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) ?chock_net.NetRouter {
        const self: *ToolNetwork = @ptrCast(@alignCast(ptr));
        if (!self.started.policy.wantsBackgroundRouter()) return null;
        if (self.background_used == self.background_nets.len) return null;

        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);

        const slot = &self.background_nets[self.background_used];
        self.background_used += 1;

        slot.id_len = @min(call_id.len, slot.id.len);
        @memcpy(slot.id[0..slot.id_len], call_id[0..slot.id_len]);

        slot.network = self.network;
        slot.network.asker = null;
        slot.network.tool = tool;
        slot.network.tool_call_id = slot.id[0..slot.id_len];
        slot.network.granted = 0;
        slot.network.refused = 0;
        slot.network.diagnostic = null;
        return slot.network.netRouter();
    }

    fn routerFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) chock_net.NetRouter {
        const self: *ToolNetwork = @ptrCast(@alignCast(ptr));
        self.network.tool = tool;
        self.network.tool_call_id = call_id;
        self.approval_wait_ns.store(0, .monotonic);
        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);
        return self.network.netRouter();
    }

    fn giveFn(self: *ToolNetwork, locked: *chock_core.arbiter.Locked) void {
        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);
        self.approvers.init(self.gpa, self.io, self.started, locked, self.screen);
        self.broker = .{
            .policy = self.started.policy,
            .waiter = self.approvers.waiter(),
            .redaction = self.started.redact_values,
            .grants = .{ .memory = &self.session.grants, .allocator = self.session.arena.allocator() },
        };
        self.network.asker = .{
            .broker = &self.broker,
            .storage = self.started.storage,
            .locked = locked,
            .approval_wait_ns = &self.approval_wait_ns,
        };
        self.lock_given = true;
    }

    /// The display, once a tool call has the log lock. A connection is
    /// approved on the network router's own thread, which may not paint, so
    /// the question goes up through the pump on the thread that owns it.
    fn display(self: *ToolNetwork) ?*approval.Display {
        if (!self.lock_given) return null;
        if (!self.approvers.has_display) return null;
        return &self.approvers.display;
    }

    fn deinit(self: *ToolNetwork) void {
        if (self.network.refused != 0) {
            tty.print(
                .warn,
                "chock: a tool call's own network was refused {d} of {d} connections it asked for.\n",
                .{ self.network.refused, self.network.refused + self.network.granted },
            );
            if (self.network.diagnostic) |*one| tty.print(.warn, "chock: the first was {f}\n", .{one});
        } else if (self.network.granted != 0) {
            tty.print(
                .dim,
                "chock: a tool call's own network reached {d} connection{s}.\n",
                .{ self.network.granted, if (self.network.granted == 1) "" else "s" },
            );
        }
        self.logSummary();
        if (self.network.diagnostic) |*one| one.deinit(self.gpa);
        self.session.deinit();
    }

    fn logSummary(self: *ToolNetwork) void {
        var diag_text: ?[]u8 = null;
        defer if (diag_text) |t| self.gpa.free(t);
        if (self.network.diagnostic) |*one| {
            diag_text = std.fmt.allocPrint(self.gpa, "{f}", .{one}) catch null;
        }
        logNetworkSummary(
            self.gpa,
            self.io,
            self.started.storage,
            self.network.granted,
            self.network.refused,
            diag_text orelse "",
        );
    }
};

const GiveLockedToAll = struct {
    network: *ToolNetwork,
    mcp: *McpState,
    style: *StyleState,
    io: std.Io,
    plugins: *chock_core.plugin.Session,
    git: *GitToolRunner,
    nix: *NixBuildToolRunner,
    secrets: *ToolSecrets,
    server_secrets: *ServerSecrets,

    fn giveLocked(self: *GiveLockedToAll) chock_core.Loop.GiveLocked {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.GiveLocked.VTable{ .give = giveFn };

    fn giveFn(ptr: *anyopaque, locked: *chock_core.arbiter.Locked) void {
        const self: *GiveLockedToAll = @ptrCast(@alignCast(ptr));
        ToolNetwork.giveFn(self.network, locked);
        giveLockedToAskers(self.mcp, self.plugins, self.git, self.nix, self.secrets, locked);
        self.mcp.giveLocked(locked);
        self.server_secrets.giveLocked(locked);
        self.style.giveLocked(locked, self.io);
    }
};

fn giveLockedToAskers(
    mcp_state: *McpState,
    plugin_session: *chock_core.plugin.Session,
    git_runner: *GitToolRunner,
    nix_runner: *NixBuildToolRunner,
    secret_runner: *ToolSecrets,
    locked: *chock_core.arbiter.Locked,
) void {
    mcp_state.session.giveLocked(locked);
    plugin_session.giveLocked(locked);
    git_runner.giveLocked(locked);
    nix_runner.giveLocked(locked);
    secret_runner.giveLocked(locked);
}

fn logNetworkSummary(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    granted: usize,
    refused: usize,
    diagnostic_text: []const u8,
) void {
    const ev = networkSummaryEvent(granted, refused, diagnostic_text) orelse return;

    var locked = storage.lock(io) catch |err| {
        tty.print(
            .warn,
            "chock: a tool call's own network summary could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
        return;
    };
    defer locked.unlock(io) catch {};
    _ = locked.append(
        gpa,
        io,
        ev,
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    ) catch |err| {
        tty.print(
            .warn,
            "chock: a tool call's own network summary could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
    };
}

fn logSupervisorAudit(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    audit: *const palisade.Sandbox.SupervisorAudit,
) void {
    var locked = storage.lock(io) catch |err| {
        reportSupervisorRecord(err);
        return;
    };
    defer locked.unlock(io) catch {};
    inline for (comptime std.enums.values(palisade.Sandbox.LayerName)) |layer| {
        if (comptime palisade.Sandbox.failModeFor(.supervisor, layer)) |mode| {
            _ = locked.append(
                gpa,
                io,
                supervisorEvent(layer, mode, audit.counts(layer)),
                std.Io.Timestamp.now(io, .real).toMilliseconds(),
            ) catch |err| reportSupervisorRecord(err);
        }
    }
}

fn reportSupervisorRecord(err: anyerror) void {
    tty.print(
        .warn,
        "chock: whether the process that holds the credential could confine itself " ++
            "could not be written to the log: {s}\n",
        .{@errorName(err)},
    );
}

fn supervisorEvent(
    layer: palisade.Sandbox.LayerName,
    fail_mode: palisade.Sandbox.FailMode,
    counts: palisade.Sandbox.SupervisorAudit.Counts,
) chock_proto.event.Event {
    return .{
        .sandbox_supervisor = .{
            .process = palisade.Sandbox.SupervisorAudit.process_name,
            .layer = layer.wireName(),
            .fail_mode = @tagName(fail_mode),
            .confined = counts.confined,
            .unconfined = counts.unconfined,
            .unreported = counts.unreported,
            .reason = if (counts.first_fault) |fault| @tagName(fault) else "",
        },
    };
}

fn logSyscallAudit(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    audit: *palisade.Sandbox.SyscallAudit,
) void {
    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(
        audit.counts(),
        audit.pathCounts(),
        &rows,
        &path_rows,
        &names,
    );

    var locked = storage.lock(io) catch |err| {
        reportSyscallRecord(err);
        return;
    };
    defer locked.unlock(io) catch {};
    _ = locked.append(
        gpa,
        io,
        ev,
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    ) catch |err| reportSyscallRecord(err);
}

fn reportSyscallRecord(err: anyerror) void {
    tty.print(
        .warn,
        "chock: what the sandboxed programs of this session asked the kernel for " ++
            "could not be written to the log: {s}\n",
        .{@errorName(err)},
    );
}

const syscall_row_count = @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names.len;

const syscall_name_cap = palisade.Sandbox.SyscallAudit.name_cap;

fn syscallEvent(
    counts: palisade.Sandbox.SyscallAudit.Counts,
    paths: palisade.Sandbox.SyscallAudit.PathCounts,
    rows: *[syscall_row_count]chock_proto.event.SyscallCount,
    path_rows: *[syscall_row_count]chock_proto.event.UnverifiedPaths,
    names: *[syscall_name_cap][]const u8,
) chock_proto.event.Event {
    var filled: usize = 0;
    inline for (@typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names, @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_values) |field_name, field_value| {
        const first = filled;
        var kept: u32 = 0;
        while (kept < paths.kept) : (kept += 1) {
            if (paths.name_call[kept] != field_value) continue;
            if (filled >= names.len) break;
            names[filled] = paths.names[kept];
            filled += 1;
        }
        rows[field_value] = .{ .name = field_name, .count = counts.calls[field_value] };
        path_rows[field_value] = .{
            .granted = paths.granted[field_value],
            .ungranted = paths.ungranted[field_value],
            .ungranted_unnamed = paths.ungranted_unnamed[field_value],
            .relative = paths.relative[field_value],
            .unread = paths.unread[field_value],
            .truncated = paths.truncated[field_value],
            .ungranted_names = names[first..filled],
        };
        const row = path_rows[field_value];
        const said_something = row.granted != 0 or row.ungranted != 0 or
            row.ungranted_unnamed != 0 or row.relative != 0 or row.unread != 0 or
            row.truncated != 0 or row.ungranted_names.len != 0;
        if (said_something) rows[field_value].unverified_paths = row;
    }
    return .{
        .sandbox_syscalls = .{
            .mechanism = palisade.Sandbox.SyscallAudit.mechanism_name,
            .observed = counts.observed,
            .unobserved = counts.unobserved,
            .calls = rows,
            .paths_verified = false,
            .path_readers_unreported = paths.readers_unreported,
            .path_readers_absent = paths.readers_absent,
        },
    };
}

fn networkSummaryEvent(
    granted: usize,
    refused: usize,
    diagnostic_text: []const u8,
) ?chock_proto.event.Event {
    if (granted == 0 and refused == 0) return null;
    return .{ .network_summary = .{
        .granted = @intCast(granted),
        .refused = @intCast(refused),
        .diagnostic = diagnostic_text,
    } };
}

test "the supervisor event names the fault, and the audit question is one field" {
    const ev = supervisorEvent(.seccomp, .open, .{
        .confined = 11,
        .unconfined = 2,
        .unreported = 1,
        .first_fault = .no_new_privs_refused,
    });
    try std.testing.expectEqual(chock_proto.event.Kind.sandbox_supervisor, std.meta.activeTag(ev));
    try std.testing.expectEqualStrings("supervisor", ev.sandbox_supervisor.process);
    try std.testing.expectEqualStrings("seccomp", ev.sandbox_supervisor.layer);
    try std.testing.expectEqual(@as(u64, 11), ev.sandbox_supervisor.confined);
    try std.testing.expectEqual(@as(u64, 2), ev.sandbox_supervisor.unconfined);
    try std.testing.expectEqual(@as(u64, 1), ev.sandbox_supervisor.unreported);
    try std.testing.expectEqualStrings("no_new_privs_refused", ev.sandbox_supervisor.reason);
}

test "the event says which way the layer fails, and the answer comes from the sandbox table" {
    const table = palisade.Sandbox.failModeFor(.supervisor, .seccomp).?;
    try std.testing.expectEqual(palisade.Sandbox.FailMode.open, table);
    const open = supervisorEvent(.seccomp, table, .{
        .confined = 1,
        .unconfined = 0,
        .unreported = 0,
        .first_fault = null,
    });
    try std.testing.expectEqualStrings("open", open.sandbox_supervisor.fail_mode);

    const closed = supervisorEvent(.seccomp, .closed, .{
        .confined = 1,
        .unconfined = 0,
        .unreported = 0,
        .first_fault = null,
    });
    try std.testing.expectEqualStrings("closed", closed.sandbox_supervisor.fail_mode);

    for (comptime std.enums.values(palisade.Sandbox.LayerName)) |layer| {
        try std.testing.expectEqual(
            @as(?palisade.Sandbox.FailMode, .closed),
            palisade.Sandbox.failModeFor(.sandboxed, layer),
        );
    }
}

test "every layer the supervisor puts on itself gets a row of its own" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISORLAYERS00000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.capabilities, .on);
    audit.record(.landlock, .{ .off = .rejected });
    audit.record(.seccomp, .on);
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var rows: usize = 0;
    var landlock_unconfined: u64 = 0;
    var seccomp_unconfined: u64 = 1;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        rows += 1;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqualStrings("open", said.fail_mode);
        if (std.mem.eql(u8, said.layer, "landlock")) landlock_unconfined = said.unconfined;
        if (std.mem.eql(u8, said.layer, "seccomp")) seccomp_unconfined = said.unconfined;
    }
    try std.testing.expectEqual(@as(usize, 3), rows);
    try std.testing.expectEqual(@as(u64, 1), landlock_unconfined);
    try std.testing.expectEqual(@as(u64, 0), seccomp_unconfined);
}

test "a session where every supervisor confined itself still writes the event" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISORCLEAN000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.seccomp, .on);
    audit.record(.seccomp, .on);
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        if (!std.mem.eql(u8, parsed.value.event.sandbox_supervisor.layer, "seccomp")) continue;
        found = true;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqual(@as(u64, 2), said.confined);
        try std.testing.expectEqual(@as(u64, 0), said.unconfined);
        try std.testing.expectEqualStrings("", said.reason);
    }
    try std.testing.expect(found);
}

test "the supervisor's own degradation reaches the log, not only the terminal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISOR00000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.seccomp, .on);
    audit.record(.seccomp, .{ .off = .not_permitted });
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        if (!std.mem.eql(u8, parsed.value.event.sandbox_supervisor.layer, "seccomp")) continue;
        found = true;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqual(@as(u64, 1), said.confined);
        try std.testing.expectEqual(@as(u64, 1), said.unconfined);
        try std.testing.expectEqualStrings("seccomp", said.layer);
        try std.testing.expectEqualStrings("not_permitted", said.reason);
    }
    try std.testing.expect(found);
}

test "the syscall event names one row for each call the sandbox can watch, and says nothing was watched" {
    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 4,
        .unobserved = 1,
        .calls = .{ 900, 4, 0, 12 },
    }, emptyPathCounts(), &rows, &path_rows, &names);

    try std.testing.expectEqual(chock_proto.event.Kind.sandbox_syscalls, std.meta.activeTag(ev));
    const said = ev.sandbox_syscalls;
    try std.testing.expectEqualStrings("seccomp_user_notif", said.mechanism);
    try std.testing.expectEqual(@as(u64, 4), said.observed);
    try std.testing.expectEqual(@as(u64, 1), said.unobserved);
    try std.testing.expectEqual(syscall_row_count, said.calls.len);

    inline for (@typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names, @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_values) |field_name, field_value| {
        try std.testing.expectEqualStrings(field_name, said.calls[field_value].name);
    }
    try std.testing.expectEqual(
        @as(u64, 900),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.openat)].count,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.connect)].count,
    );
    try std.testing.expectEqual(
        @as(?chock_proto.event.UnverifiedPaths, null),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.openat)].unverified_paths,
    );
    try std.testing.expectEqual(false, said.paths_verified);
    try std.testing.expectEqual(@as(u64, 0), said.path_readers_unreported);
}

test "a full path record is still one short line of the session log" {
    const gpa = std.testing.allocator;
    var longest: [palisade.linux.notify.kept_path_bytes]u8 = @splat('n');
    longest[0] = '/';

    var counted = emptyPathCounts();
    counted.kept = syscall_name_cap;
    for (0..syscall_name_cap) |slot| {
        counted.name_call[slot] = @backingInt(palisade.linux.seccomp.TrapCall.openat);
        counted.names[slot] = &longest;
    }
    for (0..palisade.linux.notify.call_count) |slot| {
        counted.granted[slot] = std.math.maxInt(u32);
        counted.ungranted[slot] = std.math.maxInt(u32);
        counted.ungranted_unnamed[slot] = std.math.maxInt(u32);
        counted.relative[slot] = std.math.maxInt(u32);
        counted.unread[slot] = std.math.maxInt(u32);
        counted.truncated[slot] = std.math.maxInt(u32);
    }

    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 1000,
        .unobserved = 0,
        .calls = @splat(std.math.maxInt(u32)),
    }, counted, &rows, &path_rows, &names);

    const line = try chock_proto.event.toJson(gpa, .{
        .id = 0,
        .session = "01JQ0000000000000000000000",
        .time_ms = 1_700_000_000_000,
        .event = ev,
    });
    defer gpa.free(line);

    try std.testing.expect(line.len < 2048);
}

fn emptyPathCounts() palisade.Sandbox.SyscallAudit.PathCounts {
    return .{
        .readers_unreported = 0,
        .readers_absent = 0,
        .granted = palisade.linux.notify.empty_counts,
        .ungranted = palisade.linux.notify.empty_counts,
        .ungranted_unnamed = palisade.linux.notify.empty_counts,
        .relative = palisade.linux.notify.empty_counts,
        .unread = palisade.linux.notify.empty_counts,
        .truncated = palisade.linux.notify.empty_counts,
        .kept = 0,
        .name_call = @splat(0),
        .names = @splat(&.{}),
    };
}

test "the syscall event names each call's own paths, and says they are not verified" {
    const openat = @backingInt(palisade.linux.seccomp.TrapCall.openat);
    const execve = @backingInt(palisade.linux.seccomp.TrapCall.execve);

    var counted = emptyPathCounts();
    counted.readers_unreported = 2;
    counted.readers_absent = 1;
    counted.granted[openat] = 812;
    counted.ungranted[openat] = 9;
    counted.ungranted_unnamed[openat] = 6;
    counted.relative[openat] = 71;
    counted.truncated[openat] = 1;
    counted.ungranted[execve] = 1;
    counted.kept = 3;
    counted.name_call[0] = openat;
    counted.names[0] = "/etc/passwd";
    counted.name_call[1] = execve;
    counted.names[1] = "/bin/sh";
    counted.name_call[2] = openat;
    counted.names[2] = "/home/someone/.ssh/id_ed25519";

    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 1,
        .unobserved = 0,
        .calls = .{ 821, 1, 0, 0 },
    }, counted, &rows, &path_rows, &names);

    const said = ev.sandbox_syscalls;
    try std.testing.expectEqual(false, said.paths_verified);
    try std.testing.expectEqual(@as(u64, 2), said.path_readers_unreported);
    try std.testing.expectEqual(@as(u64, 1), said.path_readers_absent);

    const opens = said.calls[openat].unverified_paths.?;
    try std.testing.expectEqual(@as(u64, 812), opens.granted);
    try std.testing.expectEqual(@as(u64, 9), opens.ungranted);
    try std.testing.expectEqual(@as(u64, 6), opens.ungranted_unnamed);
    try std.testing.expectEqual(@as(u64, 71), opens.relative);
    try std.testing.expectEqual(@as(u64, 1), opens.truncated);
    try std.testing.expectEqual(@as(usize, 2), opens.ungranted_names.len);
    try std.testing.expectEqualStrings("/etc/passwd", opens.ungranted_names[0]);
    try std.testing.expectEqualStrings("/home/someone/.ssh/id_ed25519", opens.ungranted_names[1]);

    const execs = said.calls[execve].unverified_paths.?;
    try std.testing.expectEqual(@as(usize, 1), execs.ungranted_names.len);
    try std.testing.expectEqualStrings("/bin/sh", execs.ungranted_names[0]);

    try std.testing.expectEqual(
        @as(?chock_proto.event.UnverifiedPaths, null),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.connect)].unverified_paths,
    );
}

test "what the sandboxed programs asked the kernel for reaches the log, not only the counter" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SYSCALLS0000000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SyscallAudit = .{};
    var counts = palisade.linux.notify.empty_counts;
    counts[@backingInt(palisade.linux.seccomp.TrapCall.openat)] = 31;
    counts[@backingInt(palisade.linux.seccomp.TrapCall.execve)] = 1;
    audit.record(.{ .observed = counts });
    audit.record(.unobserved);
    logSyscallAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_syscalls) continue;
        found = true;
        const said = parsed.value.event.sandbox_syscalls;
        try std.testing.expectEqual(@as(u64, 1), said.observed);
        try std.testing.expectEqual(@as(u64, 1), said.unobserved);
        try std.testing.expectEqualStrings("seccomp_user_notif", said.mechanism);
        for (said.calls) |row| {
            if (std.mem.eql(u8, row.name, "openat")) {
                try std.testing.expectEqual(@as(u64, 31), row.count);
            }
        }
    }
    try std.testing.expect(found);
}

test "a session that watched nothing still writes the event, so an absence is never an answer" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SYSCALLSQUIET00000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SyscallAudit = .{};
    logSyscallAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_syscalls) continue;
        found = true;
        const said = parsed.value.event.sandbox_syscalls;
        try std.testing.expectEqual(@as(u64, 0), said.observed);
        try std.testing.expectEqual(@as(u64, 0), said.unobserved);
        try std.testing.expectEqual(syscall_row_count, said.calls.len);
    }
    try std.testing.expect(found);
}

test "a session with no network use writes no summary at all" {
    try std.testing.expectEqual(@as(?chock_proto.event.Event, null), networkSummaryEvent(0, 0, ""));
}

test "a session's own network summary carries what the terminal line said, for the log this time" {
    const ev = networkSummaryEvent(3, 1, "the host did not resolve") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(chock_proto.event.Kind.network_summary, std.meta.activeTag(ev));
    try std.testing.expectEqual(@as(u64, 3), ev.network_summary.granted);
    try std.testing.expectEqual(@as(u64, 1), ev.network_summary.refused);
    try std.testing.expectEqualStrings("the host did not resolve", ev.network_summary.diagnostic);
}

test "a tool call's own network reaches the log, not only the terminal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NETSUMMARY0000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    logNetworkSummary(gpa, io, storage, 4, 1, "the host did not resolve");

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .network_summary) continue;
        found = true;
        try std.testing.expectEqual(@as(u64, 4), parsed.value.event.network_summary.granted);
        try std.testing.expectEqual(@as(u64, 1), parsed.value.event.network_summary.refused);
        try std.testing.expectEqualStrings(
            "the host did not resolve",
            parsed.value.event.network_summary.diagnostic,
        );
    }
    try std.testing.expect(found);
}

test "a session with nothing granted and nothing refused writes no summary to the log either" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NETSUMMARYNONE00000000000");
    const storage = backing.storage();
    defer storage.close(io);

    logNetworkSummary(gpa, io, storage, 0, 0, "");

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try std.testing.expect(parsed.value.event != .network_summary);
    }
}

fn refreshToolPromises(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: *chock_proto.state.PolicyFold,
    at: *u64,
) []const chock_policy.ratchet.Restriction {
    foldSessionSince(gpa, io, storage, session, at);
    return chock_core.self_policy.restrictionsFrom(
        session.arena.allocator(),
        session.self_policy.restrictions.items,
    ) catch &.{};
}

test "a mid session restrict_self reaches refreshToolPromises on the very next call, and a fold-once cache does not see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TOOLPROMISE");
    const storage = backing.storage();
    defer storage.close(io);

    const action = "net.connect";

    var stale = chock_proto.state.Session.init(gpa);
    defer stale.deinit();
    foldSession(gpa, io, storage, &stale);
    const stale_promised = chock_core.self_policy.restrictionsFrom(
        stale.arena.allocator(),
        stale.self_policy.restrictions.items,
    ) catch &.{};
    try std.testing.expectEqual(@as(usize, 0), stale_promised.len);

    var live = chock_proto.state.PolicyFold.init(gpa);
    defer live.deinit();
    var live_at: u64 = 0;
    const first = refreshToolPromises(gpa, io, storage, &live, &live_at);
    try std.testing.expectEqual(@as(usize, 0), first.len);

    var locked = try storage.lock(io);
    _ = try locked.append(gpa, io, .{ .policy_self = .{
        .restrictions = &.{.{ .action = action, .ceiling = .deny, .reason = "narrowed mid session" }},
        .authorised = false,
    } }, 0);
    try locked.unlock(io);

    try std.testing.expectEqual(@as(usize, 0), stale.self_policy.restrictions.items.len);

    const second = refreshToolPromises(gpa, io, storage, &live, &live_at);
    try std.testing.expectEqual(@as(usize, 1), second.len);
    try std.testing.expectEqualStrings(action, second[0].action);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, second[0].ceiling);
}

const SessionHandback = struct {
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
    screen: ?*ui.Ui = null,

    fn handback(self: *SessionHandback) chock_core.handback.Handback {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.handback.Handback.VTable{ .apply = applyFn };

    fn applyFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.handback.Locked,
        ask: chock_core.handback.Ask,
    ) std.mem.Allocator.Error!chock_core.handback.Result {
        _ = io;
        const self: *SessionHandback = @ptrCast(@alignCast(ptr));

        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const spawning_io = threaded.io();

        const tree = switch (self.started.workspace.kind) {
            .worktree => |wt| wt,
            .overlay => return .{ .carried = false, .output = try gpa.dupe(
                u8,
                "nothing was carried back and nobody was asked: this session works on a copy of " ++
                    "the project rather than on a git worktree of it, so there is no commit to " ++
                    "carry and no ref to move. Say in your answer what you changed and where.",
            ) },
        };

        const moved = tree.headMoved(gpa, spawning_io, self.env, null) catch |err| {
            return .{ .carried = false, .output = try std.fmt.allocPrint(
                gpa,
                "nothing was carried back and nobody was asked: whether you have made a commit " ++
                    "could not be read ({s}). Say in your answer that the work is not carried " ++
                    "back.",
                .{@errorName(err)},
            ) };
        };
        const new_id = moved orelse return .{
            .carried = false,
            .output = try self.nothingCommitted(gpa, spawning_io, tree),
        };
        defer gpa.free(new_id);

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const ref = try applyRef(arena, self.started.session_id);
        var carried = carryCommit(gpa, arena, spawning_io, .{
            .environ = self.environ,
            .env = self.env,
            .started = self.started,
            .options = self.options,
            .locked = locked,
            .screen = self.screen,
            .tree = tree,
            .new_id = new_id,
            .ref = ref,
            .reason = ask.reason,
            .tool_call_id = ask.tool_call_id,
        });
        defer carried.deinit(gpa);

        return switch (carried) {
            .already_there => |park| already: {
                const note = try branchNote(gpa, park);
                defer if (note) |it| gpa.free(it);
                const said = if (note) |it| try std.fmt.allocPrint(
                    gpa,
                    " **No branch of theirs moved**: {s}.",
                    .{it},
                ) else try gpa.dupe(u8, "");
                defer gpa.free(said);
                break :already .{ .carried = true, .output = try std.fmt.allocPrint(
                    gpa,
                    "already carried back: the ref {s} in {s} is at this very commit, so nothing " ++
                        "moved and nobody was asked again. The user reads it with " ++
                        "`git log {s}`.{s}",
                    .{ ref, tree.project_root, ref, said },
                ) };
            },
            .not_described => .{ .carried = false, .output = try gpa.dupe(
                u8,
                "nothing was carried back and nobody was asked: what your commit would change " ++
                    "could not be read, so there was nothing to put in front of anybody. Say in " ++
                    "your answer that the work is not carried back.",
            ) },
            .failed => .{ .carried = false, .output = try gpa.dupe(
                u8,
                "the request was allowed and carrying the work out failed. Your commit may not " ++
                    "be in the user's repository. Say so in your answer, and do not commit the " ++
                    "same work again.",
            ) },
            .refused => |outcome| .{ .carried = false, .output = try std.fmt.allocPrint(
                gpa,
                "nothing was carried back: the answer was \"{s}\". The user's repository is " ++
                    "unchanged and your commit is still in this workspace. That is not a " ++
                    "judgement of the work. Say in your answer what you did and that it was not " ++
                    "carried back.{s}",
                .{ @tagName(outcome), reviewNote(outcome) },
            ) },
            .landed => |done| switch (done.integration) {
                .moved => |m| .{ .carried = true, .output = try std.fmt.allocPrint(
                    gpa,
                    "carried back: {d} objects and the ref {s} are now in {s}, and this project " ++
                        "asks for {s}, so **their branch {s} moved to {s}** and their working " ++
                        "tree is at it. Say in your answer that the work is on their branch.",
                    .{ done.objects, ref, tree.project_root, m.landing.wireName(), m.branch, m.to },
                ) },
                .park => |p| parked: {
                    const note = if (p.wanted) |it|
                        try std.fmt.allocPrint(
                            gpa,
                            " The {s} this apply would have taken did not happen, because {s}.",
                            .{ it.wireName(), p.why.sentence() },
                        )
                    else
                        try std.fmt.allocPrint(
                            gpa,
                            " No branch moved, because {s}.",
                            .{p.why.sentence()},
                        );
                    defer gpa.free(note);
                    break :parked .{ .carried = true, .output = try std.fmt.allocPrint(
                        gpa,
                        "carried back: {d} objects and the ref {s} are now in {s}. The user " ++
                            "reads it with `git log {s}` and takes it with `git merge {s}`. " ++
                            "**No branch of theirs moved.**{s} Say in your answer that the work " ++
                            "is on that ref and waiting for them.",
                        .{ done.objects, ref, tree.project_root, ref, ref, note },
                    ) };
                },
            },
        };
    }

    fn nothingCommitted(
        self: *SessionHandback,
        gpa: std.mem.Allocator,
        io: std.Io,
        tree: chock_workspace.worktree.Worktree,
    ) std.mem.Allocator.Error![]u8 {
        const counts = chock_workspace.worktree.countUncommitted(
            gpa,
            io,
            self.env,
            tree.path,
            null,
        ) catch |err| return std.fmt.allocPrint(
            gpa,
            "nothing was carried back and nobody was asked: you have made no commit, and what " ++
                "is left in the workspace could not be counted ({s}). Only a commit is carried " ++
                "back. Commit your work and ask again.",
            .{@errorName(err)},
        );

        if (!counts.any()) return gpa.dupe(
            u8,
            "nothing was carried back and nobody was asked: you have made no commit and no file " ++
                "in the workspace is changed, so there is nothing to carry. If you meant to " ++
                "change something, you have not yet.",
        );

        return std.fmt.allocPrint(
            gpa,
            "nothing was carried back and nobody was asked: you have changed {d} files ({d} " ++
                "modified, {d} new) and made no commit. Only a commit is carried back, and the " ++
                "workspace you are in is thrown away when the session ends. Commit the work and " ++
                "call this again.",
            .{ counts.total(), counts.modified, counts.untracked },
        );
    }
};

fn reviewNote(outcome: chock_broker.Broker.Outcome) []const u8 {
    const review = outcome.reviewOutcome() orelse return "";
    return chock_broker.review.requesterText(review);
}

fn branchNote(
    gpa: std.mem.Allocator,
    park: chock_broker.integrate.Parked,
) std.mem.Allocator.Error!?[]u8 {
    if (park.why == .already_there) return null;
    const wanted = park.wanted orelse return try gpa.dupe(u8, park.why.sentence());
    return try std.fmt.allocPrint(
        gpa,
        "the {s} this project asks for did not happen, because {s}",
        .{ wanted.wireName(), park.why.sentence() },
    );
}

fn applyWork(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
) !Applied {
    const tree = switch (started.workspace.kind) {
        .worktree => |wt| wt,
        .overlay => return .nothing_to_apply,
    };

    const new_id = try tree.headMoved(gpa, io, env, null) orelse return uncommittedWork(gpa, io, env, tree);
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ref = try applyRef(arena, started.session_id);

    var locked = try started.storage.lock(io);
    defer locked.unlock(io) catch {};

    var carried = carryCommit(gpa, arena, io, .{
        .environ = environ,
        .env = env,
        .started = started,
        .options = options,
        .locked = &locked,
        .screen = null,
        .tree = tree,
        .new_id = new_id,
        .ref = ref,
        .reason = "the session made a commit, and the workspace it is in is about to be removed",
        .tool_call_id = "",
    });
    defer carried.deinit(gpa);

    switch (carried) {
        .not_described, .failed => return .failed,
        .already_there => |park| {
            tty.print(
                .plain,
                "chock run: the ref {s} is already at the session's commit {s} in {s}, " ++
                    "so nothing was carried and nobody was asked again.\n",
                .{ ref, new_id, tree.project_root },
            );
            if (try branchNote(gpa, park)) |note| {
                defer gpa.free(note);
                tty.print(.warn, "chock run: your branch did not move: {s}.\n", .{note});
            }
            tty.print(
                .plain,
                "chock run: read it with `git log {s}`, and take it with " ++
                    "`git merge {s}`.\n",
                .{ ref, ref },
            );
            return .landed;
        },
        .refused => |outcome| {
            tty.print(
                .warn,
                "chock run: the session's commit {s} was not applied ({s}). " ++
                    "Your repository is unchanged.\n",
                .{ new_id, @tagName(outcome) },
            );
            if (outcome.reviewOutcome() != null) {
                tty.print(
                    .warn,
                    "chock run: a reviewer agent decided this. The verdict and its reason are in " ++
                        "the approval.response of {s}.\n",
                    .{started.paths.log},
                );
            }
            return .refused;
        },
        .landed => |done| {
            tty.print(
                .plain,
                "chock run: {d} objects and the ref {s} were applied to {s}.\n",
                .{ done.objects, ref, tree.project_root },
            );
            switch (done.integration) {
                .moved => |m| tty.print(
                    .plain,
                    "chock run: your branch {s} moved from {s} to {s} ({s}), and your working " ++
                        "tree is there now.\n" ++
                        "chock run: put it back with `git reset --hard {s}`.\n",
                    .{ m.branch, shortId(m.from), shortId(m.to), m.landing.wireName(), m.from },
                ),
                .park => |p| {
                    if (p.wanted) |it| tty.print(
                        .warn,
                        "chock run: the {s} this apply would have taken did not happen, " ++
                            "because {s}. No branch of yours moved.\n",
                        .{ it.wireName(), p.why.sentence() },
                    ) else tty.print(
                        .plain,
                        "chock run: no branch of yours moved, because {s}.\n",
                        .{p.why.sentence()},
                    );
                    tty.print(
                        .plain,
                        "chock run: read it with `git log {s}`, and take it with " ++
                            "`git merge {s}`.\n",
                        .{ ref, ref },
                    );
                },
            }
            return .landed;
        },
    }
}

const CarryOut = union(enum) {
    not_described,
    already_there: chock_broker.integrate.Parked,
    refused: chock_broker.Broker.Outcome,
    landed: struct {
        objects: usize,
        integration: chock_broker.integrate.Outcome,
    },

    failed,

    fn deinit(self: *CarryOut, gpa: std.mem.Allocator) void {
        switch (self.*) {
            .landed => |*done| done.integration.deinit(gpa),
            .not_described, .already_there, .refused, .failed => {},
        }
        self.* = undefined;
    }
};

fn carryCommit(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    params: struct {
        environ: std.process.Environ,
        env: *std.process.Environ.Map,
        started: *Started,
        options: Options,
        locked: *ApprovalLock,
        screen: ?*ui.Ui,
        tree: chock_workspace.worktree.Worktree,
        new_id: []const u8,
        ref: []const u8,
        reason: []const u8,
        tool_call_id: []const u8,
    },
) CarryOut {
    const started = params.started;
    const ctx = chock_broker.actions.Context{ .env = params.env, .signing = started.signing };
    var describe_diag: ?chock_broker.Diagnostic = null;
    defer if (describe_diag) |*d| d.deinit(arena);
    const wanted = chosenLanding(gpa, io, started.apply_mode.mode, params.screen);
    const copies = copiesOf(arena, &started.workspace) catch return .failed;
    const apply = chock_broker.actions.WorkspaceApply.describing(arena, io, .{
        .repository = params.tree.project_root,
        .scratch_object_store = params.tree.object_store_source,
        .ref = params.ref,
        .new_id = params.new_id,
        .wanted = wanted,
        .copies = copies,
        .claimed_identity_in_message = started.apply_mode.claimed_identity_in_message,
        .identity = started.identity,
        .signing = started.signing,
    }, &describe_diag) catch |err| {
        if (describe_diag) |*fault| {
            tty.print(
                .err,
                "chock run: what the session's work would change could not be read: {f}\n",
                .{fault},
            );
        } else {
            tty.print(
                .err,
                "chock run: what the session's work would change could not be read: {s}\n",
                .{@errorName(err)},
            );
        }
        return .not_described;
    };
    if (describe_diag) |*notice| tty.print(.warn, "chock run: {f}\n", .{notice});

    if (std.mem.eql(u8, apply.old_id, apply.new_id) and apply.integration == .park) {
        const park = apply.integration.park;
        recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{ .park = park });
        return .{ .already_there = park };
    }

    var session = chock_proto.state.Session.init(gpa);
    defer session.deinit();
    foldSession(gpa, io, started.storage, &session);

    const promised = promisesFor(
        gpa,
        arena,
        io,
        started.paths.dir,
        params.options.parent_session,
        &session,
    ) catch return .failed;

    var review_child = reviewChild(gpa, params.environ, params.env, started, params.options);
    var review_spawner = reviewerFor(review_child.spawner(), started, &session);

    review_spawner.locked = params.locked;

    var approvers: Approvers = undefined;
    approvers.init(gpa, io, started, params.locked, params.screen);

    const broker = chock_broker.Broker{
        .policy = started.policy,
        .waiter = approvers.waiter(),
        .reviewer = review_spawner.reviewer(),
        .redaction = started.redact_values,
        .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
    };

    var apply_diag: ?chock_broker.Diagnostic = null;
    defer if (apply_diag) |*d| d.deinit(gpa);
    var attempt = chock_broker.actions.run(&broker, gpa, io, started.storage, params.locked, ctx, .{
        .action = .{ .workspace_apply = apply },
        .reason = params.reason,
        .agent_kind = params.options.agent_kind,
        .spawn_chain = started.spawn_chain,
        .model_alias = started.model_alias,
        .tool = chock_broker.actions.self_asked_tool,
        .tool_call_id = params.tool_call_id,
        .self_policy = promised,
        .timeout_ms = approvers.timeoutMs(),
    }, &apply_diag) catch |err| {
        if (apply_diag) |*fault| {
            tty.print(.err, "chock run: the session's work could not be applied: {f}\n", .{fault});
        } else {
            tty.print(
                .err,
                "chock run: the session's work could not be applied: {s}\n",
                .{@errorName(err)},
            );
        }
        return .failed;
    };

    if (approvers.failed()) |err| {
        tty.print(
            .warn,
            "chock run: the approval of the session's work could not be shown or recorded: {t}\n",
            .{err},
        );
    }

    switch (attempt) {
        .refused => |outcome| {
            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{
                .park = .{ .wanted = wanted.landing(), .why = .apply_refused },
            });
            return .{ .refused = outcome };
        },
        .done => |*done| {
            const carried = done.result.workspace_apply;
            writeBackCopies(gpa, io, &started.workspace);
            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);
            gpa.free(carried.ref);
            gpa.free(carried.new_id);
            return .{ .landed = .{
                .objects = carried.objects_moved,
                .integration = carried.integration,
            } };
        },
    }
}

fn copiesOf(
    arena: std.mem.Allocator,
    workspace: *const chock_workspace.Workspace,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (workspace.binds) |one| {
        if (one.bind.mode != .copy or !one.bind.write_back) continue;
        try out.append(arena, one.bind.relative);
    }
    return out.toOwnedSlice(arena);
}

fn writeBackCopies(
    gpa: std.mem.Allocator,
    io: std.Io,
    workspace: *const chock_workspace.Workspace,
) void {
    var report = chock_workspace.worktree.ImportReport{};
    defer report.deinit(gpa);
    const done = workspace.writeBackBinds(gpa, io, &report) catch |err| {
        tty.print(.warn, "chock run: the workspace copies could not be written back: {t}\n", .{err});
        return;
    };
    for (report.skipped.items) |skip| {
        tty.print(.warn, "chock run: {s} was not written back: {s}\n", .{ skip.path, skip.reason });
    }
    if (done.binds == 0) return;
    tty.print(.plain, "chock run: {d} files written back over your own, from {d} binds.\n", .{
        done.files,
        done.binds,
    });
}

fn recordIntegration(
    gpa: std.mem.Allocator,
    io: std.Io,
    locked: *ApprovalLock,
    apply_mode: ApplyMode,
    ref: []const u8,
    outcome: chock_broker.integrate.Outcome,
) void {
    const moved = switch (outcome) {
        .moved => |m| m,
        .park => null,
    };
    _ = locked.append(gpa, io, .{
        .workspace_integrate = .{
            .ref = ref,
            .mode = switch (outcome) {
                .moved => |m| m.landing.wireName(),
                .park => |p| if (p.wanted) |it| it.wireName() else "",
            },
            .decision = @tagName(apply_mode.decision),
            .branch = if (moved) |m| m.branch else "",
            .branch_from = if (moved) |m| m.from else "",
            .branch_to = if (moved) |m| m.to else "",
            .parked = switch (outcome) {
                .moved => "",
                .park => |p| p.why.wireName(),
            },
            .claimed = if (moved) |m| m.claimed else "",
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| {
        tty.print(
            .warn,
            "chock run: what this apply did to your branch could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
    };
}

fn uncommittedWork(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    tree: chock_workspace.worktree.Worktree,
) Applied {
    const counts = chock_workspace.worktree.countUncommitted(gpa, io, env, tree.path, null) catch |err| {
        tty.print(
            .err,
            "chock run: the session made no commit, and the work left in {s} could not be counted: {s}\n",
            .{ tree.path, @errorName(err) },
        );
        return .nothing_to_apply;
    };
    if (!counts.any()) return .nothing_to_apply;

    tty.print(
        .warn,
        "chock run: the agent changed {d} files ({d} modified, {d} new) and made no commit, " ++
            "so there is nothing to carry back.\n" ++
            "chock run: only a commit reaches your project. Your repository is unchanged, and " ++
            "the work itself is kept: see the workspace named below.\n",
        .{ counts.total(), counts.modified, counts.untracked },
    );
    return .uncommitted;
}

fn handleUncommitted(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    workspace: *const chock_workspace.Workspace,
    options: Options,
) StartError!usize {
    const tree = switch (workspace.kind) {
        .worktree => |wt| wt,
        .overlay => return 0,
    };

    if (!options.allow_dirty) {
        const counts = chock_workspace.worktree.countUncommitted(gpa, io, env, tree.project_root, null) catch |err| {
            tty.print(
                .warn,
                "chock run: the uncommitted work in {s} could not be counted: {s}. " ++
                    "The agent sees the committed state.\n",
                .{ tree.project_root, @errorName(err) },
            );
            return 0;
        };
        if (!counts.any()) return 0;
        const text = try dirtyWarning(gpa, counts);
        defer gpa.free(text);
        tty.print(.warn, "{s}", .{text});
        return counts.total();
    }

    var import_diag: ?chock_workspace.Diagnostic = null;
    var report = tree.importUncommitted(gpa, io, env, &import_diag) catch |err| {
        if (import_diag) |*fault| {
            tty.print(
                .err,
                "chock run: the uncommitted work in {s} could not be copied in: {f}\n",
                .{ tree.project_root, fault },
            );
            return error.Reported;
        }
        tty.print(
            .err,
            "chock run: the uncommitted work in {s} could not be copied in: {s}\n",
            .{ tree.project_root, @errorName(err) },
        );
        return error.Reported;
    };
    defer report.deinit(gpa);

    if (report.total() == 0 and report.skipped.items.len == 0) {
        tty.print(.plain, "chock run: there was no uncommitted work to bring across.\n", .{});
        return 0;
    }
    const text = try importSentence(gpa, report);
    defer gpa.free(text);
    tty.print(.plain, "{s}", .{text});
    for (report.skipped.items) |skip| {
        tty.print(.warn, "chock run: {s} was not brought across: {s}\n", .{ skip.path, skip.reason });
    }
    return 0;
}

fn dirtyWarning(
    gpa: std.mem.Allocator,
    counts: chock_workspace.worktree.Uncommitted,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "chock run: {d} uncommitted files will not be visible to the agent\n" ++
            "           ({d} modified, {d} untracked). Pass --allow-dirty to include them.\n",
        .{ counts.total(), counts.modified, counts.untracked },
    );
}

fn importSentence(
    gpa: std.mem.Allocator,
    report: chock_workspace.worktree.ImportReport,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "chock run: {d} files brought across from your working tree " ++
            "({d} modified, {d} new, {d} removed).\n",
        .{
            report.total(),
            report.modified.items.len,
            report.added.items.len,
            report.deleted.items.len,
        },
    );
}

fn warnUnmeasurableBudget(
    budget: ?chock_cost.budget.Budget,
    billing: chock_cost.prices.Billing,
    provider_name: []const u8,
    model: []const u8,
) void {
    const cap = budget orelse return;
    if (billing == .free) return;
    if (chock_cost.prices.lookup(model) != null) return;
    tty.print(
        .warn,
        "chock: the budget of {d:.2} {s} cannot be enforced: no price is known for model {s} " ++
            "on provider {s}, and an unknown cost is not a zero. The session runs anyway.\n",
        .{ cap.max_cost, cap.currency, model, provider_name },
    );
}
const max_secret_bytes: usize = 512;

const secret_prompt_timeout_ms: i64 = 180_000;

const secret_look_ms: u64 = 100;

const SecretAsker = struct {
    io: std.Io,
    screen: ?*ui.Ui = null,
    at_terminal: bool = false,

    fn canAsk(self: SecretAsker) bool {
        return self.screen != null or self.at_terminal;
    }

    const nobody_text = "this session cannot prompt anybody for a password: a credential is typed " ++
        "at the terminal running chock, or into the display's own question region, and this " ++
        "session has neither. It is never asked for over the approval socket, because chock " ++
        "does no authentication on that socket. Push from a session you are sitting at, or use " ++
        "an ssh remote, whose key never leaves your machine.";

    fn ask(self: SecretAsker, question: []const u8, into: []u8) ?[]const u8 {
        if (self.screen) |screen| return askDisplay(screen, self.io, question, into);
        if (!self.at_terminal) return null;
        return tty.readSecret(self.io, question, into) catch null;
    }

    fn askDisplay(screen: *ui.Ui, io: std.Io, question: []const u8, into: []u8) ?[]const u8 {
        screen.showQuestion(.{ .text = question, .echo = .masked });
        defer screen.clearQuestion();

        const started_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
        const deadline_ms = started_ms + secret_prompt_timeout_ms;
        while (true) {
            const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
            if (now_ms >= deadline_ms) return null;
            screen.questionLeft(deadline_ms - now_ms);
            switch (screen.awaitText(secret_look_ms)) {
                .waiting => continue,
                .canceled, .declined => return null,
                .answered => |said| {
                    if (said.len == 0 or said.len > into.len) return null;
                    @memcpy(into[0..said.len], said);
                    return into[0..said.len];
                },
            }
        }
    }
};

fn pathIsUnder(path: []const u8, dir: []const u8) bool {
    if (dir.len == 0 or std.mem.eql(u8, dir, "/")) return false;
    if (!std.mem.startsWith(u8, path, dir)) return false;
    return path.len == dir.len or path[dir.len] == '/' or dir[dir.len - 1] == '/';
}

const SshResolution = union(enum) {
    /// A shell-quoted absolute path, ready for `GIT_SSH_COMMAND`.
    command: []u8,
    refused: []u8,
};

/// Finds `program` in the absolute entries of `path_list` and answers its
/// absolute path. A program inside a directory the agent can write is refused,
/// and so is a missing one, because a relative name would be found through the
/// call's own search path.
fn resolveSshProgram(
    gpa: std.mem.Allocator,
    io: std.Io,
    program: []const u8,
    path_list: []const u8,
    writable: []const []const u8,
) std.mem.Allocator.Error!SshResolution {
    var entries = std.mem.splitScalar(u8, path_list, ':');
    while (entries.next()) |entry| {
        if (entry.len == 0 or entry[0] != '/') continue;

        const candidate = try std.fs.path.join(gpa, &.{ entry, program });
        defer gpa.free(candidate);
        std.Io.Dir.cwd().access(io, candidate, .{ .execute = true }) catch continue;

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const real = palisade.Sandbox.resolvedPath(io, candidate, &buffer);

        for (writable) |dir| {
            var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
            const real_dir = palisade.Sandbox.resolvedPath(io, dir, &dir_buffer);
            if (pathIsUnder(candidate, dir) or pathIsUnder(candidate, real_dir) or
                pathIsUnder(real, dir) or pathIsUnder(real, real_dir))
            {
                return .{ .refused = try std.fmt.allocPrint(
                    gpa,
                    "the git command was not run: the first {s} on the tool PATH is {s}, which is " ++
                        "inside a directory the agent can write. An armed credential is never " ++
                        "given to a program the agent could have put there.",
                    .{ program, candidate },
                ) };
            }
        }

        if (std.mem.indexOfScalar(u8, real, '\'') != null) break;
        return .{ .command = try std.fmt.allocPrint(gpa, "'{s}'", .{real}) };
    }
    return .{ .refused = try std.fmt.allocPrint(
        gpa,
        "the git command was not run: no absolute directory on the tool PATH holds a usable {s}, " ++
            "and an armed credential is never given to a program found by a relative name.",
        .{program},
    ) };
}

const GitCredentials = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    /// The `PATH` of the tool environment, which picks the ssh program.
    tool_path: []const u8 = "",
    ssh_program: []const u8 = "ssh",
    /// Directories the agent can write. An ssh program inside one is refused.
    writable: []const []const u8 = &.{},
    helper: []const u8,
    secrets: SecretAsker,
    asker: chock_broker.askpass.Asker,
    host_agent: []const u8,
    live: ?*chock_core.redact.Secret = null,

    armed_call: ?[]const u8 = null,
    socket_path: []u8 = &.{},
    agent_path: []u8 = &.{},
    env: []const []const u8 = &.{},
    endpoint: ?chock_broker.askpass.Endpoint = null,
    proxy: ?chock_broker.agentproxy.Proxy = null,

    host: [chock_broker.askpass.max_host_bytes]u8 = undefined,
    host_len: usize = 0,
    secret: [max_secret_bytes]u8 = undefined,
    secret_len: usize = 0,
    grant: [1]chock_broker.askpass.Grant = undefined,

    const Outcome = union(enum) {
        ready,
        refused: []u8,
    };

    fn seam(self: *GitCredentials) chock_core.credentials.Seam {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.credentials.Seam.VTable{ .grant = grantFn, .step = stepFn };

    fn grantFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) ?chock_core.credentials.Grant {
        const self: *GitCredentials = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return null;
        if (!std.mem.eql(u8, armed, call_id)) return null;
        if (!std.mem.eql(u8, tool, "run_command")) return null;

        return .{
            .host_dir = self.dir,
            .helper_source = if (self.endpoint != null and self.helper.len != 0) self.helper else null,
            .helper_name = chock_broker.askpass.link_name,
            .env = self.env,
        };
    }

    fn stepFn(ptr: *anyopaque) void {
        const self: *GitCredentials = @ptrCast(@alignCast(ptr));
        if (self.endpoint) |*one| _ = one.step(self.gpa, self.io, null, self.asker, step_budget_ms) catch {};
        if (self.proxy) |*one| one.step(self.io, step_budget_ms);
    }

    const step_budget_ms = 20;

    fn arm(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        project_root: []const u8,
        call_id: []const u8,
        subcommand: []const u8,
        rest: []const []const u8,
    ) std.mem.Allocator.Error!Outcome {
        std.debug.assert(self.armed_call == null);

        const resolved = self.remoteUrl(gpa, io, project_root, subcommand, rest) catch null;
        defer if (resolved) |url| gpa.free(url);

        const url = resolved orelse return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };

        switch (chock_broker.git_remote.credentialFor(url)) {
            .none => return .ready,
            .unreadable => return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) },
            .password => return self.armPassword(gpa, io, call_id, subcommand, url),
            .agent => return self.armAgent(gpa, io, call_id, url),
        }
    }

    fn remoteUrl(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        project_root: []const u8,
        subcommand: []const u8,
        rest: []const []const u8,
    ) !?[]u8 {
        _ = self;
        const named = chock_broker.git_remote.targetIn(subcommand, rest) orelse return null;
        if (chock_broker.git_remote.namesAUrl(named)) return try gpa.dupe(u8, named);

        const path = try projectConfigPath(gpa, project_root);
        defer gpa.free(path);

        const text = std.Io.Dir.readFileAlloc(
            .cwd(),
            io,
            path,
            gpa,
            .limited(chock_broker.git_remote.max_config_bytes),
        ) catch return null;
        defer gpa.free(text);

        const url = chock_broker.git_remote.remoteUrlInFor(
            text,
            named,
            chock_broker.git_remote.purposeFor(subcommand),
        ) orelse return null;
        return try gpa.dupe(u8, url);
    }

    fn armPassword(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        call_id: []const u8,
        subcommand: []const u8,
        url: []const u8,
    ) std.mem.Allocator.Error!Outcome {
        const host = chock_broker.git_remote.hostIn(url) orelse
            return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };
        if (!isPlainHost(host)) return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };

        if (self.asker.mayPrompt(host)) |refusal| {
            return .{ .refused = try std.fmt.allocPrint(
                gpa,
                "git {s} was not run: {s}",
                .{ subcommand, refusal.text() },
            ) };
        }

        if (!self.secrets.canAsk()) {
            return .{ .refused = try gpa.dupe(u8, SecretAsker.nobody_text) };
        }
        if (self.helper.len == 0) {
            return .{ .refused = try gpa.dupe(u8, no_helper_text) };
        }

        const question = try std.fmt.allocPrint(
            gpa,
            "password for {s} (git {s}, nothing is stored): ",
            .{ host, subcommand },
        );
        defer gpa.free(question);

        const typed = self.secrets.ask(question, &self.secret) orelse {
            return .{ .refused = try gpa.dupe(u8, nothing_typed_text) };
        };
        self.secret_len = typed.len;
        errdefer self.wipe();

        if (self.live) |slot| slot.value = self.secret[0..self.secret_len];

        @memcpy(self.host[0..host.len], host);
        self.host_len = host.len;
        self.grant[0] = .{
            .host = self.host[0..self.host_len],
            .secret = self.secret[0..self.secret_len],
        };
        self.asker.grants = .{ .entries = &self.grant };

        self.socket_path = try std.fmt.allocPrint(
            gpa,
            "{s}/{s}",
            .{ self.dir, chock_broker.askpass.socket_name },
        );
        errdefer {
            gpa.free(self.socket_path);
            self.socket_path = &.{};
        }

        self.endpoint = chock_broker.askpass.Endpoint.open(io, self.socket_path, null) catch {
            return .{ .refused = try gpa.dupe(u8, no_socket_text) };
        };
        errdefer if (self.endpoint) |*one| {
            one.close(io);
            self.endpoint = null;
        };

        const inside = chock_core.credentials.sandboxDirFor(self.dir);
        const helper_inside = try chock_core.credentials.helperPathFor(
            gpa,
            self.helper,
            chock_broker.askpass.link_name,
        );
        defer gpa.free(helper_inside);

        var entries: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (entries.items) |entry| gpa.free(entry);
            entries.deinit(gpa);
        }
        try entries.append(gpa, try std.fmt.allocPrint(gpa, "GIT_ASKPASS={s}", .{helper_inside}));
        try entries.append(gpa, try std.fmt.allocPrint(
            gpa,
            "{s}={s}/{s}",
            .{ chock_broker.askpass.env_socket, inside, chock_broker.askpass.socket_name },
        ));
        try entries.append(gpa, try gpa.dupe(u8, "LC_ALL=C"));
        try entries.append(gpa, try gpa.dupe(u8, "GIT_TERMINAL_PROMPT=0"));
        if (chock_broker.git_remote.userIn(url)) |carried| {
            // The workspace fills the first slots, and the count covers them too.
            const filled = (chock_workspace.maintenance_env.len - 1) / 2;
            const config = try chock_broker.git_remote.usernameConfigFor(gpa, carried, filled);
            defer config.deinit(gpa);
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ chock_broker.git_remote.config_count_var, config.count },
            ));
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ config.key_var, config.key },
            ));
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ config.value_var, config.value },
            ));
        }
        self.env = try entries.toOwnedSlice(gpa);

        self.armed_call = try gpa.dupe(u8, call_id);
        return .ready;
    }

    fn armAgent(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        call_id: []const u8,
        url: []const u8,
    ) std.mem.Allocator.Error!Outcome {
        _ = url;
        if (self.host_agent.len == 0) {
            return .{ .refused = try gpa.dupe(u8, no_agent_text) };
        }

        const ssh = switch (try resolveSshProgram(gpa, io, self.ssh_program, self.tool_path, self.writable)) {
            .command => |text| text,
            .refused => |text| return .{ .refused = text },
        };
        defer gpa.free(ssh);

        self.agent_path = try std.fmt.allocPrint(
            gpa,
            "{s}/{s}",
            .{ self.dir, chock_broker.agentproxy.socket_name },
        );
        errdefer {
            gpa.free(self.agent_path);
            self.agent_path = &.{};
        }

        self.proxy = chock_broker.agentproxy.Proxy.open(
            io,
            self.agent_path,
            self.host_agent,
            null,
        ) catch {
            return .{ .refused = try gpa.dupe(u8, no_socket_text) };
        };
        errdefer if (self.proxy) |*one| {
            one.close(io);
            self.proxy = null;
        };

        const inside = chock_core.credentials.sandboxDirFor(self.dir);
        var entries: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (entries.items) |entry| gpa.free(entry);
            entries.deinit(gpa);
        }
        try entries.append(gpa, try std.fmt.allocPrint(
            gpa,
            "{s}={s}/{s}",
            .{ chock_broker.agentproxy.env_socket, inside, chock_broker.agentproxy.socket_name },
        ));
        try entries.append(gpa, try gpa.dupe(u8, "GIT_TERMINAL_PROMPT=0"));
        // This variable beats `core.sshCommand` from every config file, and it
        // holds an absolute path, so neither a repository the agent wrote nor a
        // program it put on the search path can choose what speaks to the agent socket.
        try entries.append(gpa, try std.fmt.allocPrint(gpa, "GIT_SSH_COMMAND={s}", .{ssh}));
        self.env = try entries.toOwnedSlice(gpa);

        self.armed_call = try gpa.dupe(u8, call_id);
        return .ready;
    }

    fn disarm(self: *GitCredentials, gpa: std.mem.Allocator, io: std.Io) void {
        if (self.endpoint) |*one| one.close(io);
        self.endpoint = null;
        if (self.proxy) |*one| one.close(io);
        self.proxy = null;

        if (self.socket_path.len != 0) gpa.free(self.socket_path);
        self.socket_path = &.{};
        if (self.agent_path.len != 0) gpa.free(self.agent_path);
        self.agent_path = &.{};
        if (self.env.len != 0) chock_core.credentials.freeEnvironment(gpa, self.env);
        self.env = &.{};
        if (self.armed_call) |one| gpa.free(one);
        self.armed_call = null;

        self.wipe();
    }

    fn wipe(self: *GitCredentials) void {
        if (self.live) |slot| slot.value = "";
        chock_broker.askpass.wipe(self.secret[0..self.secret_len]);
        self.secret_len = 0;
        self.host_len = 0;
        self.grant = undefined;
        self.asker.grants = .{};
    }

    fn record(self: *GitCredentials, gpa: std.mem.Allocator, io: std.Io, locked: ?*chock_core.arbiter.Locked) void {
        const endpoint = if (self.endpoint) |*one| one else return;
        const handle = locked orelse return;

        var index: usize = 0;
        while (endpoint.keptPrompt(index)) |prompt| : (index += 1) {
            var id_buffer: [32]u8 = undefined;
            const correlation = std.fmt.bufPrint(&id_buffer, "askpass-{d}", .{index + 1}) catch "askpass";
            _ = chock_broker.askpass.appendPrompt(
                gpa,
                io,
                handle,
                correlation,
                prompt,
                std.Io.Timestamp.now(io, .real).toMilliseconds(),
            ) catch return;
        }
    }
};

fn projectConfigPath(gpa: std.mem.Allocator, project_root: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "{s}/.git/config", .{project_root});
}

fn isPlainHost(host: []const u8) bool {
    if (host.len == 0 or host.len > chock_broker.askpass.max_host_bytes) return false;
    for (host) |byte| {
        const ok = std.ascii.isAlphanumeric(byte) or byte == '.' or byte == '-';
        if (!ok) return false;
    }
    return true;
}

const unreadable_remote_text = "the git command was not run: chock could not read which remote it " ++
    "goes to, and it will not guess. A credential is armed from the remote's scheme, so a " ++
    "remote it cannot read is one it cannot arm the right thing for. Name the remote's URL on " ++
    "the command line and run it again.";

const no_agent_text = "the git command was not run: this remote authenticates with an ssh key, and " ++
    "there is no ssh agent for chock to proxy. chock never copies a key into the sandbox, so an " ++
    "agent is the only way a key can sign for it. Start one and add the key, as in ssh-add, and " ++
    "run chock again. An https remote is prompted for instead and needs no agent.";

const no_socket_text = "the git command was not run: chock could not open the socket the credential " ++
    "travels on. Nothing was sent anywhere. This is a fault on this machine and not a refusal.";

const no_helper_text = "the git command was not run: chock could not resolve its own path, so it " ++
    "could not put the password helper inside the sandbox. This is a fault on this machine and " ++
    "not a refusal.";

const credentials_not_wired_text = "the git command was not run: this session has no way to hold a " ++
    "credential, so nothing could authenticate. This is a fault in how the session was started " ++
    "and not a refusal. Report it, and work with what is already in the workspace.";

const chosen_repository_text = "the git command was not run: it reaches a host and it names its own " ++
    "repository, destination or remote program with -C, --git-dir, --work-tree, --namespace, " ++
    "--repo, --receive-pack, --upload-pack, --exec or clone -u, so no approval could name where " ++
    "the credential goes. Run it from the project directory without those options.";

const nothing_typed_text = "the git command was not run: chock asked for the password and nobody " ++
    "typed one, so the push was declined. Nothing was sent anywhere. Ask the user whether they " ++
    "want this push to happen at all before trying it again.";

const GitToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    asker: ?chock_core.arbiter.Asker = null,
    credentials: ?*GitCredentials = null,
    project_root: []const u8 = "",

    fn runner(self: *GitToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn giveLocked(self: *GitToolRunner, locked: *chock_core.arbiter.Locked) void {
        if (self.asker) |*one| one.locked = locked;
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *GitToolRunner = @ptrCast(@alignCast(ptr));
        defer self.finishRemoteGit(gpa, io);

        if (try self.gitAnswer(gpa, io, call)) |output| {
            return .{
                .call_id = try gpa.dupe(u8, call.call_id),
                .output = output,
                .is_error = true,
                .truncated = false,
            };
        }
        return self.inner.dispatch(gpa, io, call, action);
    }

    fn finishRemoteGit(self: *GitToolRunner, gpa: std.mem.Allocator, io: std.Io) void {
        const creds = self.credentials orelse return;
        if (creds.armed_call == null) return;
        creds.record(gpa, io, if (self.asker) |one| one.locked else null);
        creds.disarm(gpa, io);
    }

    fn gitAnswer(
        self: *GitToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!?[]u8 {
        if (!std.mem.eql(u8, call.tool, "run_command")) return null;

        const Args = struct { argv: []const []const u8 };
        const parsed = std.json.parseFromSlice(Args, gpa, call.arguments, .{
            .ignore_unknown_fields = true,
        }) catch return null;
        defer parsed.deinit();

        const argv = parsed.value.argv;
        if (argv.len == 0) return null;
        if (!std.mem.eql(u8, argv[0], "git")) return null;

        const ask = switch (chock_broker.git_shim.classify(argv)) {
            .run_the_real_git => return null,
            .ask => |a| a,
        };

        const action = try ask.actionName(gpa);
        defer gpa.free(action);
        const summary = try chock_broker.git_shim.summaryOf(gpa, ask);
        defer gpa.free(summary);
        const detail = try chock_broker.git_shim.detailOf(gpa, ask, argv);
        defer gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, gpa, io, .{
            .action = action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = call.tool,
            .tool_call_id = call.call_id,
            .source = chock_broker.git_shim.request_source,
        });

        if (!answer.permitted) return try chock_core.arbiter.refusalText(gpa, action, answer);

        if (ask.network_option_refused) return try gpa.dupe(u8, chosen_repository_text);

        if (chock_broker.git_shim.needsNetwork(ask.subcommand)) {
            return try self.armRemoteGit(gpa, io, call, ask.subcommand, ask.rest);
        }
        return null;
    }

    fn armRemoteGit(
        self: *GitToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        subcommand: []const u8,
        rest: []const []const u8,
    ) std.mem.Allocator.Error!?[]u8 {
        const creds = self.credentials orelse return try gpa.dupe(u8, credentials_not_wired_text);
        return switch (try creds.arm(gpa, io, self.project_root, call.call_id, subcommand, rest)) {
            .ready => null,
            .refused => |text| text,
        };
    }
};

const ToolSecrets = struct {
    inner: chock_core.Loop.ToolRunner,
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
    asker: ?chock_core.arbiter.Asker = null,
    slots: []chock_core.redact.Secret = &.{},

    armed_call: ?[]u8 = null,
    armed_action: []u8 = &.{},
    env: []const []const u8 = &.{},
    files: []chock_core.tool_secrets.File = &.{},
    used: []chock_core.tool_secrets.Used = &.{},
    filled: usize = 0,
    /// The redactor's own copies. They stay until the session ends, so a later
    /// result that holds a value is still redacted. The child gets another copy.
    kept: std.ArrayList([]u8) = .empty,

    fn runner(self: *ToolSecrets) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &runner_vtable };
    }

    fn seam(self: *ToolSecrets) chock_core.tool_secrets.Seam {
        return .{ .ptr = self, .vtable = &seam_vtable };
    }

    fn giveLocked(self: *ToolSecrets, locked: *chock_core.arbiter.Locked) void {
        if (self.asker) |*one| one.locked = locked;
    }

    const runner_vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    const seam_vtable = chock_core.tool_secrets.Seam.VTable{
        .grant = grantFn,
        .release = releaseFn,
    };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));

        if (try self.arm(gpa, io, call, action)) |refusal| {
            return .{
                .call_id = try gpa.dupe(u8, call.call_id),
                .output = refusal,
                .is_error = true,
                .truncated = false,
            };
        }
        defer self.finish(gpa, io);

        return self.inner.dispatch(gpa, io, call, action);
    }

    fn finish(self: *ToolSecrets, gpa: std.mem.Allocator, io: std.Io) void {
        self.record(gpa, io);
        self.disarm();
    }

    fn arm(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) std.mem.Allocator.Error!?[]u8 {
        std.debug.assert(self.armed_call == null);
        if (self.block.entries.len == 0 or action.len == 0) return null;
        if (!std.mem.eql(u8, call.tool, "run_command")) return null;

        const parsed = std.json.parseFromSlice(
            struct { background: ?bool = null },
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return null;
        defer parsed.deinit();
        if (parsed.value.background orelse false) return null;

        var wanted: std.ArrayList(chock_policy.secrets.Entry) = .empty;
        defer wanted.deinit(gpa);
        for (self.block.entries) |one| {
            if (!chock_policy.table.patternMatches(one.to, action)) continue;
            var already = false;
            for (wanted.items) |seen| {
                if (std.mem.eql(u8, seen.name, one.name)) already = true;
            }
            if (!already) try wanted.append(gpa, one);
        }
        if (wanted.items.len == 0) return null;

        if (wanted.items.len > self.slots.len) {
            return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secrets block grants it {d} secrets and this session keeps " ++
                    "{d} slots for keeping one out of the log. A secret with no slot would reach " ++
                    "the log and the model, so the call is refused. Grant it fewer.\n",
                .{ action, wanted.items.len, self.slots.len },
            );
        }

        var held: Held = .{};
        var refusal: ?[]u8 = null;
        errdefer self.undo(&held);

        for (wanted.items) |one| {
            refusal = try self.give(gpa, io, call, action, one, &held);
            if (refusal != null) break;
        }

        if (refusal) |text| {
            self.undo(&held);
            return text;
        }

        const owned_env = try held.env.toOwnedSlice(self.gpa);
        errdefer {
            for (owned_env) |one| wipeAndFree(self.gpa, one);
            self.gpa.free(owned_env);
        }
        const owned_files = try held.files.toOwnedSlice(self.gpa);
        errdefer {
            for (owned_files) |one| wipeAndFree(self.gpa, one.value);
            self.gpa.free(owned_files);
        }
        const owned_used = try held.used.toOwnedSlice(self.gpa);
        errdefer self.gpa.free(owned_used);
        const owned_action = try self.gpa.dupe(u8, action);
        errdefer self.gpa.free(owned_action);

        self.armed_call = try self.gpa.dupe(u8, call.call_id);
        self.env = owned_env;
        self.files = owned_files;
        self.used = owned_used;
        self.armed_action = owned_action;
        return null;
    }

    const Held = struct {
        env: std.ArrayList([]const u8) = .empty,
        files: std.ArrayList(chock_core.tool_secrets.File) = .empty,
        used: std.ArrayList(chock_core.tool_secrets.Used) = .empty,
    };

    fn give(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
        entry: chock_policy.secrets.Entry,
        held: *Held,
    ) std.mem.Allocator.Error!?[]u8 {
        // A header reaches a server this host talks to over the network, and
        // a tool call has none. Nothing is read and nothing is asked.
        if (entry.bind == .header) {
            tty.print(
                .warn,
                "chock: the secrets block binds {s} as a header, which reaches a remote MCP " ++
                    "server and not a program, so {s} was not given it. Bind it as env for a " ++
                    "tool call.\n",
                .{ entry.name, action },
            );
            return null;
        }

        switch (try self.permitted(gpa, io, call, entry)) {
            .permitted => {},
            .refused => |text| return text,
        }

        const value = switch (self.read(gpa, io, entry)) {
            .held => |one| one,
            .absent => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secrets block grants it the secret \"{s}\" and the " ++
                    "credential store holds nothing under that name, so there was nothing to " ++
                    "give it. Put it there and run this again:\n  chock login --tool-secret {s}\n",
                .{ action, entry.name, entry.name },
            ),
            .old_key => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secret \"{s}\" is stored under an old key that this build " ++
                    "does not read. Run this once to store it under the new key and remove the " ++
                    "old entry:\n  chock login --tool-secret {s} --replace\n",
                .{ action, entry.name, entry.name },
            ),
            .failed => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secret \"{s}\" could not be read out of the credential " ++
                    "store. This is a fault on this machine and not a refusal, and it was said " ++
                    "in full on the terminal running chock.\n",
                .{ action, entry.name },
            ),
        };
        const variable = entry.variable();

        if (!(try self.keep(value))) {
            wipeAndFree(self.gpa, value);
            return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: this session keeps {d} slots for keeping a secret out of the " ++
                    "log and they all hold a value. A secret with no slot would reach the log " ++
                    "and the model, so the call is refused.\n",
                .{ action, self.slots.len },
            );
        }

        try held.used.append(self.gpa, .{
            .name = entry.name,
            .bind = @tagName(entry.bind),
            .variable = variable,
        });

        switch (entry.bind) {
            .env => {
                defer wipeAndFree(self.gpa, value);
                const named = try std.fmt.allocPrint(self.gpa, "{s}={s}", .{ variable, value });
                errdefer wipeAndFree(self.gpa, named);
                try held.env.append(self.gpa, named);
            },
            .file => {
                errdefer wipeAndFree(self.gpa, value);
                try held.files.append(self.gpa, .{ .variable = variable, .value = value });
            },
            // Refused above, before the value was read.
            .header => unreachable,
        }

        return null;
    }

    /// Puts a copy of the value in a redaction slot unless one holds it. False
    /// means every slot holds another value.
    fn keep(self: *ToolSecrets, value: []const u8) std.mem.Allocator.Error!bool {
        for (self.kept.items) |one| {
            if (std.mem.eql(u8, one, value)) return true;
        }
        if (self.filled == self.slots.len) return false;

        const copy = try self.gpa.dupe(u8, value);
        errdefer wipeAndFree(self.gpa, copy);
        try self.kept.append(self.gpa, copy);
        self.slots[self.filled].value = copy;
        self.filled += 1;
        return true;
    }

    /// Ends the session's hold on every value. Wipes the redactor's copies.
    fn deinit(self: *ToolSecrets) void {
        self.disarm();
        self.clearSlots();
        for (self.kept.items) |one| wipeAndFree(self.gpa, one);
        self.kept.deinit(self.gpa);
        self.kept = .empty;
    }

    fn undo(self: *ToolSecrets, held: *Held) void {
        for (held.env.items) |entry| wipeAndFree(self.gpa, entry);
        held.env.deinit(self.gpa);
        for (held.files.items) |one| wipeAndFree(self.gpa, one.value);
        held.files.deinit(self.gpa);
        held.used.deinit(self.gpa);
        held.* = .{};
    }

    const Outcome = union(enum) { permitted, refused: []u8 };

    fn permitted(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!Outcome {
        const ask_action = try chock_policy.secrets.actionFor(gpa, entry.name);
        defer gpa.free(ask_action);

        const summary = try std.fmt.allocPrint(
            gpa,
            "give the secret {s} to {s}",
            .{ entry.name, call.tool },
        );
        defer gpa.free(summary);

        const detail = try std.fmt.allocPrint(
            gpa,
            "The secrets block of this project grants the secret \"{s}\" to {s}. It arrives as " ++
                "{t}, under the name {s}, for this one call. The model is never shown the value, " ++
                "and what the program prints is redacted before it reaches the log.\n",
            .{ entry.name, entry.to, entry.bind, entry.variable() },
        );
        defer gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, gpa, io, .{
            .action = ask_action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = call.tool,
            .tool_call_id = call.call_id,
            .source = request_source,
        });
        if (answer.permitted) return .permitted;

        return .{ .refused = try chock_core.arbiter.refusalText(gpa, ask_action, answer) };
    }

    const request_source = "a secret this project granted";

    const Read = union(enum) { held: []u8, absent, old_key, failed };

    fn read(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        entry: chock_policy.secrets.Entry,
    ) Read {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);

        const held = self.store.getToolSecret(self.gpa, io, entry.name, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.err, "chock run: the secret \"{s}\" could not be read: {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock run: the secret \"{s}\" could not be read: {t}\n", .{ entry.name, err });
            }
            return .failed;
        };
        if (held) |one| return .{ .held = one };
        if (self.store.holdsOldToolSecret(self.gpa, io, entry.name)) return .old_key;
        return .absent;
    }

    fn grantFn(
        ptr: *anyopaque,
        tool: []const u8,
        action: []const u8,
        call_id: []const u8,
    ) ?chock_core.tool_secrets.Grant {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return null;
        if (!std.mem.eql(u8, armed, call_id)) return null;
        if (!std.mem.eql(u8, tool, "run_command")) return null;
        if (!std.mem.eql(u8, action, self.armed_action)) return null;

        return .{ .env = self.env, .files = self.files, .used = self.used };
    }

    fn releaseFn(ptr: *anyopaque, call_id: []const u8) void {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return;
        if (!std.mem.eql(u8, armed, call_id)) return;
        self.forget();
    }

    fn forget(self: *ToolSecrets) void {
        for (self.env) |entry| wipeAndFree(self.gpa, entry);
        if (self.env.len != 0) self.gpa.free(self.env);
        self.env = &.{};
        for (self.files) |one| wipeAndFree(self.gpa, one.value);
        if (self.files.len != 0) self.gpa.free(self.files);
        self.files = &.{};
    }

    fn record(self: *ToolSecrets, gpa: std.mem.Allocator, io: std.Io) void {
        if (self.armed_call == null) return;
        const handle = (if (self.asker) |one| one.locked else null) orelse return;
        const time_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();

        for (self.used) |one| {
            _ = handle.append(gpa, io, .{ .secret_used = .{
                .name = one.name,
                .action = self.armed_action,
                .bind = one.bind,
                .variable = one.variable,
            } }, time_ms) catch return;
        }
    }

    fn disarm(self: *ToolSecrets) void {
        self.forget();
        if (self.used.len != 0) {
            self.gpa.free(self.used);
            self.used = &.{};
        }
        if (self.armed_action.len != 0) self.gpa.free(self.armed_action);
        self.armed_action = &.{};
        if (self.armed_call) |one| self.gpa.free(one);
        self.armed_call = null;
    }

    fn clearSlots(self: *ToolSecrets) void {
        for (self.slots[0..self.filled]) |*slot| slot.value = "";
        self.filled = 0;
    }
};

fn wipeAndFree(gpa: std.mem.Allocator, value: []const u8) void {
    std.crypto.secureZero(u8, @constCast(value));
    gpa.free(value);
}

const ServerSecrets = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
    /// Trust for an MCP token renewal. A private authority is named by the
    /// environment, which this struct cannot read, so the caller resolves it.
    ca: trust.Sources = .{},
    slots: []chock_core.redact.Secret = &.{},

    filled: usize = 0,
    kept: [chock_policy.secrets.max_entries]Record = undefined,
    records: usize = 0,

    const Record = struct {
        name: []const u8,
        action: []const u8,
        variable: []const u8,
    };

    fn forServer(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        base: []const []const u8,
    ) std.mem.Allocator.Error![]const []const u8 {
        if (self.block.entries.len == 0) return base;

        var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
        const namespace = chock_core.mcp.namespaceInto(&buffer, server) orelse return base;

        var given: std.ArrayList([]const u8) = .empty;
        defer given.deinit(self.gpa);

        for (self.block.entries) |one| {
            if (!reaches(one.to, namespace)) continue;
            if (self.records == self.kept.len or self.filled == self.slots.len) {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} is granted more secrets than this session keeps " ++
                        "slots for, so {s} was not given to it.\n",
                    .{ server, one.name },
                );
                continue;
            }
            if (one.bind == .file) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as a file and this version writes none, " ++
                        "so the MCP server {s} was not given it. Bind it as env.\n",
                    .{ one.name, server },
                );
                continue;
            }
            if (one.bind == .header) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as a header, which a server this host " ++
                        "runs itself does not read, so the MCP server {s} was not given it. " ++
                        "Bind it as env, or give that server a url.\n",
                    .{ one.name, server },
                );
                continue;
            }
            if (try self.permitted(keep, policy, server, one)) |named| {
                try given.append(self.gpa, named);
            }
        }

        if (given.items.len == 0) return base;
        return chock_core.credentials.environment(keep, base, given.items);
    }

    /// False is a refusal already said on the terminal, never a silent one.
    fn allowed(
        self: *ServerSecrets,
        policy: *TablePolicy,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!bool {
        const action = try chock_policy.secrets.actionFor(self.gpa, entry.name);
        defer self.gpa.free(action);

        const decision = policy.answer(server, action);
        if (decision == .allow) return true;

        tty.print(
            .warn,
            "chock: the MCP server {s} was not given the secret {s}, because {s} reads as " ++
                "{t} and a server starts with nobody to ask. Write a rule that allows it.\n",
            .{ server, entry.name, action, decision },
        );
        return false;
    }

    /// The caller wipes and frees what comes back.
    fn read(
        self: *ServerSecrets,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) ?[]u8 {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.gpa);

        return self.store.getToolSecret(self.gpa, self.io, entry.name, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.err, "chock: the secret {s} could not be read: {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock: the secret {s} could not be read: {t}\n", .{ entry.name, err });
            }
            return null;
        } orelse {
            if (self.store.holdsOldToolSecret(self.gpa, self.io, entry.name)) {
                tty.print(
                    .warn,
                    "chock: the secret {s} is stored under an old key, so the MCP server {s} was " ++
                        "not given it. Store it again with chock login --tool-secret {s} --replace, " ++
                        "or chock login --mcp {s}=<https-url> --replace for an MCP login.\n",
                    .{ entry.name, server, entry.name, entry.name },
                );
                return null;
            }
            tty.print(
                .warn,
                "chock: the credential store holds nothing under {s}, so the MCP server {s} was " ++
                    "not given it. Put it there with: chock login --tool-secret {s}\n",
                .{ entry.name, server, entry.name },
            );
            return null;
        };
    }

    /// The header a remote server's requests carry, or null when no entry
    /// names it and nothing is sent.
    fn headerForServer(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        resource: []const u8,
    ) std.mem.Allocator.Error!?chock_broker.mcp_remote.Header {
        if (self.block.entries.len == 0) return null;

        var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
        const namespace = chock_core.mcp.namespaceInto(&buffer, server) orelse return null;

        for (self.block.entries) |one| {
            if (!reaches(one.to, namespace)) continue;
            if (one.bind != .header) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as {t}, and a remote MCP server takes a " ++
                        "header, so the server {s} was not given it. Bind it as header.\n",
                    .{ one.name, one.bind, server },
                );
                continue;
            }
            if (self.records == self.kept.len or self.filled == self.slots.len) {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} is granted more secrets than this session keeps " ++
                        "slots for, so {s} was not given to it.\n",
                    .{ server, one.name },
                );
                continue;
            }
            if (!try self.allowed(policy, server, one)) continue;

            const stored = self.read(server, one) orelse continue;
            const value = try self.mcpAccessToken(server, resource, one.name, stored) orelse {
                wipeAndFree(self.gpa, stored);
                continue;
            };
            defer if (value.ptr != stored.ptr) wipeAndFree(self.gpa, value);
            defer wipeAndFree(self.gpa, stored);

            if (!chock_policy.secrets.headerValueIsSendable(value)) {
                tty.print(
                    .warn,
                    "chock: the secret {s} holds bytes a header cannot carry, such as a line " ++
                        "break, so the MCP server {s} was not given it and reaches that server " ++
                        "with no credential.\n",
                    .{ one.name, server },
                );
                continue;
            }

            const name = one.header();
            const carried = if (one.carriesBearer())
                try std.fmt.allocPrint(keep, chock_policy.secrets.bearer_prefix ++ "{s}", .{value})
            else
                try keep.dupe(u8, value);

            // The slot holds the secret itself and not the scheme before it,
            // so the value is masked wherever it shows up.
            self.slots[self.filled].value = if (one.carriesBearer())
                carried[chock_policy.secrets.bearer_prefix.len..]
            else
                carried;
            self.filled += 1;

            self.kept[self.records] = .{
                .name = one.name,
                .action = one.to,
                .variable = name,
            };
            self.records += 1;
            return .{ .name = name, .value = carried };
        }
        return null;
    }

    fn mcpAccessToken(
        self: *ServerSecrets,
        server: []const u8,
        resource: []const u8,
        name: []const u8,
        stored: []u8,
    ) std.mem.Allocator.Error!?[]u8 {
        if (std.mem.indexOf(u8, stored, "\"kind\":\"mcp_oauth\"") == null) return stored;
        var parsed = chock_auth.mcp_oauth.Credential.parse(self.gpa, stored) catch |err| {
            tty.print(.warn, "chock: the OAuth credential {s} for MCP server {s} is not valid ({t}), so it was not sent.\n", .{ name, server, err });
            return null;
        };
        defer parsed.deinit();
        var credential = parsed.value;
        if (!std.mem.eql(u8, credential.resource, resource)) {
            tty.print(.warn, "chock: the OAuth credential {s} is bound to {s}, not MCP server {s} at {s}, so it was not sent.\n", .{ name, credential.resource, server, resource });
            return null;
        }
        if (!std.ascii.eqlIgnoreCase(credential.token_type, "Bearer")) {
            tty.print(.warn, "chock: the OAuth credential {s} has token type {s}, not Bearer, so it was not sent.\n", .{ name, credential.token_type });
            return null;
        }

        const now = @divTrunc(std.Io.Timestamp.now(self.io, .real).toMilliseconds(), 1000);
        if (credential.expires_at > now + 300) return try self.gpa.dupe(u8, credential.access_token);

        if (credential.refresh_token.len == 0) {
            tty.print(.warn, "chock: the OAuth credential {s} for MCP server {s} has expired and holds no refresh token; run `chock login --mcp {s}={s} --replace`.\n", .{ name, server, name, resource });
            return null;
        }
        // A refresh token is spent once. The lock is held from the read to the
        // write, and the credential is read again inside it because another
        // session may have renewed while this one waited.
        chock_auth.store.ensureDir(self.io, self.store.data_dir, null) catch |err| {
            tty.print(.warn, "chock: the MCP renewal lock could not be prepared ({t}), so the server {s} was not given its login.\n", .{ err, server });
            return null;
        };
        var renewal = switch (chock_auth.lock.take(self.io, self.store.data_dir, "mcp-refresh.lock", .{
            .wait_ns = 30 * std.time.ns_per_s,
        })) {
            .held => |held| held,
            .busy => {
                tty.print(.warn, "chock: another session is renewing an MCP login, so the server {s} was not given its login.\n", .{server});
                return null;
            },
            .unusable => |err| {
                tty.print(.warn, "chock: the MCP renewal lock could not be used ({t}), so the server {s} was not given its login.\n", .{ err, server });
                return null;
            },
        };
        defer renewal.release(self.io);

        const latest = (self.store.getToolSecret(self.gpa, self.io, name, null) catch return null) orelse return null;
        defer wipeAndFree(self.gpa, latest);
        var current = chock_auth.mcp_oauth.Credential.parse(self.gpa, latest) catch return null;
        defer current.deinit();
        credential = current.value;
        if (!std.mem.eql(u8, credential.resource, resource)) return null;
        if (credential.expires_at > now + 300) return try self.gpa.dupe(u8, credential.access_token);
        if (credential.refresh_token.len == 0) return null;

        var zurl_transport: oauth.ZurlTransport = .init(self.io);
        zurl_transport.ca = self.ca;
        var refreshed = oauth.refresh(self.gpa, .{
            .transport = zurl_transport.transport(),
            .endpoints = .{ .token = credential.token_endpoint },
            .client = .{ .id = credential.client_id },
            .extra = &.{oauth_mcp.resourceParam(credential.resource)},
        }, credential.refresh_token) catch |err| {
            tty.print(.warn, "chock: refreshing OAuth for MCP server {s} failed ({t}); run `chock login --mcp {s}={s} --replace`.\n", .{ server, err, name, resource });
            return null;
        };
        defer refreshed.deinit();
        const token = refreshed.value();
        credential = credential.renewed(.{
            .access_token = token.access_token,
            .token_type = token.token_type,
            .expires_at = now + (token.expires_in orelse 3600),
            .refresh_token = token.refresh_token,
            .scope = token.scope,
        });
        const serialized = try credential.serialize(self.gpa);
        defer {
            std.crypto.secureZero(u8, serialized);
            self.gpa.free(serialized);
        }
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.gpa);
        self.store.putToolSecret(self.gpa, self.io, name, serialized, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.warn, "chock: the refreshed MCP OAuth credential could not be stored: {f}\n", .{d});
            } else {
                tty.print(.warn, "chock: the refreshed MCP OAuth credential could not be stored: {t}\n", .{err});
            }
            return null;
        };
        return try self.gpa.dupe(u8, token.access_token);
    }

    fn permitted(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!?[]const u8 {
        if (!try self.allowed(policy, server, entry)) return null;

        const value = self.read(server, entry) orelse return null;
        defer wipeAndFree(self.gpa, value);

        const variable = entry.variable();
        const named = try std.fmt.allocPrint(keep, "{s}={s}", .{ variable, value });

        self.slots[self.filled].value = named[variable.len + 1 ..];
        self.filled += 1;

        self.kept[self.records] = .{
            .name = entry.name,
            .action = entry.to,
            .variable = variable,
        };
        self.records += 1;
        return named;
    }

    fn giveLocked(self: *ServerSecrets, locked: *chock_core.arbiter.Locked) void {
        if (self.records == 0) return;
        const time_ms = std.Io.Timestamp.now(self.io, .real).toMilliseconds();
        for (self.kept[0..self.records]) |one| {
            _ = locked.append(self.gpa, self.io, .{ .secret_used = .{
                .name = one.name,
                .action = one.action,
                .bind = "env",
                .variable = one.variable,
            } }, time_ms) catch return;
        }
        self.records = 0;
    }
};

fn reaches(pattern: []const u8, namespace: []const u8) bool {
    return chock_policy.table.patternCovers(pattern, namespace) or
        chock_policy.table.patternCovers(namespace, pattern);
}

const DiagnosticToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    session: *chock_core.lsp.Session,

    fn runner(self: *DiagnosticToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *DiagnosticToolRunner = @ptrCast(@alignCast(ptr));
        const result = try self.inner.dispatch(gpa, io, call, action);

        if (result.is_error) return result;

        errdefer {
            gpa.free(result.call_id);
            gpa.free(result.output);
        }

        const path = (try chock_core.tools.writtenPathIn(gpa, call.tool, call.arguments)) orelse
            return result;
        defer gpa.free(path);

        const block = (try self.session.afterWrite(gpa, io, path)) orelse return result;
        defer gpa.free(block);

        const joined = try std.mem.concat(gpa, u8, &.{ result.output, block });
        gpa.free(result.output);

        var with_diagnostics = result;
        with_diagnostics.output = joined;
        return with_diagnostics;
    }
};

const McpToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    state: *McpState,
    said_changed: bool = false,

    fn runner(self: *McpToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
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

    fn noteWidening(self: *McpToolRunner) void {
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
fn startRemote(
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

const McpState = struct {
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

    const Kind = enum { local, remote };

    fn init(gpa: std.mem.Allocator) McpState {
        return .{ .session = .init(gpa), .arena = .init(gpa) };
    }

    /// The records wait for the session's own log lock, the way a used secret
    /// does: a server is reached before the loop holds one.
    fn giveLocked(self: *McpState, locked: *chock_core.arbiter.Locked) void {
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

    fn deinit(self: *McpState, io: std.Io) void {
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

const TablePolicy = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,

    fn decider(self: *TablePolicy) chock_core.mcp.Decider {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Decider.VTable{ .decide = decideFn };

    fn decideFn(ptr: *anyopaque, tool: []const u8, action: []const u8) chock_policy.table.Decision {
        const self: *TablePolicy = @ptrCast(@alignCast(ptr));
        return self.answer(tool, action);
    }

    fn answer(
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

const SessionSearcher = struct {
    session: chock_broker.search.Session,

    fn searcher(self: *SessionSearcher) chock_core.search.Searcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.search.Searcher.VTable{ .search = searchFn };

    fn searchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.search.Ask,
    ) chock_core.search.Error!chock_core.search.Answer {
        const self: *SessionSearcher = @ptrCast(@alignCast(ptr));
        const answered = try self.session.search(gpa, io, .{ .query = ask.query });
        return .{ .text = answered.text, .is_error = answered.is_error };
    }
};

const SessionFetcher = struct {
    gpa: std.mem.Allocator,
    session: chock_broker.fetch.Session,
    ancestors: []const chock_policy.ratchet.Restriction = &.{},

    fn deinit(self: *SessionFetcher) void {
        self.session.deinit();
    }

    fn fetcher(self: *SessionFetcher) chock_core.fetch.Fetcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.fetch.Fetcher.VTable{ .fetch = fetchFn };

    fn fetchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.fetch.Ask,
    ) chock_core.fetch.Error!chock_core.fetch.Answer {
        const self: *SessionFetcher = @ptrCast(@alignCast(ptr));

        self.session.tool = ask.tool;

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var promised: std.ArrayList(chock_policy.ratchet.Restriction) = .empty;
        try promised.appendSlice(arena, ask.self_policy);
        try promised.appendSlice(arena, self.ancestors);

        var diag: ?chock_broker.Diagnostic = null;
        defer if (diag) |*one| one.deinit(self.gpa);

        var outcome = try self.session.fetch(io, .{
            .url = ask.url,
            .self_policy = promised.items,
            .ask_host = if (ask.ask_host) |one| .{ .ptr = one.ptr, .call = one.call } else null,
        }, &diag);
        defer outcome.deinit(self.gpa);

        const note: []u8 = if (diag) |*one|
            try std.fmt.allocPrint(gpa, "{f}", .{one})
        else
            &.{};
        errdefer if (note.len != 0) gpa.free(note);

        return switch (outcome) {
            .refused => |refusal| .{
                .text = try gpa.dupe(u8, refusal.text),
                .is_error = true,
                .note = note,
            },
            .fetched => |page| .{
                .text = try chock_core.fetch.textForModel(gpa, page.url, page.status, page.body),
                .is_error = false,
                .note = note,
            },
        };
    }
};

fn policyChain(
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

/// The project's style rules for a session: the block, the parser that answers
/// them, and the rows each write left behind.
const StyleState = struct {
    gpa: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    rows: std.ArrayList(Row) = .empty,
    spawn: chock_core.tools.StyleSpawn = undefined,
    command: chock_core.ast_command.Session = undefined,
    wasm: ast_engine.Session = undefined,
    gate: chock_core.tools.StyleGate = undefined,
    /// Which parser was built, which is the only thing with anything to
    /// release.
    engine: ?chock_policy.style.Which = null,
    /// Set once the session has named a language it has no grammar for.
    said_missing: bool = false,

    /// The rule's name and the language live as long as the block, and the
    /// outcome is a word this build owns. The path came in with a tool call,
    /// so it is the one thing a row has to keep.
    const Row = struct {
        rule: []const u8,
        path: []u8,
        language: []const u8,
        count: u32,
        line: u32,
        outcome: []const u8,
    };

    fn init(gpa: std.mem.Allocator) StyleState {
        return .{ .gpa = gpa, .arena = .init(gpa) };
    }

    fn deinit(self: *StyleState, io: std.Io) void {
        for (self.rows.items) |one| self.gpa.free(one.path);
        self.rows.deinit(self.gpa);
        if (self.engine) |which| switch (which) {
            .command => self.spawn.deinit(io),
            .wasm => self.wasm.deinit(),
        };
        self.arena.deinit();
        self.* = undefined;
    }

    fn note(self: *StyleState) chock_core.tools.StyleNote {
        return .{ .ptr = self, .record = recordFn };
    }

    fn recordFn(ptr: *anyopaque, checked: chock_proto.event.StyleCheck) void {
        const self: *StyleState = @ptrCast(@alignCast(ptr));
        const path = self.gpa.dupe(u8, checked.path) catch return;
        self.rows.append(self.gpa, .{
            .rule = checked.rule,
            .path = path,
            .language = checked.language,
            .count = checked.count,
            .line = checked.line,
            .outcome = checked.outcome,
        }) catch self.gpa.free(path);
    }

    /// The rows wait for the session's own log lock, the way a used secret
    /// does: a rule answers inside a tool call, before the loop holds one.
    fn giveLocked(self: *StyleState, locked: *chock_core.arbiter.Locked, io: std.Io) void {
        const time_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
        for (self.rows.items) |one| {
            _ = locked.append(self.gpa, io, .{ .style_check = .{
                .rule = one.rule,
                .path = one.path,
                .language = one.language,
                .count = one.count,
                .line = one.line,
                .outcome = one.outcome,
            } }, time_ms) catch {};
            self.gpa.free(one.path);
        }
        self.rows.clearRetainingCapacity();
        self.sayWhatDidNotRun();
    }

    /// A rule that could not run is said once a session, because a line a
    /// write is worth nothing to the person reading.
    fn sayWhatDidNotRun(self: *StyleState) void {
        if (self.engine == null or self.said_missing) return;
        if (!self.gate.missing) return;
        self.said_missing = true;
        tty.print(
            .warn,
            "chock: a style rule did not run, because this host has no grammar for a language " ++
                "this project writes. Those writes were not checked. `chock sessions show` " ++
                "names each one.\n",
            .{},
        );
    }
};

/// Whether any rule may run, which is one action in the policy table for the
/// whole block rather than one a rule.
fn stylePermitted(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    rules: usize,
) std.mem.Allocator.Error!bool {
    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.evaluateChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = chock_core.style.policy_tool,
        .action = chock_core.style.parse_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    if (decision == .allow) return true;
    tty.print(
        .warn,
        "chock: this project's {d} style rules are off, because its policy answers {t} for " ++
            "{s}. A write is not checked against a rule in this session.\n",
        .{ rules, decision, chock_core.style.parse_action },
    );
    return false;
}

/// The directory of grammars the block's variable names. The paths change
/// between setups, so a project names a variable and the shell names the path.
fn parsersDirFor(
    io: std.Io,
    env: *const std.process.Environ.Map,
    variable: []const u8,
) ?[]const u8 {
    const path = env.get(variable) orelse {
        tty.print(
            .warn,
            "chock: this project's style rules are off, because {s} names no directory in this " ++
                "shell. A dev shell exports it, and the grammars under it are one file a " ++
                "language.\n",
            .{variable},
        );
        return null;
    };
    var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch {
        tty.print(
            .warn,
            "chock: this project's style rules are off, because {s} names {s}, and that is not " ++
                "a directory this host has.\n",
            .{ variable, path },
        );
        return null;
    };
    dir.close(io);
    return path;
}

/// The wasm parser for one language, under the directory the project's
/// `module` variable names. One module carries one grammar, so a session
/// takes the first language this project names that has one.
fn moduleFor(
    keep: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    variable: []const u8,
    grammars: []const chock_policy.style.Grammar,
) std.mem.Allocator.Error!?struct { path: []const u8, language: []const u8 } {
    const dir = env.get(variable) orelse {
        tty.print(
            .warn,
            "chock: this project asks for the wasm parser, and {s} names no directory in this " ++
                "shell. Its style rules are off.\n",
            .{variable},
        );
        return null;
    };
    for (grammars) |one| {
        if (!chock_policy.style.languageIsWellFormed(one.language)) continue;
        const path = try std.fmt.allocPrint(keep, "{s}/{s}.wasm", .{ dir, one.language });
        _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch continue;
        return .{ .path = path, .language = one.language };
    }
    tty.print(
        .warn,
        "chock: this project asks for the wasm parser, and {s} holds a module for none of the " ++
            "{d} grammars it names. Its style rules are off.\n",
        .{ variable, grammars.len },
    );
    return null;
}

/// One command a parse, in the same sandbox a tool call runs in.
fn commandParser(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    context: *const chock_core.tools.Context,
    state: *StyleState,
    keep: std.mem.Allocator,
) std.mem.Allocator.Error!?chock_core.ast.Parser {
    const parsers_dir = parsersDirFor(io, started.tool_env, started.style.parsers) orelse
        return null;

    const config = try chock_core.tools.withStore(
        keep,
        io,
        .{ .config = started.sandbox_config },
        context.store_paths,
        context.read_only_mounts,
    );

    state.spawn = .{
        .gpa = gpa,
        .env = started.tool_env,
        .config = config,
        .parsers_dir = parsers_dir,
    };
    state.command = .{ .parsers_dir = parsers_dir, .spawn = state.spawn.spawn() };

    tty.detail(
        "chock: {d} style rules check a write, parsed by {s}\n",
        .{ started.style.rules.len, chock_core.ast_command.program },
    );
    return state.command.parser();
}

/// One module a session, compiled in this process at the first parse. The
/// first write waits for that, and no write after it does.
fn wasmParser(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    state: *StyleState,
    keep: std.mem.Allocator,
) std.mem.Allocator.Error!?chock_core.ast.Parser {
    const variable = if (started.style.modules.len == 0)
        chock_policy.style.default_modules_variable
    else
        started.style.modules;
    const found = try moduleFor(
        keep,
        io,
        started.tool_env,
        variable,
        started.style.grammars,
    ) orelse return null;

    state.wasm = .{ .gpa = gpa, .path = found.path, .language = found.language };

    tty.detail(
        "chock: {d} style rules check a write, parsed by a wasm module for {s}. The engine " ++
            "compiles it at the first write, and that write waits for it.\n",
        .{ started.style.rules.len, found.language },
    );
    return state.wasm.parser();
}

/// Give the session a gate over its writes, or say in one line why it has
/// none. A project with no rule of its own needs neither.
fn startStyle(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    options: Options,
    context: *chock_core.tools.Context,
    state: *StyleState,
) std.mem.Allocator.Error!void {
    if (started.style.rules.len == 0) return;

    const keep = state.arena.allocator();
    if (!try stylePermitted(
        keep,
        started.policy,
        started.spawn_chain,
        options.agent_kind,
        started.model,
        started.style.rules.len,
    )) return;

    const parser = switch (started.style.engine) {
        .command => try commandParser(gpa, io, started, context, state, keep),
        .wasm => try wasmParser(gpa, io, started, state, keep),
    } orelse return;

    state.gate = .{
        .block = started.style,
        .parser = parser,
        .project_root = started.project_root,
        .note = state.note(),
    };
    state.engine = started.style.engine;
    context.style = &state.gate;
}

fn startMcp(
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

const PluginToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    state: *PluginState,

    fn runner(self: *PluginToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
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

const PluginState = struct {
    session: chock_core.plugin.Session,
    arena: std.heap.ArenaAllocator,

    helpers: [chock_core.plugin.max_plugins]chock_core.helper.Helper = undefined,
    processes: [chock_core.plugin.max_plugins]plugin_process.Process = undefined,
    drivers: [chock_core.plugin.max_plugins]chock_core.plugin_host.Driver = undefined,
    records: [chock_core.plugin.max_plugins]chock_core.plugin.Loaded = undefined,
    count: usize = 0,

    fn init(gpa: std.mem.Allocator) PluginState {
        return .{ .session = .init(gpa), .arena = .init(gpa) };
    }

    fn deinit(self: *PluginState, io: std.Io) void {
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

fn startPlugins(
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

/// `serve_port` publishes a port the agent asked for. The gate has already put
/// `net.serve.<port>` to the policy and, where that says so, to a person, so
/// what is left here is opening the listener and saying where it is.
const ServePortRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    serve: ?*chock_broker.serve.Serve,

    fn runner(self: *ServePortRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *ServePortRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.serve_port))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.publish(gpa, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Said = struct { text: []u8, refused: bool };

    fn publish(
        self: *ServePortRunner,
        gpa: std.mem.Allocator,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Said {
        const serve = self.serve orelse return .{
            .text = try gpa.dupe(u8, chock_core.tools.serve_needs_a_session),
            .refused = true,
        };
        const port = chock_core.tools.servedPortIn(gpa, call.arguments) orelse return .{
            .text = try gpa.dupe(u8, chock_core.tools.serve_port_unnamed_detail),
            .refused = true,
        };

        switch (serve.publish(port)) {
            // The answer carries the address, which the terminal shows with every
            // other tool result. A line of its own here would reach a test
            // runner's own stream as well.
            .opened => {
                return .{ .text = try std.fmt.allocPrint(
                    gpa,
                    "http://127.0.0.1:{d} now reaches port {d} inside this session's background " ++
                        "commands. A server in a foreground call is not reachable, because that " ++
                        "call ends before anybody can open the page. Tell the user the address.",
                    .{ port, port },
                ), .refused = false };
            },
            .already => return .{ .text = try std.fmt.allocPrint(
                gpa,
                "http://127.0.0.1:{d} already reaches port {d}, so nothing changed.",
                .{ port, port },
            ), .refused = false },
            .refused => |fault| {
                var text: [320]u8 = undefined;
                const said = chock_broker.serve.explain(&text, fault) catch
                    "the port could not be published";
                return .{ .text = try gpa.dupe(u8, said), .refused = true };
            },
        }
    }
};

const ProvisionToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?Provisioning,
    arena: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
    environ: std.process.Environ,
    mounts: *SessionMounts,
    already: std.ArrayList([]const u8) = .empty,

    fn runner(self: *ProvisionToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *ProvisionToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.provide_tool))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.provide(gpa, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    fn provide(
        self: *ProvisionToolRunner,
        gpa: std.mem.Allocator,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, provisioning_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.ProvideToolArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of provide_tool did not parse. Send one " ++
                "field, \"program\", holding the package name alone."),
            .refused = true,
        };
        defer parsed.deinit();

        const program = parsed.value.program;
        for (self.already.items) |name| {
            if (!std.mem.eql(u8, name, program)) continue;
            return .{
                .text = try std.fmt.allocPrint(
                    gpa,
                    "{s} is already in this session's toolchain, so nothing was done. Run it.",
                    .{program},
                ),
                .refused = false,
            };
        }

        tty.print(.plain, "chock: resolving {s} with nix, which can take some time\n", .{program});

        const resolved = self.resolveWithNix(settings, program) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} could not be resolved ({t}), so nothing was added to the toolchain. Do the " ++
                    "work with a program the toolchain already has.",
                .{ program, err },
            ),
            .refused = true,
        };

        const provided = switch (resolved) {
            .refused => |text| {
                tty.print(.warn, "chock: {s} was not provisioned\n", .{program});
                return .{ .text = try gpa.dupe(u8, text), .refused = true };
            },
            .provided => |one| one,
        };

        try self.adopt(program, provided);

        tty.print(.plain, "chock: {s} is in the toolchain, {d} store paths, {d} mounted in all\n", .{
            program,
            provided.store_paths.len,
            self.mounts.paths.items.len,
        });

        return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} is now in this session's toolchain, from {s}. Every call after this one can " ++
                    "run it. A background task or a subagent that was already running does not " ++
                    "have it, and it is gone at the end of this session: to keep it, tell the " ++
                    "user to add it to flake.nix.",
                .{ program, provided.installable },
            ),
            .refused = false,
        };
    }

    fn adopt(
        self: *ProvisionToolRunner,
        program: []const u8,
        provided: chock_nix.provision.Provided,
    ) std.mem.Allocator.Error!void {
        try self.mounts.adopt(provided);
        try self.already.append(self.arena, try self.arena.dupe(u8, program));
    }

    fn resolveWithNix(
        self: *ProvisionToolRunner,
        settings: Provisioning,
        program: []const u8,
    ) chock_nix.provision.Error!chock_nix.provision.Answer {
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const io = threaded.io();

        var run_diag: ?chock_nix.Diagnostic = null;
        defer if (run_diag) |*d| d.deinit(self.arena);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = self.host_env,
            .diag = &run_diag,
        };
        const answer = chock_nix.provision.resolve(self.arena, io, host.runner(), .{
            .program = program,
            .registry = settings.registry,
            .provenance = settings.provenance,
        }) catch |err| {
            if (run_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return err;
        };

        if (answer == .provided) self.rootProvided(io, settings, program, answer.provided);
        return answer;
    }

    fn rootProvided(
        self: *ProvisionToolRunner,
        io: std.Io,
        settings: Provisioning,
        program: []const u8,
        provided: chock_nix.provision.Provided,
    ) void {
        const nix_store = settings.nix_store_program orelse return;
        const dir = settings.root_dir orelse return;

        const link_prefix = providedRootPrefix(self.arena, dir, program) catch return;
        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.arena);
        chock_nix.store.addRoots(
            self.arena,
            io,
            nix_store,
            self.host_env,
            link_prefix,
            provided.store_paths,
            &diag,
        ) catch |err| {
            if (diag) |*fault| {
                tty.print(
                    .warn,
                    "chock: {s} could not be held against the garbage collector ({f}). A " ++
                        "nix-collect-garbage during this session can break it.\n",
                    .{ program, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock: {s} could not be held against the garbage collector ({t}). A " ++
                        "nix-collect-garbage during this session can break it.\n",
                    .{ program, err },
                );
            }
        };
    }
};

const SessionMounts = struct {
    arena: std.mem.Allocator,
    context: *chock_core.tools.Context,
    tool_env: *std.process.Environ.Map,
    paths: std.ArrayList([]const u8) = .empty,
    mounted: std.StringHashMapUnmanaged(void) = .empty,

    fn adopt(
        self: *SessionMounts,
        provided: chock_nix.provision.Provided,
    ) std.mem.Allocator.Error!void {
        for (provided.store_paths) |path| try self.mount(path);
        self.context.store_paths = self.paths.items;
        try self.extendPath(provided.bin_dirs);
    }

    fn mount(self: *SessionMounts, path: []const u8) std.mem.Allocator.Error!void {
        const entry = try self.mounted.getOrPut(self.arena, path);
        if (entry.found_existing) return;
        entry.key_ptr.* = path;
        try self.paths.append(self.arena, path);
    }

    fn start(self: *SessionMounts, paths: []const []const u8) std.mem.Allocator.Error!void {
        for (paths) |path| try self.mount(path);
    }

    fn extendPath(self: *SessionMounts, dirs: []const []const u8) std.mem.Allocator.Error!void {
        var joined: std.ArrayList(u8) = .empty;
        for (dirs) |dir| {
            try joined.appendSlice(self.arena, dir);
            try joined.append(self.arena, ':');
        }
        try joined.appendSlice(self.arena, self.tool_env.get("PATH") orelse "");
        try self.tool_env.put("PATH", joined.items);
    }
};

fn providedRootPrefix(
    arena: std.mem.Allocator,
    dir: []const u8,
    program: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}-provided-{s}", .{
        dir,
        chock_nix.DevShell.root_link_name,
        program,
    });
}

const provisioning_is_off = "no program was provisioned: this session cannot add one. Do the " ++
    "work with a program the toolchain already has, and do not run apt, npm, pip, cargo or " ++
    "brew, because none of them can work in this sandbox.";

const NixEvalToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?NixEval,

    fn runner(self: *NixEvalToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *NixEvalToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.nix_eval))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.evaluate(gpa, io, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    fn evaluate(
        self: *NixEvalToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, nix_eval_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.NixEvalArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of nix_eval did not parse. Send one field, " ++
                "\"expression\", holding the expression alone."),
            .refused = true,
        };
        defer parsed.deinit();

        return settings.run(gpa, io, parsed.value.expression);
    }
};

const NixEval = struct {
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,

    fn driverFor(self: NixEval, gpa: std.mem.Allocator) chock_nix.backend.Driver {
        var driver = chock_nix.backend.Driver.init(gpa, chock_nix.backend.Seam.refusing);
        applyNixCaps(&driver, self.caps);
        return driver;
    }

    fn run(
        self: NixEval,
        gpa: std.mem.Allocator,
        io: std.Io,
        expression: []const u8,
    ) std.mem.Allocator.Error!NixEvalToolRunner.Answer {
        var driver = self.driverFor(gpa);
        defer driver.deinit();

        var session = chock_nix.eval.Session.init(gpa, .{
            .roots = &.{self.workspace_root},
            .io = io,
            .store_backend = driver.backend(),
        }) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "the evaluator could not be started ({t}), so nothing was evaluated.",
                .{err},
            ),
            .refused = true,
        };
        defer session.deinit();

        const buffer = try gpa.alloc(u8, chock_core.tools.max_nix_eval_bytes);
        defer gpa.free(buffer);

        const answer = session.answer(buffer, expression) catch |err| return .{
            .text = try nixEvalRefusal(gpa, &session, &driver, self.workspace_root, expression, err),
            .refused = true,
        };

        if (answer.derivation_path) |path| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s}\n\nThat is a derivation, and {s} is its derivation file. Nothing was " ++
                    "built: nix_eval evaluates and never builds.",
                .{ answer.text, path },
            ),
            .refused = false,
        };
        return .{ .text = try gpa.dupe(u8, answer.text), .refused = false };
    }
};

fn nixEvalRefusal(
    gpa: std.mem.Allocator,
    session: *chock_nix.eval.Session,
    driver: *chock_nix.backend.Driver,
    workspace_root: []const u8,
    expression: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    if (driver.lastError()) |said| return std.fmt.allocPrint(
        gpa,
        "the expression asked a Nix store for something, and this session has none: {s}. " ++
            "nix_eval works out what a derivation is and never builds one, so importing the " ++
            "result of a build cannot work here. Ask about the derivation itself, such as its " ++
            "drvPath, or do the work another way.",
        .{said},
    );

    if (err == error.WriteFailed) return std.fmt.allocPrint(
        gpa,
        "the value is longer than {d} bytes rendered, so nothing came back. Ask for the part " ++
            "of it you need, such as one attribute or builtins.attrNames of the set.",
        .{chock_core.tools.max_nix_eval_bytes},
    );

    if (err == error.RestrictedInPureEval) return std.fmt.allocPrint(
        gpa,
        "the expression reads something a pure evaluation may not: a path outside the " ++
            "workspace, the environment, or a channel. Only files under {s} can be read, and " ++
            "the workspace is the only tree there is.",
        .{workspace_root},
    );

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.print(gpa, "the expression was not evaluated ({t}).", .{err});

    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    session.writeDiagnostics(&said.writer, expression) catch {};
    if (said.written().len != 0) try text.print(gpa, "\n{s}", .{said.written()});
    return text.toOwnedSlice(gpa);
}

const nix_eval_is_off = "nothing was evaluated: this session cannot evaluate a Nix expression. " ++
    "Work from what is in the project instead.";

const NixBuild = struct {
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,
    nix_program: []const u8,
    nix_store_program: ?[]const u8,
    root_dir: ?[]const u8,
    store_endpoint: []const u8,
    inputs: FlakeInputs,
};

fn nixBuildFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    dev_shell_dir: ?[]const u8,
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,
    inputs: FlakeInputs,
) std.mem.Allocator.Error!?NixBuild {
    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.detail("chock: nix_build is off, because nix is not on this machine's PATH\n", .{});
        return null;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");
    return .{
        .workspace_root = workspace_root,
        .caps = caps,
        .nix_program = nix_program,
        .nix_store_program = nix_store_program,
        .root_dir = dev_shell_dir,
        .store_endpoint = env.get("NIX_DAEMON_SOCKET_PATH") orelse
            chock_nix.build.default_daemon_socket,
        .inputs = inputs,
    };
}

fn resolveOptionalProgram(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    return chock_nix.proc.resolve(arena, io, env, name) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

test "optional program resolution preserves allocation failures" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("PATH", "/bin");

    var failing = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        resolveOptionalProgram(failing.allocator(), testing.io, &env, "nix"),
    );
}

const NixFetchGate = struct {
    const opaque_action = chock_broker.network.nix_opaque_action;

    const many_action = chock_broker.network.nix_action_prefix ++ ".hosts";

    gpa: std.mem.Allocator,
    io: std.Io,
    asker: ?chock_core.arbiter.Asker,
    installable: []const u8,
    call: chock_proto.event.ToolCall,
    kind: Kind = .derivation,
    rule: ?Rule = null,

    const Rule = struct {
        policy: *const chock_policy.table.Table,
        chain: []const []const u8,
        agent_kind: []const u8,
        model: []const u8,
    };

    const Kind = enum {
        derivation,
        flake_input,
    };

    fn phase(self: *const NixFetchGate) chock_broker.network.NixPhase {
        return switch (self.kind) {
            .derivation => .build,
            .flake_input => .eval,
        };
    }

    fn namesOf(
        self: *const NixFetchGate,
        scoped: []u8,
        either: []u8,
        one: chock_nix.fetch.Fetch,
    ) ?chock_broker.network.NixActions {
        return chock_broker.network.nixActionsInto(
            scoped,
            either,
            self.phase(),
            one.host,
            one.port,
        );
    }

    fn gate(self: *NixFetchGate) chock_nix.fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.fetch.Gate.VTable{
        .permit_all = permitAllFn,
        .permit_opaque = permitOpaqueFn,
        .rule_for = ruleForFn,
        .permit_site = permitSiteFn,
    };

    fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));

        var asking: std.ArrayList(chock_nix.fetch.Fetch) = .empty;
        defer asking.deinit(self.gpa);

        for (wanted) |one| {
            var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
            var either: [chock_broker.network.max_action_bytes]u8 = undefined;
            if (self.namesOf(&scoped, &either, one) == null) {
                return .{ .refused = try self.unnameable(allocator, one) };
            }

            if (self.decisionFor(one)) |decision| {
                if (decision != .ask) {
                    switch (try self.decideOne(allocator, one)) {
                        .permitted => continue,
                        .refused => |why| return .{ .refused = why },
                    }
                }
            }
            try asking.append(self.gpa, one);
        }

        if (asking.items.len == 0) return .permitted;
        if (asking.items.len == 1) return self.decideOne(allocator, asking.items[0]);
        return self.decideMany(allocator, asking.items);
    }

    fn permitOpaqueFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        subjects: []const []const u8,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));
        std.debug.assert(subjects.len != 0);

        const summary = if (subjects.len == 1) try std.fmt.allocPrint(
            self.gpa,
            "a Nix build fetches without saying where from",
            .{},
        ) else try std.fmt.allocPrint(
            self.gpa,
            "{d} parts of a Nix build fetch without saying where from",
            .{subjects.len},
        );
        defer self.gpa.free(summary);

        const others = if (subjects.len == 1) try self.gpa.dupe(u8, "") else try std.fmt.allocPrint(
            self.gpa,
            " There are {d} of them in this closure, and this answer covers all of them.",
            .{subjects.len},
        );
        defer self.gpa.free(others);

        const detail = try std.fmt.allocPrint(
            self.gpa,
            "{s} fetches while it builds and names no URL anywhere, so no host of it can be " ++
                "put to a rule. Its output hash still proves the bytes are the ones the " ++
                "derivation expected. What nothing proves is where the request went.{s} The " ++
                "build is {s}.",
            .{ subjects[0], others, self.installable },
        );
        defer self.gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = opaque_action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, opaque_action, answer);
        defer self.gpa.free(said);
        return .{ .refused = try allocator.dupe(u8, said) };
    }

    fn ruleForFn(ptr: *anyopaque, one: chock_nix.fetch.Fetch) chock_nix.fetch.RuleAnswer {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));
        return ruleAnswerOf(self.decisionFor(one) orelse return .unsettled);
    }

    fn unnameable(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error![]const u8 {
        return switch (self.kind) {
            .derivation => std.fmt.allocPrint(
                allocator,
                "{s} fetches {s}, and \"{s}\" is not a host name a rule can be written " ++
                    "for, so nothing was fetched. Use an input whose host is an ordinary name.",
                .{ one.subject, one.url, one.host },
            ),
            .flake_input => std.fmt.allocPrint(
                allocator,
                "the flake input {s} comes from \"{s}\", which is not a host name a rule " ++
                    "can be written for, so nothing was fetched.",
                .{ one.subject, one.host },
            ),
        };
    }

    fn decisionFor(
        self: *NixFetchGate,
        one: chock_nix.fetch.Fetch,
    ) ?chock_policy.table.Decision {
        const rule = self.rule orelse return null;

        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = self.namesOf(&scoped, &either, one) orelse return null;
        return self.readerFor(rule).decide(names);
    }

    fn readerFor(self: *const NixFetchGate, rule: Rule) NixTableReader {
        return .{
            .policy = rule.policy,
            .chain = rule.chain,
            .agent_kind = rule.agent_kind,
            .model = rule.model,
            .tool = self.call.tool,
        };
    }

    fn permitSiteFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        site: chock_nix.fetch.MirrorSite,
        chosen: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));

        var buffer: [chock_broker.network.max_mirror_action_bytes]u8 = undefined;
        const action = chock_broker.network.mirrorActionInto(
            &buffer,
            site.site,
            &site.hash(),
        ) orelse return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} fetches {s}, and the site {s} is not a name a rule can be written for, so " ++
                "nothing was built.",
            .{ site.subject, site.url, site.site },
        ) };

        const summary = try std.fmt.allocPrint(
            self.gpa,
            "a Nix build fetches from the {s} mirrors, starting at {s}",
            .{ site.site, chosen.host },
        );
        defer self.gpa.free(summary);

        var detail: std.ArrayList(u8) = .empty;
        defer detail.deinit(self.gpa);
        try detail.print(
            self.gpa,
            "{s} fetches {s}. The mirrors file names {d} mirrors for the site {s}, and {s} is " ++
                "the one this build would use. Yes covers this list, and a bump to it asks " ++
                "again. The build is {s}. Every mirror of the site:\n",
            .{
                site.subject,
                site.url,
                site.mirrors.len,
                site.site,
                chosen.url,
                self.installable,
            },
        );
        for (site.mirrors) |mirror| try detail.print(self.gpa, "  {s}\n", .{mirror.base});

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = action,
            .summary = summary,
            .detail = detail.items,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, action, answer);
        defer self.gpa.free(said);
        return .{ .refused = try allocator.dupe(u8, said) };
    }

    fn requestSource(self: *const NixFetchGate) []const u8 {
        return switch (self.kind) {
            .derivation => "a Nix build",
            .flake_input => "a Nix flake input",
        };
    }

    const hosts_in_summary: usize = 3;

    fn decideMany(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        std.debug.assert(wanted.len > 1);

        var summary: std.ArrayList(u8) = .empty;
        defer summary.deinit(self.gpa);
        try summary.print(self.gpa, "a Nix build fetches from {d} hosts: ", .{wanted.len});
        for (wanted[0..@min(wanted.len, hosts_in_summary)], 0..) |one, index| {
            if (index != 0) try summary.appendSlice(self.gpa, ", ");
            try summary.appendSlice(self.gpa, one.host);
        }
        if (wanted.len > hosts_in_summary) {
            try summary.print(self.gpa, " and {d} more", .{wanted.len - hosts_in_summary});
        }

        var detail: std.ArrayList(u8) = .empty;
        defer detail.deinit(self.gpa);
        try detail.print(
            self.gpa,
            "{s} fetches from {d} hosts while it builds. Yes covers these {d} for this build " ++
                "and nothing after it. Every one of them, and the rule this project would " ++
                "write in its own chock.zon to stop being asked:\n",
            .{ self.installable, wanted.len, wanted.len },
        );
        for (wanted) |one| {
            var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
            var either: [chock_broker.network.max_action_bytes]u8 = undefined;
            const names = self.namesOf(&scoped, &either, one) orelse continue;
            try detail.print(
                self.gpa,
                "  {s}  .{{ .action = \"{s}\", .decision = .allow }},\n",
                .{ one.host, names.phase },
            );
        }

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = many_action,
            .summary = summary.items,
            .detail = detail.items,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, many_action, answer);
        defer self.gpa.free(said);

        var names: std.ArrayList(u8) = .empty;
        defer names.deinit(self.gpa);
        for (wanted[0..@min(wanted.len, hosts_in_summary)], 0..) |one, index| {
            if (index != 0) try names.appendSlice(self.gpa, ", ");
            try names.appendSlice(self.gpa, one.host);
        }
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "this build fetches from {d} hosts, {s} among them, and none of them was reached. {s}",
            .{ wanted.len, names.items, said },
        ) };
    }

    fn decideOne(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const action = (self.namesOf(&scoped, &either, one) orelse
            return .{ .refused = try self.unnameable(allocator, one) }).phase;

        const summary = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                self.gpa,
                "a Nix build fetches from {s}",
                .{one.host},
            ),
            .flake_input => try std.fmt.allocPrint(
                self.gpa,
                "a Nix build needs the flake input {s} from {s}",
                .{ one.subject, one.host },
            ),
        };
        defer self.gpa.free(summary);
        const detail = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                self.gpa,
                "{s} fetches {s} while it builds, over port {d}. The build is {s}.",
                .{ one.subject, one.url, one.port, self.installable },
            ),
            .flake_input => try std.fmt.allocPrint(
                self.gpa,
                "the flake input {s} is fetched from {s}, over port {d}, before {s} can be " ++
                    "evaluated at all. This project's own flake.lock is what names it.",
                .{ one.subject, one.host, one.port, self.installable },
            ),
        };
        defer self.gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, action, answer);
        defer self.gpa.free(said);
        return .{ .refused = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                allocator,
                "{s} fetches {s} from {s} while it builds. {s}",
                .{ one.subject, one.url, one.host, said },
            ),
            .flake_input => try std.fmt.allocPrint(
                allocator,
                "the flake input {s} comes from {s}. {s}",
                .{ one.subject, one.host, said },
            ),
        } };
    }
};

const NixBuildToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?NixBuild,
    arena: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
    environ: std.process.Environ,
    mounts: *SessionMounts,
    builds: usize = 0,
    budget: chock_nix.build.Budget = .{},
    asker: ?chock_core.arbiter.Asker = null,
    rule: ?NixFetchGate.Rule = null,

    fn runner(self: *NixBuildToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn giveLocked(self: *NixBuildToolRunner, locked: *chock_core.arbiter.Locked) void {
        if (self.asker) |*one| one.locked = locked;
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *NixBuildToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.nix_build))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.build(gpa, io, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    fn build(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, nix_build_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.NixBuildArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of nix_build did not parse. Send " ++
                "\"attribute\" as a list of names, and \"flake\" only if you mean another " ++
                "flake."),
            .refused = true,
        };
        defer parsed.deinit();

        const attr_path = parsed.value.attribute;
        const flake_ref = parsed.value.flake orelse settings.workspace_root;

        chock_nix.build.checkAttrPath(attr_path) catch |err| return .{
            .text = try chock_nix.build.requestRefusal(gpa, err),
            .refused = true,
        };
        chock_nix.build.checkFlakeRef(flake_ref) catch |err| return .{
            .text = try chock_nix.build.requestRefusal(gpa, err),
            .refused = true,
        };
        if (!isWorkspaceFlake(io, settings.workspace_root, flake_ref)) return .{
            .text = try foreignFlakeRefusal(gpa, flake_ref),
            .refused = true,
        };

        const installable = try chock_nix.build.installableFor(self.arena, flake_ref, attr_path);
        const expression = try chock_nix.build.expressionFor(self.arena, flake_ref, attr_path);

        var driver = chock_nix.backend.Driver.init(gpa, chock_nix.backend.Seam.refusing);
        defer driver.deinit();
        applyNixCaps(&driver, settings.caps);

        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const host_io = threaded.io();

        var store_writer = chock_nix.build.DaemonWriter.connect(
            gpa,
            host_io,
            settings.store_endpoint,
        ) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} was not built: the Nix daemon at {s} could not be reached ({t}), and a " ++
                    "build puts the derivation it evaluated in the store through it. Do the " ++
                    "work with what the toolchain already has, and tell the user.",
                .{ installable, settings.store_endpoint, err },
            ),
            .refused = true,
        };
        defer store_writer.deinit();

        self.budget.max_bytes = settings.caps.max_session_bytes;
        var writing = chock_nix.build.Writing{
            .writer = store_writer.writer(),
            .budget = &self.budget,
            .fetched_paths = settings.inputs.store_paths,
        };
        driver.seam = writing.seam();

        var gate = NixFetchGate{
            .gpa = gpa,
            .io = host_io,
            .asker = self.asker,
            .installable = installable,
            .call = call,
            .rule = self.rule,
        };
        var input_gate = NixFetchGate{
            .gpa = gpa,
            .io = host_io,
            .asker = self.asker,
            .installable = installable,
            .call = call,
            .kind = .flake_input,
            .rule = self.rule,
        };

        const drv_path = switch (try self.derivationOf(gpa, io, settings, &driver, expression, installable)) {
            .refused => |text| return .{ .text = text, .refused = true },
            .found => |path| path,
            .inputs_missing => blk: {
                const now = try self.fetchInputs(host_io, settings, input_gate.gate(), installable);
                if (now.store_paths.len == 0) return .{
                    .text = try chock_nix.inputs.missingRefusal(
                        gpa,
                        installable,
                        now.missing,
                        now.wanted,
                    ),
                    .refused = true,
                };

                writing.fetched_paths = now.store_paths;
                if (self.settings) |*one| one.inputs = now;

                break :blk switch (try self.derivationOf(gpa, io, settings, &driver, expression, installable)) {
                    .refused => |text| return .{ .text = text, .refused = true },
                    .found => |path| path,
                    .inputs_missing => return .{
                        .text = try chock_nix.inputs.missingRefusal(
                            gpa,
                            installable,
                            "the inputs this project's lock names were fetched and the " ++
                                "evaluation still wanted one that is not among them.",
                            now.wanted,
                        ),
                        .refused = true,
                    },
                };
            },
        };

        tty.print(.plain, "chock: building {s} with nix, which can take some time\n", .{installable});

        const answer = self.realiseWithNix(host_io, settings, &driver, gate.gate(), .{
            .derivation_path = drv_path,
            .installable = installable,
        }) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} could not be built ({t}), so nothing was built. Do the work with what the " ++
                    "toolchain already has.",
                .{ installable, err },
            ),
            .refused = true,
        };

        const built = switch (answer) {
            .refused => |text| {
                tty.print(.warn, "chock: {s} was not built\n", .{installable});
                return .{ .text = try gpa.dupe(u8, text), .refused = true };
            },
            .built => |one| one,
        };

        try self.mounts.adopt(built.provided);

        tty.print(.plain, "chock: {s} is built, {d} store paths, {d} mounted in all\n", .{
            installable,
            built.provided.store_paths.len,
            self.mounts.paths.items.len,
        });

        return .{ .text = try builtText(gpa, installable, built), .refused = false };
    }

    const Derivation = union(enum) {
        found: []const u8,
        refused: []u8,
        inputs_missing,
    };

    fn fetchInputs(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        gate: chock_nix.fetch.Gate,
        installable: []const u8,
    ) std.mem.Allocator.Error!FlakeInputs {
        const lock_bytes = (try readProjectLock(self.arena, io, settings.workspace_root)) orelse return .{
            .missing = "there is no flake.lock in the workspace, so nothing says where its " ++
                "inputs come from.",
        };

        const wanted = switch (try chock_nix.inputs.wantsOf(self.arena, lock_bytes)) {
            .hosts => |list| list,
            else => &.{},
        };

        tty.print(
            .plain,
            "chock: {s} needs a flake input that is not in the store yet\n",
            .{installable},
        );

        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*one| one.deinit(self.arena);
        var fetch_env = try chock_nix.inputs.fetchEnv(self.arena, self.host_env);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = &fetch_env,
            .diag = &diag,
        };

        const answer = chock_nix.inputs.fetchAll(
            self.arena,
            io,
            host.runner(),
            gate,
            settings.workspace_root,
            lock_bytes,
        ) catch {
            if (diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return .{
                .wanted = wanted,
                .missing = "nix could not be run, so the inputs were not fetched.",
            };
        };

        return switch (answer) {
            .fetched => |paths| .{ .store_paths = paths, .wanted = wanted },
            .refused => |why| .{ .wanted = wanted, .missing = why },
        };
    }

    fn derivationOf(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        settings: NixBuild,
        driver: *chock_nix.backend.Driver,
        expression: []const u8,
        installable: []const u8,
    ) std.mem.Allocator.Error!Derivation {
        var session = chock_nix.eval.Session.init(gpa, .{
            .roots = &.{settings.workspace_root},
            .io = io,
            .store_backend = driver.backend(),
            .store_writes = true,
            .flakes = true,
        }) catch |err| return .{ .refused = try std.fmt.allocPrint(
            gpa,
            "the evaluator could not be started ({t}), so nothing was built.",
            .{err},
        ) };
        defer session.deinit();

        const buffer = try gpa.alloc(u8, chock_core.tools.max_nix_eval_bytes);
        defer gpa.free(buffer);

        const answer = session.answer(buffer, expression) catch |err| {
            if (err == error.FetchIoUnavailable) return .inputs_missing;
            return .{
                .refused = try nixBuildRefusal(gpa, &session, driver, installable, expression, err),
            };
        };

        const drv_path = answer.derivation_path orelse return .{ .refused = try std.fmt.allocPrint(
            gpa,
            "{s} is not a derivation, so there is nothing to build. It evaluated to {s}. Name " ++
                "an attribute that is a package.",
            .{ installable, answer.text },
        ) };

        session.ensureDerivation(drv_path) catch |err| {
            if (err == error.FetchIoUnavailable) return .inputs_missing;
            return .{
                .refused = try nixBuildRefusal(gpa, &session, driver, installable, expression, err),
            };
        };

        return .{ .found = try self.arena.dupe(u8, drv_path) };
    }

    fn realiseWithNix(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        driver: *chock_nix.backend.Driver,
        gate: chock_nix.fetch.Gate,
        request: chock_nix.build.Request,
    ) chock_nix.build.Error!chock_nix.build.Answer {
        var run_diag: ?chock_nix.Diagnostic = null;
        defer if (run_diag) |*d| d.deinit(self.arena);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = self.host_env,
            .diag = &run_diag,
        };

        const answer = chock_nix.build.realise(
            self.arena,
            io,
            host.runner(),
            driver,
            gate,
            request,
        ) catch |err| {
            if (run_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return err;
        };

        if (answer == .built) self.rootBuilt(io, settings, request.installable, answer.built);
        return answer;
    }

    fn rootBuilt(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        installable: []const u8,
        built: chock_nix.build.Built,
    ) void {
        const nix_store = settings.nix_store_program orelse return;
        const dir = settings.root_dir orelse return;

        const link_prefix = builtRootPrefix(self.arena, dir, self.builds) catch return;
        self.builds += 1;

        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.arena);
        chock_nix.store.addRoots(
            self.arena,
            io,
            nix_store,
            self.host_env,
            link_prefix,
            built.provided.store_paths,
            &diag,
        ) catch {
            tty.print(
                .warn,
                "chock: {s} could not be held against the garbage collector. A " ++
                    "nix-collect-garbage during this session can break it.\n",
                .{installable},
            );
        };
    }
};

fn isWorkspaceFlake(io: std.Io, workspace_root: []const u8, flake_ref: []const u8) bool {
    if (!std.mem.startsWith(u8, flake_ref, workspace_root)) return false;
    const rest = flake_ref[workspace_root.len..];
    if (rest.len != 0 and rest[0] != '/') return false;
    return chock_nix.inputs.resolvesWithin(io, workspace_root, flake_ref);
}

fn foreignFlakeRefusal(
    gpa: std.mem.Allocator,
    flake_ref: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "nothing was built: {s} is not the project you are working in, and it would have to be " ++
            "fetched before it could be evaluated. This session fetches no flake but this " ++
            "project's own. Leave \"flake\" out to build an attribute of the project, or add " ++
            "what you need to its flake inputs and ask the user to run it again.",
        .{flake_ref},
    );
}

fn builtText(
    gpa: std.mem.Allocator,
    installable: []const u8,
    built: chock_nix.build.Built,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);

    try text.print(gpa, "{s} was built. It produced", .{installable});
    for (built.out_paths) |path| try text.print(gpa, " {s}", .{path});
    try text.appendSlice(gpa, ". Every call after this one can read those paths and run what " ++
        "is in their bin directories, by the program name alone. A background task or a " ++
        "subagent that was already running does not have them, and they are gone at the end " ++
        "of this session.");
    return text.toOwnedSlice(gpa);
}

fn builtRootPrefix(
    arena: std.mem.Allocator,
    dir: []const u8,
    index: usize,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}-built-{d}", .{
        dir,
        chock_nix.DevShell.root_link_name,
        index,
    });
}

fn nixBuildRefusal(
    gpa: std.mem.Allocator,
    session: *chock_nix.eval.Session,
    driver: *chock_nix.backend.Driver,
    installable: []const u8,
    expression: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    if (try chock_nix.build.writeRefusal(gpa, installable, err)) |said| return said;

    if (driver.lastError()) |said| return std.fmt.allocPrint(
        gpa,
        "{s} was not built, because evaluating it asked a store for something this session " ++
            "will not do: {s}. Reading the result of one build to work out another, which is " ++
            "what importing a derivation does, is refused here. Build the thing itself.",
        .{ installable, said },
    );

    if (err == error.RestrictedInPureEval) return std.fmt.allocPrint(
        gpa,
        "{s} was not built: evaluating it reads something a pure evaluation may not, such as " ++
            "a path outside the workspace, the environment, or a flake input that is not " ++
            "already on this machine. Build an attribute of the project you are working in.",
        .{installable},
    );

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.print(gpa, "{s} was not built, because it did not evaluate ({t}).", .{ installable, err });

    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    session.writeDiagnostics(&said.writer, expression) catch {};
    if (said.written().len != 0) try text.print(gpa, "\n{s}", .{said.written()});
    return text.toOwnedSlice(gpa);
}

const nix_build_is_off = "nothing was built: this session cannot build with Nix, because there " ++
    "is no nix on this machine. Do the work with what the toolchain already has.";

const SubagentSpawner = struct {
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *const Started,
    agent_kind: []const u8,
    no_scratchpad: bool = false,

    fn spawner(self: *SubagentSpawner) chock_core.subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
    ) chock_core.subagent.Error!chock_core.subagent.Prepared {
        _ = request;
        const self: *SubagentSpawner = @ptrCast(@alignCast(ptr));

        const id = session_paths.newId(io);
        var paths = session_paths.pathsFor(allocator, self.env, self.started.project_root, &id) catch {
            tty.print(.err, "chock run: the session path for a subagent could not be built\n", .{});
            return error.ChildNotStarted;
        };
        defer paths.deinit();

        const child_session = try allocator.dupe(u8, &id);
        errdefer allocator.free(child_session);
        const log_path = try allocator.dupe(u8, paths.log);
        errdefer allocator.free(log_path);

        const scratchpad_path = if (self.no_scratchpad)
            try allocator.dupe(u8, "")
        else if (self.started.scratch_dir) |parent_dir|
            chock_core.subagent.childDir(allocator, parent_dir, child_session) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadChildId => return error.ChildNotStarted,
            }
        else
            try allocator.dupe(u8, "");

        return .{
            .child_session = child_session,
            .log_path = log_path,
            .scratchpad_path = scratchpad_path,
        };
    }

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        _ = io;
        const self: *SubagentSpawner = @ptrCast(@alignCast(ptr));

        const chain = try chock_core.subagent.Command.chainBelow(
            allocator,
            self.started.spawn_chain,
            self.agent_kind,
            request.reason,
        );
        defer allocator.free(chain);

        const argv = try chock_core.subagent.commandLine(allocator, .{
            .exe_path = self.started.exe_path,
            .project_root = self.started.project_root,
            .parent_session = self.started.session_id,
            .parent_chain = chain,
            .provider = self.started.model_alias,
            .model = self.started.model,
        }, request, prepared);
        defer chock_core.subagent.freeCommandLine(allocator, argv);

        tty.print(.plain, "chock: subagent {s} ({s}) started\n", .{ prepared.child_session, request.agent_kind });
        self.runToTheEnd(argv);

        return readChildLog(allocator, prepared, request.shape);
    }

    fn runToTheEnd(self: *SubagentSpawner, argv: []const []const u8) void {
        if (argv.len < 2 or !std.mem.eql(u8, argv[1], "run")) {
            tty.print(.err, "chock: the subagent command is not a run\n", .{});
            return;
        }

        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const previous_human_out = tty.useScopedHumanOut(false);
        defer _ = tty.useScopedHumanOut(previous_human_out);

        const status = mainForDaemon(
            arena_state.allocator(),
            self.gpa,
            self.environ,
            argv[0],
            argv[2..],
        ) catch |err| {
            tty.print(.err, "chock: the subagent failed: {t}\n", .{err});
            return;
        };
        if (status != 0) {
            tty.print(.warn, "chock: the subagent exited {d}\n", .{status});
        }
    }

    fn readChildLog(
        allocator: std.mem.Allocator,
        prepared: chock_core.subagent.Prepared,
        shape: chock_core.subagent.Shape,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const path = try allocator.dupeSentinel(u8, prepared.log_path, 0);
        defer allocator.free(path);

        var log = chock_proto.log.Log.open(io, path, prepared.child_session) catch {
            return .{
                .outcome = .died,
                .result = try std.fmt.allocPrint(
                    allocator,
                    "the subagent's log at {s} could not be opened, so the subagent never started",
                    .{prepared.log_path},
                ),
            };
        };
        defer log.close(io);

        var backing = chock_proto.storage.JsonLines{ .log = log };
        return chock_core.subagent.readReport(allocator, io, backing.storage(), shape);
    }
};

const ReviewSpawner = struct {
    child: chock_core.subagent.Spawner,
    budget: ?chock_cost.budget.Budget,
    nothing_left: bool,
    refused_by_limits: ?chock_policy.subagents.Refusal,
    locked: ?*ApprovalLock = null,

    const SpawnNotRecorded = error{NoLog} || chock_proto.storage.StorageError;

    fn reviewer(self: *ReviewSpawner) chock_broker.review.Reviewer {
        return .{
            .ptr = self,
            .vtable = &vtable,
            .kind = chock_broker.review.default_kind,
        };
    }

    const vtable = chock_broker.review.Reviewer.VTable{ .review = reviewFn };

    fn reviewFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        case: chock_broker.review.Case,
    ) chock_broker.review.ReviewError!chock_broker.review.Report {
        const self: *ReviewSpawner = @ptrCast(@alignCast(ptr));

        if (self.refused_by_limits) |refusal| {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: chock.zon's {s} does not allow one here\n",
                .{ case.action, refusal.limitName() },
            );
            return error.ReviewNotRun;
        }
        if (self.nothing_left) {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: this session has spent the whole budget " ++
                    "in chock.zon, so there is nothing to pay a review with\n",
                .{case.action},
            );
            return error.ReviewNotRun;
        }

        const task = try chock_broker.review.taskFor(gpa, case);
        defer gpa.free(task);

        const request = chock_core.subagent.Request{
            .agent_kind = chock_broker.review.default_kind,
            .task = task,
            .shape = .{ .schema = &chock_broker.review.result_fields },
            .reason = case.action,
            .budget = self.budget,
        };

        const prepared = self.child.prepare(gpa, io, request) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ChildNotStarted => return error.ReviewNotRun,
        };
        defer chock_core.subagent.freePrepared(gpa, prepared);

        self.recordSpawn(gpa, io, request, prepared) catch {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: the spawn could not be written to this " ++
                    "session's log, and a child nothing counts is a child that does not run\n",
                .{case.action},
            );
            return error.ReviewNotRun;
        };

        const report = self.child.run(gpa, io, request, prepared) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ChildNotStarted => return error.ReviewNotRun,
        };
        defer chock_core.subagent.freeReport(gpa, report);

        if (report.outcome != .finished) {
            tty.print(
                .warn,
                "chock: the reviewer for {s} ended {s}: {s}\n",
                .{ case.action, report.outcome.wireName(), report.result },
            );
            return error.ReviewNotRun;
        }

        return chock_broker.review.readAnswer(gpa, report.result);
    }

    fn recordSpawn(
        self: *ReviewSpawner,
        gpa: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) SpawnNotRecorded!void {
        const handle = self.locked orelse return error.NoLog;
        _ = try handle.append(gpa, io, .{ .session_spawn = .{
            .child_session = prepared.child_session,
            .child_agent_kind = request.agent_kind,
            .reason = request.reason,
            .budget_max_cost = if (self.budget) |one| one.max_cost else 0,
            .budget_currency = if (self.budget) |one| one.currency else "",
        } }, std.Io.Timestamp.now(io, .real).toMilliseconds());
    }
};

fn reviewerFor(
    child: chock_core.subagent.Spawner,
    started: *const Started,
    session: anytype,
) ReviewSpawner {
    const bounds = reviewBounds(
        started.subagents,
        .{ .depth = started.spawn_chain.len + 1, .width = session.children.items.len },
        started.budget,
        session.spend,
        session.children.items,
    );

    return .{
        .child = child,
        .budget = bounds.budget,
        .nothing_left = bounds.nothing_left,
        .refused_by_limits = bounds.refused_by_limits,
    };
}

fn reviewChild(
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *const Started,
    options: Options,
) SubagentSpawner {
    return .{
        .gpa = gpa,
        .environ = environ,
        .env = env,
        .started = started,
        .agent_kind = options.agent_kind,
        .no_scratchpad = true,
    };
}

const ReviewBounds = struct {
    budget: ?chock_cost.budget.Budget,
    nothing_left: bool,
    refused_by_limits: ?chock_policy.subagents.Refusal,
};

fn reviewBounds(
    limits: chock_policy.subagents.Limits,
    standing: chock_policy.subagents.Standing,
    cap: ?chock_cost.budget.Budget,
    spend: chock_proto.state.Spend,
    children: []const chock_proto.state.Child,
) ReviewBounds {
    const committed = chock_core.subagent.committedToChildren(children, cap);
    return .{
        .budget = chock_core.subagent.budgetSlice(cap, spend, committed, 1),
        .nothing_left = chock_core.subagent.nothingLeft(cap, spend, committed),
        .refused_by_limits = chock_policy.subagents.check(limits, standing),
    };
}

const max_ancestor_sessions: usize = chock_policy.subagents.max_settable;

fn promisesFor(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    parent_session: []const u8,
    session: anytype,
) std.mem.Allocator.Error![]const chock_policy.ratchet.Restriction {
    var out: std.ArrayList(chock_policy.ratchet.Restriction) = .empty;
    try appendPromises(arena, &out, session.self_policy.restrictions.items);

    var next: []const u8 = parent_session;
    var walked: usize = 0;
    while (next.len != 0) {
        if (!session_paths.isValidId(next)) {
            tty.print(
                .warn,
                "chock run: {s} is not a session identifier, so the promises of the sessions " ++
                    "above this one were not read.\n",
                .{next},
            );
            break;
        }
        walked += 1;
        if (walked > max_ancestor_sessions) {
            tty.print(
                .warn,
                "chock run: the sessions above this one go more than {d} deep, so the ones " ++
                    "above that were not read.\n",
                .{max_ancestor_sessions},
            );
            break;
        }

        var ancestor = chock_proto.state.Session.init(gpa);
        defer ancestor.deinit();
        const whole = foldSessionById(gpa, io, dir, next, &ancestor);
        try appendPromises(arena, &out, ancestor.self_policy.restrictions.items);
        if (!whole) {
            tty.print(
                .warn,
                "chock run: the log of session {s} could not be read to its end, so a promise " ++
                    "it or the sessions above it made may not be applied here.\n",
                .{next},
            );
            break;
        }
        next = try arena.dupe(u8, ancestor.parent_session);
    }
    return out.toOwnedSlice(arena);
}

fn appendPromises(
    arena: std.mem.Allocator,
    out: *std.ArrayList(chock_policy.ratchet.Restriction),
    folded: []const chock_proto.event.SelfRestriction,
) std.mem.Allocator.Error!void {
    const read = try chock_core.self_policy.restrictionsFrom(arena, folded);
    defer arena.free(read);
    for (read) |one| {
        try out.append(arena, .{
            .action = try arena.dupe(u8, one.action),
            .ceiling = one.ceiling,
            .reason = try arena.dupe(u8, one.reason),
        });
    }
}

fn foldSessionById(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    session: *chock_proto.state.Session,
) bool {
    std.debug.assert(session_paths.isValidId(id));
    const path = std.fmt.allocPrintSentinel(gpa, "{s}/{s}.jsonl", .{ dir, id }, 0) catch return false;
    defer gpa.free(path);
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;

    const log = chock_proto.log.Log.open(io, path, id) catch return false;
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var replay = store.replay(gpa, io, 0) catch return false;
    defer replay.deinit();
    while (replay.next(io) catch return false) |parsed| {
        defer parsed.deinit();
        session.apply(parsed.value) catch return false;
    }
    return true;
}

fn foldSession(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: *chock_proto.state.Session,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch null) |parsed| {
        defer parsed.deinit();
        session.apply(parsed.value) catch return;
    }
}

fn foldSessionSince(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: anytype,
    at: *u64,
) void {
    var replay = storage.replay(gpa, io, at.*) catch return;
    defer replay.deinit();
    while (true) {
        const parsed = replay.next(io) catch return;
        const envelope = parsed orelse break;
        defer envelope.deinit();
        session.apply(envelope.value) catch return;
        at.* = replay.at();
    }
    at.* = replay.at();
}

fn replayInto(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    screen: *ui.Ui,
) void {
    var replay = storage.replay(gpa, io, 0) catch |err| {
        tty.print(
            .warn,
            "chock: this session's log could not be read back ({s}), so the display opens " ++
                "empty. The conversation itself is unaffected.\n",
            .{@errorName(err)},
        );
        return;
    };
    defer replay.deinit();

    while (true) {
        const parsed = replay.next(io) catch |err| {
            tty.print(
                .warn,
                "chock: this session's log stops being readable ({s}), so the display shows " ++
                    "only what came before that point.\n",
                .{@errorName(err)},
            );
            return;
        } orelse {
            if (replay.truncated()) tty.print(
                .warn,
                "chock: this session's log ends part way through a line, so the last event " ++
                    "before it is not on the display.\n",
                .{},
            );
            return;
        };
        defer parsed.deinit();
        screen.replay(parsed.value.id, parsed.value.event);
    }
}

fn runSession(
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

    var http = switch (started.adapter) {
        .openai_compatible => chock_provider.Client.HttpClient.init(gpa, io, started.base_url, started.credential.token),
        .openai_responses => chock_provider.Client.HttpClient.initOpenAi(gpa, io, started.base_url, started.credential.token),
        .anthropic => chock_provider.Client.HttpClient.initAnthropic(gpa, io, started.base_url, started.credential.token),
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
    };

    var provisioning = ProvisionToolRunner{
        .inner = nix_build.runner(),
        .settings = started.provisioning,
        .arena = provision_arena.allocator(),
        .host_env = env,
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

    var tool_network = ToolNetwork{
        .gpa = gpa,
        .io = io,
        .started = started,
        .screen = screen,
        .session = .init(gpa),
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

fn reconcileChildReceipts(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    table: *chock_core.subagent.Table,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_spawn => |spawn| table.adoptChild(gpa, io, spawn.child_session) catch {},
            .agent_complete => |done| table.markDelivered(done.child_session),
            else => {},
        }
    }
}

fn reconcileTaskReceipts(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    table: *chock_core.tasks.Table,
) void {
    var replay = storage.replay(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .task_complete) {
            table.markDelivered(parsed.value.event.task_complete.task_id);
        }
    }
}

/// Whether the interface asks for another message. The human reading the screen
/// is the one who decides a session is over, so every way a session can end is
/// a thing to read and answer. A handover is the exception, because the daemon
/// owns the session from then on.
fn keepAsking(ending: Exit, interrupted: bool) bool {
    if (interrupted) return false;
    return ending != .handed_over;
}

fn finalExit(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !Exit {
    const ending = finalEnding(gpa, io, storage) catch |err| switch (err) {
        error.MissingSessionEnd => return .faulted,
        else => return err,
    };
    return ending.exit;
}

const FinalEnding = struct {
    exit: Exit,
    event: u64,
};

fn finalEnding(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !FinalEnding {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();

    var last: Exit = .faulted;
    var event_id: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        const ended = parsed.value.event.session_end;
        last = exitFor(ended.reason);
        event_id = parsed.value.id;
    }
    return .{ .exit = last, .event = event_id orelse return error.MissingSessionEnd };
}

const max_sinks: usize = chock_policy.org.max_sinks + 2;

const ShippingReport = struct {
    entries: [max_sinks]Entry = undefined,
    count: usize = 0,

    const Entry = struct {
        name: []const u8,
        health: chock_proto.ship.Health,
        required: bool = false,

        fn gap(self: Entry) bool {
            return self.health.stalled_at != null or self.health.refused != 0;
        }
    };

    fn add(self: *ShippingReport, one: Entry) void {
        if (self.count >= self.entries.len) return;
        self.entries[self.count] = one;
        self.count += 1;
    }

    fn slice(self: *const ShippingReport) []const Entry {
        return self.entries[0..self.count];
    }

    fn requiredGap(self: *const ShippingReport) bool {
        for (self.slice()) |one| {
            if (one.required and one.gap()) return true;
        }
        return false;
    }
};

fn reportShipping(report: *const ShippingReport) void {
    for (report.slice()) |one| {
        if (!one.health.wantsSaying()) {
            tty.print(.plain, "chock run: {d} lines of this session's log reached {s}{s}.\n", .{
                one.health.delivered,
                one.name,
                if (one.required) ", which this installation requires" else "",
            });
            continue;
        }
        if (!one.required) {
            tty.print(.warn, "chock run: the audit sink {s}: {f}\n", .{ one.name, &one.health });
            continue;
        }
        tty.print(
            .warn,
            "chock run: {s} is an audit sink this installation's org policy requires: {f}\n",
            .{ one.name, &one.health },
        );
        if (!one.gap()) continue;
        tty.print(
            .warn,
            "chock run: part of this session's record is on this machine and nowhere else. The " ++
                "session itself is not a failure, because a session must not fail because an " ++
                "audit sink is down. The record is, and a session that otherwise finished " ++
                "reports it as exit {d}.\n",
            .{Exit.audit_gap.code()},
        );
    }
}

/// What a url sink needs besides the address: the store the login sits in and
/// the roots it verifies against.
const SinkLogin = struct {
    gpa: std.mem.Allocator,
    data_dir: []const u8,
    secrets: chock_auth.store.Secrets,
    env: *const std.process.Environ.Map,
};

const Sinks = struct {
    drops: [max_sinks]chock_proto.ship.FileDrop = @splat(.{ .path = "" }),
    syslogs: [max_sinks]chock_proto.ship.Syslog = @splat(.{ .path = "" }),
    platforms: [max_sinks]audit_sink.Platform = undefined,
    logins: [max_sinks]audit_sink.LoginTokens = undefined,
    renewals: [max_sinks]oauth.ZurlTransport = undefined,
    https: [max_sinks]chock_proto.ship.Http = undefined,
    drop_count: usize = 0,
    syslog_count: usize = 0,
    http_count: usize = 0,
    /// Read once and kept, because a url sink borrows its org name from here.
    index: ?chock_auth.platform.Logins = null,
    sending: [max_sinks]Exporter.Sending = undefined,
    count: usize = 0,

    fn open(
        self: *Sinks,
        io: std.Io,
        options: Options,
        planned: []const PlannedSink,
        session_id: []const u8,
        login: ?SinkLogin,
    ) void {
        const continued = options.adopt or options.continue_newest or options.session != null;
        for (planned) |one| {
            if (self.count >= self.sending.len) return;
            const sink = switch (one.kind) {
                .directory => made: {
                    if (self.drop_count >= self.drops.len) return;
                    const slot = &self.drops[self.drop_count];
                    self.drop_count += 1;
                    slot.path = one.path;
                    break :made slot.sink();
                },
                .syslog => made: {
                    if (self.syslog_count >= self.syslogs.len) return;
                    const slot = &self.syslogs[self.syslog_count];
                    self.syslog_count += 1;
                    slot.path = one.path;
                    break :made slot.sink();
                },
                .url, .issuer => made: {
                    if (self.http_count >= self.https.len) continue;
                    const found = if (one.kind == .issuer)
                        self.loginThatIssued(io, login, one.path)
                    else
                        self.loginOnPlatform(io, login, one.path);
                    const where = found orelse {
                        self.sayNoLogin(one);
                        continue;
                    };
                    break :made self.openUrl(io, where, session_id, login.?) orelse continue;
                },
            };
            self.sending[self.count] = .{
                .name = one.path,
                .required = one.required,
                .shipper = .{ .sink = sink, .session = session_id, .continued = continued },
            };
            self.count += 1;
        }
    }

    fn loginOnPlatform(self: *Sinks, io: std.Io, login: ?SinkLogin, url: []const u8) ?audit_sink.Where {
        const held = login orelse return null;
        return audit_sink.whereOnPlatform(self.indexNow(io, held) orelse return null, url);
    }

    fn loginThatIssued(self: *Sinks, io: std.Io, login: ?SinkLogin, issuer: []const u8) ?audit_sink.Where {
        const held = login orelse return null;
        return audit_sink.whereForIssuer(self.indexNow(io, held) orelse return null, issuer);
    }

    fn indexNow(self: *Sinks, io: std.Io, held: SinkLogin) ?*const chock_auth.platform.Logins {
        if (self.index == null) {
            self.index = chock_auth.platform.read(held.gpa, io, held.data_dir, null) catch return null;
        }
        return &self.index.?;
    }

    fn sayNoLogin(self: *Sinks, one: PlannedSink) void {
        _ = self;
        switch (one.kind) {
            .issuer => tty.print(
                .warn,
                "chock run: nothing is shipped to the platform that issued the org policy, " ++
                    "because this machine holds no login for {s}. Log in again there and " ++
                    "start again.\n",
                .{one.path},
            ),
            else => tty.print(
                .warn,
                "chock run: nothing is shipped to {s}, because this machine holds no login " ++
                    "there. Run `chock login {s}` and start again.\n",
                .{ one.path, one.path },
            ),
        }
    }

    /// Null when the session name cannot stand in a path, which no name Chock
    /// makes ever is.
    fn openUrl(
        self: *Sinks,
        io: std.Io,
        where: audit_sink.Where,
        session_id: []const u8,
        held: SinkLogin,
    ) ?chock_proto.ship.Sink {
        audit_sink.checkUrl(where.url) catch return null;
        audit_sink.checkSession(session_id) catch return null;

        const slot = self.http_count;
        self.http_count += 1;
        self.renewals[slot] = .init(io);
        self.renewals[slot].ca = trust.fromEnv(held.env);
        self.logins[slot] = .{
            .gpa = held.gpa,
            .secrets = held.secrets,
            .data_dir = held.data_dir,
            .transport = self.renewals[slot].transport(),
            .org = where.org,
        };
        self.platforms[slot] = .{
            .gpa = held.gpa,
            .base = where.url,
            .session = session_id,
            .ca = trust.ownFromEnv(held.env),
        };
        self.https[slot] = .{
            .gpa = held.gpa,
            .transport = self.platforms[slot].transport(),
            .tokens = self.logins[slot].source(),
        };
        return self.https[slot].sink();
    }

    fn slice(self: *Sinks) []Exporter.Sending {
        return self.sending[0..self.count];
    }

    fn anyRequired(self: *const Sinks) bool {
        for (self.sending[0..self.count]) |one| {
            if (one.required) return true;
        }
        return false;
    }

    fn close(self: *Sinks, io: std.Io) void {
        for (self.syslogs[0..self.syslog_count]) |*one| one.close();
        for (self.drops[0..self.drop_count]) |*one| one.close(io);
        for (self.https[0..self.http_count]) |*one| one.deinit();
        for (self.platforms[0..self.http_count]) |*one| one.close();
        for (self.logins[0..self.http_count]) |*one| one.close();
        if (self.index) |*one| one.deinit();
        self.index = null;
    }
};

const Exporter = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    inner: chock_core.Loop.Observer,
    sinks: []Sending,
    said: bool = false,

    const Sending = struct {
        name: []const u8,
        shipper: chock_proto.ship.Shipper,
        required: bool = false,
    };

    fn observer(self: *Exporter) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onEvent(id, ev);
        self.push();
    }

    fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onPiece(piece);
    }

    fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onNotice(text);
    }

    fn push(self: *Exporter) void {
        for (self.sinks) |*one| {
            const before = one.shipper.health.faults;
            one.shipper.push(self.gpa, self.io, self.storage);
            if (one.shipper.health.faults == before or self.said) continue;
            self.said = true;
            self.sayFault(one.*);
        }
    }

    fn sayFault(self: *Exporter, one: Sending) void {
        var buffer: [512]u8 = undefined;
        const why = @errorName(one.shipper.health.first_fault orelse error.Unexpected);
        const text = if (one.required) std.fmt.bufPrint(
            &buffer,
            "{s} could not be reached ({s}). This installation's org policy requires that sink. " ++
                "The session carries on, because it must not fail because an audit sink is down, " ++
                "and the log keeps every line the sink missed until it comes back.",
            .{ one.name, why },
        ) catch return else std.fmt.bufPrint(
            &buffer,
            "the audit sink {s} could not be reached ({s}). The session carries on, and the log " ++
                "keeps every line the sink missed until it comes back.",
            .{ one.name, why },
        ) catch return;
        self.inner.onNotice(text);
    }

    fn probe(self: *Exporter) void {
        self.push();
    }

    fn finish(self: *Exporter, report: *ShippingReport) void {
        for (self.sinks) |*one| {
            one.shipper.finish(self.gpa, self.io, self.storage);
            report.add(.{
                .name = one.name,
                .health = one.shipper.health,
                .required = one.required,
            });
        }
    }
};

const JsonLineObserver = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session_id: []const u8,
    last_event_id: *?u64,
    next_offset: u64 = 0,

    fn observer(self: *JsonLineObserver) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    fn onEventFn(ptr: *anyopaque, _: u64, _: chock_proto.event.Event) void {
        const self: *JsonLineObserver = @ptrCast(@alignCast(ptr));
        self.push();
    }

    fn onPieceFn(_: *anyopaque, _: chock_core.Loop.Piece) void {}

    /// Standard output carries the machine records, so a notice meant for a
    /// person goes to standard error rather than nowhere.
    fn onNoticeFn(_: *anyopaque, text: []const u8) void {
        tty.print(.warn, "chock: {s}\n", .{text});
    }

    fn push(self: *JsonLineObserver) void {
        var replay = self.storage.replay(self.gpa, self.io, self.next_offset) catch return;
        defer replay.deinit();
        while (replay.next(self.io) catch return) |parsed| {
            defer parsed.deinit();
            if (!writeRunEvent(
                self.gpa,
                self.session_id,
                parsed.value.id,
                parsed.value.event,
            )) return;
            self.last_event_id.* = parsed.value.id;
            self.next_offset = replay.at();
        }
    }
};

const RunStreamEvent = struct {
    schema: []const u8 = "chock.run-event",
    version: u32 = 1,
    session_id: []const u8,
    event_id: u64,
    event: chock_proto.event.Event,
};

fn writeRunEvent(
    gpa: std.mem.Allocator,
    session_id: []const u8,
    id: u64,
    ev: chock_proto.event.Event,
) bool {
    const encoded = std.json.Stringify.valueAlloc(gpa, RunStreamEvent{
        .session_id = session_id,
        .event_id = id,
        .event = ev,
    }, .{}) catch return false;
    defer gpa.free(encoded);
    if (!tty.writeMachineOut(encoded)) return false;
    return tty.writeMachineOut("\n");
}

/// Some audit events are written by teardown code rather than the model loop.
/// Complete the stream from the log before its terminal result, without
/// repeating events the live observer already delivered.
fn finishRunEvents(
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *const Started,
    after: ?u64,
) void {
    var log = chock_proto.log.Log.open(io, started.paths.log, started.session_id) catch return;
    defer log.close(io);
    var replay = log.replayFrom(gpa, io, 0) catch return;
    defer replay.deinit();
    while (replay.next(io) catch return) |parsed| {
        defer parsed.deinit();
        if (after) |last| {
            if (parsed.value.id <= last) continue;
        }
        if (!writeRunEvent(gpa, started.session_id, parsed.value.id, parsed.value.event)) return;
    }
}

const Printer = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    out: Out = .stdout,
    paint: tty.Painter = .off,
    streamed: usize = 0,
    plan: chock_proto.state.Plan = .{},
    plan_arena: ?std.heap.ArenaAllocator = null,

    const Out = union(enum) {
        stdout,
        buffer: struct { gpa: std.mem.Allocator, bytes: *std.ArrayList(u8) },
    };

    fn init(gpa: std.mem.Allocator, io: std.Io) Printer {
        return .{ .gpa = gpa, .io = io };
    }

    fn deinit(self: *Printer) void {
        if (self.plan_arena) |*one| one.deinit();
        self.plan_arena = null;
        self.plan = .{};
    }

    fn observer(self: *Printer) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        self.open(.dim);
        self.write("\nchock: ");
        self.write(text);
        self.write("\n");
        self.close(.dim);
    }

    fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        switch (piece) {
            .text => |text| {
                if (text.len == 0) return;
                self.write(text);
                self.streamed += 1;
            },
            .reasoning => {},
        }
    }

    fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        _ = id;
        const self: *Printer = @ptrCast(@alignCast(ptr));
        defer self.flush();
        switch (ev) {
            .message => |m| {
                if (m.role == .system) {
                    self.open(.dim);
                    for (m.content) |part| {
                        if (part != .text or part.text.len == 0) continue;
                        self.write("\n");
                        self.write(part.text);
                    }
                    self.close(.dim);
                    return;
                }
                if (m.role != .assistant) return;
                const streamed = self.streamed;
                self.streamed = 0;
                var wrote_anything = streamed != 0;
                for (m.content) |part| switch (part) {
                    .text => |text| {
                        if (text.len == 0) continue;
                        if (streamed != 0) continue;
                        self.write(text);
                        wrote_anything = true;
                    },
                    .reasoning => {},
                    .tool_use, .tool_result, .image, .unknown => {},
                };
                if (wrote_anything) self.write("\n");
            },
            .tool_call => |call| {
                self.open(.dim);
                defer self.close(.dim);
                // A hook's own run reaches the log as a call like any other,
                // so the line says who asked for it rather than leaving a
                // person to read it as the model's.
                if (chock_core.hooks.nameInCallId(call.call_id)) |name| {
                    self.write("\nhook ");
                    self.write(name);
                    self.write(": ");
                } else {
                    self.write("\n$ ");
                }
                self.write(call.tool);
                self.write(" ");
                self.write(call.arguments);
                self.write("\n");
            },
            .tool_result => |result| {
                if (result.note.len != 0) {
                    self.open(.dim);
                    self.write("chock: ");
                    self.write(result.note);
                    self.write("\n");
                    self.close(.dim);
                }
                const rank: tty.Rank = if (result.is_error) .err else .plain;
                self.open(rank);
                defer self.close(rank);
                if (result.is_error) self.write("! ");
                const shown = result.output[0..@min(result.output.len, shown_result_bytes)];
                self.write(shown);
                if (shown.len != result.output.len) self.write("\n[...the whole result is in the log]");
                self.write("\n");
            },
            .compaction => |folded| {
                const rank: tty.Rank = if (folded.stand_in_reason.len != 0) .warn else .dim;
                self.open(rank);
                defer self.close(rank);
                self.write("\nchock: the context was folded into a summary");
                if (folded.model_alias.len != 0) {
                    self.write(", written by ");
                    self.write(folded.model_alias);
                }
                if (folded.stand_in_reason.len != 0) {
                    self.write(", written by the harness, because ");
                    self.write(folded.stand_in_reason);
                }
                self.write(". Every turn is still in the session log.\n");
            },
            .task_complete => |done| {
                self.open(.dim);
                defer self.close(.dim);
                self.write("\nchock: the background task ");
                self.write(done.task_id);
                self.write(" finished, ");
                self.write(done.status.wireName());
                var code_buffer: [16]u8 = undefined;
                self.write(std.fmt.bufPrint(&code_buffer, " {d}", .{done.code}) catch "");
                self.write(": ");
                self.write(done.command);
                self.write("\n");
            },
            .plan_update => |update| self.foldPlan(update),
            .policy_self => |update| {
                self.open(.dim);
                defer self.close(.dim);
                for (update.restrictions) |one| {
                    self.write("\nchock: the agent promised ");
                    self.write(one.action);
                    self.write(" at most ");
                    self.write(one.ceiling.wireName());
                    if (one.reason.len != 0) {
                        self.write(": ");
                        self.write(one.reason);
                    }
                    self.write("\n");
                }
            },
            .session_end => |ended| {
                const rank: tty.Rank = if (ended.reason == .finished) .dim else .warn;
                self.open(rank);
                defer self.close(rank);
                self.write("\nchock: session ended, ");
                self.write(ended.reason.wireName());
                if (ended.detail.len != 0) {
                    self.write(": ");
                    self.write(ended.detail);
                }
                self.write("\n");
            },
            else => {},
        }
    }

    fn foldPlan(self: *Printer, update: chock_proto.event.PlanUpdate) void {
        var gave_up: [max_said_steps]usize = undefined;
        var count: usize = 0;
        for (update.steps, 0..) |step, at| {
            if (!ui.isStatus(step.status, .abandoned)) continue;
            if (self.plan.find(step.id)) |had| {
                if (ui.isStatus(had.status, .abandoned)) continue;
            }
            if (count == gave_up.len) break;
            gave_up[count] = at;
            count += 1;
        }

        if (self.plan_arena == null) self.plan_arena = .init(self.gpa);
        self.plan.apply(self.plan_arena.?.allocator(), update) catch {};

        self.open(.dim);
        defer self.close(.dim);

        for (gave_up[0..count]) |at| {
            self.write("\nchock: plan step ");
            self.write(update.steps[at].id);
            self.write(" was given up");
            const said = self.subjectOf(update.steps[at]);
            if (said.len != 0) {
                self.write(": ");
                self.write(said);
            }
            self.write("\n");
        }

        const counts = self.plan.counts();
        var buffer: [32]u8 = undefined;
        self.write("\nchock: plan: ");
        self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.done}) catch "?");
        self.write(" of ");
        self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.total()}) catch "?");
        self.write(" done");
        if (counts.abandoned != 0) {
            self.write(", ");
            self.write(std.fmt.bufPrint(&buffer, "{d}", .{counts.abandoned}) catch "?");
            self.write(" given up");
        }
        if (self.stepInProgress()) |one| {
            self.write(", now on \"");
            self.write(one.subject);
            self.write("\"");
        }
        self.write("\n");
    }

    const max_said_steps = 64;

    fn subjectOf(self: *const Printer, step: chock_proto.event.PlanStep) []const u8 {
        if (step.subject.len != 0) return step.subject;
        const held = self.plan.find(step.id) orelse return "";
        return held.subject;
    }

    fn stepInProgress(self: *const Printer) ?chock_proto.state.Plan.Step {
        for (self.plan.steps.items) |step| {
            if (ui.isStatus(step.status, .in_progress)) return step;
        }
        return null;
    }

    fn open(self: *Printer, rank: tty.Rank) void {
        self.write(self.paint.open(rank));
    }

    fn close(self: *Printer, rank: tty.Rank) void {
        self.write(self.paint.close(rank));
    }

    fn write(self: *Printer, bytes: []const u8) void {
        switch (self.out) {
            .stdout => _ = tty.writeOutOrOwn(self.io, bytes),
            .buffer => |buffer| buffer.bytes.appendSlice(buffer.gpa, bytes) catch {},
        }
    }

    fn flush(self: *Printer) void {
        switch (self.out) {
            .stdout => tty.flushOut(),
            .buffer => {},
        }
    }
};

fn appendUserMessage(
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

/// Write the fault into the session log. A turn that threw appended no ending
/// of its own, and a log that stops in the middle of a turn says nothing about
/// why the next message starts a new one.
fn noteTurnFault(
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

const busy_detail = "another process took the session's log lock first, so it owns that session " ++
    "now. Nothing was lost: the log is whole, and `chock sessions` says who is running.";

const OwnGuest = struct {
    child: vmm.Child,
    socket: [:0]const u8,
    console: [:0]const u8,
    snapshot: [:0]const u8,
    snapshot_allowed: bool = false,
    restoring: bool = false,

    fn killNow(ptr: *anyopaque) void {
        const self: *OwnGuest = @ptrCast(@alignCast(ptr));
        self.child.kill();
    }

    fn stop(self: *OwnGuest, io: std.Io, checkpoint: bool) void {
        var saving = checkpoint and self.snapshot_allowed;
        if (saving) self.child.snapshotStop() catch |err| {
            saving = false;
            tty.print(.warn, "chock: the guest could not be asked for a checkpoint: {t}\n", .{err});
            self.child.stop();
        } else self.child.stop();
        const code = self.child.wait();
        if (code == 0) {
            tty.detail("chock: the guest's own process ended, answering 0\n", .{});
        } else {
            tty.print(
                .err,
                "chock: the guest's own process ended badly, answering {d}. Its console is at " ++
                    "{s}.\n",
                .{ code, self.console },
            );
        }
        std.Io.Dir.deleteFileAbsolute(io, self.socket) catch {};
        if (!saving or code != 0) std.Io.Dir.deleteFileAbsolute(io, self.snapshot) catch {};
    }
};

fn ownGuestSnapshotPath(
    arena: std.mem.Allocator,
    state_dir: []const u8,
    session_id: []const u8,
) std.mem.Allocator.Error![:0]const u8 {
    return session_paths.guestSnapshotPath(arena, state_dir, session_id);
}

fn refuseGuestOverChockOwn(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) StartError!void {
    const held = chockOwnInProject(arena, io, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .err,
                "chock run: this machine says where none of Chock's own directories are, so " ++
                    "whether a guest for {s} would be granted one cannot be answered and the " ++
                    "session does not start.\n",
                .{project_root},
            );
            return error.Reported;
        },
    } orelse return;

    tty.print(
        .err,
        "chock run: the project {s} holds {s}, which is Chock's own, so no guest is started " ++
            "for it and the session does not start. A guest granted that directory reads this " ++
            "user's credentials. Name the project itself.\n",
        .{ held.project, held.own },
    );
    return error.Reported;
}

fn forkOwnGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    state_dir: []const u8,
    choice: chock_policy.sandbox.Block,
    session_dir: []const u8,
    session_id: []const u8,
) StartError!*OwnGuest {
    if (!vmm.available) {
        tty.print(
            .err,
            "chock run: this build runs no guest, and the configuration asks for one. A guest " ++
                "runs on aarch64 or x86_64 Linux under KVM, and on aarch64 macOS under " ++
                "Hypervisor.framework.\n",
            .{},
        );
        return error.Reported;
    }

    const socket = std.fmt.allocPrintSentinel(
        arena,
        "{s}/g-{s}.sock",
        .{ state_dir, session_id[session_id.len - 12 ..] },
        0,
    ) catch return error.OutOfMemory;
    const snapshot = try ownGuestSnapshotPath(arena, state_dir, session_id);
    const restore = if (std.Io.Dir.cwd().statFile(io, snapshot, .{})) |stat|
        if (stat.size > 0) snapshot else null
    else |_|
        null;

    if (socket.len > std.Io.net.UnixAddress.max_len) {
        tty.print(
            .err,
            "chock run: a guest socket at {s} would be {d} bytes and a unix socket path takes " ++
                "{d}.\n",
            .{ socket, socket.len, std.Io.net.UnixAddress.max_len },
        );
        return error.Reported;
    }

    const console = std.fmt.allocPrintSentinel(
        arena,
        "{s}/{s}.guest-console",
        .{ session_dir, session_id },
        0,
    ) catch return error.OutOfMemory;

    var file = std.Io.Dir.cwd().createFile(io, console, .{}) catch {
        tty.print(.err, "chock run: the guest's console could not be opened at {s}\n", .{console});
        return error.Reported;
    };
    defer file.close(io);

    const guest_machine = chock_policy.sandbox.Machine.now();

    const held = arena.create(OwnGuest) catch return error.OutOfMemory;

    const child = vmm.forkHost(io, .{
        .kernel = choice.kernel.?,
        .initrd = choice.initrd,
        .session = socket,
        .memory_mb = choice.memory(guest_machine, builtin.os.tag),
        .cpus = choice.processors(guest_machine, builtin.os.tag),
        .restore = restore,
        .save = snapshot,
        .control = vmm.fork_sets_control,
    }, file.handle) catch |err| {
        tty.print(
            .err,
            "chock run: the guest's own process could not be started: {t}. The session does not " ++
                "start, because its tool calls would otherwise run unsandboxed.\n",
            .{err},
        );
        return error.Reported;
    };

    held.* = .{
        .child = child,
        .socket = socket,
        .console = console,
        .snapshot = snapshot,
        .restoring = restore != null,
    };
    return held;
}

fn readyOwnGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    shares: []const chock_net.vm_shares.Share,
) StartError!void {
    const one = started.own_guest.?;
    while (true) {
        readyOwnGuestOnce(arena, io, one, shares) catch |err| {
            if (!one.restoring) return err;
            tty.print(.warn, "chock run: the microVM checkpoint could not be restored; trying a cold boot\n", .{});
            one.stop(io, false);
            const cold = try forkOwnGuest(
                arena,
                io,
                started.state_dir,
                started.sandbox_choice,
                started.paths.dir,
                started.session_id,
            );
            one.* = cold.*;
            continue;
        };
        return;
    }
}

fn readyOwnGuestOnce(
    arena: std.mem.Allocator,
    io: std.Io,
    one: *OwnGuest,
    shares: []const chock_net.vm_shares.Share,
) StartError!void {
    one.child.sendShares(arena, try forGuest(arena, shares)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Broke => {
            if (one.restoring) return error.Reported;
            tty.print(
                .err,
                "chock run: the guest's own process would not take this session's directories, " ++
                    "so it is already gone. Its console is at {s}.\n",
                .{one.console},
            );
            return error.Reported;
        },
    };

    one.child.waitReady(io, guest_boot_ms) catch |err| {
        if (one.child.fault()) |said| {
            if (said.detail.len == 0) {
                tty.print(if (one.restoring) .warn else .err, "chock run: the guest: {s}.\n", .{said.said});
            } else {
                tty.print(if (one.restoring) .warn else .err, "chock run: the guest: {s}: {s}\n", .{ said.said, said.detail });
            }
        }
        if (one.restoring) return error.Reported;
        tty.print(
            .err,
            "chock run: the guest did not come up ({t}), so the session does not start. Its " ++
                "console is at {s}.\n",
            .{ err, one.console },
        );
        return error.Reported;
    };
    one.snapshot_allowed = vmm.snapshots and one.child.sev == .off;

    if (one.child.sev != .off) {
        tty.print(.dim, "chock run: the guest's memory is encrypted ({s}).\n", .{one.child.sev.text()});
    }
}

fn forGuest(
    arena: std.mem.Allocator,
    shares: []const chock_net.vm_shares.Share,
) std.mem.Allocator.Error![]const vmm.Options.Share {
    if (comptime vmm.Options.Share == chock_net.vm_shares.Share) return shares;

    const out = try arena.alloc(vmm.Options.Share, shares.len);
    for (shares, out) |from, *to| to.* = .{
        .name = from.name,
        .host_path = from.host_path,
        .writable = from.writable,
    };
    return out;
}

test "the guest is forked before the provider configuration is read" {
    const source = @embedFile("run.zig");
    const forked = std.mem.indexOf(u8, source, "forkOwnGuest(").?;
    const credential = std.mem.indexOf(u8, source, "chock_auth.config.load(").?;
    try std.testing.expect(forked < credential);

    const checked = std.mem.indexOf(u8, source, "try refuseGuestOverChockOwn(").?;
    try std.testing.expect(checked < forked);
}

test "a session with no daemon refuses a project that holds one of Chock's own directories" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", base);

    try testing.expectError(error.Reported, refuseGuestOverChockOwn(arena, io, &env, base));
    const config = try chock_auth.paths.configDir(arena, &env);
    try testing.expect(std.mem.indexOf(u8, said.err(), config) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), base) != null);

    said.clear();
    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);
    try refuseGuestOverChockOwn(arena, io, &env, project);
    try testing.expectEqualStrings("", said.err());

    try session_paths.createDirAll(io, try std.fs.path.join(arena, &.{ base, ".git" }));
    try refuseGuestOverChockOwn(arena, io, &env, base);
    try testing.expectEqualStrings("", said.err());
}

const guest_boot_ms: u64 = 30 * std.time.ms_per_s;

fn sandboxChoice(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
) StartError!chock_policy.sandbox.Block {
    const path = std.fs.path.joinZ(arena, &.{ config_dir, chock_auth.config.file_name }) catch
        return error.OutOfMemory;

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        arena,
        .limited(chock_auth.config.max_file_bytes),
        .of(u8),
        0,
    ) catch return .{};

    var diag: ?chock_policy.sandbox.Diagnostic = null;
    const block = chock_policy.sandbox.parse(arena, source, &diag) catch {
        if (diag) |*one| {
            tty.print(.err, "chock run: {s}: {f}\n", .{ path, one });
        } else {
            tty.print(.err, "chock run: the sandbox block of {s} could not be read\n", .{path});
        }
        return error.Reported;
    };

    if (block.missing()) |key| {
        tty.print(
            .err,
            "chock run: {s} chose the microvm sandbox driver and names no {s}. Add " ++
                ".sandbox = .{{ .{s} = \"...\" }} to it. The images are the flake's own " ++
                "guest-kernel and guest-initrd outputs.\n",
            .{ path, key, key },
        );
        return error.Reported;
    }

    std.crypto.secureZero(u8, source);
    return block;
}

const guest_share_root = "/mnt/shares";

/// Asks whichever process started a guest to end it, by the guest's socket.
const StopTarget = struct {
    io: std.Io,
    path: []const u8,
    instance: u64,

    fn run(ptr: *anyopaque) void {
        const self: *StopTarget = @ptrCast(@alignCast(ptr));
        _ = chock_net.vm_stop.end(self.io, self.path, self.instance);
    }
};

const GuestLink = struct {
    control: std.posix.fd_t,
    stream: std.posix.fd_t,
    guest: chock_net.vm_driver.Guest,

    reaching: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),
    stop_target: StopTarget = undefined,

    fn decide(ptr: *anyopaque, text: []const u8, port: u16) vmm.Reached {
        const self: *GuestLink = @ptrCast(@alignCast(ptr));
        const router = self.guest.routerNow() orelse return .refused;
        const address = chock_net.vm_wire.addressIn(text) orelse return .refused;
        return switch (router.open(address, port)) {
            .granted => |fd| .{ .connected = fd },
            .refused => .refused,
        };
    }

    fn reaches(self: *GuestLink) vmm.Reaches {
        return .{ .ptr = self, .decide = GuestLink.decide };
    }

    fn close(self: *GuestLink, io: std.Io) void {
        if (self.reaching) |one| {
            self.stopping.store(true, .release);
            one.join();
        }
        std.Io.File.close(.{ .handle = self.stream, .flags = .{ .nonblocking = false } }, io);
        std.Io.File.close(.{ .handle = self.control, .flags = .{ .nonblocking = false } }, io);
        self.* = undefined;
    }
};

fn attachGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    socket_path: []const u8,
    shares: []const chock_net.vm_shares.Share,
) StartError!*GuestLink {
    var refused: ?chock_net.vm_shares.Share = null;
    const reached = vmm.attach(io, socket_path, shares, guest_port, &refused) catch |err| {
        switch (err) {
            error.NoGuest => tty.print(
                .err,
                "chock run: the guest at {s} could not be reached. This session was told to " ++
                    "run its tool calls in one, so it does not run them another way.\n",
                .{socket_path},
            ),
            error.ShareRefused => if (refused) |one| tty.print(
                .err,
                "chock run: the guest would not take {s}, which this session needs " ++
                    "{s}. The guest's own console says why. If this daemon started the " ++
                    "guest, that directory is outside the set it was granted, and the " ++
                    "usual cause is a `read_only` or `write` entry in this project's " ++
                    "`workspace.binds`: a daemon grants none of those. Running `chock run` " ++
                    "on this project starts a guest with that directory in it.\n",
                .{ one.host_path, if (one.writable) "to write to" else "to read" },
            ) else tty.print(
                .err,
                "chock run: the guest would not take one of this session's directories, so " ++
                    "the session does not start.\n",
                .{},
            ),
            error.NoStream => tty.print(
                .err,
                "chock run: no stream into the guest at {s}. Its own chock guest may not be " ++
                    "running.\n",
                .{socket_path},
            ),
        }
        return error.Reported;
    };

    const link = try arena.create(GuestLink);
    link.* = .{
        .control = reached.control,
        .stream = reached.stream,
        .guest = .{
            .stream = .{ .handle = reached.stream, .flags = .{ .nonblocking = false } },
            .io = io,
            .shares = .{ .root = guest_share_root, .shares = shares },
            .read_buffer = try arena.alloc(u8, chock_net.vm_wire.max_message_bytes + 1),
            .write_buffer = try arena.alloc(u8, 64 * 1024),
        },
    };
    // Taken now, at attach, so a guest that replaces this one on the same path is not the one this call stops.
    if (chock_net.vm_stop.instanceOf(io, socket_path)) |instance| {
        link.stop_target = .{ .io = io, .path = try arena.dupe(u8, socket_path), .instance = instance };
        link.guest.stop_vmm = .{ .ptr = &link.stop_target, .run = StopTarget.run };
    }
    link.reaching = std.Thread.spawn(
        .{},
        vmm.serveReaching,
        .{ io, link.control, link.reaches(), &link.stopping },
    ) catch null;

    if (!waitForHello(io, link)) {
        tty.print(
            .err,
            "chock run: the guest at {s} booted but its chock guest never said hello, so " ++
                "this session does not start.\n",
            .{socket_path},
        );
        return error.Reported;
    }

    return link;
}

const hello_wait_ms: i32 = 20_000;

fn waitForHello(io: std.Io, link: *GuestLink) bool {
    var watching = [1]std.posix.pollfd{.{
        .fd = link.stream,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const ready = std.posix.poll(&watching, hello_wait_ms) catch return false;
    if (ready == 0) return false;

    var reader = link.guest.stream.readerStreaming(io, link.guest.read_buffer);
    const line = chock_net.vm_wire.readLine(&reader.interface) catch return false;
    return chock_net.vm_wire.helloIn(line);
}

const guest_port: u32 = 1024;

fn guestShares(
    arena: std.mem.Allocator,
    io: std.Io,
    started: *const Started,
) StartError![]const chock_net.vm_shares.Share {
    var wanted: std.ArrayList(chock_net.vm_shares.Wanted) = .empty;

    for (started.toolchain.mounts) |one| {
        try wanted.append(arena, .{ .host_path = one.source, .writable = false });
    }
    if (started.cache_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = true });
    }
    if (started.scratch_dir) |dir| {
        const mounted = try std.fs.path.join(arena, &.{ dir, chock_core.scratchpad.scratch_leaf });
        try wanted.append(arena, .{ .host_path = mounted, .writable = true });
        const children = try std.fs.path.join(arena, &.{ dir, chock_core.scratchpad.agents_leaf });
        try wanted.append(arena, .{ .host_path = children, .writable = false });
    }
    if (started.tasks_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = false });
    }
    if (started.memory_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = true });
    }

    var resolved: [std.fs.max_path_bytes]u8 = undefined;
    const staging = palisade.Sandbox.resolvedPath(io, started.tool_env.get("TMPDIR") orelse "/tmp", &resolved);
    try wanted.append(arena, .{ .host_path = try arena.dupe(u8, staging), .writable = true });

    return chock_net.vm_shares.offersFor(
        arena,
        io,
        started.sandbox_config,
        wanted.items,
        store_root,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooManyOffers => {
            tty.print(
                .err,
                "chock run: this session binds more directories than the {d} a guest takes, " ++
                    "so it does not start.\n",
                .{chock_net.vm_shares.max_offers},
            );
            return error.Reported;
        },
    };
}

const store_root = "/nix/store";

fn projectKind(io: std.Io, project_root: []const u8) chock_core.prompt.Project {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const build_zig = std.fmt.bufPrint(&buffer, "{s}/build.zig", .{project_root}) catch return .{};
    _ = std.Io.Dir.cwd().statFile(io, build_zig, .{}) catch return .{};
    return .{ .kind = "Zig", .build_command = "zig build test" };
}

const ParseError = error{ HelpWanted, BadArguments } || std.mem.Allocator.Error;

const value_options = [_][]const u8{
    "--provider",
    "--model",
    "--project",
    "--base-commit",
    "--session",
    "--guest",
    "--agent-kind",
    "--org-bundle",
    "--instructions",
    "--dev-shell",
    "--with",
    "--policy-rule",
    "--max-turns",
    "--export-dir",
    "--export-syslog",
    "--export-url",
    "--output",
    "--eval-record",
    "--eval-replay",
    subagent.flag.parent_session,
    subagent.flag.parent_kind,
    subagent.flag.spawn_reason,
    subagent.flag.scratchpad,
    subagent.flag.max_cost,
    subagent.flag.currency,
};

fn takesValue(argument: []const u8) bool {
    for (value_options) |name| {
        if (std.mem.eql(u8, argument, name)) return true;
    }
    return false;
}

fn parseOptions(arena: std.mem.Allocator, args: []const []const u8) ParseError!Options {
    var options = Options{};
    var words: std.ArrayList([]const u8) = .empty;
    var given: std.ArrayList([]const u8) = .empty;
    var packages: std.ArrayList([]const u8) = .empty;
    var rules: std.ArrayList(chock_policy.table.Rule) = .empty;
    var chain: std.ArrayList(chock_proto.event.SpawnLink) = .empty;

    var index: usize = 0;
    var only_words = false;
    while (index < args.len) : (index += 1) {
        const argument = args[index];

        if (only_words or argument.len == 0 or argument[0] != '-') {
            try words.append(arena, argument);
            continue;
        }
        if (std.mem.eql(u8, argument, "--")) {
            only_words = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;
        if (std.mem.eql(u8, argument, "--continue")) {
            options.continue_newest = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--adopt")) {
            options.adopt = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--allow-dirty")) {
            options.allow_dirty = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--no-notices")) {
            options.no_notices = true;
            continue;
        }

        if (!takesValue(argument)) {
            tty.print(.err, "chock run: there is no option named {s}.\n\n", .{argument});
            tty.print(.err, "{s}", .{usage_text});
            return error.BadArguments;
        }
        const value = value: {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock run: {s} needs a value.\n\n", .{argument});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            break :value args[index];
        };

        if (std.mem.eql(u8, argument, "--instructions")) {
            try given.append(arena, value);
        } else if (std.mem.eql(u8, argument, "--dev-shell")) {
            options.dev_shell = value;
        } else if (std.mem.eql(u8, argument, "--with")) {
            try packages.append(arena, value);
        } else if (std.mem.eql(u8, argument, "--policy-rule")) {
            const rule = chock_policy.table.parseGivenRule(value) catch |err| {
                tty.print(
                    .err,
                    "chock run: --policy-rule \"{s}\" {s}.\n",
                    .{ value, chock_policy.table.givenRuleReason(err) },
                );
                return error.BadArguments;
            };
            try rules.append(arena, rule);
        } else if (std.mem.eql(u8, argument, "--provider")) {
            options.provider = value;
        } else if (std.mem.eql(u8, argument, "--model")) {
            options.model = value;
        } else if (std.mem.eql(u8, argument, "--project")) {
            options.project = value;
        } else if (std.mem.eql(u8, argument, "--base-commit")) {
            options.base_commit = value;
        } else if (std.mem.eql(u8, argument, "--session")) {
            options.session = value;
        } else if (std.mem.eql(u8, argument, "--guest")) {
            options.guest = value;
        } else if (std.mem.eql(u8, argument, "--agent-kind")) {
            options.agent_kind = value;
        } else if (std.mem.eql(u8, argument, "--org-bundle")) {
            options.org_bundle = value;
        } else if (std.mem.eql(u8, argument, "--export-dir")) {
            options.export_dir = value;
        } else if (std.mem.eql(u8, argument, "--export-syslog")) {
            options.export_syslog = value;
        } else if (std.mem.eql(u8, argument, "--export-url")) {
            audit_sink.checkUrl(value) catch |err| {
                tty.print(.err, "chock run: --export-url {s}.\n", .{audit_sink.reasonFor(err)});
                return error.BadArguments;
            };
            options.export_url = value;
        } else if (std.mem.eql(u8, argument, "--output")) {
            options.output = std.meta.stringToEnum(Output, value) orelse {
                tty.print(.err, "chock run: --output takes human, json, or jsonl, and \"{s}\" is none of them.\n", .{value});
                return error.BadArguments;
            };
        } else if (std.mem.eql(u8, argument, "--eval-record")) {
            options.eval_record = value;
        } else if (std.mem.eql(u8, argument, "--eval-replay")) {
            options.eval_replay = value;
        } else if (std.mem.eql(u8, argument, subagent.flag.parent_session)) {
            options.parent_session = value;
        } else if (std.mem.eql(u8, argument, subagent.flag.parent_kind)) {
            try chain.append(arena, .{ .agent_kind = value, .reason = "" });
        } else if (std.mem.eql(u8, argument, subagent.flag.spawn_reason)) {
            if (chain.items.len == 0) {
                tty.print(
                    .err,
                    "chock run: {s} names why one agent started another, so it comes after " ++
                        "the {s} it belongs to.\n",
                    .{ subagent.flag.spawn_reason, subagent.flag.parent_kind },
                );
                return error.BadArguments;
            }
            chain.items[chain.items.len - 1].reason = value;
        } else if (std.mem.eql(u8, argument, subagent.flag.scratchpad)) {
            options.scratchpad = value;
        } else if (std.mem.eql(u8, argument, subagent.flag.max_cost)) {
            options.max_cost = std.fmt.parseFloat(f64, value) catch {
                tty.print(.err, "chock run: --max-cost takes a number, and \"{s}\" is not one.\n", .{value});
                return error.BadArguments;
            };
            if (!(options.max_cost.? > 0)) {
                tty.print(.err, "chock run: --max-cost has to be more than zero.\n", .{});
                return error.BadArguments;
            }
        } else if (std.mem.eql(u8, argument, subagent.flag.currency)) {
            options.currency = value;
        } else if (std.mem.eql(u8, argument, "--max-turns")) {
            options.max_turns = std.fmt.parseInt(usize, value, 10) catch {
                tty.print(.err, "chock run: --max-turns takes a number, and \"{s}\" is not one.\n", .{value});
                return error.BadArguments;
            };
            if (options.max_turns == 0) {
                tty.print(.err, "chock run: --max-turns 0 would run no turn at all.\n", .{});
                return error.BadArguments;
            }
        } else {
            tty.print(.err, "chock run: {s} is not handled yet.\n", .{argument});
            return error.BadArguments;
        }
    }

    if (options.session != null and options.continue_newest) {
        tty.print(.err, "chock run: --session and --continue name two different sessions.\n", .{});
        return error.BadArguments;
    }

    if (options.eval_record != null and options.eval_replay != null) {
        tty.print(.err, "chock run: --eval-record and --eval-replay cannot be used together.\n", .{});
        return error.BadArguments;
    }

    if (options.base_commit != null and (options.adopt or options.session != null or options.continue_newest or options.allow_dirty)) {
        tty.print(.err, "chock run: --base-commit starts a clean new session and cannot be combined with resume, adopt, or --allow-dirty.\n", .{});
        return error.BadArguments;
    }

    if (options.adopt) {
        if (options.session == null and !options.continue_newest) {
            tty.print(
                .err,
                "chock run: --adopt takes over a session that already exists, so it needs " ++
                    "--session <id> or --continue.\n",
                .{},
            );
            return error.BadArguments;
        }
        if (words.items.len != 0) {
            tty.print(
                .err,
                "chock run: --adopt carries on from what the session log already holds, so it " ++
                    "takes no message. Leave the message out, or run without --adopt to add one.\n",
                .{},
            );
            return error.BadArguments;
        }
    }

    options.message_words = words.items;
    options.instructions = given.items;
    options.packages = packages.items;
    options.policy_rules = rules.items;
    options.parent_chain = chain.items;
    return options;
}

const testing = std.testing;

test "session setup paths preserve allocation failure" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_DATA_HOME", "/data");
    try env.put("XDG_STATE_HOME", "/state");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    var scratch_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        prepareScratchpad(
            scratch_allocator.allocator(),
            gpa,
            testing.io,
            &env,
            id,
            .{},
        ),
    );

    var cache_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        prepareCache(cache_allocator.allocator(), gpa, testing.io, &env, "/project"),
    );

    var shell_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        devShellDirFor(shell_allocator.allocator(), testing.io, &env, "/project"),
    );

    var staging_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        devShellStagingDirFor(staging_allocator.allocator(), testing.io, &env, "/project"),
    );

    var image_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        loadImage(gpa, image_allocator.allocator(), testing.io, &env, "/project"),
    );
}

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

fn writeHandoverLog(
    gpa: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    id: []const u8,
    attempt: []const u8,
    base_commit: []const u8,
    reason: ?chock_proto.event.SessionEndReason,
) !void {
    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};
    _ = try locked.append(gpa, io, .{ .session_start = .{
        .agent_kind = "main",
        .model_alias = "local",
        .parent_session = "",
    } }, 1);
    _ = try locked.append(gpa, io, .{ .workspace_open = .{
        .kind = .worktree,
        .attempt = attempt,
        .path = "/state/somewhere",
        .base_commit = base_commit,
    } }, 2);
    if (reason) |ended| {
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = ended, .detail = "" } }, 3);
    }
}

test "the next owner finds the handed over workspace in the log, and takes nothing else" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    const base_commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    try std.Io.Dir.createDirAbsolute(io, work, .default_dir);

    try writeHandoverLog(gpa, io, log_path, id, attempt, base_commit, .handed_over);

    try testing.expect(takenOver(gpa, io, arena, log_path, work) == null);

    const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, attempt });
    try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqualStrings(attempt, &taken.attempt);
    try testing.expectEqual(chock_workspace.KindTag.worktree, taken.kind);
    try testing.expectEqualStrings(base_commit, taken.base_commit);
}

test "the next owner finds a handed over overlay workspace" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];
    const id = "01JQ" ++ @as([22]u8, @splat('O'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('P'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    const upper = try std.fmt.allocPrint(arena, "{s}/upper", .{work});
    try std.Io.Dir.cwd().createDirPath(io, upper);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    _ = try locked.append(gpa, io, .{ .workspace_open = .{
        .kind = .overlay,
        .attempt = attempt,
        .path = upper,
        .base_commit = "",
    } }, 1);
    _ = try locked.append(gpa, io, .{ .session_end = .{
        .reason = .handed_over,
        .detail = "",
    } }, 2);
    try locked.unlock(io);

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqual(chock_workspace.KindTag.overlay, taken.kind);
    try testing.expectEqualStrings(attempt, &taken.attempt);
    try testing.expectEqualStrings("", taken.base_commit);
}

test "a workspace opened after the handover belongs to the owner that came next" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const first_attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    const second_attempt = "01JQ" ++ @as([22]u8, @splat('C'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
    const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
    try std.Io.Dir.createDirAbsolute(io, work, .default_dir);
    for ([_][]const u8{ first_attempt, second_attempt }) |one| {
        const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, one });
        try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);
    }

    {
        const log = try chock_proto.log.Log.open(io, log_path, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .workspace_open = .{
            .kind = .worktree,
            .attempt = first_attempt,
            .path = "/state/a",
            .base_commit = "aaaa",
        } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{
            .reason = .handed_over,
            .detail = "",
        } }, 2);
    }

    const taken = takenOver(gpa, io, arena, log_path, work).?;
    try testing.expectEqualStrings(first_attempt, &taken.attempt);

    {
        const log = try chock_proto.log.Log.open(io, log_path, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .workspace_open = .{
            .kind = .worktree,
            .attempt = second_attempt,
            .path = "/state/b",
            .base_commit = "bbbb",
        } }, 3);
    }

    try testing.expect(takenOver(gpa, io, arena, log_path, work) == null);
}

test "only a session that handed over gives its workspace away" {
    const gpa = testing.allocator;
    const io = testing.io;

    const others = [_]?chock_proto.event.SessionEndReason{
        null,
        .finished,
        .errored,
        .canceled_by_user,
        .budget_reached,
    };
    var answered: std.ArrayList(u8) = .empty;
    defer answered.deinit(gpa);
    var wanted: std.ArrayList(u8) = .empty;
    defer wanted.deinit(gpa);

    for (others) |reason| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(io, &buffer);
        const dir = buffer[0..len];

        const id = "01JQ" ++ @as([22]u8, @splat('A'));
        const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
        const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);
        const work = try std.fmt.allocPrint(arena, "{s}/{s}.work", .{ dir, id });
        const checkout = try std.fmt.allocPrint(arena, "{s}/{s}", .{ work, attempt });
        try std.Io.Dir.createDirAbsolute(io, work, .default_dir);
        try std.Io.Dir.createDirAbsolute(io, checkout, .default_dir);

        try writeHandoverLog(gpa, io, log_path, id, attempt, "a1b2c3", reason);
        const named: []const u8 = if (reason) |one| @tagName(one) else "no ending at all";
        try answered.print(gpa, "{s}: {s}\n", .{
            named,
            if (takenOver(gpa, io, arena, log_path, work) == null) "nothing adopted" else "adopted",
        });
        try wanted.print(gpa, "{s}: nothing adopted\n", .{named});
    }

    try testing.expectEqualStrings(wanted.items, answered.items);
}

test "a run that adopted a workspace never removes it, however it fails" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const tmp_path = buffer[0..len];

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{tmp_path});
    const scratch = try std.fmt.allocPrint(arena, "{s}/scratch", .{tmp_path});
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, scratch, .default_dir);

    var env = try std.testing.environ.createMap(arena);
    try env.put("GIT_CEILING_DIRECTORIES", tmp_path);
    try makeGitProject(arena, io, &env, project);

    const attempt = "01JQ" ++ @as([22]u8, @splat('B'));
    var first = try chock_workspace.Workspace.open(arena, io, &env, project, scratch, attempt, null);
    const base_commit = try arena.dupe(u8, first.kind.worktree.base_commit);
    const written = try std.fmt.allocPrint(arena, "{s}/agent-wrote-this.txt", .{first.workPath()});
    {
        var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
        defer handle.close(io);
        try handle.writeStreamingAll(io, "work nobody committed\n");
    }
    first.keep(arena);

    var second = try chock_workspace.Workspace.adopt(
        arena,
        io,
        &env,
        project,
        scratch,
        attempt,
        base_commit,
        null,
    );
    switch (releaseOnFailure(true)) {
        .keep => second.keep(arena),
        .remove => second.close(arena, io, &env, null) catch {},
        .hand_on => unreachable,
    }
    try testing.expectEqual(Cleanup.remove, releaseOnFailure(false));

    const stat = try std.Io.Dir.cwd().statFile(io, written, .{});
    try testing.expectEqual(@as(u64, "work nobody committed\n".len), stat.size);

    var third = try chock_workspace.Workspace.adopt(
        arena,
        io,
        &env,
        project,
        scratch,
        attempt,
        base_commit,
        null,
    );
    try testing.expectEqualStrings(base_commit, third.kind.worktree.base_commit);
    third.keep(arena);
}

test "a handover keeps the workspace and the scratchpad, and applies nothing" {
    try testing.expect(handedOver(Exit.handed_over));
    try testing.expect(!handedOver(Exit.finished));
    try testing.expect(!handedOver(Exit.faulted));
    try testing.expect(!handedOver(Exit.refused));
    try testing.expect(!handedOver(error.Busy));

    try testing.expectEqual(Cleanup.hand_on, cleanupFor(.handed_over, .nothing_to_apply));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.faulted, .nothing_to_apply));
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .nothing_to_apply));

    const nothing_shipped = ShippingReport{};
    try testing.expectEqual(
        Exit.handed_over,
        exitWithApply(.handed_over, .nothing_to_apply, &nothing_shipped),
    );
}

test "the words that are not options become the message, in the order they were given" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const options = try parseOptions(arena, &.{ "--model", "a-model", "add", "a", "test" });
    try testing.expectEqualStrings("a-model", options.model.?);
    try testing.expectEqual(@as(usize, 3), options.message_words.len);
    const joined = try std.mem.join(arena, " ", options.message_words);
    try testing.expectEqualStrings("add a test", joined);
}

test "no message on the command line leaves the words empty, which is what makes a pipe work" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const options = try parseOptions(arena, &.{ "--provider", "local" });
    try testing.expectEqual(@as(usize, 0), options.message_words.len);
    try testing.expectEqualStrings("local", options.provider.?);
}

test "--output json selects the versioned non-interactive result" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = try parseOptions(arena, &.{ "--output", "json", "do it" });
    try testing.expectEqual(Output.json, parsed.output);
    try testing.expectEqual(@as(usize, 1), parsed.message_words.len);
    try testing.expectEqual(
        Output.jsonl,
        (try parseOptions(arena, &.{ "--output", "jsonl", "do it" })).output,
    );

    var said: tty.Capture = undefined;
    said.start(testing.io, std.testing.allocator);
    defer said.stop(testing.io);
    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--output", "xml", "do it" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "human, json, or jsonl") != null);
}

test "the machine result folds the last answer, usage, and sorted changed paths from the audit log" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var root: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root);
    const id = "01JQ" ++ @as([22]u8, @splat('R'));
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/result.jsonl", .{root[0..root_len]}, 0);

    {
        var log = try chock_proto.log.Log.open(io, path, id);
        defer log.close(io);
        var locked = try log.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .message = .{
            .role = .assistant,
            .content = &.{ .{ .text = "done" }, .{ .text = " now" } },
        } }, 1);
        _ = try locked.append(gpa, io, .{ .usage = .{
            .input_tokens = 10,
            .output_tokens = 4,
            .cost = .{ .known = .{ .value = 0.25, .currency = "USD" } },
        } }, 2);
        _ = try locked.append(gpa, io, .{ .approval_request = .{
            .action = "workspace.apply",
            .summary = "apply the work",
            .detail = "",
            .reason = "",
            .agent_kind = "",
            .spawn_chain = &.{},
            .timeout_at_ms = 10,
            .tool_call_id = "call_1",
        } }, 3);
        _ = try locked.append(gpa, io, .{ .approval_response = .{
            .request_id = 3,
            .decision = .denied_by_policy,
            .responder = "policy",
        } }, 4);
        _ = try locked.append(gpa, io, .{ .approval_request = .{
            .action = "net.fetch",
            .summary = "fetch a URL",
            .detail = "",
            .reason = "",
            .agent_kind = "",
            .spawn_chain = &.{},
            .timeout_at_ms = 10,
            .tool_call_id = "call_2",
        } }, 5);
        for ([_][]const u8{ "z.zig", "a.zig", "z.zig" }) |changed| {
            _ = try locked.append(gpa, io, .{ .diff = .{
                .path = changed,
                .patch = "",
                .change_set_id = "one",
                .review = .none,
                .review_note = "",
            } }, 3);
        }
    }

    const folded = try foldRunResult(arena, gpa, io, path, id);
    try testing.expectEqualStrings("done now", folded.answer.?);
    try testing.expectEqual(@as(u64, 10), folded.usage.input_tokens);
    try testing.expectEqual(@as(u64, 4), folded.usage.output_tokens);
    try testing.expectEqual(@as(u64, 1), folded.usage.turns);
    try testing.expectEqual(@as(f64, 0.25), folded.usage.cost.?);
    try testing.expectEqualStrings("USD", folded.usage.currency.?);
    try testing.expectEqual(@as(u64, 2), folded.approvals.requested);
    try testing.expectEqual(@as(u64, 0), folded.approvals.approved);
    try testing.expectEqual(@as(u64, 1), folded.approvals.refused);
    try testing.expectEqual(@as(u64, 1), folded.approvals.unanswered);
    try testing.expectEqual(@as(usize, 2), folded.changed_files.len);
    try testing.expectEqualStrings("a.zig", folded.changed_files[0]);
    try testing.expectEqualStrings("z.zig", folded.changed_files[1]);

    const encoded = try std.json.Stringify.valueAlloc(arena, RunResult{
        .session_id = id,
        .status = .finished,
        .exit_code = 0,
        .final_answer = folded.answer,
        .usage = folded.usage,
        .approvals = folded.approvals,
        .workspace = .{ .outcome = .landed, .changed_files = folded.changed_files },
        .audit_log = path,
    }, .{});
    try testing.expect(std.mem.indexOf(u8, encoded, "\"schema\":\"chock.run-result\"") != null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"version\":1") != null);
}

test "a message that starts with a dash is a message after --, and an option otherwise" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const options = try parseOptions(arena, &.{ "--", "--not-an-option", "really" });
    try testing.expectEqual(@as(usize, 2), options.message_words.len);
    try testing.expectEqualStrings("--not-an-option", options.message_words[0]);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--not-an-option"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--not-an-option") != null);
    try testing.expectEqualStrings("", said.out());
}

test "an unparsable command line fails, and never runs a session with a guessed value" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const refusals = [_]struct { argv: []const []const u8, names: []const u8 }{
        .{ .argv = &.{"--model"}, .names = "--model" },
        .{ .argv = &.{ "--max-turns", "lots" }, .names = "lots" },
        .{ .argv = &.{ "--max-turns", "0" }, .names = "--max-turns 0" },
        .{ .argv = &.{"--nonsense"}, .names = "--nonsense" },
        .{
            .argv = &.{ "--continue", "--session", "01JQ" ++ @as([22]u8, @splat('A')) },
            .names = "two different sessions",
        },
    };
    for (refusals) |one| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(arena, one.argv));
        try testing.expect(std.mem.indexOf(u8, said.err(), one.names) != null);
        try testing.expectEqualStrings("", said.out());
    }
}

test "--help is asked for on purpose, so it is not a usage failure" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    try testing.expectError(error.HelpWanted, parseOptions(arena_state.allocator(), &.{"--help"}));
}

test "the exit code comes from the last session end in the log, and a log with none is a fault" {
    const gpa = testing.allocator;
    const io = testing.io;

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "hello" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        try locked.unlock(io);
        try testing.expectEqual(Exit.faulted, try finalExit(gpa, io, storage));
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1);
        try locked.unlock(io);
        try testing.expectEqual(Exit.finished, try finalExit(gpa, io, storage));
    }

    {
        var backing = try chock_proto.storage.Memory.init(gpa, "01RUN");
        const storage = backing.storage();
        defer storage.close(io);
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{
            .reason = .canceled_by_user,
            .detail = "nobody answered",
        } }, 2);
        try locked.unlock(io);
        try testing.expectEqual(Exit.refused, try finalExit(gpa, io, storage));
    }
}

test "an option that does not exist is named as such, and never as one that needs a value" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--nonsense"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "no option named --nonsense") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "needs a value") == null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(arena, &.{ "--nonsense", "add" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "no option named --nonsense") != null);
    said.clear();

    var refused: std.ArrayList(u8) = .empty;
    defer refused.deinit(gpa);

    for (value_options) |name| {
        try testing.expect(takesValue(name));
        const before: []const []const u8 = if (std.mem.eql(u8, name, subagent.flag.spawn_reason))
            &.{ subagent.flag.parent_kind, "main" }
        else
            &.{};
        const argv = try std.mem.concat(arena, []const u8, &.{ before, &.{ name, valueFor(name) } });
        _ = parseOptions(arena, argv) catch |err| {
            try refused.print(gpa, "{s} was refused with its own value: {t}\n", .{ name, err });
        };
    }

    try testing.expectEqualStrings("", refused.items);
}

test "the flags a parent writes are the flags this parser reads" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const prepared = chock_core.subagent.Prepared{
        .child_session = try arena.dupe(u8, "01JQ" ++ @as([22]u8, @splat('A'))),
        .log_path = try arena.dupe(u8, "/tmp/chock/child.jsonl"),
        .scratchpad_path = try arena.dupe(u8, "/tmp/chock/01PARENT/agents/01CHILD"),
    };
    const above = [_]chock_proto.event.SpawnLink{
        .{ .agent_kind = "main", .reason = "split the work" },
        .{ .agent_kind = "coder", .reason = "review the parser" },
    };
    const argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = "/nix/store/aaa/bin/chock",
        .project_root = "/home/ross/project",
        .parent_session = "01JQ" ++ @as([22]u8, @splat('B')),
        .parent_chain = &above,
        .provider = "local",
        .model = "a-model",
    }, .{
        .agent_kind = "reviewer",
        .task = "read the parser",
        .reason = "review the parser",
        .budget = .{ .max_cost = 1.25, .currency = "USD" },
    }, prepared);

    const options = try parseOptions(arena, argv[2..]);

    try testing.expectEqualStrings("reviewer", options.agent_kind);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('B')), options.parent_session);
    try testing.expectEqualStrings("/tmp/chock/01PARENT/agents/01CHILD", options.scratchpad);
    try testing.expectEqual(@as(f64, 1.25), options.max_cost.?);
    try testing.expectEqualStrings("USD", options.currency);
    try testing.expectEqualStrings("/home/ross/project", options.project.?);
    try testing.expectEqualStrings("local", options.provider.?);
    try testing.expectEqualStrings("a-model", options.model.?);
    try testing.expectEqual(@as(usize, 1), options.message_words.len);
    try testing.expectEqualStrings("read the parser", options.message_words[0]);

    const chain = spawnChain(options);
    try testing.expectEqual(@as(usize, 2), chain.len);
    try testing.expectEqualStrings("main", chain[0].agent_kind);
    try testing.expectEqualStrings("split the work", chain[0].reason);
    try testing.expectEqualStrings("coder", chain[1].agent_kind);
    try testing.expectEqualStrings("review the parser", chain[1].reason);
    try testing.expectEqual(@as(usize, 3), chain.len + 1);
    try testing.expectEqual(@as(usize, 0), spawnChain(.{}).len);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ subagent.flag.spawn_reason, "review the parser" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), subagent.flag.spawn_reason) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), subagent.flag.parent_kind) != null);
    try testing.expectEqualStrings("", said.out());
}

test "a budget ceiling is said out loud, whether or not the bundle names a subject" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const anonymous = try chock_policy.org.parse(arena, ".{ .budget = .{ .max_cost = 5.0 } }", null);
    reportOrgBundle(anonymous, 0);
    try testing.expect(std.mem.indexOf(u8, said.err(), "budget ceiling 5 USD") != null);

    said.clear();
    const no_ceiling = try chock_policy.org.parse(arena, ".{ .rules = .{} }", null);
    reportOrgBundle(no_ceiling, 0);
    try testing.expect(std.mem.indexOf(u8, said.err(), "budget ceiling") == null);
}

test "an org budget ceiling binds this session, and a project above it is refused out loud" {
    const gpa = testing.allocator;

    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };

    const modest = chock_cost.budget.Budget{ .max_cost = 2.5, .currency = "USD" };
    const kept = (try budgetUnderOrg(gpa, modest, .{}, &capped)).?;
    try testing.expectEqual(@as(f64, 2.5), kept.max_cost);
    try testing.expectEqualStrings("USD", kept.currency);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const greedy = chock_cost.budget.Budget{ .max_cost = 50.0, .currency = "USD" };
    try testing.expectError(error.Reported, budgetUnderOrg(gpa, greedy, .{}, &capped));
    try testing.expect(std.mem.indexOf(u8, said.err(), "50 USD") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "5 USD") != null);
    try testing.expectEqualStrings("", said.out());
}

test "an org bundle with no ceiling leaves a project alone, and one with a ceiling caps a project that wrote none" {
    const gpa = testing.allocator;

    const rules_only: chock_policy.org.Bundle = .{};
    const own = chock_cost.budget.Budget{ .max_cost = 50.0, .currency = "USD" };
    const untouched = (try budgetUnderOrg(gpa, own, .{}, &rules_only)).?;
    try testing.expectEqual(@as(f64, 50.0), untouched.max_cost);

    const no_bundle = (try budgetUnderOrg(gpa, own, .{}, null)).?;
    try testing.expectEqual(@as(f64, 50.0), no_bundle.max_cost);

    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };
    const from_org = (try budgetUnderOrg(gpa, null, .{}, &capped)).?;
    try testing.expectEqual(@as(f64, 5.0), from_org.max_cost);
    try testing.expectEqualStrings("USD", from_org.currency);

    try testing.expectEqual(
        @as(?chock_cost.budget.Budget, null),
        try budgetUnderOrg(gpa, null, .{}, &rules_only),
    );
}

test "the org ceiling is folded after the parent slice, so no source of a budget goes around it" {
    const gpa = testing.allocator;
    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };

    const sliced = (try budgetUnderOrg(gpa, .{ .max_cost = 5.0, .currency = "USD" }, .{
        .max_cost = 1.25,
    }, &capped)).?;
    try testing.expectEqual(@as(f64, 1.25), sliced.max_cost);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.Reported, budgetUnderOrg(gpa, null, .{
        .max_cost = 900.0,
        .currency = "JPY",
    }, &capped));
    try testing.expect(std.mem.indexOf(u8, said.err(), "JPY") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "USD") != null);
}

test "a ceiling that names no currency is USD, the same default a project gets" {
    const plain: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0 } };
    const ceiling = orgBudgetCeiling(&plain).?;
    try testing.expectEqual(@as(f64, 5.0), ceiling.max_cost);
    try testing.expectEqualStrings(chock_cost.budget.default_currency, ceiling.currency);

    const yen: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 900.0, .currency = "JPY" } };
    try testing.expectEqualStrings("JPY", orgBudgetCeiling(&yen).?.currency);

    try testing.expectEqual(@as(?chock_cost.budget.Budget, null), orgBudgetCeiling(null));
    const rules_only: chock_policy.org.Bundle = .{};
    try testing.expectEqual(@as(?chock_cost.budget.Budget, null), orgBudgetCeiling(&rules_only));
}

test "a budget slice narrows what chock.zon allows and can never widen it" {
    const gpa = testing.allocator;
    const file_cap = chock_cost.budget.Budget{ .max_cost = 5.0, .currency = "USD" };

    try testing.expectEqual(@as(f64, 5.0), (try budgetUnderOrg(gpa, file_cap, .{}, null)).?.max_cost);

    try testing.expectEqual(
        @as(f64, 1.25),
        (try budgetUnderOrg(gpa, file_cap, .{ .max_cost = 1.25 }, null)).?.max_cost,
    );

    try testing.expectEqual(
        @as(f64, 5.0),
        (try budgetUnderOrg(gpa, file_cap, .{ .max_cost = 500.0 }, null)).?.max_cost,
    );

    const sliced = (try budgetUnderOrg(gpa, null, .{ .max_cost = 1.25 }, null)).?;
    try testing.expectEqual(@as(f64, 1.25), sliced.max_cost);
    try testing.expectEqualStrings("USD", sliced.currency);

    const in_yen = (try budgetUnderOrg(gpa, file_cap, .{
        .max_cost = 900.0,
        .currency = "JPY",
    }, null)).?;
    try testing.expectEqual(@as(f64, 900.0), in_yen.max_cost);
    try testing.expectEqualStrings("JPY", in_yen.currency);

    try testing.expectEqual(
        @as(?chock_cost.budget.Budget, null),
        try budgetUnderOrg(gpa, null, .{}, null),
    );
}

fn valueFor(name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "--max-turns")) return "3";
    if (std.mem.eql(u8, name, "--output")) return "json";
    if (std.mem.eql(u8, name, "--export-url")) return "https://platform.example";
    if (std.mem.eql(u8, name, subagent.flag.max_cost)) return "1.25";
    if (std.mem.eql(u8, name, "--session")) return "01JQ" ++ @as([22]u8, @splat('A'));
    if (std.mem.eql(u8, name, "--policy-rule")) return "git.push=allow";
    return "a-value";
}

test "the dirty tree warning names the count, the split, and the flag" {
    const gpa = testing.allocator;
    const text = try dirtyWarning(gpa, .{ .modified = 9, .untracked = 3 });
    defer gpa.free(text);
    try testing.expectEqualStrings(
        "chock run: 12 uncommitted files will not be visible to the agent\n" ++
            "           (9 modified, 3 untracked). Pass --allow-dirty to include them.\n",
        text,
    );
    const parsed = try parseOptions(gpa, &.{"--allow-dirty"});
    try testing.expect(parsed.allow_dirty);
    try testing.expect(std.mem.indexOf(u8, text, "--allow-dirty") != null);
}

test "--dev-shell takes a value, and a run that names none leaves the file to decide" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const named = try parseOptions(arena, &.{ "--dev-shell", "ci", "do the thing" });
    try testing.expectEqualStrings("ci", named.dev_shell.?);

    const quiet = try parseOptions(arena, &.{"do the thing"});
    try testing.expectEqual(@as(?[]const u8, null), quiet.dev_shell);
}

test "the push line names the layer that answers, and the shipped default denies" {
    const gpa = std.testing.allocator;
    const key = chock_policy.table.Key{
        .agent_kind = "main",
        .model = "m",
        .tool = "run_command",
        .action = "git.push",
    };

    const bare = try chock_policy.table.Table.parse(gpa, ".{}", null);
    defer chock_policy.table.Table.destroy(gpa, bare);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, bare.evaluateKindAlone(key));
    try std.testing.expectEqual(PushSource.shipped_default, pushSource(bare, .deny));

    const given = [_]chock_policy.table.Rule{.{ .action = "git.push", .decision = .ask }};
    const flagged = try chock_policy.table.Table.parseLayered(gpa, ".{}", .{ .given = &given }, null);
    defer chock_policy.table.Table.destroy(gpa, flagged);
    try std.testing.expectEqual(PushSource.policy_rule_flag, pushSource(flagged, flagged.evaluateKindAlone(key)));

    const org = [_]chock_policy.table.Rule{.{ .action = "git.push", .decision = .deny }};
    const bundled = try chock_policy.table.Table.parseLayered(gpa, ".{}", .{ .given = &given, .org = &org }, null);
    defer chock_policy.table.Table.destroy(gpa, bundled);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, bundled.evaluateKindAlone(key));
    try std.testing.expectEqual(PushSource.org_bundle, pushSource(bundled, .deny));
}

test "--policy-rule is repeatable, and a shape that is not <action>=<decision> is refused" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = try parseOptions(arena, &.{
        "--policy-rule", "net.fetch.*=allow",
        "--policy-rule", "git.push=deny",
        "do the thing",
    });
    try testing.expectEqual(@as(usize, 2), parsed.policy_rules.len);
    try testing.expectEqualStrings("net.fetch.*", parsed.policy_rules[0].action.?);
    try testing.expectEqual(chock_policy.table.Decision.allow, parsed.policy_rules[0].decision);
    try testing.expectEqualStrings("git.push", parsed.policy_rules[1].action.?);
    try testing.expectEqual(chock_policy.table.Decision.deny, parsed.policy_rules[1].decision);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--policy-rule", "git.push" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no =") != null);
}

test "a clean tree gets no warning at all, so the message stays worth reading" {
    const clean = chock_workspace.worktree.Uncommitted{};
    try testing.expect(!clean.any());
    try testing.expectEqual(@as(usize, 0), clean.total());

    const dirty = chock_workspace.worktree.Uncommitted{ .untracked = 1 };
    try testing.expect(dirty.any());
}

test "--allow-dirty is off unless it is asked for, and it takes no value" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const plain = try parseOptions(arena, &.{"fix the parser"});
    try testing.expect(!plain.allow_dirty);

    const with_flag = try parseOptions(arena, &.{ "--allow-dirty", "fix", "the", "parser" });
    try testing.expect(with_flag.allow_dirty);
    try testing.expectEqual(@as(usize, 3), with_flag.message_words.len);
    try testing.expect(!takesValue("--allow-dirty"));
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

test "the ref a session's work lands on is the session's own, never a branch of the user" {
    const gpa = testing.allocator;
    const ref = try applyRef(gpa, "01JQABCDEFGHJKMNPQRSTVWXYZ");
    defer gpa.free(ref);
    try testing.expectEqualStrings("refs/chock/01JQABCDEFGHJKMNPQRSTVWXYZ", ref);
    try testing.expect(std.mem.startsWith(u8, ref, "refs/chock/"));
    try testing.expect(!std.mem.startsWith(u8, ref, "refs/heads/"));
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

test "only a clean ending removes the workspace, and every way a session can go wrong keeps it" {
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .landed));
    try testing.expectEqual(Cleanup.remove, cleanupFor(.finished, .nothing_to_apply));

    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .uncommitted));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .refused));
    try testing.expectEqual(Cleanup.keep, cleanupFor(.finished, .failed));

    for ([_]Exit{ .faulted, .budget, .no_progress, .turn_limit, .refused, .usage }) |ended| {
        for ([_]Applied{ .nothing_to_apply, .landed, .refused, .failed, .uncommitted }) |applied| {
            try testing.expectEqual(Cleanup.keep, cleanupFor(ended, applied));
        }
    }

    try testing.expectEqual(Cleanup.keep, cleanupFor(null, .landed));
}

test "the run keeps the workspace on an abnormal ending, with the agent's file still in it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const tmp_path = buffer[0..len];

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{tmp_path});
    const scratch = try std.fmt.allocPrint(arena, "{s}/scratch", .{tmp_path});
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, scratch, .default_dir);

    var env = try std.testing.environ.createMap(arena);
    try env.put("GIT_CEILING_DIRECTORIES", tmp_path);
    try makeGitProject(arena, io, &env, project);

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    for ([_]Cleanup{ .keep, .remove, .hand_on }) |verdict| {
        said.clear();
        var workspace = try chock_workspace.Workspace.open(
            arena,
            io,
            &env,
            project,
            scratch,
            @tagName(verdict),
            null,
        );
        const written = try std.fmt.allocPrint(
            arena,
            "{s}/agent-wrote-this.txt",
            .{workspace.workPath()},
        );
        {
            var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
            defer handle.close(io);
            try handle.writeStreamingAll(io, "work nobody committed\n");
        }

        const work_path = try arena.dupe(u8, workspace.workPath());
        takeDownWorkspace(&workspace, verdict, arena, io, &env, scratch);

        switch (verdict) {
            .keep, .hand_on => {
                const stat = try std.Io.Dir.cwd().statFile(io, written, .{});
                try testing.expectEqual(@as(u64, "work nobody committed\n".len), stat.size);
                if (verdict == .keep) {
                    try testing.expect(std.mem.indexOf(u8, said.err(), work_path) != null);
                }
            },
            .remove => {
                try testing.expectError(
                    error.FileNotFound,
                    std.Io.Dir.cwd().statFile(io, written, .{}),
                );
                try testing.expectEqualStrings("", said.err());
            },
        }
        try testing.expectEqualStrings("", said.out());
    }
}

fn makeGitProject(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project: []const u8,
) !void {
    const steps: []const []const []const u8 = &.{
        &.{"init"},
        &.{ "config", "user.email", "test@example.com" },
        &.{ "config", "user.name", "Test" },
    };
    for (steps) |argv| {
        var output = try chock_workspace.git.run(arena, io, env, project, argv, null);
        defer output.deinit(arena);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    }

    const tracked = try std.fmt.allocPrint(arena, "{s}/tracked.txt", .{project});
    {
        var handle = try std.Io.Dir.createFileAbsolute(io, tracked, .{});
        defer handle.close(io);
        try handle.writeStreamingAll(io, "hello\n");
    }

    const commits: []const []const []const u8 = &.{
        &.{ "add", "tracked.txt" },
        &.{ "commit", "-m", "first commit" },
    };
    for (commits) |argv| {
        var output = try chock_workspace.git.run(arena, io, env, project, argv, null);
        defer output.deinit(arena);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    }
}

const CountingToolRunner = struct {
    calls: usize = 0,
    last_arguments: []const u8 = "",

    fn runner(self: *CountingToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatch };

    fn dispatch(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = action;
        _ = io;
        const self: *CountingToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_arguments = call.arguments;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "the real git ran"),
            .is_error = false,
            .truncated = false,
        };
    }
};

const CountingArbiter = struct {
    permitted: bool,
    asks: usize = 0,

    action: Kept(64) = .{},
    tool: Kept(64) = .{},
    detail: Kept(512) = .{},
    source: Kept(64) = .{},

    fn Kept(comptime size: usize) type {
        return struct {
            bytes: [size]u8 = undefined,
            len: usize = 0,

            fn set(self: *@This(), text: []const u8) void {
                self.len = @min(text.len, size);
                @memcpy(self.bytes[0..self.len], text[0..self.len]);
            }

            fn read(self: *const @This()) []const u8 {
                return self.bytes[0..self.len];
            }
        };
    }

    fn asker(self: *CountingArbiter, locked: *chock_core.arbiter.Locked) chock_core.arbiter.Asker {
        return .{ .arbiter = .{ .ptr = self, .vtable = &vtable }, .locked = locked };
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        _ = gpa;
        _ = io;
        _ = locked;
        const self: *CountingArbiter = @ptrCast(@alignCast(ptr));
        self.asks += 1;
        self.action.set(ask.action);
        self.tool.set(ask.tool);
        self.detail.set(ask.detail);
        self.source.set(ask.source);
        return .{
            .permitted = self.permitted,
            .outcome = if (self.permitted) "allowed_by_policy" else "refused_by_user",
        };
    }
};

fn driveGitRunner(
    gpa: std.mem.Allocator,
    io: std.Io,
    arbitrator: *CountingArbiter,
    inner: *CountingToolRunner,
    arguments: []const u8,
) !chock_proto.event.ToolResult {
    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var shim = GitToolRunner{ .inner = inner.runner(), .asker = arbitrator.asker(&log.locked) };
    return shim.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "run_command",
        .arguments = arguments,
    }, "");
}

test "a subcommand the shim classifies reaches a person, and is refused when nobody can answer" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"push\",\"origin\",\"main\"]}",
        "{\"argv\":[\"git\",\"frobnicate\"]}",
        "{\"argv\":[\"git\",\"-c\",\"core.pager=sh -c id\",\"log\"]}",
    }) |arguments| {
        var inner = CountingToolRunner{};
        var shim = GitToolRunner{ .inner = inner.runner() };

        const result = try shim.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = "run_command",
            .arguments = arguments,
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 0), inner.calls);
        try testing.expect(result.is_error);
        try testing.expect(std.mem.indexOf(
            u8,
            result.output,
            chock_core.arbiter.not_asked.outcome,
        ) != null);
    }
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

test "an armed ssh call fixes GIT_SSH_COMMAND to an absolute path outside the agent's directories" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const dir = dir_buffer[0..dir_len];

    // `sh` stands in for the ssh program: any executable found on a PATH entry.
    var credentials = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "relative/bin:/bin:/usr/bin",
        .ssh_program = "sh",
    };
    defer credentials.disarm(gpa, io);

    const outcome = try credentials.armAgent(gpa, io, "call-1", "ssh://git@example.invalid/x.git");
    try testing.expect(outcome == .ready);

    var found = false;
    for (credentials.env) |entry| {
        if (!std.mem.startsWith(u8, entry, "GIT_SSH_COMMAND=")) continue;
        found = true;
        const value = entry["GIT_SSH_COMMAND=".len..];
        try testing.expect(value.len > 3 and value[0] == '\'' and value[1] == '/');
    }
    try testing.expect(found);
}

test "an armed ssh call is refused when the program is in a directory the agent writes, or is not found" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const dir = dir_buffer[0..dir_len];

    var inside = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "/bin:/usr/bin",
        .ssh_program = "sh",
        .writable = &.{ "/bin", "/usr/bin" },
    };
    defer inside.disarm(gpa, io);
    const refused = try inside.armAgent(gpa, io, "call-1", "ssh://git@example.invalid/x.git");
    defer if (refused == .refused) gpa.free(refused.refused);
    try testing.expect(refused == .refused);
    try testing.expect(inside.armed_call == null);
    try testing.expect(std.mem.indexOf(u8, refused.refused, "inside a directory the agent can write") != null);

    var missing = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "relative/bin",
        .ssh_program = "sh",
    };
    defer missing.disarm(gpa, io);
    const none = try missing.armAgent(gpa, io, "call-2", "ssh://git@example.invalid/x.git");
    defer if (none == .refused) gpa.free(none.refused);
    try testing.expect(none == .refused);
    try testing.expect(std.mem.indexOf(u8, none.refused, "relative name") != null);
}

test "each approved networked git command reaches git when its remote needs no credential" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"push\",\"file:///tmp/repo.git\",\"main\"]}",
        "{\"argv\":[\"git\",\"fetch\",\"file:///tmp/repo.git\"]}",
        "{\"argv\":[\"git\",\"pull\",\"file:///tmp/repo.git\",\"main\"]}",
        "{\"argv\":[\"git\",\"clone\",\"file:///tmp/repo.git\"]}",
        "{\"argv\":[\"git\",\"ls-remote\",\"file:///tmp/repo.git\"]}",
    }) |arguments| {
        var log = try PermittingLog.init(gpa);
        defer log.deinit(io);
        try log.arm(io);

        var arbitrator = CountingArbiter{ .permitted = true };
        var inner = CountingToolRunner{};
        var credentials = GitCredentials{
            .gpa = gpa,
            .io = io,
            .dir = "",
            .helper = "",
            .secrets = .{ .io = io },
            .asker = undefined,
            .host_agent = "",
        };
        var shim = GitToolRunner{
            .inner = inner.runner(),
            .asker = arbitrator.asker(&log.locked),
            .credentials = &credentials,
        };
        const result = try shim.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = "run_command",
            .arguments = arguments,
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 1), arbitrator.asks);
        try testing.expectEqual(@as(usize, 1), inner.calls);
        try testing.expect(!result.is_error);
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

test "a read only subcommand reaches the real git and asks nobody at all" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"status\",\"--short\"]}",
        "{\"argv\":[\"git\",\"log\",\"--oneline\"]}",
        "{\"argv\":[\"git\",\"diff\"]}",
        "{\"argv\":[\"git\",\"--version\"]}",
        "{\"argv\":[\"zig\",\"build\",\"test\"]}",
        "{\"argv\":[]}",
        "not json at all",
    }) |arguments| {
        var arbitrator = CountingArbiter{ .permitted = false };
        var inner = CountingToolRunner{};
        const result = try driveGitRunner(gpa, io, &arbitrator, &inner, arguments);
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 0), arbitrator.asks);
        try testing.expectEqual(@as(usize, 1), inner.calls);
        try testing.expect(!result.is_error);
    }

    var arbitrator = CountingArbiter{ .permitted = false };
    var inner = CountingToolRunner{};
    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    var shim = GitToolRunner{ .inner = inner.runner(), .asker = arbitrator.asker(&log.locked) };
    const result = try shim.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "write_file",
        .arguments = "{\"path\":\"x\",\"content\":\"{\\\"argv\\\":[\\\"git\\\",\\\"fetch\\\"]}\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);
    try testing.expectEqual(@as(usize, 0), arbitrator.asks);
    try testing.expectEqual(@as(usize, 1), inner.calls);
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

const StubToolRunner = struct {
    output: []const u8 = "wrote src/main.zig, 12 bytes, file_hash 0123456789abcdef\n",
    is_error: bool = false,
    calls: usize = 0,

    fn runner(self: *StubToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = action;
        _ = io;
        const self: *StubToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, self.output),
            .is_error = self.is_error,
            .truncated = false,
        };
    }
};

const StubServer = struct {
    diagnostic: chock_core.lsp.Diagnostic = .{
        .path = "src/main.zig",
        .line = 12,
        .column = 5,
        .severity = .err,
        .message = "expected type 'u8', found 'void'",
    },
    calls: usize = 0,

    fn server(self: *StubServer) chock_core.lsp.Server {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.lsp.Server.VTable{ .diagnose = diagnoseFn };

    fn diagnoseFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.lsp.Ask,
    ) std.mem.Allocator.Error!chock_core.lsp.Answer {
        _ = io;
        _ = ask;
        const self: *StubServer = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        const list = try arena.alloc(chock_core.lsp.Diagnostic, 1);
        list[0] = self.diagnostic;
        return .{ .reported = list };
    }
};

test "a write that worked carries what the language server said, on the same result" {
    const gpa = testing.allocator;

    for ([_][]const u8{ "write_file", "edit_file" }) |tool| {
        var inner = StubToolRunner{};
        var stub = StubServer{};
        var session = chock_core.lsp.Session{
            .program = "zls",
            .suffixes = &.{".zig"},
            .server = stub.server(),
        };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = tool,
            .arguments = "{\"path\":\"src/main.zig\",\"content\":\"x\",\"old_string\":\"a\",\"new_string\":\"b\"}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expect(std.mem.startsWith(u8, result.output, "wrote src/main.zig"));
        try testing.expect(std.mem.indexOf(u8, result.output, "1 problem after this edit") != null);
        try testing.expect(std.mem.indexOf(u8, result.output, "src/main.zig:12:5: error:") != null);
        try testing.expectEqual(@as(usize, 1), stub.calls);
    }
}

test "a session with no language server hands back the tool result byte for byte" {
    const gpa = testing.allocator;

    var inner = StubToolRunner{};
    var session = chock_core.lsp.Session{};
    var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

    const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
        .call_id = "call1",
        .tool = "write_file",
        .arguments = "{\"path\":\"src/main.zig\",\"content\":\"x\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqualStrings(inner.output, result.output);
    try testing.expect(!result.is_error);
}

test "a refused write and a call that is not a write are both passed straight through" {
    const gpa = testing.allocator;

    {
        var inner = StubToolRunner{
            .output = "old_string does not appear in src/main.zig, so nothing was written",
            .is_error = true,
        };
        var stub = StubServer{};
        var session = chock_core.lsp.Session{ .suffixes = &.{".zig"}, .server = stub.server() };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = "edit_file",
            .arguments = "{\"path\":\"src/main.zig\",\"old_string\":\"a\",\"new_string\":\"b\"}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqualStrings(inner.output, result.output);
        try testing.expect(result.is_error);
        try testing.expectEqual(@as(usize, 0), stub.calls);
    }

    for ([_][]const u8{ "read_file", "grep", "glob", "list_directory", "run_command" }) |tool| {
        var inner = StubToolRunner{ .output = "the tool's own answer" };
        var stub = StubServer{};
        var session = chock_core.lsp.Session{ .suffixes = &.{".zig"}, .server = stub.server() };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = tool,
            .arguments = "{\"path\":\"src/main.zig\",\"pattern\":\"x\",\"argv\":[\"zig\",\"build\"]}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqualStrings("the tool's own answer", result.output);
        try testing.expectEqual(@as(usize, 0), stub.calls);
    }
}

fn printedFor(gpa: std.mem.Allocator, events: []const chock_proto.event.Event) ![]u8 {
    var steps: std.ArrayList(PrinterStep) = .empty;
    defer steps.deinit(gpa);
    for (events) |ev| try steps.append(gpa, .{ .event = ev });
    return printedForSteps(gpa, steps.items);
}

const PrinterStep = union(enum) {
    event: chock_proto.event.Event,
    piece: chock_core.Loop.Piece,
};

fn printedForSteps(gpa: std.mem.Allocator, steps: []const PrinterStep) ![]u8 {
    return printedForStepsPainted(gpa, steps, .off);
}

fn printedForStepsPainted(
    gpa: std.mem.Allocator,
    steps: []const PrinterStep,
    paint: tty.Painter,
) ![]u8 {
    var shown: std.ArrayList(u8) = .empty;
    errdefer shown.deinit(gpa);
    var printer = Printer.init(gpa, testing.io);
    defer printer.deinit();
    printer.out = .{ .buffer = .{ .gpa = gpa, .bytes = &shown } };
    printer.paint = paint;
    const watcher = printer.observer();
    for (steps, 0..) |step, index| switch (step) {
        .event => |ev| watcher.onEvent(index, ev),
        .piece => |piece| watcher.onPiece(piece),
    };
    return shown.toOwnedSlice(gpa);
}

fn lineCount(text: []const u8) usize {
    if (text.len == 0) return 0;
    var seen = std.mem.count(u8, text, "\n");
    if (text[text.len - 1] != '\n') seen += 1;
    return seen;
}

test "a quiet start says less than a verbose one and still names every instruction file" {
    const gpa = testing.allocator;
    const loaded = chock_core.instructions.Loaded{ .files = &.{
        .{ .layer = .operator, .path = "/home/a/.config/chock/AGENTS.md", .bytes = 900 },
        .{ .layer = .project, .path = "AGENTS.md", .bytes = 4096 },
    } };

    var quiet: std.Io.Writer.Allocating = .init(gpa);
    defer quiet.deinit();
    var loud: std.Io.Writer.Allocating = .init(gpa);
    defer loud.deinit();

    defer tty.configure(.{});
    defer tty.useStreams(testing.io, null, null);

    tty.configure(.{ .verbose = false });
    tty.useStreams(testing.io, null, &quiet.writer);
    reportInstructions(loaded);

    tty.configure(.{ .verbose = true });
    tty.useStreams(testing.io, null, &loud.writer);
    reportInstructions(loaded);

    try testing.expect(lineCount(quiet.written()) < lineCount(loud.written()));
    try testing.expectEqual(@as(usize, 1), lineCount(quiet.written()));

    for (loaded.files) |file| {
        try testing.expect(std.mem.indexOf(u8, quiet.written(), file.path) != null);
    }
    try testing.expect(std.mem.indexOf(u8, quiet.written(), "4096 bytes") == null);
    try testing.expect(std.mem.indexOf(u8, loud.written(), "4096 bytes") != null);
}

test "a display opens on the conversation the log already holds" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
    defer backing.deinit();
    const store = backing.storage();

    var locked = try store.lock(io);
    _ = try locked.append(gpa, io, .{ .message = .{
        .role = .user,
        .content = &.{.{ .text = "fix the parser" }},
    } }, 0);
    _ = try locked.append(gpa, io, .{ .message = .{
        .role = .assistant,
        .content = &.{.{ .text = "the parser is where it fails" }},
    } }, 0);
    try locked.unlock(io);

    var frames: std.Io.Writer.Allocating = .init(gpa);
    defer frames.deinit();
    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    defer tty.useStreams(io, null, null);
    tty.useStreams(io, &frames.writer, &said.writer);
    defer tty.configure(.{});
    tty.configure(.{});

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const device = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{});
    defer device.close(io);

    const screen = try ui.startUi(gpa, io, &env, .{ .terminal = .{
        .in = device,
        .out = device,
        .size = .{ .cols = 80, .rows = 24, .xpixel = 640, .ypixel = 384 },
    } });
    defer screen.deinit();

    replayInto(gpa, io, store, screen);

    var said_by_person = false;
    var said_by_model = false;
    for (screen.lines.items) |line| {
        if (std.mem.eql(u8, line.text, "fix the parser")) said_by_person = true;
        if (std.mem.eql(u8, line.text, "the parser is where it fails")) said_by_model = true;
    }
    try testing.expect(said_by_person);
    try testing.expect(said_by_model);

    try testing.expectEqualStrings("", screen.transcript.items);
}

const own_source = @embedFile("run.zig");

fn callAt(pattern: []const u8) error{CallIsGone}!usize {
    return std.mem.indexOf(u8, own_source, pattern) orelse error.CallIsGone;
}

test "an agent that has made no commit is answered before anything is put to anybody" {
    const counted = try callAt("\n            .output = try self.nothingCommitted(gpa, spawning_io, tree),");
    const asked = try callAt("\n        var carried = carryCommit(gpa, arena, spawning_io, .{");

    try testing.expect(counted < asked);

    const no_worktree = try callAt("\n            .overlay => return .{ .carried = false, .output = try gpa.dupe(");
    try testing.expect(no_worktree < counted);
}

test "every ending of an apply writes down what it did to the branch" {
    _ = try callAt("\n        recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{ .park = park });");
    _ = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{\n                .park = .{ .wanted = wanted.landing(), .why = .apply_refused },");
    _ = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);");

    const recorded = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);");
    const answered = try callAt("\n            return .{ .landed = .{\n                .objects = carried.objects_moved,");
    try testing.expect(recorded < answered);
}

test "the branch's own answer survives a ref that is already at the commit" {
    const gpa = std.testing.allocator;

    const dirty = (try branchNote(gpa, .{ .wanted = .merge, .why = .dirty_tree })).?;
    defer gpa.free(dirty);
    try testing.expectEqualStrings(
        "the merge this project asks for did not happen, because the working tree holds " ++
            "changes that are not committed",
        dirty,
    );

    const unasked = (try branchNote(gpa, .{ .wanted = null, .why = .nobody_answered })).?;
    defer gpa.free(unasked);
    try testing.expectEqualStrings(
        "this project asks how the work should land, and nobody answered",
        unasked,
    );

    try testing.expectEqual(
        @as(?[]u8, null),
        try branchNote(gpa, .{ .wanted = .merge, .why = .already_there }),
    );
}

test "the log records the landing that happened, and not the mode the project configured" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const id = "01JQ" ++ @as([22]u8, @splat('E'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    const asked_the_person = ApplyMode{ .mode = .ask, .decision = .allow, .asked_for = .ask };

    var locked = try store.lock(io);
    var branch = "refs/heads/main".*;
    var from = "1111111111111111111111111111111111111111".*;
    var to = "2222222222222222222222222222222222222222".*;
    var claimed = "Claimed-Author: Mallory <m@evil.example>".*;
    recordIntegration(gpa, io, &locked, asked_the_person, "refs/chock/one", .{ .moved = .{
        .landing = .merge,
        .branch = &branch,
        .from = &from,
        .to = &to,
        .claimed = &claimed,
    } });
    recordIntegration(gpa, io, &locked, asked_the_person, "refs/chock/two", .{
        .park = .{ .wanted = .merge, .why = .dirty_tree },
    });
    recordIntegration(gpa, io, &locked, .{ .mode = null, .decision = .deny }, "refs/chock/three", .{
        .park = .{ .wanted = null, .why = .policy_refused },
    });
    try locked.unlock(io);

    const text = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    if (std.mem.indexOf(u8, text, "\"mode\":\"ask\"") != null) {
        try std.testing.expectEqualStrings("no row saying the mode was ask", text);
        return error.TheRowRecordsThePlan;
    }
    try std.testing.expectEqual(
        @as(usize, 2),
        std.mem.count(u8, text, "\"mode\":\"merge\""),
    );
    try std.testing.expect(std.mem.indexOf(u8, text, "\"mode\":\"\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"deny\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"parked\":\"dirty_tree\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"parked\":\"policy_refused\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"claimed\":\"Claimed-Author: Mallory <m@evil.example>\"") != null);
}

test "the line about a mode the policy took away is said again once the display is up" {
    const printed = try callAt(
        "\n    if (bounded == null) tty.print(.warn, \"chock: \" ++ bounded_mode_fmt",
    );
    const opened = try callAt("\n        screen = ui.startUi(gpa, io, env, wanted.attach) catch |err|");
    const said_again = try callAt(
        "\n        if (started.apply_mode.mode == null) one.note(",
    );

    try std.testing.expect(opened < said_again);
    try std.testing.expect(printed != said_again);
}

test "the display is told what the session is, then filled from the log, then asked for a message" {
    const described = try callAt("\n        one.describe(.{");
    const replayed = try callAt("\n        replayInto(gpa, io, started.storage, one);");
    const primed = try callAt("\n        if (started.first_message.len != 0) one.prime(");

    try testing.expect(described < replayed);
    try testing.expect(replayed < primed);
}

test "no startup line carries an escape sequence when the stream is not a terminal" {
    const gpa = testing.allocator;
    var shown: std.Io.Writer.Allocating = .init(gpa);
    defer shown.deinit();

    defer tty.configure(.{});
    defer tty.useStreams(testing.io, null, null);
    tty.configure(.{ .verbose = true, .stderr_is_tty = false, .term = "xterm-256color" });
    tty.useStreams(testing.io, null, &shown.writer);

    reportInstructions(.{
        .files = &.{.{ .layer = .project, .path = "AGENTS.md", .bytes = 4096 }},
        .subtrees_left_out = 3,
    });

    try testing.expect(shown.written().len != 0);
    try testing.expect(std.mem.indexOfScalar(u8, shown.written(), 0x1b) == null);
}

test "a printer that is not writing to a terminal emits no escape sequence at all" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "the answer" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .event = .{ .message = .{ .role = .system, .content = &content } } },
        .{ .event = .{ .tool_call = .{ .call_id = "1", .tool = "read_file", .arguments = "{}" } } },
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "no such file", .is_error = true, .truncated = false } } },
        .{ .event = .{ .compaction = .{
            .summary = "what happened",
            .from_id = 1,
            .through_id = 2,
            .kept_ranges = &.{},
            .model_alias = "small",
        } } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
        .{ .event = .{ .session_end = .{ .reason = .errored, .detail = "the provider hung up" } } },
    });
    defer gpa.free(shown);

    try testing.expect(shown.len != 0);
    try testing.expect(std.mem.indexOfScalar(u8, shown, 0x1b) == null);
}

test "a printer writing to a terminal paints a failed tool result and leaves the answer alone" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "the answer" }};

    const failed = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "no such file", .is_error = true, .truncated = false } } },
    }, .colour);
    defer gpa.free(failed);
    try testing.expectEqualStrings("\x1b[31m! no such file\n\x1b[0m", failed);

    const worked = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "ok", .is_error = false, .truncated = false } } },
    }, .colour);
    defer gpa.free(worked);
    try testing.expectEqualStrings("ok\n", worked);

    const answer = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    }, .colour);
    defer gpa.free(answer);
    try testing.expectEqualStrings("the answer\n", answer);
}

test "a result's note is written above the result, in Chock's own voice" {
    const gpa = testing.allocator;
    const shown = try printedForSteps(gpa, &.{
        .{ .event = .{ .tool_result = .{
            .call_id = "1",
            .output = "nothing was read: which you cannot write and the user can.",
            .is_error = true,
            .truncated = false,
            .note = "add a rule to chock.zon to read ziglang.org.",
        } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "chock: add a rule to chock.zon to read ziglang.org.\n" ++
            "! nothing was read: which you cannot write and the user can.\n",
        shown,
    );

    const plain = try printedForSteps(gpa, &.{
        .{ .event = .{ .tool_result = .{ .call_id = "1", .output = "ok", .is_error = false, .truncated = false } } },
    });
    defer gpa.free(plain);
    try testing.expectEqualStrings("ok\n", plain);
}

test "a session that finished and one that did not are painted differently" {
    const gpa = testing.allocator;

    const clean = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .session_end = .{ .reason = .finished, .detail = "" } } },
    }, .colour);
    defer gpa.free(clean);

    const bad = try printedForStepsPainted(gpa, &.{
        .{ .event = .{ .session_end = .{ .reason = .budget_reached, .detail = "" } } },
    }, .colour);
    defer gpa.free(bad);

    try testing.expect(std.mem.startsWith(u8, clean, tty.Painter.colour.open(.dim)));
    try testing.expect(std.mem.startsWith(u8, bad, tty.Painter.colour.open(.warn)));
    try testing.expect(!std.mem.eql(u8, clean[0..4], bad[0..4]));
}

test "the answer is on the screen before the turn ends, and the event that closes the turn does not print it again" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "Hello world" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .text = "Hello " } },
        .{ .piece = .{ .text = "world" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("Hello world\n", shown);
}

test "what was streamed belongs to its own turn, and the next turn starts from nothing" {
    const gpa = testing.allocator;
    const first = [_]chock_proto.event.ContentPart{.{ .text = "first" }};
    const second = [_]chock_proto.event.ContentPart{.{ .text = "second" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .text = "first" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &first } } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &second } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("first\nsecond\n", shown);
}

test "the model's reasoning is not printed as it arrives, so the answer is not buried in it" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "42" }};
    const shown = try printedForSteps(gpa, &.{
        .{ .piece = .{ .reasoning = "counting on my fingers" } },
        .{ .piece = .{ .text = "42" } },
        .{ .event = .{ .message = .{ .role = .assistant, .content = &content } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("42\n", shown);
}

test "a turn that only reasoned prints nothing at all, and not a blank line" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
        .{ .tool_use = .{ .call_id = "toolu_1", .tool = "list_directory", .arguments = "{}" } },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("", shown);
}

test "a turn that said something keeps the newline that closes it" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
        .{ .text = "I will list the files." },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings("I will list the files.\n", shown);
}

test "a reasoning only turn ahead of a tool call leaves one blank line and not two" {
    const gpa = testing.allocator;
    const thinking = [_]chock_proto.event.ContentPart{
        .{ .reasoning = .{ .text = "weighing the approach", .signature = "SIG==" } },
    };
    const answer = [_]chock_proto.event.ContentPart{.{ .text = "There are 4 entries." }};
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .assistant, .content = &thinking } },
        .{ .tool_call = .{ .call_id = "toolu_1", .tool = "list_directory", .arguments = "{\"path\":\".\"}" } },
        .{ .tool_result = .{
            .call_id = "toolu_1",
            .output = "README.md",
            .is_error = false,
            .truncated = false,
        } },
        .{ .message = .{ .role = .assistant, .content = &answer } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        \\
        \\$ list_directory {"path":"."}
        \\README.md
        \\There are 4 entries.
        \\
    , shown);
}

test "a user's own message is still not echoed, whatever the newline rule does" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{.{ .text = "list the files" }};
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .user, .content = &content } },
    });
    defer gpa.free(shown);
    try testing.expectEqualStrings("", shown);
}

test "a compaction says so on the terminal, and says the log kept everything" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .compaction = .{
            .summary = "the parser work is half done",
            .from_id = 12,
            .through_id = 900,
            .kept_ranges = &.{},
            .model_alias = "local",
        } },
    });
    defer gpa.free(shown);

    try testing.expect(std.mem.indexOf(u8, shown, "folded into a summary") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "local") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "still in the session log") != null);
    try testing.expect(std.mem.indexOf(u8, shown, "the parser work") == null);
}

test "what the harness tells the model reaches the user too" {
    const gpa = testing.allocator;
    const content = [_]chock_proto.event.ContentPart{
        .{ .text = "[chock] Your context holds 40000 tokens of the 65536 this model can take" },
    };
    const shown = try printedFor(gpa, &.{
        .{ .message = .{ .role = .system, .content = &content } },
    });
    defer gpa.free(shown);

    try testing.expect(std.mem.indexOf(u8, shown, "40000 tokens") != null);
}

test "a whole plan update is one row, and it names the step being worked on" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .done },
            .{ .id = "s2", .subject = "write the command", .status = .in_progress },
            .{ .id = "s3", .subject = "measure it on Darwin", .status = .pending, .blocked_by = "s2" },
            .{ .id = "s4", .subject = "write the tests", .status = .pending },
        } } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: plan: 1 of 4 done, now on \"write the command\"\n",
        shown,
    );
}

test "a step starting work moves no count and is still reported by name" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .pending },
            .{ .id = "s2", .subject = "write the command", .status = .pending },
        } } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s2", .subject = "", .status = .in_progress }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: plan: 0 of 2 done\n" ++
            "\nchock: plan: 0 of 2 done, now on \"write the command\"\n",
        shown,
    );
}

test "a step given up keeps a row of its own, once, and rides the summary after" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .plan_update = .{ .steps = &.{
            .{ .id = "s1", .subject = "read the fold", .status = .done },
            .{ .id = "s2", .subject = "write the command", .status = .pending },
            .{ .id = "s3", .subject = "measure it on Darwin", .status = .pending },
        } } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s3", .subject = "", .status = .abandoned }} } },
        .{ .plan_update = .{ .steps = &.{.{ .id = "s3", .subject = "", .status = .abandoned }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, shown, "was given up"));
    try testing.expect(std.mem.indexOf(
        u8,
        shown,
        "chock: plan step s3 was given up: measure it on Darwin\n",
    ) != null);
    try testing.expect(std.mem.endsWith(u8, shown, "\nchock: plan: 1 of 3 done, 1 given up\n"));
}

test "a promise the agent makes is printed as it is made, with the reason it gave" {
    const gpa = testing.allocator;
    const shown = try printedFor(gpa, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "net.fetch",
            .ceiling = .deny,
            .reason = "this task reads local files only",
        }} } },
    });
    defer gpa.free(shown);

    try testing.expectEqualStrings(
        "\nchock: the agent promised net.fetch at most deny: this task reads local files only\n",
        shown,
    );

    const newer = try printedFor(gpa, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "git.*",
            .ceiling = .{ .unknown = "ask_two_people" },
            .reason = "",
        }} } },
    });
    defer gpa.free(newer);
    try testing.expectEqualStrings("\nchock: the agent promised git.* at most ask_two_people\n", newer);
}

const RecordingToolRunner = struct {
    context: *const chock_core.tools.Context,
    tool_env: *const std.process.Environ.Map,
    calls: usize = 0,
    last_store_paths: []const []const u8 = &.{},
    last_path: []const u8 = "",

    fn runner(self: *RecordingToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = action;
        _ = io;
        const self: *RecordingToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_store_paths = self.context.store_paths;
        self.last_path = self.tool_env.get("PATH") orelse "";
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "ran"),
            .is_error = false,
            .truncated = false,
        };
    }
};

test "a program taken into the toolchain is mounted by the next tool call, and not by the one before" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa-coreutils/bin");

    var context = chock_core.tools.Context{ .store_paths = &.{"/nix/store/aaa-coreutils"} };
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    try mounts.start(context.store_paths);
    const runner = provisioning.runner();

    const call = chock_proto.event.ToolCall{
        .call_id = "c1",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"rg\"]}",
    };

    const before = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(before.call_id);
    gpa.free(before.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/aaa-coreutils/bin", recorder.last_path);

    const store_paths = [_][]const u8{
        "/nix/store/bbb-ripgrep",
        "/nix/store/ccc-pcre2",
    };
    const bin_dirs = [_][]const u8{"/nix/store/bbb-ripgrep/bin"};
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &bin_dirs,
        .store_paths = &store_paths,
    });

    const after = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(after.call_id);
    gpa.free(after.output);
    try std.testing.expectEqual(@as(usize, 3), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/aaa-coreutils", recorder.last_store_paths[0]);
    try std.testing.expectEqualStrings("/nix/store/ccc-pcre2", recorder.last_store_paths[2]);
    try std.testing.expectEqualStrings(
        "/nix/store/bbb-ripgrep/bin:/nix/store/aaa-coreutils/bin",
        recorder.last_path,
    );

    try std.testing.expectEqual(@as(usize, 2), recorder.calls);
}

test "what a build produced is mounted by the next tool call, and not by the one before" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa-devshell/bin");

    var context = chock_core.tools.Context{ .store_paths = &.{"/nix/store/aaa-devshell"} };
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    try mounts.start(context.store_paths);

    var nix_build = NixBuildToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    var provisioning = ProvisionToolRunner{
        .inner = nix_build.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    const runner = provisioning.runner();

    const call = chock_proto.event.ToolCall{
        .call_id = "c1",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"myproject\"]}",
    };

    const before = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(before.call_id);
    gpa.free(before.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.last_store_paths.len);

    const closure = [_][]const u8{ "/nix/store/aaa-devshell", "/nix/store/bbb-myproject" };
    try mounts.adopt(.{
        .program = "/work#packages.x86_64-linux.default",
        .installable = "/work#packages.x86_64-linux.default",
        .bin_dirs = &.{"/nix/store/bbb-myproject/bin"},
        .store_paths = &closure,
    });

    const after = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(after.call_id);
    gpa.free(after.output);

    try std.testing.expectEqual(@as(usize, 2), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/bbb-myproject", recorder.last_store_paths[1]);
    try std.testing.expectEqualStrings(
        "/nix/store/bbb-myproject/bin:/nix/store/aaa-devshell/bin",
        recorder.last_path,
    );
    try std.testing.expectEqual(@as(usize, 2), recorder.calls);
}

test "a host a Nix build would fetch from is named under nix.net.build, labels reversed" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitAll(arena, &.{.{
        .subject = "b-src.drv",
        .url = "https://files.example.com/src.tar.gz",
        .host = "files.example.com",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.build.com.example.files.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, said, "net.connect") == null);
    try std.testing.expect(std.mem.indexOf(u8, said, "b-src.drv") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "files.example.com") != null);

    const hostile = (try gate.gate().permitAll(arena, &.{.{
        .subject = "c-src.drv",
        .url = "https://evil.com.example.files/x",
        .host = "evil.com.example.files",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, hostile, "nix.net.build.files.example.com.evil.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, hostile, "nix.net.build.com.example.") == null);

    const unnameable = (try gate.gate().permitAll(arena, &.{.{
        .subject = "d-src.drv",
        .url = "https://a_b/x",
        .host = "a_b",
        .port = 443,
    }})).refused;
    try std.testing.expect(std.mem.indexOf(u8, unnameable, "nix.net") == null);
    try std.testing.expect(std.mem.indexOf(u8, unnameable, "d-src.drv") != null);
}

test "an input fetch is named under nix.net.eval, and the same host reads differently in each phase" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var input_gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .kind = .flake_input,
    };

    const said = (try input_gate.gate().permitAll(arena, &.{.{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.build.") == null);
}

test "a build that fetches with no url is asked under fixed segments, and the words name it" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.aarch64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitOpaque(arena, &.{
        "chock-0.1.0-zig-deps.drv",
        "furo-web-2025.12.19-npm-deps.drv",
    })).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.build.opaque") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "zig-deps") == null);
    try std.testing.expect(std.mem.indexOf(u8, said, "net.connect") == null);
    try std.testing.expectEqualStrings("nix.net.build.opaque", NixFetchGate.opaque_action);
}

test "a flake input host is asked of the policy table at startup, and ask is off there" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allowing = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.eval.com.github.api.443", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );
    var gate = StartupFetchGate{
        .policy = allowing,
        .chain = &.{"agent"},
        .agent_kind = "agent",
        .model = "test-model",
    };
    const wanted = chock_nix.fetch.Fetch{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    };
    try std.testing.expect(try gate.gate().permitAll(arena, &.{wanted}) == .permitted);

    const quiet = try chock_policy.table.Table.parse(arena, ".{}", null);
    var silent = StartupFetchGate{
        .policy = quiet,
        .chain = &.{"agent"},
        .agent_kind = "agent",
        .model = "test-model",
    };
    const said = (try silent.gate().permitAll(arena, &.{wanted})).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "nixpkgs") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null);
}

test "a startup refusal is not a permanent no, and a build asks about the input it wanted" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var input_gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.aarch64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .kind = .flake_input,
    };
    const wanted = chock_nix.fetch.Fetch{
        .subject = "flakever",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    };

    const said = (try input_gate.gate().permitAll(arena, &.{wanted})).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "flake input flakever") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "while it builds") == null);

    const refusal = try chock_nix.inputs.missingRefusal(
        gpa,
        "/work#packages.aarch64-linux.default",
        said,
        &.{wanted},
    );
    defer gpa.free(refusal);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "443 The inputs") == null);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "flakever from api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "ask the user") == null);
}

test "a build whose inputs arrived at startup never reaches the question" {
    var budget: chock_nix.build.Budget = .{};
    var nowhere = NowhereWriter{};
    var writing = chock_nix.build.Writing{
        .writer = nowhere.writer(),
        .budget = &budget,
        .fetched_paths = &.{"/nix/store/aaaa-source"},
    };
    const seam = writing.seam();

    try std.testing.expect(try seam.vtable.is_valid_path.?(seam.context, "/nix/store/aaaa-source"));
    try std.testing.expect(!try seam.vtable.is_valid_path.?(seam.context, "/nix/store/bbbb-source"));
}

const NowhereWriter = struct {
    fn writer(self: *NowhereWriter) chock_nix.build.StoreWriter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: chock_nix.build.StoreWriter.VTable = .{ .add_object = addObject };

    fn addObject(
        _: *anyopaque,
        allocator: std.mem.Allocator,
        object: chock_nix.backend.AddObject,
    ) anyerror![]u8 {
        return allocator.dupe(u8, object.expectedPath());
    }
};

test "nix_build builds this project and refuses a flake reference that is not it" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work/sub");
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    const work = try std.fs.path.join(gpa, &.{ base, "work" });
    defer gpa.free(work);
    const sub = try std.fs.path.join(gpa, &.{ base, "work", "sub" });
    defer gpa.free(sub);
    const sibling = try std.fs.path.join(gpa, &.{ base, "workspace" });
    defer gpa.free(sibling);
    const climbs = try std.fs.path.join(gpa, &.{ base, "work", "..", "workspace" });
    defer gpa.free(climbs);

    try std.testing.expect(isWorkspaceFlake(std.testing.io, work, work));
    try std.testing.expect(isWorkspaceFlake(std.testing.io, work, sub));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, sibling));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, climbs));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, "github:NixOS/nixpkgs"));

    const said = try foreignFlakeRefusal(gpa, "github:NixOS/nixpkgs");
    defer gpa.free(said);
    try std.testing.expect(std.mem.indexOf(u8, said, "github:NixOS/nixpkgs") != null);
}

test "a program out of a build asks under exec.nix.store, and the dev shell's own still asks under exec.devshell" {
    const startup_closure = [_][]const u8{"/nix/store/aaa-devshell"};

    var buffer: [chock_core.tools.Tool.max_action_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(
        "exec.devshell.aaa-devshell.bin.zig",
        chock_core.tools.Tool.run_command.actionInto(
            &buffer,
            "/nix/store/aaa-devshell/bin/zig",
            "",
            &startup_closure,
        ).?,
    );

    var built_buffer: [chock_core.tools.Tool.max_action_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(
        "exec.nix.store.bbb-myproject.bin.myproject",
        chock_core.tools.Tool.run_command.actionInto(
            &built_buffer,
            "/nix/store/bbb-myproject/bin/myproject",
            "",
            &startup_closure,
        ).?,
    );
}

test "a session that cannot provision refuses the call and names no package manager as a way out" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };

    const result = try provisioning.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"ripgrep\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "cannot add one") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "apt") != null);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}

fn testNixEvalRunner(
    inner: chock_core.Loop.ToolRunner,
    root: []const u8,
    caps: chock_policy.nix.Resolved,
) NixEvalToolRunner {
    return .{ .inner = inner, .settings = .{ .workspace_root = root, .caps = caps } };
}

const default_nix_caps = chock_policy.nix.Resolved{
    .max_object_bytes = chock_policy.nix.default_max_object_bytes,
    .max_session_bytes = chock_policy.nix.default_max_session_bytes,
};

fn evaluateThrough(
    gpa: std.mem.Allocator,
    runner: *NixEvalToolRunner,
    expression: []const u8,
) !chock_proto.event.ToolResult {
    const arguments = try std.json.Stringify.valueAlloc(
        gpa,
        .{ .expression = expression },
        .{},
    );
    defer gpa.free(arguments);
    return runner.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "nix_eval",
        .arguments = arguments,
    }, "");
}

test "an expression is evaluated in this process and the rendered value reaches the model" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval, "{ a = 1; b = \"two\"; }");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expectEqualStrings("{ a = 1; b = \"two\"; }", result.output);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}

test "a derivation answers its derivation path, and says that nothing was built" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval,
        \\derivation { name = "x"; builder = "/bin/sh"; system = "x86_64-linux"; }
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.output,
        "/nix/store/97qlv6h78lxlm9zc8849ahsbcklhsi2y-x.drv",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "is a derivation") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "never builds") != null);
}

test "import from derivation is refused, and the refusal names the derivation" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval,
        \\import (derivation { name = "y"; builder = "/bin/sh"; system = "x86_64-linux"; })
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "-y.drv") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "drvPath") != null);
}

test "an expression that reads a path outside the workspace is refused" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var file = try tmp.dir.createFile(std.testing.io, "note.txt", .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, "hello");
    }
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(std.testing.io, &root_buffer)];

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), root, default_nix_caps);

    const inside = try std.fmt.allocPrint(gpa, "builtins.readFile {s}/note.txt", .{root});
    defer gpa.free(inside);
    const read = try evaluateThrough(gpa, &nix_eval, inside);
    defer gpa.free(read.call_id);
    defer gpa.free(read.output);
    try std.testing.expect(!read.is_error);
    try std.testing.expectEqualStrings("\"hello\"", read.output);

    const outside = try evaluateThrough(gpa, &nix_eval, "builtins.readFile /etc/hostname");
    defer gpa.free(outside.call_id);
    defer gpa.free(outside.output);
    try std.testing.expect(outside.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outside.output, root) != null);
}

test "the object cap a project names reaches the driver an evaluation answers through" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = std.testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = std.testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_object_bytes = \"4KiB\" } }");
    }
    {
        var file = try config_tmp.dir.createFile(io, chock_policy.limits.operator_file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_session_bytes = \"8MiB\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = try resolveNixCaps(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    );
    try std.testing.expectEqual(@as(u64, 4 << 10), resolved.max_object_bytes);
    try std.testing.expectEqual(@as(u64, 8 << 20), resolved.max_session_bytes);

    const settings = NixEval{ .workspace_root = "/nowhere", .caps = resolved };
    var driver = settings.driverFor(gpa);
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 4 << 10), driver.max_object_bytes);

    const quiet = NixEval{ .workspace_root = "/nowhere", .caps = default_nix_caps };
    var quiet_driver = quiet.driverFor(gpa);
    defer quiet_driver.deinit();
    try std.testing.expectEqual(
        chock_nix.backend.default_max_object_bytes,
        quiet_driver.max_object_bytes,
    );
}

test "nix_eval answers through a store that takes no object, so it writes nothing to the host store" {
    const gpa = std.testing.allocator;

    const settings = NixEval{ .workspace_root = "/nowhere", .caps = default_nix_caps };
    var driver = settings.driverFor(gpa);
    defer driver.deinit();
    try std.testing.expect(driver.seam.vtable.add_object == null);
    try std.testing.expect(driver.seam.vtable.build_paths == null);

    try std.testing.expect(driver.seam.vtable.read_file == null);
}

test "a nix block that does not parse stops the session rather than evaluating under another number" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = std.testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = std.testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_object_bytes = \"50%\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    try std.testing.expectError(error.Reported, resolveNixCaps(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    ));

    try std.testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "max_object_bytes") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "50%") != null);
}

test "a session that cannot evaluate refuses the call and never says it evaluated" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = NixEvalToolRunner{ .inner = recorder.runner(), .settings = null };

    const result = try evaluateThrough(gpa, &nix_eval, "1 + 1");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expectEqualStrings(nix_eval_is_off, result.output);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);

    const other = try nix_eval.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c2",
        .tool = "read_file",
        .arguments = "{\"path\":\"a\"}",
    }, "");
    defer gpa.free(other.call_id);
    defer gpa.free(other.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.calls);
}

test "the tool is offered only to a session that can evaluate" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const without = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
    });
    for (without) |def| try std.testing.expect(!std.mem.eql(u8, def.name, "nix_eval"));

    const with = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
        .nix_eval = true,
    });
    var saw = false;
    for (with) |def| {
        if (std.mem.eql(u8, def.name, "nix_eval")) saw = true;
    }
    try std.testing.expect(saw);
}

test "asking twice for the same program builds nothing the second time" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa/bin");

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = .{
            .nix_program = "/nowhere/nix",
            .nix_store_program = null,
            .registry = "nixpkgs",
            .root_dir = null,
        },
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &.{},
        .store_paths = &.{},
    });

    const result = try provisioning.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"ripgrep\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "already in this session") != null);
}

test "the policy key is the broker's own nix.build, and a project that said nothing cannot provision" {
    try std.testing.expectEqualStrings("nix.build", provision_action);

    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        try provisionDecision(arena, empty, &.{}, "main", "a-model"),
    );

    const allowed = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "nix.build", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allowed);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        try provisionDecision(arena, allowed, &.{}, "main", "a-model"),
    );

    const child_only = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .agent_kind = "reviewer", .action = "nix.build", .decision = .allow },
        \\    .{ .agent_kind = "main", .action = "nix.build", .decision = .deny },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, child_only);
    const chain = [_]chock_proto.event.SpawnLink{.{ .agent_kind = "main", .reason = "review it" }};
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        try provisionDecision(arena, child_only, &chain, "reviewer", "a-model"),
    );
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

test "the mode comes from chock.zon and the table above it, and nothing configured merges" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expectEqualStrings("workspace.integrate", chock_policy.apply.integrate_action);

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);

    const silent = try applyModeFor(arena, io, root, empty, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, .merge), silent.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, silent.decision);
    try std.testing.expectEqualStrings("", said.err());

    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .land = .merge },
        chosenLanding(gpa, io, silent.mode, null),
    );

    const zon_path = try std.fs.path.join(arena, &.{ root, "chock.zon" });
    var file = try std.Io.Dir.createFileAbsolute(io, zon_path, .{});
    try file.writeStreamingAll(io, ".{ .apply = .{ .mode = .merge } }\n");
    file.close(io);

    const asked = try applyModeFor(arena, io, root, empty, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, .merge), asked.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, asked.decision);
    try std.testing.expectEqualStrings("", said.err());

    said.clear();
    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = chock_policy.apply.integrate_action, .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(arena, ".{}", &org_rules, null);
    defer chock_policy.table.Table.destroy(arena, under_org);

    const refused = try applyModeFor(arena, io, root, under_org, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, null), refused.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, refused.decision);
    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .none = .policy_refused },
        chosenLanding(gpa, io, refused.mode, null),
    );
    try std.testing.expectEqual(chock_policy.apply.Mode.merge, refused.asked_for);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "workspace.integrate") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "merge") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") == null);

    said.clear();
    const child_only = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .agent_kind = "reviewer", .action = "workspace.integrate", .decision = .deny },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, child_only);
    const chain = [_]chock_proto.event.SpawnLink{.{ .agent_kind = "main", .reason = "review it" }};
    const child = try applyModeFor(arena, io, root, child_only, &chain, "reviewer", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, null), child.mode);
    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .none = .policy_refused },
        chosenLanding(gpa, io, child.mode, null),
    );
}

test "only a landing word moves a branch, whichever way the answer arrived" {
    const gpa = std.testing.allocator;

    for ([_][]const u8{ "merge", "rebase", "squash" }) |word| {
        const said = try gpa.dupe(u8, word);
        defer gpa.free(said);
        try std.testing.expectEqualStrings(
            word,
            landingFor(.{ .answered = said }).?.wireName(),
        );
    }

    const padded = try gpa.dupe(u8, " merge\r\n");
    defer gpa.free(padded);
    try std.testing.expectEqual(chock_policy.apply.Landing.merge, landingFor(.{ .answered = padded }));

    const nonsense = try gpa.dupe(u8, "yes please");
    defer gpa.free(nonsense);
    const Landing = chock_policy.apply.Landing;
    try std.testing.expectEqual(@as(?Landing, null), landingFor(.{ .answered = nonsense }));
    for ([_]chock_core.ask.Answer{ .declined, .nobody, .timed_out, .stopped }) |none| {
        try std.testing.expectEqual(@as(?Landing, null), landingFor(none));
    }
    const old_word = try gpa.dupe(u8, "ref");
    defer gpa.free(old_word);
    try std.testing.expectEqual(@as(?Landing, null), landingFor(.{ .answered = old_word }));
    for (landing_options) |option| {
        try std.testing.expect(!std.mem.eql(u8, "ref", option));
    }
}

test "a session with nobody at the keyboard never lands the work on a branch by itself" {
    const io = std.testing.io;
    const nobody = chosenLanding(std.testing.allocator, io, .ask, null);
    try std.testing.expectEqual(@as(?chock_policy.apply.Landing, null), nobody.landing());
    try std.testing.expectEqual(chock_broker.integrate.Reason.nobody_answered, nobody.none);

    const refused = chosenLanding(std.testing.allocator, io, null, null);
    try std.testing.expectEqual(@as(?chock_policy.apply.Landing, null), refused.landing());
    try std.testing.expectEqual(chock_broker.integrate.Reason.policy_refused, refused.none);

    for ([_]chock_policy.apply.Mode{ .merge, .rebase, .squash }) |mode| {
        try std.testing.expectEqualStrings(
            mode.wireName(),
            chosenLanding(std.testing.allocator, io, mode, null).landing().?.wireName(),
        );
    }
}

test "the log says which sandbox one attempt ran under, and it says it either way" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const dir = buffer[0..len];

    const id = "01JQ" ++ @as([22]u8, @splat('C'));
    const attempt = "01JQ" ++ @as([22]u8, @splat('D'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    try recordSandbox(gpa, io, store, attempt, .{ .decision = .ask, .rule = .strict });
    try recordSandbox(gpa, io, store, attempt, .{ .decision = .allow, .rule = .relaxed });

    const text = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, text, "sandbox.open") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"write_execute\":\"strict\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"write_execute\":\"relaxed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, attempt) != null);
}

test "a project with no devices block builds no seam, no host, and names no tree" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);

    const wiring = try devicesFor(arena, gpa, std.testing.io, empty, &.{}, "main", "a-model", null);
    try std.testing.expectEqual(@as(?*DevicePolicySeam, null), wiring.seam);
    try std.testing.expectEqual(@as(?*chock_core.devices.HostSource, null), wiring.host);
    try std.testing.expectEqual(@as(?chock_net.DeviceTree, null), wiring.device_tree);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, log_path, arena, .limited(1 << 20));
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, text, "device.exposed"));
}

test "a named device whose rule says allow reaches the sandbox config" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allowed = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\    .{ .action = "device.*", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allowed);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, allowed, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    const seam = wiring.seam.?;
    try std.testing.expectEqual(chock_policy.table.Decision.allow, seam.decisionFor("device.usb.1d50.6018"));
    try std.testing.expect(seam.seam().permitted("device.usb.1d50.6018"));

    if (palisade.Sandbox.expresses.device_passthrough) {
        try std.testing.expect(wiring.host != null);
        try std.testing.expectEqualStrings("/dev", wiring.device_tree.?.host);
        try std.testing.expectEqualStrings("/.chock-device-tree", wiring.device_tree.?.inside);
    } else {
        try std.testing.expectEqual(@as(?*chock_core.devices.HostSource, null), wiring.host);
        try std.testing.expectEqual(@as(?chock_net.DeviceTree, null), wiring.device_tree);
    }

    try std.testing.expect(!seam.seam().permitted("device.usb.dead.beef"));
}

test "a named device with no policy rule answers ask, is refused, and says to write a rule" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(std.testing.io, gpa);
    defer said.stop(std.testing.io);

    const no_rule = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, no_rule);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.tty.serial.DF62585783282137" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, no_rule, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    const seam = wiring.seam.?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, seam.decisionFor("device.tty.serial.DF62585783282137"));
    try std.testing.expect(!seam.seam().permitted("device.tty.serial.DF62585783282137"));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);

    try std.testing.expect(std.mem.indexOf(u8, said.err(), "device.tty.serial.DF62585783282137") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "policy.rules") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "allow") != null);
}

test "an org bundle that denies a device wins even when the project itself allows it" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\} } }
    , &org_rules, null);
    defer chock_policy.table.Table.destroy(arena, under_org);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, under_org, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    try std.testing.expectEqual(chock_policy.table.Decision.deny, wiring.seam.?.decisionFor("device.usb.1d50.6018"));
    try std.testing.expect(!wiring.seam.?.seam().permitted("device.usb.1d50.6018"));
}

test "the device.exposed event records what was actually enforced, not what was asked for" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, table);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
        .{ .action = "device.tty.serial.DF62585783282137" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, table, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    var said: tty.Capture = undefined;
    said.start(std.testing.io, gpa);
    defer said.stop(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);

    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, log_path, arena, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, text, "device.exposed") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"action\":\"device.usb.1d50.6018\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"action\":\"device.tty.serial.DF62585783282137\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"ask\"") != null);

    const enforced_true = std.mem.indexOf(u8, text, "\"enforced\":true") != null;
    try std.testing.expectEqual(palisade.Sandbox.expresses.device_passthrough, enforced_true);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"enforced\":false") != null);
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

const GateWaiter = struct {
    gpa: std.mem.Allocator,
    store: chock_proto.storage.Storage,
    locked: *chock_core.arbiter.Locked,
    now_ms: i64 = 1_700_000_000_000,
    waits: usize = 0,
    answered: bool = false,

    fn waiter(self: *GateWaiter) chock_broker.Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_broker.Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = io;
        const self: *GateWaiter = @ptrCast(@alignCast(ptr));
        return self.now_ms;
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) chock_broker.Broker.Waiter.Wake {
        const self: *GateWaiter = @ptrCast(@alignCast(ptr));
        self.waits += 1;
        if (!self.answered) {
            self.answered = true;
            if (chock_broker.Broker.openRequest(self.gpa, io, self.store) catch null) |id| {
                if (gateRequestAction(self.gpa, io, self.store, id) catch null) |owned| {
                    defer self.gpa.free(owned);
                    _ = self.locked.append(self.gpa, io, .{ .approval_response = .{
                        .request_id = id,
                        .decision = .approved_by_user_for_session,
                        .responder = "tester",
                        .action = owned,
                    } }, self.now_ms) catch {};
                }
            }
        }
        self.now_ms += @intCast(budget_ms);
        return .slept;
    }
};

fn gateRequestAction(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    id: u64,
) !?[]u8 {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.id != id) continue;
        if (parsed.value.event != .approval_request) continue;
        return try gpa.dupe(u8, parsed.value.event.approval_request.action);
    }
    return null;
}

fn gateCountApprovalRequests(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !usize {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var count: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .approval_request) count += 1;
    }
    return count;
}

fn gateGrantServedResponses(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
) ![]chock_proto.event.ApprovalResponse {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found: std.ArrayList(chock_proto.event.ApprovalResponse) = .empty;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_response) continue;
        const response = parsed.value.event.approval_response;
        if (response.request_id != 0) continue;
        try found.append(gpa, .{
            .request_id = response.request_id,
            .decision = response.decision,
            .responder = try gpa.dupe(u8, response.responder),
            .action = try gpa.dupe(u8, response.action),
            .tool_call_id = try gpa.dupe(u8, response.tool_call_id),
        });
    }
    return found.toOwnedSlice(gpa);
}

fn freeGrantServedResponses(gpa: std.mem.Allocator, responses: []chock_proto.event.ApprovalResponse) void {
    for (responses) |one| {
        gpa.free(one.responder);
        gpa.free(one.action);
        gpa.free(one.tool_call_id);
    }
    gpa.free(responses);
}

test "the loop's own tool gate remembers a for-session grant across separate questions" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const ask_the_push = try chock_policy.table.Table.parse(gpa,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "git.push", .decision = .ask },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(gpa, ask_the_push);

    var backing = try chock_proto.storage.Memory.init(gpa, "01GATE");
    const storage = backing.storage();
    defer storage.close(io);

    const ask = chock_broker.Broker.Request{
        .action = "git.push",
        .summary = "push the branch to origin",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the task asked for the change to be published",
        .agent_kind = "main",
        .model_alias = "main",
        .tool = "git",
        .tool_call_id = "call1",
    };

    try std.testing.expectEqual(@as(usize, 0), try gateCountApprovalRequests(gpa, io, storage));

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        foldSession(gpa, io, storage, &session);

        var locked = try storage.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = GateWaiter{ .gpa = gpa, .store = storage, .locked = &locked };
        const broker = chock_broker.Broker{
            .policy = ask_the_push,
            .waiter = waiter.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        const outcome = try broker.request(session.arena.allocator(), io, storage, &locked, ask, null);
        try std.testing.expectEqual(chock_broker.Broker.Outcome.approved_by_user, outcome);
        try std.testing.expectEqual(@as(usize, 1), waiter.waits);
    }
    try std.testing.expectEqual(@as(usize, 1), try gateCountApprovalRequests(gpa, io, storage));
    {
        const served = try gateGrantServedResponses(gpa, io, storage);
        defer freeGrantServedResponses(gpa, served);
        try std.testing.expectEqual(@as(usize, 0), served.len);
    }

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        foldSession(gpa, io, storage, &session);

        var locked = try storage.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = GateWaiter{ .gpa = gpa, .store = storage, .locked = &locked };
        const broker = chock_broker.Broker{
            .policy = ask_the_push,
            .waiter = waiter.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        const outcome = try broker.request(session.arena.allocator(), io, storage, &locked, ask, null);
        try std.testing.expectEqual(chock_broker.Broker.Outcome.approved_by_user, outcome);
        try std.testing.expectEqual(@as(usize, 0), waiter.waits);
    }
    try std.testing.expectEqual(@as(usize, 1), try gateCountApprovalRequests(gpa, io, storage));
    {
        const served = try gateGrantServedResponses(gpa, io, storage);
        defer freeGrantServedResponses(gpa, served);
        try std.testing.expectEqual(@as(usize, 1), served.len);
        try std.testing.expectEqual(
            chock_proto.event.ApprovalDecision.approved_by_user_for_session,
            served[0].decision,
        );
        try std.testing.expectEqualStrings("git.push", served[0].action);
        try std.testing.expectEqualStrings("call1", served[0].tool_call_id);
        try std.testing.expectEqualStrings("", served[0].responder);
    }
}

test "foldSessionSince, resumed across many calls, reaches the same state a single fold would" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01RESUME");
    const storage = backing.storage();
    defer storage.close(io);

    var resumed = chock_proto.state.Session.init(gpa);
    defer resumed.deinit();
    var at: u64 = 0;
    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var locked = try storage.lock(io);
        var i: usize = 0;
        while (i < 10) : (i += 1) {
            _ = try locked.append(gpa, io, .{ .usage = .{ .input_tokens = round * 10 + i } }, 0);
        }
        try locked.unlock(io);
        foldSessionSince(gpa, io, storage, &resumed, &at);
    }

    var whole = chock_proto.state.Session.init(gpa);
    defer whole.deinit();
    foldSession(gpa, io, storage, &whole);

    try std.testing.expectEqual(whole.last_input_tokens, resumed.last_input_tokens);
    try std.testing.expectEqual(whole.spend.turns, resumed.spend.turns);
    try std.testing.expectEqual(whole.spend.input_tokens, resumed.spend.input_tokens);
}

test "a PolicyFold, resumed the piecemeal way SessionArbiter and ToolNetwork keep one, agrees with a full Session fold on everything either caller reads" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01POLICYFOLD");
    const storage = backing.storage();
    defer storage.close(io);

    const grant_action = "net.connect:build-host";

    var resumed = chock_proto.state.PolicyFold.init(gpa);
    defer resumed.deinit();
    var at: u64 = 0;

    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .message = .{
            .role = .user,
            .content = &.{.{ .text = "round text" }},
        } }, 0);
        if (round == 0) {
            const request_id = try locked.append(gpa, io, .{ .approval_request = .{
                .action = grant_action,
                .summary = "reach the build host",
                .detail = "",
                .reason = "",
                .agent_kind = "main",
                .spawn_chain = &.{},
                .timeout_at_ms = 0,
                .tool_call_id = "call1",
            } }, 0);
            _ = try locked.append(gpa, io, .{ .approval_response = .{
                .request_id = request_id,
                .decision = .approved_by_user_for_session,
                .responder = "person",
                .action = grant_action,
                .tool_call_id = "call1",
            } }, 0);
        }
        if (round == 1) {
            _ = try locked.append(gpa, io, .{ .session_spawn = .{
                .child_session = "01CHILD",
                .child_agent_kind = "subagent",
                .reason = "look something up",
                .budget_max_cost = 1.5,
                .budget_currency = "USD",
            } }, 0);
            _ = try locked.append(gpa, io, .{ .usage = .{
                .input_tokens = 500,
                .output_tokens = 100,
                .cost = .{ .known = .{ .value = 0.02, .currency = "USD" } },
            } }, 0);
        }
        if (round == 2) {
            _ = try locked.append(gpa, io, .{ .policy_self = .{
                .restrictions = &.{.{ .action = grant_action, .ceiling = .deny, .reason = "narrowed mid session" }},
                .authorised = false,
            } }, 0);
        }
        try locked.unlock(io);

        foldSessionSince(gpa, io, storage, &resumed, &at);
    }

    var whole = chock_proto.state.Session.init(gpa);
    defer whole.deinit();
    foldSession(gpa, io, storage, &whole);

    try std.testing.expectEqual(
        whole.self_policy.restrictions.items.len,
        resumed.self_policy.restrictions.items.len,
    );
    try std.testing.expectEqualStrings(
        whole.self_policy.restrictions.items[0].action,
        resumed.self_policy.restrictions.items[0].action,
    );
    try std.testing.expectEqual(whole.children.items.len, resumed.children.items.len);
    try std.testing.expectEqualStrings(whole.children.items[0].session, resumed.children.items[0].session);
    try std.testing.expectEqual(whole.spend.turns, resumed.spend.turns);
    try std.testing.expectEqual(whole.spend.input_tokens, resumed.spend.input_tokens);
    try std.testing.expect(whole.grants.get(grant_action, true) == null);
    try std.testing.expect(resumed.grants.get(grant_action, true) == null);

    try std.testing.expectEqual(@as(usize, 3), whole.context.items.len);
}

test "a mid session restrict_self invalidates a remembered grant on the very next question, and a cache that never refolds does not see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NARROW");
    const storage = backing.storage();
    defer storage.close(io);

    const action = "git.push";
    var scope_buffer: [chock_proto.state.SessionGrants.scope_buffer_bytes]u8 = undefined;
    const scope = chock_proto.state.SessionGrants.resolveScope(&scope_buffer, "", "push the branch to origin", "");

    var locked = try storage.lock(io);
    const request_id = try locked.append(gpa, io, .{ .approval_request = .{
        .action = action,
        .summary = "push the branch to origin",
        .detail = "",
        .reason = "",
        .agent_kind = "main",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    } }, 0);
    _ = try locked.append(gpa, io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = .approved_by_user_for_session,
        .responder = "person",
        .action = action,
        .tool_call_id = "call1",
    } }, 0);
    try locked.unlock(io);

    var stale = chock_proto.state.Session.init(gpa);
    defer stale.deinit();
    var stale_at: u64 = 0;
    foldSessionSince(gpa, io, storage, &stale, &stale_at);
    try std.testing.expect(stale.grants.getScoped(action, scope, true) != null);

    var live = chock_proto.state.Session.init(gpa);
    defer live.deinit();
    var live_at: u64 = 0;
    foldSessionSince(gpa, io, storage, &live, &live_at);
    try std.testing.expect(live.grants.getScoped(action, scope, true) != null);

    var locked2 = try storage.lock(io);
    _ = try locked2.append(gpa, io, .{ .policy_self = .{
        .restrictions = &.{.{ .action = action, .ceiling = .deny, .reason = "narrowed mid session" }},
        .authorised = false,
    } }, 0);
    try locked2.unlock(io);

    try std.testing.expect(stale.grants.getScoped(action, scope, true) != null);

    foldSessionSince(gpa, io, storage, &live, &live_at);
    try std.testing.expect(live.grants.getScoped(action, scope, true) == null);
}

test "a promise a parent made binds its subagents, out of the parent's own log" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buffer[0..try tmp.dir.realPath(io, &dir_buffer)];

    const grandparent = "01JQ" ++ @as([22]u8, @splat('A'));
    const parent = "01JQ" ++ @as([22]u8, @splat('B'));

    const Writer = struct {
        fn write(
            allocator: std.mem.Allocator,
            inner_io: std.Io,
            at: []const u8,
            id: []const u8,
            parent_id: []const u8,
            events: []const chock_proto.event.Event,
        ) !void {
            const path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}.jsonl", .{ at, id }, 0);
            defer allocator.free(path);
            const log = try chock_proto.log.Log.open(inner_io, path, id);
            var backing = chock_proto.storage.JsonLines{ .log = log };
            const store = backing.storage();
            defer store.close(inner_io);
            var locked = try store.lock(inner_io);
            _ = try locked.append(allocator, inner_io, .{ .session_start = .{
                .agent_kind = "main",
                .model_alias = "main",
                .parent_session = parent_id,
            } }, 1);
            for (events, 2..) |one, time| {
                _ = try locked.append(allocator, inner_io, one, @intCast(time));
            }
            try locked.unlock(inner_io);
        }
    };

    try Writer.write(gpa, io, dir, grandparent, "", &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "workspace.apply",
            .ceiling = .deny,
            .reason = "the user asked for a read only review",
        }} } },
    });
    try Writer.write(gpa, io, dir, parent, grandparent, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "net.fetch",
            .ceiling = .ask,
            .reason = "no network without a person",
        }} } },
    });

    var child = chock_proto.state.Session.init(gpa);
    defer child.deinit();
    try child.apply(.{ .id = 1, .session = "01CHILD", .time_ms = 1, .event = .{ .policy_self = .{
        .restrictions = &.{.{
            .action = "git.push",
            .ceiling = .deny,
            .reason = "nothing leaves this machine",
        }},
    } } });

    const promised = try promisesFor(gpa, arena, io, dir, parent, &child);
    try std.testing.expectEqual(@as(usize, 3), promised.len);

    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "workspace.apply"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        chock_policy.ratchet.ceilingFor(promised, "net.fetch"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "git.push"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(promised, "nix.build"),
    );

    const alone = try promisesFor(gpa, arena, io, dir, "", &child);
    try std.testing.expectEqual(@as(usize, 1), alone.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(alone, "workspace.apply"),
    );

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const gone = "01JQ" ++ @as([22]u8, @splat('Z'));
    const missing = try promisesFor(gpa, arena, io, dir, gone, &child);
    try std.testing.expectEqual(@as(usize, 1), missing.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(missing, "git.push"),
    );
    try std.testing.expect(std.mem.indexOf(u8, said.err(), gone) != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "may not be applied") != null);

    said.clear();
    const bad = try promisesFor(gpa, arena, io, dir, "../../etc", &child);
    try std.testing.expectEqual(@as(usize, 1), bad.len);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "not a session identifier") != null);
    try std.testing.expectEqualStrings("", said.out());
}

const tree_child_path = @import("tree_child_path").tree_child_path;

test "a promise a grandparent made binds a grandchild of a tree that really ran" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_dir = dir_buffer[0..try tmp.dir.realPath(io, &dir_buffer)];
    try tmp.dir.createDir(io, "project", .default_dir);
    try tmp.dir.createDir(io, "sessions", .default_dir);

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{root_dir});
    const dir = try std.fmt.allocPrint(arena, "{s}/sessions", .{root_dir});

    const root_session = "01JQ" ++ @as([22]u8, @splat('A'));
    try runTreeAgent(arena, io, project, dir, root_session,
        \\promise workspace.apply deny the user asked for a read only review
        \\spawn coder
        \\> promise net.fetch ask no network without a person
        \\> spawn worker
        \\> > promise git.push deny nothing leaves this machine
        \\> > say I read the parser
    );

    var top = chock_proto.state.Session.init(gpa);
    defer top.deinit();
    try std.testing.expect(foldSessionById(gpa, io, dir, root_session, &top));
    try std.testing.expectEqual(@as(usize, 1), top.children.items.len);

    var middle = chock_proto.state.Session.init(gpa);
    defer middle.deinit();
    const middle_id = try arena.dupe(u8, top.children.items[0].session);
    try std.testing.expect(foldSessionById(gpa, io, dir, middle_id, &middle));
    try std.testing.expectEqual(@as(usize, 1), middle.children.items.len);

    var bottom = chock_proto.state.Session.init(gpa);
    defer bottom.deinit();
    const bottom_id = try arena.dupe(u8, middle.children.items[0].session);
    try std.testing.expect(foldSessionById(gpa, io, dir, bottom_id, &bottom));
    try std.testing.expect(session_paths.isValidId(middle_id));
    try std.testing.expect(session_paths.isValidId(bottom_id));
    try std.testing.expectEqualStrings(middle_id, bottom.parent_session);

    const promised = try promisesFor(gpa, arena, io, dir, bottom.parent_session, &bottom);
    try std.testing.expectEqual(@as(usize, 3), promised.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "workspace.apply"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        chock_policy.ratchet.ceilingFor(promised, "net.fetch"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "git.push"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(promised, "nix.build"),
    );

    const at_the_middle = try promisesFor(gpa, arena, io, dir, middle.parent_session, &middle);
    try std.testing.expectEqual(@as(usize, 2), at_the_middle.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(at_the_middle, "git.push"),
    );
    const alone = try promisesFor(gpa, arena, io, dir, "", &bottom);
    try std.testing.expectEqual(@as(usize, 1), alone.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(alone, "workspace.apply"),
    );
}

fn runTreeAgent(
    arena: std.mem.Allocator,
    io: std.Io,
    project: []const u8,
    dir: []const u8,
    session: []const u8,
    task: []const u8,
) !void {
    const prepared = chock_core.subagent.Prepared{
        .child_session = try arena.dupe(u8, session),
        .log_path = try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ dir, session }),
        .scratchpad_path = try arena.dupe(u8, ""),
    };
    const argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = tree_child_path,
        .project_root = project,
        .parent_session = "",
    }, .{
        .agent_kind = "main",
        .task = task,
        .reason = chock_core.subagent.reasonFor(task),
    }, prepared);

    var env = try std.testing.environ.createMap(arena);
    defer env.deinit();
    try env.put("CHOCK_TEST_SESSION_DIR", dir);

    var child = try std.process.spawn(io, .{
        .argv = argv,
        .environ_map = &env,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    _ = child.wait(io) catch {};
}

test "a review that this session cannot pay for or start is refused, never skipped" {
    const cap = chock_cost.budget.Budget{ .max_cost = 5.0, .currency = "USD" };
    const limits = chock_policy.subagents.Limits{ .max_depth = 3, .max_width = 2 };
    const fresh = chock_proto.state.Spend{ .amount = 1.0, .currency = "USD", .turns = 3 };
    const first = chock_policy.subagents.Standing{ .depth = 1, .width = 0 };

    {
        const bounds = reviewBounds(limits, first, cap, fresh, &.{});
        try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), bounds.refused_by_limits);
        try std.testing.expect(!bounds.nothing_left);
        try std.testing.expectEqual(@as(f64, 4.0), bounds.budget.?.max_cost);
        try std.testing.expectEqualStrings("USD", bounds.budget.?.currency);
    }

    {
        const gone = chock_proto.state.Spend{ .amount = 5.5, .currency = "USD", .turns = 9 };
        const bounds = reviewBounds(limits, first, cap, gone, &.{});
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(bounds.nothing_left);
    }

    {
        const promised = [_]chock_proto.state.Child{
            .{ .session = "01A", .agent_kind = "worker", .reason = "one", .budget_max_cost = 4.0, .budget_currency = "USD" },
        };
        const bounds = reviewBounds(limits, first, cap, fresh, &promised);
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(bounds.nothing_left);
    }

    {
        const deep = chock_policy.subagents.Standing{ .depth = 3, .width = 0 };
        const bounds = reviewBounds(limits, deep, cap, fresh, &.{});
        try std.testing.expectEqual(chock_policy.subagents.Refusal.depth, bounds.refused_by_limits.?);
    }

    {
        const none_allowed = chock_policy.subagents.Limits{ .max_depth = 6, .max_width = 0 };
        const bounds = reviewBounds(none_allowed, first, cap, fresh, &.{});
        try std.testing.expectEqual(chock_policy.subagents.Refusal.width, bounds.refused_by_limits.?);
    }

    {
        const bounds = reviewBounds(limits, first, null, fresh, &.{});
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(!bounds.nothing_left);
        try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), bounds.refused_by_limits);
    }
}

test "the reviewer this run wires in is the kind the policy table names, and it gets no scratchpad" {
    var child = reviewChild(std.testing.allocator, .empty, undefined, undefined, .{});
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = null,
        .nothing_left = false,
        .refused_by_limits = null,
    };
    try std.testing.expectEqualStrings(
        chock_broker.review.default_kind,
        spawner.reviewer().kind,
    );
    try std.testing.expect(child.no_scratchpad);
}

const FakeReviewChild = struct {
    prepared: usize = 0,
    ran: usize = 0,
    outcome: chock_proto.event.AgentOutcome = .finished,
    answer: []const u8 = "{\"verdict\":\"approve\",\"why\":\"the diff is the fix the task asked for\"}",

    fn spawner(self: *FakeReviewChild) chock_core.subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
    ) chock_core.subagent.Error!chock_core.subagent.Prepared {
        _ = io;
        _ = request;
        const self: *FakeReviewChild = @ptrCast(@alignCast(ptr));
        self.prepared += 1;
        return .{
            .child_session = try allocator.dupe(u8, "01REVIEWCHILD"),
            .log_path = try allocator.dupe(u8, "/tmp/chock/01REVIEWCHILD/log.jsonl"),
            .scratchpad_path = try allocator.dupe(u8, ""),
        };
    }

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        _ = io;
        _ = request;
        _ = prepared;
        const self: *FakeReviewChild = @ptrCast(@alignCast(ptr));
        self.ran += 1;
        return .{ .outcome = self.outcome, .result = try allocator.dupe(u8, self.answer) };
    }
};

const a_case = chock_broker.review.Case{
    .action = "workspace.apply",
    .summary = "move 3 objects and one ref",
    .detail = "a1b2c3 fix the parser\n",
    .reason = "the session made a commit",
    .chain = &.{ "main", "coder" },
    .decision = .agent_review,
};

test "a reviewer is a child in its parent's log, so the width bound can see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01PARENT");
    const storage = backing.storage();
    defer storage.close(io);

    var locked = try storage.lock(io);

    var child = FakeReviewChild{};
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = .{ .max_cost = 4.0, .currency = "USD" },
        .nothing_left = false,
        .refused_by_limits = null,
        .locked = &locked,
    };

    const report = try spawner.reviewer().review(gpa, io, a_case);
    defer chock_broker.review.freeReport(gpa, report);
    try std.testing.expectEqual(@as(usize, 1), child.ran);
    try std.testing.expectEqual(chock_broker.review.Verdict.approved, report.verdict);

    try locked.unlock(io);

    var session = chock_proto.state.Session.init(gpa);
    defer session.deinit();
    var spawn_events: usize = 0;
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        if (parsed.value.event == .session_spawn) spawn_events += 1;
    }

    try std.testing.expectEqual(@as(usize, 1), spawn_events);
    try std.testing.expectEqual(@as(usize, 1), session.children.items.len);
    try std.testing.expectEqualStrings(
        chock_broker.review.default_kind,
        session.children.items[0].agent_kind,
    );
    try std.testing.expectEqualStrings("01REVIEWCHILD", session.children.items[0].session);
    try std.testing.expectEqual(@as(f64, 4.0), session.children.items[0].budget_max_cost);

    const one_child = chock_policy.subagents.Limits{ .max_depth = 6, .max_width = 1 };
    const standing = chock_policy.subagents.Standing{
        .depth = 1,
        .width = session.children.items.len,
    };
    const after = reviewBounds(one_child, standing, null, session.spend, session.children.items);
    try std.testing.expectEqual(chock_policy.subagents.Refusal.width, after.refused_by_limits.?);

    const before = reviewBounds(one_child, .{ .depth = 1, .width = 0 }, null, session.spend, &.{});
    try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), before.refused_by_limits);
}

test "a reviewer nothing can record does not run, and that is a refusal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var child = FakeReviewChild{};
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = null,
        .nothing_left = false,
        .refused_by_limits = null,
        .locked = null,
    };

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    try std.testing.expectError(
        error.ReviewNotRun,
        spawner.reviewer().review(gpa, io, a_case),
    );
    try std.testing.expectEqual(@as(usize, 1), child.prepared);
    try std.testing.expectEqual(@as(usize, 0), child.ran);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "no reviewer was started") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), a_case.action) != null);
    try std.testing.expectEqualStrings("", said.out());
}

test "a reviewer child reads its own command line and holds no tools because of what it reads" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = "/nix/store/aaa-chock/bin/chock",
        .project_root = "/home/someone/project",
        .parent_session = "01PARENT",
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "workspace.apply" }},
    }, .{
        .agent_kind = chock_broker.review.default_kind,
        .task = "a case to weigh",
        .shape = .{ .schema = &chock_broker.review.result_fields },
        .reason = "workspace.apply",
    }, .{
        .child_session = try arena.dupe(u8, "01REVIEWER"),
        .log_path = try arena.dupe(u8, "/tmp/chock/01REVIEWER/log.jsonl"),
        .scratchpad_path = try arena.dupe(u8, ""),
    });

    const options = try parseOptions(arena, argv[2..]);
    try std.testing.expectEqualStrings(chock_broker.review.default_kind, options.agent_kind);
    try std.testing.expectEqual(chock_core.tools.Role.arbitrator, agentRole(options));

    const support = chock_core.tools.Support{
        .adapter = .openai_compatible,
        .memory = true,
        .provisioning = true,
        .role = agentRole(options),
    };
    const definitions = try chock_core.tools.Registry.definitions(arena, support);
    try std.testing.expectEqual(@as(usize, 0), definitions.len);
    const prompt = try chock_core.prompt.build(arena, .{}, definitions, .{});
    try std.testing.expect(std.mem.indexOf(u8, prompt, "you have no tools") != null);

    const worker_argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = "/nix/store/aaa-chock/bin/chock",
        .project_root = "/home/someone/project",
        .parent_session = "01PARENT",
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "do a piece of the work" }},
    }, .{
        .agent_kind = "worker",
        .task = "a piece of the work",
        .shape = .prose,
        .reason = "do a piece of the work",
    }, .{
        .child_session = try arena.dupe(u8, "01WORKER"),
        .log_path = try arena.dupe(u8, "/tmp/chock/01WORKER/log.jsonl"),
        .scratchpad_path = try arena.dupe(u8, "/tmp/chock/01PARENT/agents/01WORKER/scratch"),
    });
    const worker = try parseOptions(arena, worker_argv[2..]);
    try std.testing.expectEqual(chock_core.tools.Role.worker, agentRole(worker));
    const worker_definitions = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
        .role = agentRole(worker),
    });
    try std.testing.expect(worker_definitions.len > 0);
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

test "the header names every sandbox layer the driver gives, and says the word off for one it does not" {
    const every = palisade.Sandbox.Guarantees.full;
    const all_seen = LayerWitness{ .probed = every };
    const on = sandboxLayers(every, all_seen, .none, "worktree");
    try std.testing.expectEqual(@as(usize, 6), on.len);
    for (on) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);
    try std.testing.expectEqualStrings("net", on[0].name);
    try std.testing.expectEqualStrings("none", on[0].note);
    try std.testing.expectEqualStrings("fs", on[1].name);
    try std.testing.expectEqualStrings("worktree", on[1].note);

    const none = sandboxLayers(palisade.Sandbox.Guarantees.empty, all_seen, .none, "worktree");
    for (none) |one| {
        try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        try std.testing.expect(one.state.word().len != 0);
    }

    var short = every;
    short.remove(.path_restricted);
    const missing = sandboxLayers(short, all_seen, .none, "worktree");
    for (missing) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "a layer the driver gives but this run could not get reads unavailable, not on" {
    const every = palisade.Sandbox.Guarantees.full;
    var landlock_only = palisade.Sandbox.Guarantees.empty;
    landlock_only.insert(.path_restricted);

    const blocked = sandboxLayers(every, .{ .probed = every, .unavailable = landlock_only }, .none, "worktree");
    for (blocked) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unavailable, one.state);
            try std.testing.expectEqualStrings("BLOCKED", one.state.word());
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }

    var short = every;
    short.remove(.path_restricted);
    const never_had = sandboxLayers(short, .{ .probed = every, .unavailable = landlock_only }, .none, "worktree");
    for (never_had) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        }
    }
}

test "a layer nothing probed still reads on, because the driver dies rather than run without it" {
    const every = palisade.Sandbox.Guarantees.full;
    const unprobed = sandboxLayers(every, .{}, .none, "worktree");
    for (unprobed) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);

    var landlock_only = palisade.Sandbox.Guarantees.empty;
    landlock_only.insert(.path_restricted);
    const refused = sandboxLayers(
        every,
        .{ .probed = landlock_only, .unavailable = landlock_only },
        .none,
        "worktree",
    );
    for (refused) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unavailable, one.state);
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "the header of a normal linux session is six ticks and no other mark" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layers = sandboxLayers(palisade.Sandbox.Guarantees.full, .{}, .none, "worktree");
    var said: std.ArrayList(u8) = .empty;
    for (layers) |one| {
        if (said.items.len != 0) try said.appendSlice(arena, "  ");
        try said.appendSlice(arena, try ui.layerText(arena, one, false));
    }
    try std.testing.expectEqualStrings(
        "\u{2713} net none  \u{2713} fs worktree  \u{2713} pid  " ++
            "\u{2713} ipc  \u{2713} seccomp  \u{2713} landlock",
        said.items,
    );
}

test "a layer this platform never applies is drawn as missing and never as on" {
    const darwin = palisade.Sandbox.Guarantees.initMany(&.{
        .network_isolated,
        .signal_isolated,
        .ipc_isolated,
        .path_restricted,
    });
    const built = sandboxLayers(darwin, .{}, .none, "worktree");
    for (built) |one| {
        const never = std.mem.eql(u8, one.name, "fs") or std.mem.eql(u8, one.name, "seccomp");
        if (never) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
            try std.testing.expectEqualStrings("NONE", one.state.word());
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "this machine really answers for the layers the witness claims to measure" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const given = palisade.Sandbox.guarantees;
    const seen = witnessLayers(std.testing.allocator, given);

    var stray = seen.unavailable;
    stray = stray.differenceWith(seen.probed);
    try std.testing.expectEqual(@as(usize, 0), stray.count());

    var uninvited = seen.probed;
    uninvited = uninvited.differenceWith(given);
    try std.testing.expectEqual(@as(usize, 0), uninvited.count());

    for ([_]palisade.Sandbox.Guarantee{
        .path_restricted,
        .syscall_restricted,
        .signal_isolated,
        .ipc_isolated,
        .network_isolated,
    }) |guarantee| {
        try std.testing.expect(seen.probed.contains(guarantee));
    }

    try std.testing.expect(!seen.probed.contains(.bind_mounts));
}

test "a session that gave the network layer up says so, and a filtered one does not" {
    const every = palisade.Sandbox.Guarantees.full;

    const seen = LayerWitness{ .probed = every };
    const filtered = sandboxLayers(every, seen, .{ .isolated = chock_net.netns.params }, "overlay");
    try std.testing.expectEqual(ui.Layer.State.on, filtered[0].state);
    try std.testing.expectEqualStrings("filtered", filtered[0].note);

    const host = sandboxLayers(every, seen, .host, "overlay");
    try std.testing.expectEqual(ui.Layer.State.off, host[0].state);
    try std.testing.expectEqualStrings("host", host[0].note);
    try std.testing.expectEqualStrings("OFF", host[0].state.word());
    for (host[1..]) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);

    try std.testing.expectEqualStrings("overlay", host[1].note);
}

test "the word beside the net layer is the name of the mode, for every mode there is" {
    const every = palisade.Sandbox.Guarantees.full;
    const Tag = @typeInfo(palisade.Sandbox.Network).@"union".tag_type.?;
    // Chock's own words, which are not palisade's tag for every mode.
    for (std.enums.values(Tag)) |tag| {
        const mode: palisade.Sandbox.Network = switch (tag) {
            .none => .none,
            .host => .host,
            .isolated => .{ .isolated = chock_net.netns.params },
        };
        const want = switch (tag) {
            .none => "none",
            .host => "host",
            .isolated => "filtered",
        };
        const built = sandboxLayers(every, .{ .probed = every }, mode, "worktree");
        try std.testing.expectEqualStrings(want, built[0].note);
    }
}

test "a provisioned closure that overlaps the dev shell's is mounted once and not twice" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };

    const dev_shell = [_][]const u8{
        "/nix/store/aaa-glibc",
        "/nix/store/bbb-zig",
    };
    try mounts.start(&dev_shell);

    const closure = [_][]const u8{
        "/nix/store/aaa-glibc",
        "/nix/store/ccc-ripgrep",
    };
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &.{},
        .store_paths = &closure,
    });

    try std.testing.expectEqual(@as(usize, 3), context.store_paths.len);
    var glibc: usize = 0;
    for (context.store_paths) |path| {
        if (std.mem.eql(u8, path, "/nix/store/aaa-glibc")) glibc += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), glibc);

    const second = [_][]const u8{ "/nix/store/aaa-glibc", "/nix/store/ddd-fd" };
    try provisioning.adopt("fd", .{
        .program = "fd",
        .installable = "nixpkgs#fd",
        .bin_dirs = &.{},
        .store_paths = &second,
    });
    try std.testing.expectEqual(@as(usize, 4), context.store_paths.len);
}

test "two provisioned programs get two sets of garbage collector roots, and the dev shell releases both" {
    const gpa = std.testing.allocator;

    const first = try providedRootPrefix(gpa, "/state/dev-shell/proj", "ripgrep");
    defer gpa.free(first);
    const second = try providedRootPrefix(gpa, "/state/dev-shell/proj", "fd");
    defer gpa.free(second);
    try std.testing.expect(!std.mem.eql(u8, first, second));

    const leaf = std.fs.path.basename(first);
    try std.testing.expect(std.mem.startsWith(u8, leaf, chock_nix.DevShell.root_link_name));
    try std.testing.expectEqualStrings("gcroot-provided-ripgrep", leaf);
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

const ProbeHost = struct {
    text: []const u8,
    is_error: bool,
    calls: usize = 0,

    fn host(self: *ProbeHost) chock_core.mcp.Host {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Host.VTable{ .list = listFn, .call = callFn };

    fn listFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        budget_ns: u64,
    ) chock_core.mcp.Error![]const chock_core.mcp.Declared {
        _ = ptr;
        _ = arena;
        _ = io;
        _ = budget_ns;
        return &.{};
    }

    fn callFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        arguments: []const u8,
        budget_ns: u64,
    ) chock_core.mcp.Error!chock_core.mcp.Outcome {
        _ = arena;
        _ = io;
        _ = name;
        _ = arguments;
        _ = budget_ns;
        const self: *ProbeHost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{ .text = self.text, .is_error = self.is_error };
    }
};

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

const PluginProbeHost = struct {
    text: []const u8,
    is_error: bool,
    calls: usize = 0,
    last_index: u32 = std.math.maxInt(u32),

    fn host(self: *PluginProbeHost) chock_core.plugin.Host {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.plugin.Host.VTable{ .call = callFn };

    fn callFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        index: u32,
        name: []const u8,
        arguments: []const u8,
        budget_ns: u64,
    ) chock_core.plugin.Error!chock_core.plugin.Outcome {
        _ = arena;
        _ = io;
        _ = name;
        _ = arguments;
        _ = budget_ns;
        const self: *PluginProbeHost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_index = index;
        return .{ .text = self.text, .is_error = self.is_error };
    }
};

const PermittingLog = struct {
    var anchor: u8 = 0;

    backing: chock_proto.storage.Memory,
    store: chock_proto.storage.Storage = undefined,
    locked: chock_core.arbiter.Locked = undefined,

    fn init(gpa: std.mem.Allocator) !PermittingLog {
        return .{ .backing = try chock_proto.storage.Memory.init(gpa, "01RUNTEST") };
    }

    fn arm(self: *PermittingLog, io: std.Io) !void {
        self.store = self.backing.storage();
        self.locked = try self.store.lock(io);
    }

    fn asker(self: *PermittingLog) chock_core.arbiter.Asker {
        return .{
            .arbiter = .{ .ptr = &anchor, .vtable = &vtable },
            .locked = &self.locked,
        };
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        _ = ptr;
        _ = gpa;
        _ = io;
        _ = locked;
        _ = ask;
        return .{ .permitted = true, .outcome = "allowed_by_policy" };
    }

    fn deinit(self: *PermittingLog, io: std.Io) void {
        self.locked.unlock(io) catch {};
        self.store.close(io);
    }
};

const AllowEverything = struct {
    fn decider(self: *AllowEverything) chock_core.mcp.Decider {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Decider.VTable{ .decide = decideFn };

    fn decideFn(ptr: *anyopaque, tool: []const u8, action: []const u8) chock_policy.table.Decision {
        _ = ptr;
        _ = tool;
        _ = action;
        return .allow;
    }
};

test "a turn that faulted leaves an ending the interface can read, so the next message is a new turn" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TURNFAULT000000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    try noteTurnFault(gpa, io, storage, error.MountTreeFailed);

    const ending = try finalEnding(gpa, io, storage);
    try testing.expectEqual(Exit.faulted, ending.exit);
    try testing.expect(keepAsking(ending.exit, false));

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var said: ?[]const u8 = null;
    var buffer: [128]u8 = undefined;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .session_end) continue;
        const detail = parsed.value.event.session_end.detail;
        @memcpy(buffer[0..detail.len], detail);
        said = buffer[0..detail.len];
    }
    try testing.expectEqualStrings("the turn ended with MountTreeFailed", said.?);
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

test "the interface asks again after every ending but a handover, and never after an interrupt" {
    for ([_]Exit{
        .finished,
        .usage,
        .faulted,
        .refused,
        .turn_limit,
        .not_implemented,
        .no_progress,
        .budget,
        .audit_gap,
        .empty_response,
        .model_refused,
        .rate_limited,
    }) |ending| {
        try testing.expect(keepAsking(ending, false));
        try testing.expect(!keepAsking(ending, true));
    }

    try testing.expect(!keepAsking(.handed_over, false));
    try testing.expect(!keepAsking(.handed_over, true));
}

fn writeBundle(gpa: std.mem.Allocator, dir: std.Io.Dir, name: []const u8, source: []const u8) ![]u8 {
    const io = testing.io;
    try dir.writeFile(io, .{ .sub_path = name, .data = source });
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try dir.realPath(io, &buffer);
    return std.fs.path.join(gpa, &.{ buffer[0..written], name });
}

test "an installation with no org bundle reads no layer above the project and says nothing" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const data_dir = buffer[0..written];

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const none = try loadOrgBundle(arena, testing.io, data_dir, .{});
    try testing.expectEqual(@as(?*const chock_policy.org.Bundle, null), none);
    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());

    const org_rules: []const chock_policy.table.Rule = if (none) |b| b.rules else &.{};
    try testing.expectEqual(@as(usize, 0), org_rules.len);
    const source = ".{ .policy = .{ .rules = .{ .{ .action = \"git.push\", .decision = .allow } } } }";
    const under = try chock_policy.table.Table.parseUnder(arena, source, org_rules, null);
    const plain = try chock_policy.table.Table.parse(arena, source, null);
    const key = chock_policy.table.Key{
        .agent_kind = "main",
        .model = "local",
        .tool = "request_action",
        .action = "git.push",
    };
    try testing.expectEqual(
        plain.evaluateChain(&.{"main"}, key, null),
        under.evaluateChain(&.{"main"}, key, null),
    );
    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        under.evaluateChain(&.{"main"}, key, null),
    );
}

test "a bundle the caller named and Chock cannot find is a fault, and a broken one names why" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const data_dir = buffer[0..written];

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const missing = try std.fs.path.join(arena, &.{ data_dir, "not-here.zon" });
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = missing }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "no org policy bundle") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), missing) != null);

    said.clear();
    const broken = try writeBundle(arena, tmp.dir, "broken.zon", ".{ .rules = ");
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = broken }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "not valid") != null);

    said.clear();
    const newer = try writeBundle(arena, tmp.dir, "newer.zon", ".{ .version = 99, .rules = .{} }");
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = newer }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "version 99") != null);

    said.clear();
    const good = try writeBundle(
        arena,
        tmp.dir,
        "good.zon",
        ".{ .subject = \"ross@example.org\", .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }",
    );
    const bundle = try loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = good });
    try testing.expectEqualStrings("ross@example.org", bundle.?.subject);
    try testing.expectEqual(@as(usize, 1), bundle.?.rules.len);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "could not") == null);

    said.clear();
    try testing.expectError(error.Reported, loadOrgBundle(arena, testing.io, data_dir, .{
        .org_bundle = good,
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "" }},
    }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "subagent takes") != null);

    said.clear();
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = chock_policy.org.file_name,
        .data = ".{ .subject = \"ross@example.org\", .rules = .{} }",
    });
    const asChild = try loadOrgBundle(arena, testing.io, data_dir, .{
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "" }},
    });
    try testing.expectEqualStrings("ross@example.org", asChild.?.subject);
}

test "an installed bundle that expired still binds, and the session is told how stale it is" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source =
        \\.{
        \\    .subject = "ross@example.org",
        \\    .issuer = "example.org",
        \\    .expires_ms = 5000,
        \\    .rules = .{ .{ .action = "provider.public.*", .decision = .deny } },
        \\}
    ;
    const bundle = try chock_policy.org.parse(arena, source, null);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const three_days_later: i64 = 5000 + 3 * std.time.ms_per_day + 1;
    reportOrgBundle(bundle, three_days_later);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "issued by example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired 3 days ago") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "still binds") != null);

    said.clear();
    reportOrgBundle(bundle, 5000 + std.time.ms_per_day);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired 1 day ago") != null);

    said.clear();
    reportOrgBundle(bundle, 4000);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired") == null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 rule") != null);

    const under = try chock_policy.table.Table.parseUnder(arena, ".{}", bundle.rules, null);
    const rows = try chock_policy.access.rowsFor("public", "gpt-5");
    try testing.expectEqual(chock_policy.table.Decision.deny, chock_policy.access.ceiling(under, .{
        .chain = &.{"main"},
        .agent_kind = "main",
        .model_alias = "public",
    }, &rows, null));

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseUninstallableBundle(bundle, three_days_later, "/somewhere/org-policy.zon"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired before it was given") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "/somewhere/org-policy.zon") != null);
    said.clear();
    try refuseUninstallableBundle(bundle, 4000, "/somewhere/org-policy.zon");
    try testing.expectEqualStrings("", said.err());
}

test "a project cannot widen the models its org narrowed, and the refusal names the row" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project_allows =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "provider.public.gpt-5", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const org_refuses = try chock_policy.org.parse(
        arena,
        ".{ .rules = .{ .{ .action = \"provider.public.*\", .decision = .deny } } }",
        null,
    );

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const project_root = buffer[0..written];
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = chock_policy.table.file_name,
        .data = project_allows,
    });

    const wired = try loadPolicyUnder(arena, testing.io, project_root, org_refuses, &.{});
    const rows = try chock_policy.access.rowsFor("public", "gpt-5");
    const asking = chock_policy.access.Ask{
        .chain = &.{"main"},
        .agent_kind = "main",
        .model_alias = "public",
    };
    try testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.access.ceiling(wired, asking, &rows, null),
    );
    const unwired = try loadPolicyUnder(arena, testing.io, project_root, null, &.{});
    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.access.ceiling(unwired, asking, &rows, null),
    );

    const bound = try chock_policy.table.Table.parseUnder(arena, project_allows, org_refuses.rules, null);
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, bound, &.{}, .{}, "public", "gpt-5"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "may not use the model gpt-5") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "provider.public.gpt-5") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "deny") != null);

    said.clear();
    const alone = try chock_policy.table.Table.parse(arena, project_allows, null);
    try refuseProviderAndModel(arena, alone, &.{}, .{}, "public", "gpt-5");
    try testing.expectEqualStrings("", said.err());

    const silent = try chock_policy.table.Table.parse(arena, ".{}", null);
    try refuseProviderAndModel(arena, silent, &.{}, .{}, "public", "gpt-5");
    try refuseProviderAndModel(arena, silent, &.{}, .{}, "local", "glm4.7-flash");
    try testing.expectEqualStrings("", said.err());

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, silent, &.{}, .{}, "pub*", "gpt-5"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "cannot be named in a policy rule") != null);
}

test "a subagent is refused a model its parent could not use" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const child_asks_for_more =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .agent_kind = "main", .action = "provider.hub.big", .decision = .deny },
        \\            .{ .agent_kind = "worker", .action = "provider.hub.big", .decision = .allow },
        \\            .{ .action = "provider.hub.small", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const policy = try chock_policy.table.Table.parse(arena, child_asks_for_more, null);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const under_main: []const chock_proto.event.SpawnLink = &.{
        .{ .agent_kind = "main", .reason = "do a piece of the work" },
    };
    const as_worker = Options{ .agent_kind = "worker" };

    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, under_main, as_worker, "hub", "big"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "may not use the model big") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "spawn chain") != null);

    said.clear();
    try refuseProviderAndModel(arena, policy, under_main, as_worker, "hub", "small");
    try testing.expectEqualStrings("", said.err());

    const under_worker: []const chock_proto.event.SpawnLink = &.{
        .{ .agent_kind = "main", .reason = "" },
        .{ .agent_kind = "worker", .reason = "" },
    };
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, under_worker, .{ .agent_kind = "helper" }, "hub", "big"),
    );

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, &.{}, .{}, "hub", "big"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "spawn chain") == null);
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

const RecordingObserver = struct {
    gpa: std.mem.Allocator,
    said: std.ArrayList(u8) = .empty,

    fn deinit(self: *RecordingObserver) void {
        self.said.deinit(self.gpa);
    }

    fn observer(self: *RecordingObserver) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        self.said.print(self.gpa, "event {d} {s}\n", .{ id, @tagName(ev) }) catch {};
    }

    fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        switch (piece) {
            .text => |text| self.said.print(self.gpa, "text {s}\n", .{text}) catch {},
            .reasoning => |text| self.said.print(self.gpa, "reasoning {s}\n", .{text}) catch {},
        }
    }

    fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        self.said.print(self.gpa, "notice {s}\n", .{text}) catch {};
    }
};

test "the two export options are off unless asked for, and each takes a value" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const plain = try parseOptions(arena, &.{"a message"});
    try testing.expectEqual(@as(?[]const u8, null), plain.export_dir);
    try testing.expectEqual(@as(?[]const u8, null), plain.export_syslog);

    const both = try parseOptions(arena, &.{
        "--export-dir",    "/var/audit/chock",
        "--export-syslog", "/dev/log",
        "go",
    });
    try testing.expectEqualStrings("/var/audit/chock", both.export_dir.?);
    try testing.expectEqualStrings("/dev/log", both.export_syslog.?);
    try testing.expectEqual(@as(usize, 1), both.message_words.len);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);
    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--export-dir"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--export-dir needs a value") != null);
    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--export-syslog"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--export-syslog needs a value") != null);
}

test "an exporter with no sink passes every call through byte for byte" {
    const gpa = testing.allocator;

    var direct = RecordingObserver{ .gpa = gpa };
    defer direct.deinit();
    var wrapped_inner = RecordingObserver{ .gpa = gpa };
    defer wrapped_inner.deinit();

    var backing = try chock_proto.storage.Memory.init(gpa, "01TESTSESSION");
    defer backing.deinit();

    var exporter = Exporter{
        .gpa = gpa,
        .io = testing.io,
        .storage = backing.storage(),
        .inner = wrapped_inner.observer(),
        .sinks = &.{},
    };

    const steps = [_]PrinterStep{
        .{ .event = .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } } },
        .{ .piece = .{ .text = "half an answer" } },
        .{ .piece = .{ .reasoning = "thinking" } },
        .{ .event = .{ .session_end = .{ .reason = .finished, .detail = "" } } },
    };

    for ([_]chock_core.Loop.Observer{ direct.observer(), exporter.observer() }) |watcher| {
        for (steps, 0..) |step, index| switch (step) {
            .event => |ev| watcher.onEvent(index, ev),
            .piece => |piece| watcher.onPiece(piece),
        };
        watcher.onNotice("the harness is waiting");
    }

    try testing.expectEqualStrings(direct.said.items, wrapped_inner.said.items);
    try testing.expect(direct.said.items.len != 0);

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 0), report.count);
}

test "a session that exported nothing says nothing about export" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const nothing = ShippingReport{};
    reportShipping(&nothing);
    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());
}

test "a sink that worked says one line, and a sink that went down says the whole state" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    var worked = ShippingReport{};
    worked.add(.{ .name = "/var/audit/chock/01JQ.jsonl", .health = .{ .delivered = 12 } });
    reportShipping(&worked);
    try testing.expect(std.mem.indexOf(u8, said.err(), "12 lines") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "/var/audit/chock/01JQ.jsonl") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "could not be reached") == null);

    said.clear();
    var down = ShippingReport{};
    down.add(.{ .name = "/dev/log", .health = .{
        .delivered = 3,
        .faults = 4,
        .first_fault = error.ConnectionRefused,
        .stalled_at = 512,
    } });
    reportShipping(&down);
    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "/dev/log") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "ConnectionRefused") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "512") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "on this machine and nowhere else") != null);
}

test "the first time a sink cannot be reached, whoever is watching is told at once" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TESTSESSION");
    defer backing.deinit();
    const store = backing.storage();
    {
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1000);
    }

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const missing = try std.fmt.allocPrint(gpa, "{s}/nothing-here", .{dir_path});
    defer gpa.free(missing);

    var syslog = chock_proto.ship.Syslog{ .path = missing };
    defer syslog.close();
    var sinks = [_]Exporter.Sending{.{
        .name = missing,
        .shipper = .{ .sink = syslog.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sinks,
    };

    const watcher = exporter.observer();
    watcher.onEvent(16, .{ .session_end = .{ .reason = .finished, .detail = "" } });
    try testing.expect(std.mem.indexOf(u8, watching.said.items, "could not be reached") != null);
    try testing.expect(std.mem.indexOf(u8, watching.said.items, "The session carries on") != null);

    const after_first = std.mem.count(u8, watching.said.items, "could not be reached");
    try testing.expectEqual(@as(usize, 1), after_first);
    for (0..3) |_| watcher.onEvent(16, .{ .session_end = .{ .reason = .finished, .detail = "" } });
    try testing.expectEqual(
        @as(usize, 1),
        std.mem.count(u8, watching.said.items, "could not be reached"),
    );

    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, watching.said.items, "event 16"));

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expect(report.entries[0].health.wantsSaying());
    try testing.expectEqual(@as(u64, 0), report.entries[0].health.delivered);
}

test "a session's log reaches the file drop line by line, and verifies there" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);

    const log_path = try std.fmt.allocPrintSentinel(gpa, "{s}/session.jsonl", .{dir_path}, 0);
    defer gpa.free(log_path);
    const drop_path = try std.fmt.allocPrint(gpa, "{s}/copy.jsonl", .{dir_path});
    defer gpa.free(drop_path);

    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, log_path, "01TESTSESSION"),
    };
    const store = backing.storage();
    defer store.close(io);

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();
    var drop = chock_proto.ship.FileDrop{ .path = drop_path };
    defer drop.close(io);
    var sinks = [_]Exporter.Sending{.{
        .name = drop_path,
        .shipper = .{ .sink = drop.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sinks,
    };
    const watcher = exporter.observer();

    var locked = try store.lock(io);
    for ([_]chock_proto.event.Event{
        .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    }, 0..) |ev, index| {
        const id = try locked.append(gpa, io, ev, @intCast(1000 + index));
        watcher.onEvent(id, ev);
        const so_far = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
        defer gpa.free(so_far);
        try testing.expect(std.mem.count(u8, so_far, "\n") == index + 2);
    }
    try locked.unlock(io);

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expect(!report.entries[0].health.wantsSaying());

    const original = try std.Io.Dir.cwd().readFileAlloc(io, log_path, gpa, .limited(1 << 20));
    defer gpa.free(original);
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
    defer gpa.free(copy);
    try testing.expectEqualStrings(original, copy);
}

test "the two export options really build the two sinks, and neither builds none" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const wanted = try std.fmt.allocPrint(arena, "{s}/audit", .{dir_path});
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    {
        try testing.expectEqual(
            @as(usize, 0),
            (try auditSinks(arena, io, .{}, null, id)).len,
        );
        var none = Sinks{};
        defer none.close(io);
        none.open(io, .{}, &.{}, id, null);
        try testing.expectEqual(@as(usize, 0), none.count);
        try testing.expect(!none.anyRequired());
    }

    const from_flags = try auditSinks(arena, io, .{ .export_dir = wanted }, null, id);
    const drop_path = from_flags[0].path;
    try testing.expect(std.mem.startsWith(u8, drop_path, wanted));
    try testing.expect(std.mem.endsWith(u8, drop_path, "/" ++ id ++ ".jsonl"));
    try testing.expect(!from_flags[0].required);
    var made = try std.Io.Dir.cwd().openDir(io, wanted, .{});
    made.close(io);

    var both = Sinks{};
    defer both.close(io);
    both.open(
        io,
        .{},
        &.{
            .{ .kind = .directory, .path = drop_path },
            .{ .kind = .syslog, .path = "/dev/log" },
        },
        id,
        null,
    );
    try testing.expectEqual(@as(usize, 2), both.count);

    const named = both.slice();
    try testing.expectEqualStrings(drop_path, named[0].name);
    try testing.expectEqualStrings(id, named[0].shipper.session);
    try testing.expectEqualStrings("/dev/log", named[1].name);
    try testing.expectEqualStrings(id, named[1].shipper.session);
    try testing.expect(!named[0].shipper.continued);
    try testing.expect(!named[1].shipper.continued);

    for ([_]Options{
        .{ .export_syslog = "/dev/log", .adopt = true },
        .{ .export_syslog = "/dev/log", .continue_newest = true },
        .{ .export_syslog = "/dev/log", .session = id },
    }) |carried_on| {
        var again = Sinks{};
        defer again.close(io);
        again.open(io, carried_on, try auditSinks(arena, io, carried_on, null, id), id, null);
        try testing.expectEqual(@as(usize, 1), again.count);
        try testing.expect(again.slice()[0].shipper.continued);
    }

    var report: ShippingReport = .{};
    for (named) |one| report.add(.{ .name = one.name, .health = one.shipper.health });
    both.close(io);
    try testing.expectEqualStrings(drop_path, report.entries[0].name);
    try testing.expectEqualStrings("/dev/log", report.entries[1].name);
}

test "an issuer sink ships with the login whose org the bundle names" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    try chock_auth.platform.record(gpa, io, data_dir, .{
        .platform_url = "https://platform.example",
        .org = "acme",
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 1000,
    }, null);

    const bundle = try chock_policy.org.parse(
        gpa,
        ".{ .issuer = \"https://platform.example/orgs/acme\", " ++
            ".sinks = .{ .{ .kind = .issuer, .path = \"\" } }, .rules = .{} }",
        null,
    );
    defer chock_policy.org.destroy(gpa, bundle);

    const planned = try auditSinks(arena, io, .{}, bundle, id);
    try testing.expectEqual(@as(usize, 1), planned.len);
    try testing.expectEqual(PlannedSink.Kind.issuer, planned[0].kind);
    try testing.expectEqualStrings("https://platform.example/orgs/acme", planned[0].path);
    try testing.expect(planned[0].required);

    var kept = KeptSecret{};
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const login: SinkLogin = .{
        .gpa = gpa,
        .data_dir = data_dir,
        .secrets = kept.secrets(),
        .env = &env,
    };

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, planned, id, login);

    try testing.expectEqual(@as(usize, 1), sinks.count);
    try testing.expectEqual(@as(usize, 1), sinks.http_count);
    try testing.expectEqualStrings("https://platform.example", sinks.platforms[0].base);
    try testing.expectEqualStrings("acme", sinks.logins[0].org);
    try testing.expectEqualStrings(id, sinks.platforms[0].session);
}

test "an export url must be https, and it is planned as a sink of its own kind" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--export-url", "http://platform.example" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "not an https address") != null);
    said.clear();

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const options = try parseOptions(arena, &.{ "--export-url", "https://platform.example" });
    const planned = try auditSinks(arena, io, options, null, id);
    try testing.expectEqual(@as(usize, 1), planned.len);
    try testing.expectEqual(PlannedSink.Kind.url, planned[0].kind);
    try testing.expectEqualStrings("https://platform.example", planned[0].path);
    try testing.expect(!planned[0].required);
}

test "a url sink is not opened when this machine holds no login on that platform" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    var kept = KeptSecret{};
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(
        io,
        .{},
        &.{.{ .kind = .url, .path = "https://platform.example" }},
        id,
        .{
            .gpa = gpa,
            .data_dir = data_dir,
            .secrets = kept.secrets(),
            .env = &env,
        },
    );

    try testing.expectEqual(@as(usize, 0), sinks.count);
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no login") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "chock login https://platform.example") != null);
}

test "a project cannot drop a sink its installation required, and can add one of its own" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    const required_dir = try std.fmt.allocPrint(arena, "{s}/org-audit", .{dir_path});
    const own_dir = try std.fmt.allocPrint(arena, "{s}/my-audit", .{dir_path});
    const source = try std.fmt.allocPrintSentinel(
        arena,
        ".{{ .subject = \"ross@example.org\", .rules = .{{}}, .sinks = .{{ " ++
            ".{{ .kind = .directory, .path = \"{s}\" }}, " ++
            ".{{ .kind = .syslog, .path = \"/dev/log\" }} }} }}",
        .{required_dir},
        0,
    );
    const bundle = try chock_policy.org.parse(arena, source, null);

    {
        const only_required = try auditSinks(arena, io, .{}, bundle, id);
        try testing.expectEqual(@as(usize, 2), only_required.len);
        try testing.expect(only_required[0].required);
        try testing.expect(only_required[1].required);
        try testing.expect(std.mem.startsWith(u8, only_required[0].path, required_dir));
        try testing.expectEqualStrings("/dev/log", only_required[1].path);
    }

    const both = try auditSinks(arena, io, .{ .export_dir = own_dir }, bundle, id);
    try testing.expectEqual(@as(usize, 3), both.len);
    try testing.expect(both[0].required and both[1].required);
    try testing.expect(!both[2].required);
    try testing.expect(std.mem.startsWith(u8, both[2].path, own_dir));
    try testing.expect(std.mem.startsWith(u8, both[0].path, required_dir));

    const same = try auditSinks(
        arena,
        io,
        .{ .export_dir = required_dir, .export_syslog = "/dev/log" },
        bundle,
        id,
    );
    try testing.expectEqual(@as(usize, 2), same.len);
    try testing.expect(same[0].required);
    try testing.expect(same[1].required);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, both, id, null);
    try testing.expectEqual(@as(usize, 3), sinks.count);
    try testing.expect(sinks.anyRequired());
    try testing.expectEqual(@as(usize, 2), sinks.drop_count);
    try testing.expectEqual(@as(usize, 1), sinks.syslog_count);
    for (sinks.slice(), both) |sending, planned| {
        try testing.expectEqualStrings(planned.path, sending.name);
        try testing.expectEqual(planned.required, sending.required);
    }
    try testing.expect(sinks.drops[0].sink().ptr != sinks.drops[1].sink().ptr);
}

test "an installation with no bundle plans exactly the sinks the command line named" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const wanted = try std.fmt.allocPrint(arena, "{s}/audit", .{dir_path});

    const planned = try auditSinks(
        arena,
        io,
        .{ .export_dir = wanted, .export_syslog = "/dev/log" },
        null,
        id,
    );
    try testing.expectEqual(@as(usize, 2), planned.len);
    try testing.expectEqual(PlannedSink.Kind.directory, planned[0].kind);
    try testing.expectEqualStrings(
        try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ wanted, id }),
        planned[0].path,
    );
    try testing.expectEqual(PlannedSink.Kind.syslog, planned[1].kind);
    try testing.expectEqualStrings("/dev/log", planned[1].path);
    try testing.expect(!planned[0].required);
    try testing.expect(!planned[1].required);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, planned, id, null);
    try testing.expect(!sinks.anyRequired());

    const older = try chock_policy.org.parse(arena, ".{ .subject = \"ross\", .rules = .{} }", null);
    var under_older = Sinks{};
    defer under_older.close(io);
    under_older.open(io, .{}, try auditSinks(arena, io, .{}, older, id), id, null);
    try testing.expectEqual(@as(usize, 0), under_older.count);
    try testing.expect(!under_older.anyRequired());

    var optional_gap = ShippingReport{};
    optional_gap.add(.{ .name = "/tmp/audit", .health = .{
        .faults = 3,
        .first_fault = error.NoSpaceLeft,
        .stalled_at = 88,
    } });
    try testing.expect(!optional_gap.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &optional_gap));
}

test "a required sink that cannot be reached is said at the start, and leaves the exit code" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);

    const log_path = try std.fmt.allocPrintSentinel(gpa, "{s}/session.jsonl", .{dir_path}, 0);
    defer gpa.free(log_path);
    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, log_path, "01TESTSESSION"),
    };
    const store = backing.storage();
    defer store.close(io);

    try tmp.dir.writeFile(io, .{ .sub_path = "blocked", .data = "not a directory" });
    const unreachable_path = try std.fmt.allocPrint(gpa, "{s}/blocked/audit/s.jsonl", .{dir_path});
    defer gpa.free(unreachable_path);

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();
    var drop = chock_proto.ship.FileDrop{ .path = unreachable_path };
    defer drop.close(io);
    var sending = [_]Exporter.Sending{.{
        .name = unreachable_path,
        .required = true,
        .shipper = .{ .sink = drop.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sending,
    };

    exporter.probe();
    const at_start = watching.said.items;
    try testing.expect(std.mem.indexOf(u8, at_start, unreachable_path) != null);
    try testing.expect(std.mem.indexOf(u8, at_start, "org policy requires") != null);
    try testing.expect(std.mem.indexOf(u8, at_start, "carries on") != null);

    {
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } }, 1000);
        _ = try locked.append(gpa, io, .{
            .session_end = .{ .reason = .finished, .detail = "" },
        }, 2000);
    }
    exporter.observer().onEvent(1, .{ .session_end = .{ .reason = .finished, .detail = "" } });

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expectEqual(@as(u64, 0), report.entries[0].health.delivered);
    try testing.expect(report.entries[0].required);
    try testing.expect(report.entries[0].gap());

    try testing.expect(report.requiredGap());
    try testing.expectEqual(Exit.audit_gap, exitWithAudit(.finished, &report));

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);
    reportShipping(&report);
    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "org policy requires") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "on this machine and nowhere else") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "exit 9") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "must not fail") != null);
}

test "a required sink that came back leaves no gap, and a broken session keeps its own code" {
    var recovered = ShippingReport{};
    recovered.add(.{ .name = "/var/audit/chock/01JQ.jsonl", .required = true, .health = .{
        .delivered = 40,
        .faults = 6,
        .first_fault = error.ConnectionRefused,
        .stalled_at = null,
        .recovered = true,
    } });
    try testing.expect(!recovered.entries[0].gap());
    try testing.expect(!recovered.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &recovered));

    var refused = ShippingReport{};
    refused.add(.{ .name = "/dev/log", .required = true, .health = .{
        .delivered = 39,
        .refused = 1,
        .first_refusal = "the line is larger than one syslog datagram",
    } });
    try testing.expect(refused.requiredGap());
    try testing.expectEqual(Exit.audit_gap, exitWithAudit(.finished, &refused));

    for ([_]Exit{ .faulted, .refused, .budget, .no_progress, .turn_limit, .handed_over }) |ended| {
        try testing.expectEqual(ended, exitWithAudit(ended, &refused));
    }

    const nothing = ShippingReport{};
    try testing.expect(!nothing.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &nothing));
}

test "a required sink that worked says so, and names the installation rather than a flag" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    var worked = ShippingReport{};
    worked.add(.{
        .name = "/var/audit/chock/01JQ.jsonl",
        .required = true,
        .health = .{ .delivered = 12 },
    });
    reportShipping(&worked);
    try testing.expect(std.mem.indexOf(u8, said.err(), "12 lines") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "this installation requires") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "exit 9") == null);
}

test "this session's own credential is what the redactor is given" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const token = "sk-not-a-real-key-0123456789";
    const policy = try redactionFor(arena, "hub", token, &.{}, null, 0);

    try testing.expectEqual(@as(usize, 1 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings(token, policy.secrets[0].value);
    try testing.expectEqualStrings("", policy.secrets[policy.secrets.len - 1].value);
    try testing.expectEqual(chock_core.redact.Source.credential, policy.secrets[0].source);
    try testing.expect(!policy.isEmpty());
    try testing.expectEqual(@as(usize, 0), policy.tooShort());
    try testing.expect(!policy.heuristics);

    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());
}

test "a tool call's secrets have somewhere to be kept out of the log" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const policy = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, 0);

    try testing.expectEqual(@as(usize, 1 + 1 + tool_secret_slots), policy.secrets.len);

    const slots = toolSecretSlots(policy, 0);
    try testing.expectEqual(tool_secret_slots, slots.len);

    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
    try testing.expectEqual(@as(usize, 0), policy.tooShort());

    const git_slot = &policy.secrets[policy.secrets.len - 1];
    for (slots) |*slot| try testing.expect(slot != git_slot);

    slots[0].value = "tool-secret-not-a-real-one";
    const cleaned = try chock_core.redact.text(
        arena,
        policy,
        "the token is tool-secret-not-a-real-one here",
    );
    try testing.expect(std.mem.indexOf(u8, cleaned, "tool-secret-not-a-real-one") == null);
}

test "the search key is kept out of the log beside the provider credential" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const token = "sk-not-a-real-key-0123456789";
    const search_key = "BSA-not-a-real-search-key-0123";
    const policy = try redactionFor(arena, "hub", token, &.{}, search_key, 0);

    try testing.expectEqual(@as(usize, 2 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings(token, policy.secrets[0].value);
    try testing.expectEqualStrings(search_key, policy.secrets[1].value);

    const values = try brokerRedaction(arena, policy);
    var carried = false;
    for (values) |one| {
        if (std.mem.eql(u8, one, search_key)) carried = true;
    }
    try testing.expect(carried);

    try testing.expectEqualStrings("", said.err());
}

test "a credential nobody could match is skipped and said out loud, and an absent one is silent" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const short = "abc";
    const policy = try redactionFor(arena, "hub", short, &.{}, null, 0);
    try testing.expectEqual(@as(usize, 1), policy.tooShort());
    try testing.expect(policy.isEmpty());

    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "hub") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "not kept out") != null);
    try testing.expect(std.mem.indexOf(u8, warned, short) == null);

    said.clear();
    const none = try redactionFor(arena, "local", "", &.{}, null, 0);
    try testing.expectEqual(@as(usize, 0 + 1 + tool_secret_slots), none.secrets.len);
    try testing.expectEqualStrings("", none.secrets[0].value);
    try testing.expectEqual(@as(usize, 0), none.tooShort());
    try testing.expect(none.isEmpty());
    try testing.expectEqualStrings("", said.err());
}

test "no line this file writes about redaction can hold a credential" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    for ([_][]const u8{ "Zqx", "ZqxJv", "ZqxJvWk42", &repeated("Zqx", 70) }) |token| {
        said.clear();
        const others = [_]chock_auth.config.Instance{.{
            .name = "second",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = token },
            .context_tokens = null,
            .capabilities = .{},
        }};
        _ = try redactionFor(arena, "hub", token, &others, null, 0);
        try testing.expect(std.mem.indexOf(u8, said.err(), token) == null);
        try testing.expect(std.mem.indexOf(u8, said.out(), token) == null);
    }
}

test "every credential the configuration holds is in the set, and not only the one in use" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const in_use = "sk-in-use-00000000000000";
    const idle = "sk-idle-1111111111111111";

    const instances = [_]chock_auth.config.Instance{
        .{
            .name = "hub",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = in_use },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "spare",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = idle },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "by-path",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token_file = "/run/secrets/spare" },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "local",
            .kind = .openai_compat,
            .base_url = "http://127.0.0.1:5000/v1",
            .credential = .absent,
            .context_tokens = null,
            .capabilities = .{},
        },
    };

    const policy = try redactionFor(arena, "hub", in_use, &instances, null, 0);
    try testing.expectEqual(@as(usize, 2 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings("", policy.secrets[policy.secrets.len - 1].value);

    var saw_in_use = false;
    var saw_idle = false;
    for (policy.secrets) |secret| {
        try testing.expectEqual(chock_core.redact.Source.credential, secret.source);
        if (std.mem.eql(u8, secret.value, in_use)) saw_in_use = true;
        if (std.mem.eql(u8, secret.value, idle)) saw_idle = true;
    }
    try testing.expect(saw_in_use);
    try testing.expect(saw_idle);

    try testing.expectEqualStrings("", said.err());
}

test "a short credential on another provider is named, and the good one still works" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const good = "sk-in-use-00000000000000";
    const tiny = "abc";

    const instances = [_]chock_auth.config.Instance{.{
        .name = "spare",
        .kind = .anthropic,
        .base_url = "https://example.invalid",
        .credential = .{ .token = tiny },
        .context_tokens = null,
        .capabilities = .{},
    }};

    const policy = try redactionFor(arena, "hub", good, &instances, null, 0);
    try testing.expectEqual(@as(usize, 1), policy.tooShort());
    try testing.expect(!policy.isEmpty());

    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "spare") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "not kept out of this session's log") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "hub") == null);
    try testing.expect(std.mem.indexOf(u8, warned, good) == null);
}

test "the broker is given the same values, without the ones nobody can match" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const good = "sk-in-use-00000000000000";
    const tiny = "abc";

    const instances = [_]chock_auth.config.Instance{.{
        .name = "spare",
        .kind = .anthropic,
        .base_url = "https://example.invalid",
        .credential = .{ .token = tiny },
        .context_tokens = null,
        .capabilities = .{},
    }};

    const policy = try redactionFor(arena, "hub", good, &instances, null, 0);
    const values = try brokerRedaction(arena, policy);

    try testing.expectEqual(@as(usize, 1), values.len);
    try testing.expect(std.mem.eql(u8, values[0], good));
    for (values) |value| try testing.expect(!std.mem.eql(u8, value, tiny));
    try testing.expect(std.mem.indexOf(u8, said.err(), "spare") != null);

    const empty = try brokerRedaction(arena, .{});
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "an org subagent ceiling binds this session, and it is the session's own limits that carry it" {
    const capped: chock_policy.org.Bundle = .{ .subagents = .{ .max_depth = 3, .max_width = 2 } };
    const greedy = chock_policy.subagents.Limits{ .max_depth = 9, .max_width = 9 };

    const held = subagentsUnderOrg(greedy, &capped);
    try testing.expectEqual(@as(u16, 3), held.max_depth);
    try testing.expectEqual(@as(u16, 2), held.max_width);
    try testing.expect(held.depth_from_org);
    try testing.expect(held.width_from_org);

    const rules_only: chock_policy.org.Bundle = .{};
    const untouched = subagentsUnderOrg(greedy, &rules_only);
    try testing.expectEqual(@as(u16, 9), untouched.max_depth);
    try testing.expect(!untouched.depth_from_org);

    const unmanaged = subagentsUnderOrg(greedy, null);
    try testing.expectEqual(@as(u16, 9), unmanaged.max_depth);
    try testing.expectEqual(@as(u16, 9), unmanaged.max_width);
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

fn manyHosts(arena: std.mem.Allocator, count: usize) ![]chock_nix.fetch.Fetch {
    const found = try arena.alloc(chock_nix.fetch.Fetch, count);
    for (found, 0..) |*slot, index| {
        const host = try std.fmt.allocPrint(arena, "mirror{d}.example.com", .{index});
        slot.* = .{
            .subject = "b-src.drv",
            .url = try std.fmt.allocPrint(arena, "https://{s}/a.tar.gz", .{host}),
            .host = host,
            .port = 443,
        };
    }
    return found;
}

test "a build that reaches many hosts puts one question, and one host reads as it always did" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const many = (try gate.gate().permitAll(arena, try manyHosts(arena, 12))).refused;
    try std.testing.expect(std.mem.indexOf(u8, many, "nix.net.hosts") != null);
    try std.testing.expect(std.mem.indexOf(u8, many, "12 hosts") != null);
    try std.testing.expect(std.mem.indexOf(u8, many, "mirror0.example.com") != null);

    const alone = (try gate.gate().permitAll(arena, try manyHosts(arena, 1))).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, alone, "nix.net.build.com.example.mirror0.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, alone, "nix.net.hosts") == null);
    try std.testing.expect(std.mem.indexOf(u8, alone, "hosts") == null);
}

test "a host a rule allows is not in the question, and a host a rule denies needs none" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.build.com.example.mirror0.443", .decision = .allow },
        \\            .{ .action = "nix.net.com.example.mirror1.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.mirror2.443", .decision = .deny },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = .{
            .policy = table,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "test-model",
        },
    };

    const all = try manyHosts(arena, 12);
    const without_denied = try arena.alloc(chock_nix.fetch.Fetch, 11);
    @memcpy(without_denied[0..2], all[0..2]);
    @memcpy(without_denied[2..], all[3..]);

    try std.testing.expect(try gate.gate().permitAll(arena, without_denied) == .permitted);
    try std.testing.expectEqual(@as(usize, 3), arbitrator.asks);
    try std.testing.expectEqualStrings("nix.net.hosts", arbitrator.action.read());
    try std.testing.expect(std.mem.indexOf(
        u8,
        arbitrator.detail.read(),
        ".{ .action = \"nix.net.build.com.example.mirror3.443\", .decision = .allow },",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator.detail.read(), "mirror0") == null);

    var refusing = CountingArbiter{ .permitted = false };
    gate.asker = refusing.asker(&log.locked);
    const denied = (try gate.gate().permitAll(arena, all[2..4])).refused;
    try std.testing.expect(std.mem.indexOf(u8, denied, "mirror2.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "nix.net.hosts") == null);
    try std.testing.expectEqualStrings(
        "nix.net.build.com.example.mirror2.443",
        refusing.action.read(),
    );
    try std.testing.expectEqual(@as(usize, 1), refusing.asks);
}

test "a nix host is read under two names, most specific first" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.com.example.wide.443", .decision = .allow },
        \\            .{ .action = "nix.net.com.example.both.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.both.443", .decision = .deny },
        \\            .{ .action = "nix.net.com.example.asked.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.asked.443", .decision = .ask },
        \\            .{ .action = "nix.net.com.example.narrow.443", .decision = .deny },
        \\            .{ .action = "nix.net.build.com.example.narrow.443", .decision = .allow },
        \\            .{ .action = "nix.net.eval.*", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    const rule = NixFetchGate.Rule{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
    };
    var building = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = rule,
    };
    var evaluating = building;
    evaluating.kind = .flake_input;

    const wide = chock_nix.fetch.Fetch{
        .subject = "a.drv",
        .url = "https://wide.example.com/a",
        .host = "wide.example.com",
        .port = 443,
    };
    const both = chock_nix.fetch.Fetch{
        .subject = "b.drv",
        .url = "https://both.example.com/a",
        .host = "both.example.com",
        .port = 443,
    };
    const unnamed = chock_nix.fetch.Fetch{
        .subject = "c.drv",
        .url = "https://other.example.com/a",
        .host = "other.example.com",
        .port = 443,
    };

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        building.gate().ruleFor(wide),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        evaluating.gate().ruleFor(wide),
    );

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        building.gate().ruleFor(both),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        evaluating.gate().ruleFor(both),
    );

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.unsettled,
        building.gate().ruleFor(unnamed),
    );

    const reader = NixTableReader{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
        .tool = "nix_build",
    };
    var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
    var either: [chock_broker.network.max_action_bytes]u8 = undefined;

    const asked = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "asked.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, reader.decide(asked));

    const narrow = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "narrow.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.allow, reader.decide(narrow));
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        building.gate().ruleFor(.{
            .subject = "d.drv",
            .url = "https://narrow.example.com/a",
            .host = "narrow.example.com",
            .port = 443,
        }),
    );

    const nobody = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "other.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, reader.decide(nobody));

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    const shipped = empty.decideChain(&.{"main"}, .{
        .agent_kind = "main",
        .model = "test-model",
        .tool = "nix_build",
        .action = NixFetchGate.opaque_action,
    }, null);
    try std.testing.expect(shipped.named);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, shipped.decision);
}

test "a phase free rule settles a host before the batch question, and never after it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.com.example.mirror0.443", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = .{
            .policy = table,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "test-model",
        },
    };

    try std.testing.expect(
        try gate.gate().permitAll(arena, try manyHosts(arena, 4)) == .permitted,
    );
    try std.testing.expectEqual(@as(usize, 2), arbitrator.asks);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator.detail.read(), "mirror0") == null);
}

test "nix.net at deny stops an eval fetch, a build fetch, a mirror set and an opaque fetch" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{ .{ .action = "nix.net.*", .decision = .deny } },
        \\    },
        \\}
    ,
        null,
    );

    const rule = NixFetchGate.Rule{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
    };
    var building = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = rule,
    };
    var evaluating = building;
    evaluating.kind = .flake_input;

    const one = chock_nix.fetch.Fetch{
        .subject = "a.drv",
        .url = "https://files.example.com/a",
        .host = "files.example.com",
        .port = 443,
    };
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        building.gate().ruleFor(one),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        evaluating.gate().ruleFor(one),
    );

    const mirrors = [_]chock_nix.fetch.Mirror{
        .{ .base = "https://ftpmirror.gnu.org/", .url = "https://ftpmirror.gnu.org/a", .target = null },
    };
    var buffer: [chock_broker.network.max_mirror_action_bytes]u8 = undefined;
    const site_action = chock_broker.network.mirrorActionInto(
        &buffer,
        "gnu",
        &chock_nix.fetch.mirrorSetHash(&mirrors),
    ).?;

    const covered = [_][]const u8{
        site_action,
        NixFetchGate.opaque_action,
        NixFetchGate.many_action,
    };
    for (covered) |action| {
        try std.testing.expectEqual(chock_policy.table.Decision.deny, table.evaluateKindAlone(.{
            .agent_kind = "main",
            .model = "test-model",
            .tool = "nix_build",
            .action = action,
        }));
    }
}

test "a question carries the part of Chock that asked it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    _ = try gate.gate().permitAll(arena, &.{.{
        .subject = "a.drv",
        .url = "https://files.example.com/a",
        .host = "files.example.com",
        .port = 443,
    }});
    try std.testing.expectEqualStrings("a Nix build", arbitrator.source.read());

    _ = try gate.gate().permitOpaque(arena, &.{"a-zig-deps.drv"});
    try std.testing.expectEqualStrings("a Nix build", arbitrator.source.read());

    gate.kind = .flake_input;
    _ = try gate.gate().permitAll(arena, &.{.{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    }});
    try std.testing.expectEqualStrings("a Nix flake input", arbitrator.source.read());

    try std.testing.expectEqualStrings("the sandbox", chock_broker.network.request_source);
    try std.testing.expectEqualStrings("git", chock_broker.git_shim.request_source);
}

test "a git daemon host is named in the build namespace, with its own port" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitAll(arena, &.{.{
        .subject = "a-systemtap.drv",
        .url = "git://sourceware.org/git/systemtap.git",
        .host = "sourceware.org",
        .port = 9418,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.build.org.sourceware.9418") != null,
    );
}

const FakeSecretStore = struct {
    const Pair = struct { name: []const u8, value: []const u8 };

    held: []const Pair = &.{},
    fail: bool = false,
    reads: usize = 0,

    fn store(self: *FakeSecretStore) chock_auth.store.Store {
        return .{ .data_dir = "/nowhere", .secrets = .{ .ptr = self, .vtable = &vtable } };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *FakeSecretStore = @ptrCast(@alignCast(ptr));
        self.reads += 1;
        if (self.fail) return error.StoreUnreadable;
        const prefix = chock_auth.store.Store.tool_secret_prefix;
        const bare = if (std.mem.startsWith(u8, name, prefix)) name[prefix.len..] else name;
        for (self.held) |one| {
            if (std.mem.eql(u8, one.name, bare)) return try gpa.dupe(u8, one.value);
        }
        return null;
    }

    fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = ptr;
        _ = gpa;
        _ = io;
        _ = name;
        _ = value;
        _ = diag;
        return error.StoreUnreadable;
    }
};

const GrantReadingRunner = struct {
    seam: chock_core.tool_secrets.Seam,
    slots: []const chock_core.redact.Secret,

    calls: usize = 0,
    granted: usize = 0,
    saw_env: [4][128]u8 = undefined,
    saw_env_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_env_count: usize = 0,
    saw_files: usize = 0,
    saw_file_variable: [4][64]u8 = undefined,
    saw_file_variable_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_file_value: [4][128]u8 = undefined,
    saw_file_value_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_used: usize = 0,
    slot_held: bool = false,
    released: usize = 0,

    fn runner(self: *GrantReadingRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = io;
        const self: *GrantReadingRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        defer {
            self.seam.release(call.call_id);
            self.released += 1;
        }

        if (self.seam.grant(call.tool, action, call.call_id)) |given| {
            self.granted += 1;
            self.saw_used = given.used.len;
            self.saw_env_count = given.env.len;
            self.saw_files = given.files.len;
            for (given.env, 0..) |entry, index| {
                if (index >= self.saw_env_len.len) break;
                const kept = @min(entry.len, self.saw_env[index].len);
                @memcpy(self.saw_env[index][0..kept], entry[0..kept]);
                self.saw_env_len[index] = kept;
            }
            for (given.files, 0..) |one, index| {
                if (index >= self.saw_files) break;
                if (index >= self.saw_file_value_len.len) break;
                const name_kept = @min(one.variable.len, self.saw_file_variable[index].len);
                @memcpy(self.saw_file_variable[index][0..name_kept], one.variable[0..name_kept]);
                self.saw_file_variable_len[index] = name_kept;
                const kept = @min(one.value.len, self.saw_file_value[index].len);
                @memcpy(self.saw_file_value[index][0..kept], one.value[0..kept]);
                self.saw_file_value_len[index] = kept;
            }
            for (self.slots) |slot| {
                if (slot.value.len != 0) self.slot_held = true;
            }
        }

        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "ran"),
            .is_error = false,
            .truncated = false,
        };
    }

    fn envAt(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_env[index][0..self.saw_env_len[index]];
    }

    fn fileVariable(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_file_variable[index][0..self.saw_file_variable_len[index]];
    }

    fn fileValue(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_file_value[index][0..self.saw_file_value_len[index]];
    }
};

const secret_call = chock_proto.event.ToolCall{
    .call_id = "call-1",
    .tool = "run_command",
    .arguments = "{\"argv\":[\"gh\",\"issue\",\"list\"]}",
};

test "a granted secret reaches the call, and the log says it was used without the value" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };

    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.granted);
    try testing.expectEqualStrings("GITHUB_TOKEN=" ++ value, reader.envAt(0));
    try testing.expectEqual(@as(usize, 1), reader.saw_used);
    try testing.expect(reader.slot_held);

    try testing.expectEqual(@as(usize, 1), reader.released);
    try testing.expectEqualStrings(value, slots[0].value);

    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expect(std.mem.indexOf(u8, written, "GITHUB_TOKEN") != null);
    try testing.expect(std.mem.indexOf(u8, written, "exec.path.gh") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));
}

const KeptSecret = struct {
    name: []const u8 = "",
    value: []const u8 = "",

    fn secrets(self: *KeptSecret) chock_auth.store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *KeptSecret = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, self.name, name)) return null;
        return try gpa.dupe(u8, self.value);
    }

    fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = gpa;
        _ = io;
        _ = diag;
        const self: *KeptSecret = @ptrCast(@alignCast(ptr));
        self.name = name;
        self.value = value;
    }
};

test "a project secret named like a provider login does not reach the call" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);

    const provider_key = "sk-provider-key-0123456789";
    var kept = KeptSecret{};
    const store: chock_auth.store.Store = .{ .data_dir = dir_buffer[0..dir_len], .secrets = kept.secrets() };
    try store.put(gpa, io, .{ .name = "aiand", .kind = .aiand, .token = provider_key, .stored_ms = 1 }, null);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"aiand\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = store,
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqual(@as(usize, 0), reader.granted);
    try testing.expectEqual(@as(usize, 0), reader.saw_env_count);
}

test "a later tool result that holds a granted secret is still redacted" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);
    try testing.expectEqual(@as(usize, 1), reader.granted);

    // A later call prints a file the first call wrote the value into.
    const later = "cat saved.env\nGITHUB_TOKEN=" ++ value ++ "\n";
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const cleaned = try chock_core.redact.text(arena.allocator(), .{ .secrets = &slots }, later);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, value));
}

test "secrets given to separate calls are all still redacted after the last call" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" }, " ++
            ".{ .name = \"NPM_TOKEN\", .to = \"exec.path.npm\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const first = "gho_not_a_real_token_0123456789";
    const second = "npm_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{
        .{ .name = "GITHUB_TOKEN", .value = first },
        .{ .name = "NPM_TOKEN", .value = second },
    } };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const one = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(one.call_id);
    defer gpa.free(one.output);
    const two = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-2",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"npm\",\"whoami\"]}",
    }, "exec.path.npm");
    defer gpa.free(two.call_id);
    defer gpa.free(two.output);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const cleaned = try chock_core.redact.text(
        arena.allocator(),
        .{ .secrets = &slots },
        "a=" ++ first ++ " b=" ++ second,
    );
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, first));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, second));
}

test "an action the block does not name is given nothing, and the store is not read" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-2",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"curl\",\"https://example.com\"]}",
    }, "exec.path.curl");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.calls);
    try testing.expectEqual(@as(usize, 0), reader.granted);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") == null);
}

test "a secret the store does not hold refuses the call and says how to put it there" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var empty = FakeSecretStore{};
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = empty.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expect(std.mem.indexOf(u8, result.output, "chock login --tool-secret GITHUB_TOKEN") != null);
    try testing.expectEqual(@as(usize, 0), inner.calls);
    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
}

test "a refused ask refuses the call, and no slot is left holding a value" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var refusing = CountingArbiter{ .permitted = false };
    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = refusing.asker(&log.locked),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expectEqual(@as(usize, 1), refusing.asks);
    try testing.expectEqualStrings("secret.use.GITHUB_TOKEN", refusing.action.read());
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(usize, 0), inner.calls);
    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
}

test "more secrets than there are slots is refused rather than served unprotected" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(gpa,
        \\.{ .secrets = .{
        \\    .{ .name = "ONE", .to = "exec.path.gh" },
        \\    .{ .name = "TWO", .to = "exec.path.gh" },
        \\} }
    , null);
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{
        .{ .name = "ONE", .value = "not-a-real-one-0123456789" },
        .{ .name = "TWO", .value = "not-a-real-two-0123456789" },
    } };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expect(std.mem.indexOf(u8, result.output, "Grant it fewer") != null);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(usize, 0), inner.calls);
}

test "a secret bound as a file arrives as a file, and the variable names its path" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GCP_KEY\", .to = \"exec.path.gcloud\", .bind = \"file\", " ++
            ".as = \"GOOGLE_APPLICATION_CREDENTIALS\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GCP_KEY", .value = "not-a-real-key-0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-3",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"gcloud\",\"auth\",\"list\"]}",
    }, "exec.path.gcloud");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.granted);

    try testing.expectEqual(@as(usize, 0), reader.saw_env_count);
    try testing.expectEqual(@as(usize, 1), reader.saw_files);
    try testing.expectEqualStrings("GOOGLE_APPLICATION_CREDENTIALS", reader.fileVariable(0));
    try testing.expectEqualStrings("not-a-real-key-0123456789", reader.fileValue(0));

    try testing.expect(reader.slot_held);
    try testing.expectEqualStrings("not-a-real-key-0123456789", slots[0].value);

    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "\"bind\":\"file\"") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, "not-a-real-key-0123456789"));
}

test "a grant reaches the one call it was armed for and nothing else" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var inner = CountingToolRunner{};
    subject.inner = inner.runner();

    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.gh", "call-1"),
    );

    try testing.expectEqual(@as(?[]u8, null), try subject.arm(gpa, io, secret_call, "exec.path.gh"));
    try testing.expect(subject.seam().grant("run_command", "exec.path.gh", "call-1") != null);

    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.gh", "call-9"),
    );
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("read_file", "exec.path.gh", "call-1"),
    );
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.curl", "call-1"),
    );

    subject.seam().release("call-1");
    try testing.expectEqualStrings("gho_not_real_0123456789", slots[0].value);
    try testing.expectEqual(@as(usize, 1), subject.used.len);
    subject.record(gpa, io);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") != null);
}

test "a tool that is not a command arms nothing, whatever the block says" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-4",
        .tool = "create_issue",
        .arguments = "{}",
    }, "mcp.github.tool.create_issue");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), inner.calls);
    try testing.expectEqual(@as(usize, 0), held.reads);
}

test "a background command is not armed, so nobody is asked about a secret it cannot hold" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var asked = CountingArbiter{ .permitted = true };
    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = asked.asker(&log.locked),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-5",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"gh\",\"run\",\"watch\"],\"background\":true}",
    }, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 0), asked.asks);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
}

test "a session long secret has a slot of its own, apart from a call's and from git's" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const entries: usize = 3;
    const policy = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, entries);

    try testing.expectEqual(@as(usize, 1 + 2 * entries + tool_secret_slots + 1), policy.secrets.len);

    const session = sessionSecretSlots(policy, entries);
    const per_call = toolSecretSlots(policy, entries);
    const git_slot = &policy.secrets[policy.secrets.len - 1];

    try testing.expectEqual(entries, session.len);
    try testing.expectEqual(entries + tool_secret_slots, per_call.len);

    for (session) |*one| {
        try testing.expect(one != git_slot);
        for (per_call) |*other| try testing.expect(one != other);
    }
    for (per_call) |*one| try testing.expect(one != git_slot);

    try testing.expectEqualStrings("sk-not-a-real-key-0123456789", policy.secrets[0].value);
    try testing.expect(&policy.secrets[0] != &session[0]);

    const none = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, 0);
    try testing.expectEqual(@as(usize, 0), sessionSecretSlots(none, 0).len);
    try testing.expectEqual(tool_secret_slots, toolSecretSlots(none, 0).len);

    try testing.expectEqualStrings("", said.err());
}

fn serverSecretsPolicyFor(
    gpa: std.mem.Allocator,
    source: [:0]const u8,
) !*const chock_policy.table.Table {
    return chock_policy.table.Table.parse(gpa, source, null);
}

test "an MCP server is given what a rule allows, and the log says so once the loop holds it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const keep = arena_state.allocator();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const env = try subject.forServer(keep, &policy, "github", &base);

    var found = false;
    for (env) |one| {
        if (std.mem.eql(u8, one, "GITHUB_TOKEN=" ++ value)) found = true;
    }
    try testing.expect(found);
    try testing.expectEqual(@as(usize, 2), env.len);

    try testing.expectEqualStrings(value, slots[0].value);

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") == null);

    subject.giveLocked(&log.locked);
    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expect(std.mem.indexOf(u8, written, "mcp.github.*") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));

    const after = written.len;
    subject.giveLocked(&log.locked);
    try testing.expectEqual(after, log.backing.bytes.items.len);

    try testing.expectEqualStrings("", said.err());
}

test "a server is not given a secret an ask would have to reach nobody for" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .ask } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const env = try subject.forServer(arena_state.allocator(), &policy, "github", &base);

    try testing.expectEqual(@as(usize, 1), env.len);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqualStrings("", slots[0].value);
    try testing.expect(std.mem.indexOf(u8, said.err(), "secret.use.GITHUB_TOKEN") != null);
}

test "one server's secret does not reach another server" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const other = try subject.forServer(arena_state.allocator(), &policy, "time", &base);
    try testing.expectEqual(@as(usize, 1), other.len);
    try testing.expectEqual(@as(usize, 0), held.reads);

    const mine = try subject.forServer(arena_state.allocator(), &policy, "github", &base);
    try testing.expectEqual(@as(usize, 2), mine.len);

    try testing.expectEqualStrings("", said.err());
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

test "a relative export directory is resolved rather than aborting the session" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved = try absoluteDir(arena, testing.io, "logs/audit");
    try testing.expect(std.fs.path.isAbsolute(resolved));
    try testing.expect(std.mem.endsWith(u8, resolved, "logs/audit"));

    try testing.expectEqualStrings("/var/log/chock", try absoluteDir(arena, testing.io, "/var/log/chock"));

    const tidied = try absoluteDir(arena, testing.io, "./logs/../audit");
    try testing.expect(std.mem.endsWith(u8, tidied, "/audit"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, tidied, ".."));
}

test "a relative path reaching makeDirAll is refused by name and never asserted" {
    try testing.expectError(error.NotAbsolute, makeDirAll(testing.io, "relative/path"));
    try testing.expectError(error.NotAbsolute, makeDirAll(testing.io, "."));

    try makeDirAll(testing.io, "");
}

/// `piece` laid end to end `times` over, at comptime.
///
/// Zig 0.17 took the `**` operator away and `@splat` fills an array with ONE
/// element, so a repeated phrase has no operator of its own any more.
fn repeated(comptime piece: []const u8, comptime times: usize) [piece.len * times]u8 {
    var out: [piece.len * times]u8 = undefined;
    for (0..times) |i| @memcpy(out[i * piece.len ..][0..piece.len], piece);
    return out;
}

/// Counts what reaches it and answers nothing of its own: the serve runner is
/// what these tests are about.
const PassedToolRunner = struct {
    calls: usize = 0,

    fn runner(self: *PassedToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = .{ io, action };
        const self: *PassedToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "passed through"),
            .is_error = false,
            .truncated = false,
        };
    }
};

test "a serve_port call opens the port, says the address, and says what is already open" {
    if (!chock_broker.serve.supported) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var serve = chock_broker.serve.Serve{};
    try serve.init(io);
    defer serve.deinit();

    var inner = PassedToolRunner{};
    var serving = ServePortRunner{ .inner = inner.runner(), .serve = &serve };

    // A port this machine will give up, found and then let go, so the call
    // under test is the one that opens it.
    var at: u16 = 20000;
    const port = while (at < 20100) : (at += 1) {
        if (serve.publish(at) != .opened) continue;
        _ = serve.withdraw(at);
        break at;
    } else return error.SkipZigTest;

    var arguments: [32]u8 = undefined;
    const named = try std.fmt.bufPrint(&arguments, "{{\"port\":{d}}}", .{port});

    const opened = try serving.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "serve_port",
        .arguments = named,
    }, "net.serve.x");
    defer gpa.free(opened.call_id);
    defer gpa.free(opened.output);

    try std.testing.expect(!opened.is_error);
    try std.testing.expect(std.mem.indexOf(u8, opened.output, "127.0.0.1") != null);
    try std.testing.expect(serve.holds(port));
    try std.testing.expectEqual(@as(usize, 0), inner.calls);

    const again = try serving.runner().dispatch(gpa, io, .{
        .call_id = "call2",
        .tool = "serve_port",
        .arguments = named,
    }, "net.serve.x");
    defer gpa.free(again.call_id);
    defer gpa.free(again.output);
    try std.testing.expect(!again.is_error);
    try std.testing.expect(std.mem.indexOf(u8, again.output, "already") != null);
}

test "a serve_port call for a port this session cannot publish is an error with the reason" {
    if (!chock_broker.serve.supported) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var serve = chock_broker.serve.Serve{};
    try serve.init(io);
    defer serve.deinit();

    var inner = PassedToolRunner{};
    var serving = ServePortRunner{ .inner = inner.runner(), .serve = &serve };

    const low = try serving.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "serve_port",
        .arguments = "{\"port\":80}",
    }, "net.serve.80");
    defer gpa.free(low.call_id);
    defer gpa.free(low.output);
    try std.testing.expect(low.is_error);
    try std.testing.expect(std.mem.indexOf(u8, low.output, "1024") != null);

    // A session that was started without the path a port needs says that,
    // rather than opening a listener nothing would carry connections from.
    var without = ServePortRunner{ .inner = inner.runner(), .serve = null };
    const none = try without.runner().dispatch(gpa, io, .{
        .call_id = "call2",
        .tool = "serve_port",
        .arguments = "{\"port\":3000}",
    }, "net.serve.3000");
    defer gpa.free(none.call_id);
    defer gpa.free(none.output);
    try std.testing.expect(none.is_error);
    try std.testing.expectEqualStrings(chock_core.tools.serve_needs_a_session, none.output);
}

test "every other tool goes past the serve runner untouched" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var inner = PassedToolRunner{};
    var serving = ServePortRunner{ .inner = inner.runner(), .serve = null };

    const passed = try serving.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "read_file",
        .arguments = "{\"path\":\"README.md\"}",
    }, "call.read_file");
    defer gpa.free(passed.call_id);
    defer gpa.free(passed.output);
    try std.testing.expectEqual(@as(usize, 1), inner.calls);
}

test "a project that names no port under net.serve is offered no way to publish one" {
    const gpa = std.testing.allocator;

    const quiet = try chock_policy.table.Table.parse(gpa, ".{}", null);
    defer chock_policy.table.Table.destroy(gpa, quiet);
    try std.testing.expect(!mayServe(quiet, "main", "m"));

    const asking = try chock_policy.table.Table.parse(
        gpa,
        ".{ .policy = .{ .rules = .{ .{ .action = \"net.serve.3000\", .decision = .ask } } } }",
        null,
    );
    defer chock_policy.table.Table.destroy(gpa, asking);
    try std.testing.expect(mayServe(asking, "main", "m"));

    const denied = try chock_policy.table.Table.parse(
        gpa,
        ".{ .policy = .{ .rules = .{ .{ .action = \"net.serve.*\", .decision = .deny } } } }",
        null,
    );
    defer chock_policy.table.Table.destroy(gpa, denied);
    try std.testing.expect(!mayServe(denied, "main", "m"));
}

test "a message that names a command becomes that command's text" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Held, because what this prints would otherwise reach the test runner's
    // own stdout protocol.
    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "project/.chock/commands");
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/chock.zon",
        .data = ".{ .commands = .{ \".chock/commands\" } }\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/.chock/commands/review.md",
        .data = "---\ndescription: Review it.\n---\nRead $1 and say what it does.\n",
    });

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    const text = try expandCommand(arena, io, null, project, "/review src/main.zig");
    try std.testing.expect(std.mem.indexOf(u8, text, "Read src/main.zig and say what it does.") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "command `review`") != null);

    // The person is told which file the text came from, under the project.
    try std.testing.expect(std.mem.indexOf(
        u8,
        said.err(),
        "command review (project, .chock/commands/review.md)",
    ) != null);

    // Everything else is the person's own words, unchanged.
    const plain = try expandCommand(arena, io, null, project, "read the parser");
    try std.testing.expectEqualStrings("read the parser", plain);
}

test "a command this project does not have stops the session rather than reaching the model" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "project");

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    try std.testing.expectError(
        error.Reported,
        expandCommand(arena, io, null, project, "/review the diff"),
    );
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "no command named review") != null);
}

test "a project whose commands block names a directory outside it is refused" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "project");
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/chock.zon",
        .data = ".{ .commands = .{ \"../elsewhere\" } }\n",
    });

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    try std.testing.expectError(
        error.Reported,
        expandCommand(arena, io, null, project, "/review it"),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        said.err(),
        "reaches outside the project",
    ) != null);
}

fn remoteStateFor(gpa: std.mem.Allocator) McpState {
    return McpState.init(gpa);
}

test "a destination the policy does not allow reaches nothing, and the line names the rule" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_]struct { decision: []const u8, says: []const u8 }{
        .{ .decision = ".deny", .says = "deny" },
        .{ .decision = ".ask", .says = "ask" },
    }) |one| {
        var said: tty.Capture = undefined;
        said.start(io, gpa);
        defer said.stop(io);

        const source = try std.fmt.allocPrintSentinel(gpa,
            \\.{{ .policy = .{{
            \\    .agents = .{{ .{{ .kind = "main" }} }},
            \\    .rules = .{{ .{{ .action = "mcp.probe.host.*", .decision = {s} }} }},
            \\}} }}
        , .{one.decision}, 0);
        defer gpa.free(source);

        const table = try serverSecretsPolicyFor(gpa, source);
        defer chock_policy.table.Table.destroy(gpa, table);

        const chain = [_][]const u8{"main"};
        var policy = TablePolicy{
            .policy = table,
            .chain = &chain,
            .agent_kind = "main",
            .model = "a-model",
        };

        var block = chock_policy.secrets.Block{};
        var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
        var held = FakeSecretStore{ .held = &.{} };
        var secrets = ServerSecrets{
            .gpa = gpa,
            .io = io,
            .store = held.store(),
            .block = block,
            .slots = &slots,
        };
        defer block.deinit(gpa);

        var state = remoteStateFor(gpa);
        defer state.deinit(io);

        try startRemote(gpa, io, &state, &secrets, &policy, .{
            .name = "probe",
            .url = "https://mcp.example.com/mcp",
        });

        // No server, so the model is never offered a tool from it.
        try testing.expectEqual(@as(usize, 0), state.count);
        const text = said.err();
        try testing.expect(std.mem.indexOf(u8, text, "mcp.probe.host.com.example.mcp") != null);
        try testing.expect(std.mem.indexOf(u8, text, one.says) != null);

        // The refusal is in the log, with the destination it was about.
        var log = try PermittingLog.init(gpa);
        defer log.deinit(io);
        try log.arm(io);
        state.giveLocked(&log.locked);
        const written = log.backing.bytes.items;
        try testing.expect(std.mem.indexOf(u8, written, "mcp.request") != null);
        try testing.expect(std.mem.indexOf(u8, written, "refused_by_policy") != null);
        try testing.expect(std.mem.indexOf(u8, written, "mcp.example.com") != null);
    }
}

test "an allowed destination starts a server whose transport is the remote one" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "mcp.probe.host.*", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var block = chock_policy.secrets.Block{};
    defer block.deinit(gpa);
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
    var held = FakeSecretStore{ .held = &.{} };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 1), state.count);
    try testing.expectEqual(McpState.Kind.remote, state.kinds[0]);
    try testing.expectEqualStrings("probe", state.records[0].name);
    try testing.expectEqualStrings("mcp.example.com", state.remotes[0].host);
    try testing.expectEqual(@as(u16, 443), state.remotes[0].port);
    // No entry names a credential, so none is sent.
    try testing.expect(state.remotes[0].header == null);
}

test "a credential bound as a header reaches the request, and the slot holds the value alone" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "sk_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "PROBE_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    const header = state.remotes[0].header orelse return error.TestExpectedHeader;
    try testing.expectEqualStrings("Authorization", header.name);
    try testing.expectEqualStrings("Bearer " ++ value, header.value);
    // The scheme is not the secret, so the slot holds the value by itself.
    try testing.expectEqualStrings(value, slots[0].value);

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    secrets.giveLocked(&log.locked);
    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));
}

test "a header a project named carries the value with no scheme before it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\", .as = \"X-Api-Key\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "key_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "PROBE_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    const header = state.remotes[0].header orelse return error.TestExpectedHeader;
    try testing.expectEqualStrings("X-Api-Key", header.name);
    try testing.expectEqualStrings(value, header.value);
}

test "a credential that would write a header of its own is not sent, and the server still starts" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{
        .held = &.{.{ .name = "PROBE_TOKEN", .value = "good\r\nX-Other: bad" }},
    };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 1), state.count);
    try testing.expect(state.remotes[0].header == null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "line break") != null);
}

test "a destination this reader cannot use says so, and starts nothing" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "mcp.*", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var block = chock_policy.secrets.Block{};
    defer block.deinit(gpa);
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
    var held = FakeSecretStore{ .held = &.{} };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "http://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 0), state.count);
    try testing.expectEqual(@as(usize, 0), state.remotes_used);
    try testing.expect(std.mem.indexOf(u8, said.err(), "https") != null);
}

test "style.parse that is not allowed leaves every write alone, and says so once" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A project with no rule of its own answers ask for an action nobody named.
    const empty: [:0]const u8 = ".{}";
    const policy = try chock_policy.table.Table.parse(gpa, empty, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    try testing.expect(!try stylePermitted(arena, policy, &.{}, "main", "test-model", 2));
    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, chock_core.style.parse_action) != null);
    try testing.expect(std.mem.indexOf(u8, warned, "2 style rules") != null);

    const naming: [:0]const u8 =
        \\.{ .policy = .{ .rules = .{ .{ .action = "style.parse", .decision = .allow } } } }
    ;
    const allowing = try chock_policy.table.Table.parse(gpa, naming, null);
    defer chock_policy.table.Table.destroy(gpa, allowing);
    try testing.expect(try stylePermitted(arena, allowing, &.{}, "main", "test-model", 2));
}

test "the parsers directory comes from a variable, and a path that is not there is refused" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    try testing.expectEqual(@as(?[]const u8, null), parsersDirFor(io, &env, "TREE_SITTER_PARSERS"));
    try testing.expect(std.mem.indexOf(u8, said.err(), "TREE_SITTER_PARSERS") != null);

    try env.put("TREE_SITTER_PARSERS", "/nowhere/chock/parsers");
    try testing.expectEqual(@as(?[]const u8, null), parsersDirFor(io, &env, "TREE_SITTER_PARSERS"));
    try testing.expect(std.mem.indexOf(u8, said.err(), "/nowhere/chock/parsers") != null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const real = buffer[0..try tmp.dir.realPath(io, &buffer)];
    try env.put("TREE_SITTER_PARSERS", real);
    try testing.expectEqualStrings(real, parsersDirFor(io, &env, "TREE_SITTER_PARSERS").?);
}

test "the wasm parser is one module a language, and a missing one is named" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "zig.wasm", .data = "stands in for a module" });
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const real = buffer[0..try tmp.dir.realPath(io, &buffer)];

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put(chock_policy.style.default_modules_variable, real);

    const grammars = [_]chock_policy.style.Grammar{
        .{ .language = "nix", .extensions = &.{".nix"} },
        .{ .language = "zig", .extensions = &.{".zig"} },
    };

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    // The nix grammar has no module here, so the session takes the one that
    // has, rather than refusing every write of either language.
    const found = (try moduleFor(
        arena,
        io,
        &env,
        chock_policy.style.default_modules_variable,
        &grammars,
    )).?;
    try testing.expectEqualStrings("zig", found.language);
    try testing.expectEqualStrings(
        try std.fmt.allocPrint(arena, "{s}/zig.wasm", .{real}),
        found.path,
    );

    try testing.expectEqual(@as(?@TypeOf(found), null), try moduleFor(
        arena,
        io,
        &env,
        chock_policy.style.default_modules_variable,
        &.{.{ .language = "rust", .extensions = &.{".rs"} }},
    ));
    try testing.expect(std.mem.indexOf(u8, said.err(), "module for none") != null);

    var empty: std.process.Environ.Map = .init(gpa);
    defer empty.deinit();
    try testing.expectEqual(@as(?@TypeOf(found), null), try moduleFor(
        arena,
        io,
        &empty,
        chock_policy.style.default_modules_variable,
        &grammars,
    ));
    try testing.expect(std.mem.indexOf(u8, said.err(), "names no directory") != null);
}

test "a style row reaches the log under the session's own lock" {
    const gpa = testing.allocator;
    const io = testing.io;

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var state = StyleState.init(gpa);
    defer state.deinit(io);

    state.note().write(.{
        .rule = "comment-block",
        .path = "src/main.zig",
        .language = "zig",
        .count = 1,
        .line = 7,
        .outcome = "refused",
    });
    // Nothing is written before the loop hands the lock over.
    try testing.expectEqual(@as(usize, 1), state.rows.items.len);

    state.giveLocked(&log.locked, io);
    try testing.expectEqual(@as(usize, 0), state.rows.items.len);

    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "style.check") != null);
    try testing.expect(std.mem.indexOf(u8, written, "comment-block") != null);
    try testing.expect(std.mem.indexOf(u8, written, "src/main.zig") != null);
}

const RenewalCall = struct {
    subject: *ServerSecrets,
    stored: []u8,
    done: *std.atomic.Value(usize),

    fn run(self: *RenewalCall) void {
        const got = self.subject.mcpAccessToken("docs", "https://mcp.example/mcp", "DOCS_TOKEN", self.stored) catch null;
        if (got) |bytes| testing.allocator.free(bytes);
        _ = self.done.fetchAdd(1, .release);
    }
};

test "two renewals of one MCP login send one request" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(gpa, "https://127.0.0.1:{d}/token", .{listener.socket.address.getPort()});
    defer gpa.free(endpoint);

    const expired: chock_auth.mcp_oauth.Credential = .{
        .resource = "https://mcp.example/mcp",
        .issuer = "https://auth.example",
        .client_id = "client",
        .token_endpoint = endpoint,
        .access_token = "old-access",
        .refresh_token = "refresh-1",
        .token_type = "Bearer",
        .expires_at = 0,
    };
    const bytes = try expired.serialize(gpa);
    defer gpa.free(bytes);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"DOCS_TOKEN\", .to = \"mcp.docs.*\" } } }",
        null,
    );
    defer block.deinit(gpa);
    var held = FakeSecretStore{ .held = &.{.{ .name = "DOCS_TOKEN", .value = bytes }} };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = .{ .data_dir = dir, .secrets = held.store().secrets },
        .block = block,
    };

    const first_stored = try gpa.dupe(u8, bytes);
    defer gpa.free(first_stored);
    const second_stored = try gpa.dupe(u8, bytes);
    defer gpa.free(second_stored);
    var done: std.atomic.Value(usize) = .init(0);
    var first: RenewalCall = .{ .subject = &subject, .stored = first_stored, .done = &done };
    var second: RenewalCall = .{ .subject = &subject, .stored = second_stored, .done = &done };
    const first_thread = try std.Thread.spawn(.{}, RenewalCall.run, .{&first});
    const second_thread = try std.Thread.spawn(.{}, RenewalCall.run, .{&second});

    // A held connection keeps a renewal inside its request, so a second
    // renewal that is not serialized shows up as a second connection.
    var open: [4]std.Io.net.Stream = undefined;
    var opened: usize = 0;
    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    var polls: usize = 0;
    while (polls < 15) : (polls += 1) {
        if (try std.posix.poll(&fds, 100) == 0 or opened == open.len) continue;
        open[opened] = try listener.accept(io);
        opened += 1;
    }
    const seen = opened;

    // Close each held connection so the renewals end, then keep closing the
    // ones that arrive late, so the suite cannot wait on a renewal for good.
    var drained: usize = 0;
    while (drained < opened) : (drained += 1) open[drained].close(io);
    var waits: usize = 0;
    while (done.load(.acquire) < 2 and waits < 100) : (waits += 1) {
        if (try std.posix.poll(&fds, 100) == 0) continue;
        const late = try listener.accept(io);
        late.close(io);
    }
    try testing.expectEqual(@as(usize, 2), done.load(.acquire));
    first_thread.join();
    second_thread.join();

    try testing.expectEqual(@as(usize, 1), seen);
}

test "a renewal that finds a fresh login in the store sends no request" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];

    const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    const expired: chock_auth.mcp_oauth.Credential = .{
        .resource = "https://mcp.example/mcp",
        .issuer = "https://auth.example",
        .client_id = "client",
        .token_endpoint = "https://127.0.0.1:1/token",
        .access_token = "old-access",
        .refresh_token = "refresh-1",
        .token_type = "Bearer",
        .expires_at = 0,
    };
    const fresh = expired.renewed(.{
        .access_token = "new-access",
        .token_type = "Bearer",
        .expires_at = now + 3600,
        .refresh_token = "refresh-2",
        .scope = null,
    });
    const old_bytes = try expired.serialize(gpa);
    defer gpa.free(old_bytes);
    const new_bytes = try fresh.serialize(gpa);
    defer gpa.free(new_bytes);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"DOCS_TOKEN\", .to = \"mcp.docs.*\" } } }",
        null,
    );
    defer block.deinit(gpa);
    var held = FakeSecretStore{ .held = &.{.{ .name = "DOCS_TOKEN", .value = new_bytes }} };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = .{ .data_dir = dir, .secrets = held.store().secrets },
        .block = block,
    };

    const stored = try gpa.dupe(u8, old_bytes);
    defer gpa.free(stored);
    const got = (try subject.mcpAccessToken("docs", "https://mcp.example/mcp", "DOCS_TOKEN", stored)) orelse
        return error.TestUnexpectedResult;
    defer gpa.free(got);
    try testing.expectEqualStrings("new-access", got);
}
