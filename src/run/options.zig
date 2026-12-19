//! The command line `chock run` reads, and the usage it prints. Every option a
//! parent writes for a child is read back here.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_workspace = @import("chock-workspace");
const subagent = chock_core.subagent;

const audit_sink = @import("../audit_sink.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const DaemonProvider = run.DaemonProvider;
const Display = run.Display;
const spawnChain = run.spawnChain;

const testing = std.testing;

pub const usage_text =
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

pub const max_stdin_bytes: usize = 4 * 1024 * 1024;

pub const Options = struct {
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

pub const Output = enum { human, json, jsonl };

pub const ForkRequest = struct { at: ?u64 };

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

pub fn parseOptions(arena: std.mem.Allocator, args: []const []const u8) ParseError!Options {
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

fn valueFor(name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "--max-turns")) return "3";
    if (std.mem.eql(u8, name, "--output")) return "json";
    if (std.mem.eql(u8, name, "--export-url")) return "https://platform.example";
    if (std.mem.eql(u8, name, subagent.flag.max_cost)) return "1.25";
    if (std.mem.eql(u8, name, "--session")) return "01JQ" ++ @as([22]u8, @splat('A'));
    if (std.mem.eql(u8, name, "--policy-rule")) return "git.push=allow";
    return "a-value";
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
