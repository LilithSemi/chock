//! The `chock` program: CLI dispatcher over pre-built libraries.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");

const run_cmd = @import("run.zig");
const login_cmd = @import("login.zig");
const logout_cmd = @import("logout.zig");
const config_cmd = @import("config.zig");
const models_cmd = @import("models.zig");
const daemon_cmd = @import("daemon.zig");
const acp_cmd = @import("acp.zig");
const serve_cmd = @import("serve.zig");
const detach_cmd = @import("detach.zig");
const memory_cmd = @import("memory.zig");
const cache_cmd = @import("cache.zig");
const workspace_cmd = @import("workspace.zig");
const usage_cmd = @import("usage.zig");
const plan_cmd = @import("plan.zig");
const commands_cmd = @import("commands.zig");
const skills_cmd = @import("skills.zig");
const sessions_cmd = @import("sessions.zig");
const eval_cmd = @import("eval.zig");
const migrate_cmd = @import("migrate.zig");
const approve_cmd = @import("approve.zig");
const doctor_cmd = @import("doctor.zig");
const askpass_cmd = @import("askpass.zig");
const worker_cmd = @import("worker.zig");
const guest_cmd = @import("guest.zig");
const derive_cmd = @import("derive.zig");
pub const nix_eval_worker = @import("run/nix_eval.zig");
const interrupt = @import("interrupt.zig");
const tty = @import("tty.zig");
const ui = @import("ui.zig");
const command_meta = @import("command_meta.zig");
const telemetry = @import("chock-telemetry");

pub const session = @import("session.zig");

/// For `test/nix/ephemeral.zig`, which drives the nix build phases with a real
/// nix. It reaches `run.nix_build` through here.
pub const run = run_cmd;

pub const daemon = @import("daemon.zig");

pub const workspaces_local = @import("workspaces_local.zig");

pub const workspaces_daemon = @import("workspaces_daemon.zig");

/// Transport primitives for the client-hosted worker command.
pub const worker_http = @import("worker_http.zig");

pub const std_options: std.Options = .{ .logFn = ui.logMessage };

/// Preserve Zig's standard panic output while attempting an opt-in OTLP crash
/// event before the process terminates.
pub const panic = std.debug.FullPanic(telemetry.panic);

/// What `std.debug` prints a panic or a segfault through. Only the crash
/// handler differs from the default: the terminal goes back to the shell
/// before the report, or the display eats it.
pub const std_options_debug_io: std.Io = .{
    .userdata = std.Io.Threaded.global_single_threaded,
    .vtable = &crash_vtable,
};

const crash_vtable: std.Io.VTable = vtable: {
    var copy = debug_vtable.*;
    copy.crashHandler = handOverTerminalThenCrash;
    break :vtable copy;
};

const debug_vtable = std.Io.Threaded.global_single_threaded.io().vtable;

fn handOverTerminalThenCrash(userdata: ?*anyopaque) void {
    interrupt.handOverTerminal();
    debug_vtable.crashHandler(userdata);
}

pub const version = @import("chock-version").text;

pub const version_line = versionLine(version);

fn versionLine(comptime text: []const u8) []const u8 {
    return "chock " ++ text;
}

pub const Exit = @import("exit.zig").Exit;

pub fn exitFor(reason: chock_proto.event.SessionEndReason) Exit {
    return switch (reason) {
        .finished => .finished,
        .canceled_by_user => .refused,
        .budget_reached => .budget,
        .no_progress => .no_progress,
        .turn_limit => .turn_limit,
        .errored => .faulted,
        .handed_over => .handed_over,
        .empty_response => .empty_response,
        .refused_by_model => .model_refused,
        // The project's own check, not a policy rule, so there is nothing to
        // ask for and the code is the one a refusal takes.
        .refused_by_hook => .refused,
        .rate_limited => .rate_limited,
        // A reason a newer Chock wrote and this one does not know. Treated as
        // a fault, never as finished: an absent answer is never permissive.
        .unknown => .faulted,
    };
}

pub fn printUsage(stream: tty.Stream) void {
    tty.say(stream, .plain,
        \\{s}: a sandbox first AI coding harness
        \\
        \\Usage: chock <command> [options]
        \\       chock [options] -- <the task, in words>
        \\
        \\A first word is a command name, so a task goes after `--`. A task also comes
        \\from standard input: `echo "fix the parser" | chock`. Bare `chock` with no
        \\task at all brings the interface up on a terminal that can draw it.
        \\
        \\Commands:
        \\
    , .{version_line});
    for (commands) |entry| {
        tty.say(stream, .plain, "  {s: <9}  {s}{s}\n", .{
            entry.name,
            entry.summary,
            if (entry.run == null) "  (not implemented yet)" else "",
        });
    }
    tty.say(stream, .plain, "\nEvery command also takes:\n\n{s}", .{tty.options_text});
    tty.say(stream, .plain, "\nRun `chock <command> --help` for what one command takes.\n", .{});
}

fn setUpOutput(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    args: []const []const u8,
) !?[]const []const u8 {
    const taken = tty.takeGlobalFlags(arena, args) catch |err| switch (err) {
        // Already reported by takeGlobalFlags, which names the bad value.
        error.BadColorValue => return null,
        else => |e| return e,
    };

    tty.configure(.{
        .choice = taken.choice,
        .verbose = taken.verbose,
        .stdout_is_tty = std.Io.File.stdout().isTty(io) catch false,
        .stderr_is_tty = std.Io.File.stderr().isTty(io) catch false,
        .no_color = env.get("NO_COLOR"),
        .clicolor_force = env.get("CLICOLOR_FORCE"),
        .term = env.get("TERM"),
    });
    return taken.args;
}

pub const Run = *const fn (
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) anyerror!u8;

pub const Command = struct {
    name: []const u8,
    summary: []const u8,
    run: ?Run = null,
    why: []const u8 = "",
    landed: ?*const fn () bool = null,
};

pub const commands = [_]Command{
    .{
        .name = "run",
        .summary = "Run one agent session in the current project.",
        .run = run_cmd.main,
    },
    .{
        .name = "login",
        .summary = "Store a credential for a provider instance.",
        .run = login_cmd.main,
    },
    .{
        .name = "logout",
        .summary = "End a platform login, on the platform and in the store.",
        .run = logout_cmd.main,
    },
    .{
        .name = "config",
        .summary = "Create or inspect the user configuration without reading credentials.",
        .run = config_cmd.main,
    },
    .{
        .name = "models",
        .summary = "List configured providers, models, and usable capabilities.",
        .run = models_cmd.main,
    },
    .{
        .name = "daemon",
        .summary = "Own sessions, and answer every client that asks about one.",
        .run = daemon_cmd.main,
    },
    .{
        .name = "serve",
        .summary = "Put a browser in front of a daemon. Owns no session itself.",
        .run = serve_cmd.main,
    },
    .{
        .name = "worker",
        .summary = "Run a client-hosted daemon session on this machine.",
        .run = worker_cmd.main,
    },
    .{
        .name = "acp",
        .summary = "Speak the agent client protocol, so an editor can drive Chock.",
        .run = acp_cmd.main,
    },
    .{
        .name = "memory",
        .summary = "Read or clear the notes agents wrote about this project.",
        .run = memory_cmd.main,
    },
    .{
        .name = "cache",
        .summary = "Show or empty the toolchain cache this project's tool calls write.",
        .run = cache_cmd.main,
    },
    .{
        .name = "workspace",
        .summary = "Show or remove the workspaces sessions that ended badly left behind.",
        .run = workspace_cmd.main,
    },
    .{
        .name = "usage",
        .summary = "Show what this project's sessions cost.",
        .run = usage_cmd.main,
    },
    .{
        .name = "plan",
        .summary = "Show the task list an agent kept while it worked.",
        .run = plan_cmd.main,
    },
    .{
        .name = "skills",
        .summary = "Check a directory of skills against the format a session reads.",
        .run = skills_cmd.main,
    },
    .{
        .name = "commands",
        .summary = "List the commands a person can run by name, read one, or check a directory of them.",
        .run = commands_cmd.main,
    },
    .{
        .name = "sessions",
        .summary = "List, inspect, fork, verify, export, or remove this project's sessions.",
        .run = sessions_cmd.main,
    },
    .{
        .name = "eval",
        .summary = "Run or score a reproducible evaluation against an audited session.",
        .run = eval_cmd.main,
    },
    .{
        .name = "doctor",
        .summary = "Say whether this machine can contain a session, before one starts.",
        .run = doctor_cmd.main,
    },
    .{
        .name = "migrate",
        .summary = "Read another AI coding harness's configuration and write a chock.zon for it.",
        .run = migrate_cmd.main,
    },
    .{
        .name = "approve",
        .summary = "Answer the questions a running session asks.",
        .run = approve_cmd.main,
    },
    .{
        .name = "detach",
        .summary = "Hand a session to the daemon, which becomes its owner.",
        .run = detach_cmd.main,
    },
    .{
        .name = "askpass",
        .summary = "Answer a password prompt from git or ssh.",
        .run = askpass_cmd.main,
    },
    .{
        .name = "guest",
        .summary = "Sandbox tool calls inside a microVM. Started by a guest's own init.",
        .run = guest_cmd.main,
    },
    .{
        .name = "derive",
        .summary = "Evaluate one attribute to a derivation in a session's own store. Started by a build.",
        .run = derive_cmd.main,
    },
};

comptime {
    if (commands.len != command_meta.entries.len) {
        @compileError("the dispatch table and command metadata have different lengths");
    }
    for (commands, command_meta.entries) |entry, meta| {
        if (!std.mem.eql(u8, entry.name, meta.name)) {
            @compileError("the dispatch table and command metadata disagree at chock " ++ meta.name);
        }
        if (!std.mem.eql(u8, entry.summary, meta.summary)) {
            @compileError("the dispatch summary for chock " ++ meta.name ++ " disagrees with command metadata");
        }
    }
    for (commands) |entry| {
        if (entry.run != null) continue;
        const landed = entry.landed orelse @compileError("chock " ++ entry.name ++
            " is not built and names nothing to check its reason against. Give it a `landed`.");
        if (landed()) @compileError("chock " ++ entry.name ++ " still answers \"not implemented yet\", " ++
            "and the thing its `why` says it is waiting on has landed. Build the command, " ++
            "or write a reason that is still true.");
    }
}

const stdout_buffer_size = 8 * 1024;

comptime {
    var found = false;
    for (commands) |entry| {
        if (std.mem.eql(u8, entry.name, chock_broker.askpass.link_name)) found = true;
    }
    if (!found) @compileError("the askpass link is named " ++ chock_broker.askpass.link_name ++
        ", and no command in the table has that name, so the link would reach nothing.");
}

const own_words = [_][]const u8{ "--help", "-h", "help", "--version", "version" };

fn namesNoCommand(first: []const u8) bool {
    if (first.len == 0 or first[0] != '-') return false;
    for (own_words) |one| {
        if (std.mem.eql(u8, first, one)) return false;
    }
    return true;
}

pub fn main(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);

    if (args.len > 1 and std.mem.eql(u8, args[1], nix_eval_worker.worker_command)) {
        return nix_eval_worker.workerMain(init, args[2..]);
    }

    var stdout_buffer: [stdout_buffer_size]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    var stderr = std.Io.File.stderr().writerStreaming(init.io, &.{});
    tty.useStreams(init.io, &stdout.interface, &stderr.interface);
    defer tty.flushOut();

    if (std.mem.eql(u8, std.fs.path.basename(args[0]), chock_broker.askpass.link_name)) {
        return askpass_cmd.main(init, args[0], args[1..]);
    }

    telemetry.init(init.gpa, init.io, init.environ_map);
    defer telemetry.deinit();
    telemetry.event("chock.process.started", .info, &.{});

    if (args.len < 2 or namesNoCommand(args[1])) {
        const rest = (try setUpOutput(arena, init.io, init.environ_map, args[1..])) orelse
            return Exit.usage.code();
        return ui.start(init, args[0], rest);
    }

    const command = args[1];
    const rest = (try setUpOutput(arena, init.io, init.environ_map, args[2..])) orelse
        return Exit.usage.code();

    if (std.mem.eql(u8, command, "--help") or std.mem.eql(u8, command, "-h") or
        std.mem.eql(u8, command, "help"))
    {
        printUsage(.out);
        return Exit.finished.code();
    }

    if (std.mem.eql(u8, command, "--version") or std.mem.eql(u8, command, "version")) {
        tty.out(.plain, "{s}\n", .{version_line});
        return Exit.finished.code();
    }

    for (commands) |entry| {
        if (!std.mem.eql(u8, command, entry.name)) continue;
        if (entry.run) |go| return go(init, args[0], rest);
        tty.print(.err, "chock {s}: not implemented yet, because {s}\n", .{ entry.name, entry.why });
        return Exit.not_implemented.code();
    }

    tty.print(.err, "chock: there is no command named \"{s}\"\n", .{command});
    tty.print(.err, "chock: to run it as a task instead, write `chock -- {s}`\n\n", .{
        try std.mem.join(arena, " ", args[1..]),
    });
    printUsage(.err);
    return Exit.usage.code();
}

const testing = std.testing;

test "the version line carries whatever number it is given" {
    try testing.expectEqualStrings("chock 0.1.0", versionLine("0.1.0"));
    try testing.expectEqualStrings("chock 1.0.0-rc.1", versionLine("1.0.0-rc.1"));
    try testing.expectEqualStrings("chock 0.0.0-0123456", versionLine("0.0.0-0123456"));
}

test "the exit code for a refused session says refused, and never says fault" {
    try testing.expectEqual(Exit.refused, exitFor(.canceled_by_user));
    try testing.expect(exitFor(.canceled_by_user) != .faulted);
    try testing.expect(exitFor(.canceled_by_user) != .finished);
}

test "each session end reason gets its own exit code, and none of them is zero except finished" {
    try testing.expectEqual(Exit.finished, exitFor(.finished));
    try testing.expectEqual(Exit.faulted, exitFor(.errored));
    try testing.expectEqual(Exit.faulted, exitFor(.{ .unknown = "some-newer-reason" }));

    const not_finished = [_]chock_proto.event.SessionEndReason{
        .canceled_by_user,
        .errored,
        .budget_reached,
        .no_progress,
        .turn_limit,
        .handed_over,
        .empty_response,
        .refused_by_model,
        .refused_by_hook,
        .{ .unknown = "some-newer-reason" },
    };
    for (not_finished) |reason| {
        try testing.expect(exitFor(reason).code() != 0);
    }
}

test "a model backend refusal is neither a fault nor a person saying no" {
    const declined = exitFor(.refused_by_model);
    try testing.expectEqual(Exit.model_refused, declined);
    try testing.expect(declined != Exit.faulted);
    try testing.expect(declined != Exit.refused);
    try testing.expect(declined != Exit.finished);
    try testing.expect(declined != Exit.empty_response);
    try testing.expect(declined.code() != 0);
}

test "the agent giving up, running out of money, and crashing are three different exit codes" {
    const gave_up = exitFor(.no_progress);
    const out_of_money = exitFor(.budget_reached);
    const crashed = exitFor(.errored);
    const stopped_at_a_count = exitFor(.turn_limit);

    try testing.expectEqual(Exit.no_progress, gave_up);
    try testing.expectEqual(Exit.budget, out_of_money);
    try testing.expectEqual(Exit.faulted, crashed);
    try testing.expectEqual(Exit.turn_limit, stopped_at_a_count);

    const codes = [_]u8{ gave_up.code(), out_of_money.code(), crashed.code(), stopped_at_a_count.code() };
    for (codes, 0..) |code, index| {
        for (codes[index + 1 ..]) |other| try testing.expect(code != other);
    }
}

test "every session end reason has an exit code, so a new one cannot be forgotten" {
    const named = [_]chock_proto.event.SessionEndReason{
        .finished,
        .canceled_by_user,
        .errored,
        .budget_reached,
        .no_progress,
        .turn_limit,
        .handed_over,
        .empty_response,
        .refused_by_model,
        .refused_by_hook,
        .rate_limited,
        .{ .unknown = "" },
    };
    try testing.expectEqual(
        @typeInfo(chock_proto.event.SessionEndReason).@"union".field_names.len,
        named.len,
    );
    for (named) |reason| _ = exitFor(reason);
}

test "no two exit codes are the same, so a script can tell every outcome apart" {
    var seen = std.EnumSet(Exit).empty;
    const field_count = @typeInfo(Exit).@"enum".field_names.len;
    var codes: [field_count]u8 = undefined;
    var count: usize = 0;
    inline for (@typeInfo(Exit).@"enum".field_names, @typeInfo(Exit).@"enum".field_values) |_, field_value| {
        const value: Exit = @fromBackingInt(@intCast(field_value));
        try testing.expect(!seen.contains(value));
        seen.insert(value);
        for (codes[0..count]) |code| try testing.expect(code != value.code());
        codes[count] = value.code();
        count += 1;
    }
    try testing.expectEqual(@as(usize, 13), count);
}

test {
    testing.refAllDecls(@This());
}

test "every command is either built or says why it is not, and never both" {
    for (commands) |entry| {
        try testing.expect(entry.name.len != 0);
        try testing.expect(entry.summary.len != 0);
        if (entry.run == null) {
            try testing.expect(entry.why.len != 0);
            try testing.expect(entry.landed != null);
            try testing.expect(!entry.landed.?());
        } else {
            try testing.expectEqualStrings("", entry.why);
            try testing.expect(entry.landed == null);
        }
    }
}

test "a command that is not built exits non zero, so a script never reads success for work nobody did" {
    try testing.expect(Exit.not_implemented.code() != 0);

    for (commands) |entry| {
        if (entry.run != null) continue;
        try testing.expect(entry.why.len != 0);
        try testing.expect(entry.landed != null);
    }
}

fn editDistance(a: []const u8, b: []const u8) usize {
    var previous: [64]usize = undefined;
    var current: [64]usize = undefined;
    std.debug.assert(b.len + 1 <= previous.len);

    for (0..b.len + 1) |column| previous[column] = column;
    for (a, 1..) |from, row| {
        current[0] = row;
        for (b, 1..) |to, column| {
            const substitute = previous[column - 1] + @intFromBool(from != to);
            const delete = previous[column] + 1;
            const insert = current[column - 1] + 1;
            current[column] = @min(substitute, @min(delete, insert));
        }
        @memcpy(previous[0 .. b.len + 1], current[0 .. b.len + 1]);
    }
    return previous[b.len];
}

test "the edit distance helper counts the three edits it says it counts" {
    try testing.expectEqual(@as(usize, 0), editDistance("run", "run"));
    try testing.expectEqual(@as(usize, 1), editDistance("run", "ruv"));
    try testing.expectEqual(@as(usize, 1), editDistance("run", "ru"));
    try testing.expectEqual(@as(usize, 1), editDistance("run", "rung"));
    try testing.expectEqual(@as(usize, 3), editDistance("", "run"));
    try testing.expectEqual(@as(usize, 3), editDistance("plan", "plugin"));
}

test "the command table names each command exactly once" {
    for (commands, 0..) |entry, index| {
        for (commands[index + 1 ..]) |other| {
            try testing.expect(!std.mem.eql(u8, entry.name, other.name));
        }
    }
}

test "the three commands this milestone builds are all in the table and all built" {
    const built = [_][]const u8{ "run", "login", "daemon" };
    for (built) |name| {
        var found = false;
        for (commands) |entry| {
            if (!std.mem.eql(u8, entry.name, name)) continue;
            found = true;
            try testing.expect(entry.run != null);
        }
        try testing.expect(found);
    }
}

test "the daemon and the frontend are two commands, and neither is a mode of the other" {
    var found_daemon = false;
    var found_serve = false;
    for (commands) |entry| {
        if (std.mem.eql(u8, entry.name, "daemon")) {
            found_daemon = true;
            try testing.expect(entry.run != null);
            try testing.expect(entry.run.? == daemon_cmd.main);
        }
        if (std.mem.eql(u8, entry.name, "serve")) {
            found_serve = true;
            try testing.expect(entry.run != null);
            try testing.expect(entry.run.? == serve_cmd.main);
            try testing.expect(entry.run.? != daemon_cmd.main);
        }
    }
    try testing.expect(found_daemon);
    try testing.expect(found_serve);
}

test "chock usage is built and says nothing about waiting on anything" {
    for (commands) |entry| {
        if (!std.mem.eql(u8, entry.name, "usage")) continue;
        try testing.expect(entry.run != null);
        try testing.expectEqualStrings("", entry.why);
        return;
    }
    return error.TestUnexpectedResult;
}

test "an option is not a command name, and this file's own two words still are" {
    for ([_][]const u8{
        "--verbose",
        "--color=never",
        "--allow-dirty",
        "--project",
        "--session",
        "--continue",
        "--adopt",
        "--max-turns",
        "--no-notices",
        "--no-such-option",
        "-x",
    }) |first| try testing.expect(namesNoCommand(first));

    for ([_][]const u8{ "run", "sessions", "usage", "plan", "nonesuch", "" }) |first| {
        try testing.expect(!namesNoCommand(first));
    }

    for (own_words) |one| try testing.expect(!namesNoCommand(one));
}
