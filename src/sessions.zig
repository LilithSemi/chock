//! `chock sessions`: lists this project's sessions and verifies, seals,
//! exports, forks, removes, or prunes a session's log.

const std = @import("std");
const chock_auth = @import("chock-auth");
const pcsc = @import("pcsc");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const approval = @import("approval.zig");
const session_paths = @import("session.zig");
const show_cmd = @import("session_show.zig");
const tree_cmd = @import("session_tree.zig");
pub const usage_cmd = @import("usage.zig");
const directory_help = @import("directory_help.zig");
const Exit = @import("exit.zig").Exit;
const tty = @import("tty.zig");

const sessions_testing = @import("sessions/testing.zig");
pub const editLog = sessions_testing.editLog;
pub const makeCountedLog = sessions_testing.makeCountedLog;
pub const repairLog = sessions_testing.repairLog;
const sessions_removal = @import("sessions/removal.zig");
const copyStoredGuestSnapshotForFork = sessions_removal.copyStoredGuestSnapshotForFork;
const reportFork = sessions_removal.reportFork;
const remove = sessions_removal.remove;
pub const agreed = sessions_removal.agreed;
const removeSession = sessions_removal.removeSession;
const pruneSessions = sessions_removal.pruneSessions;
const exportSessions = sessions_removal.exportSessions;
pub const forkSession = sessions_removal.forkSession;
const sessions_sealing = @import("sessions/sealing.zig");
const sealMain = sessions_sealing.sealMain;
const sessions_listing = @import("sessions/listing.zig");
pub const Session = sessions_listing.Session;
pub const fold = sessions_listing.fold;
pub const list = sessions_listing.list;
const listSessions = sessions_listing.listSessions;
pub const logPathIn = sessions_listing.logPathIn;
const probe = sessions_listing.probe;
const verifySessions = sessions_listing.verifySessions;
pub const Readiness = sessions_listing.Readiness;
pub const readinessOf = sessions_listing.readinessOf;

const chain = chock_proto.chain;
const event = chock_proto.event;
const state = chock_proto.state;
const seal = pcsc.seal;
const Sha256 = std.crypto.hash.sha2.Sha256;
const sidecar = pcsc.sidecar;

pub const log_suffix = ".jsonl";
pub const work_suffix = ".work";
pub const root_suffix = ".root";

pub const answer_timeout_ms: u64 = 5 * 60 * 1000;

pub const day_ms: u64 = 24 * 60 * 60 * 1000;

const usage_text =
    \\Usage: chock sessions [list|show <session>|tree <session>|verify [<session>]|seal [<session>]|
    \\                       export [<session>] --to <dir>|fork <session>|remove <session>|prune] [options]
    \\
    \\With no subcommand, says what every session of this project was, oldest first,
    \\and which of them is running now, marked with a * at the start of the row. A
    \\session is running when its log's lock is held, which is the same fact that
    \\decides who owns the session.
    \\
    \\show walks one session as a conversation and tool timeline. Every row names
    \\the event's byte offset in the audit log. Human output previews large bodies;
    \\--full expands them. Compact output keeps one event to a line. JSON output is
    \\JSON Lines, one complete event per line, with its real byte offset.
    \\
    \\tree follows every session.spawn recursively. It shows each branch's status,
    \\delegated cost budget, actual token and cost use, and whether the parent wrote
    \\a terminal agent.complete record. Compact and JSON formats emit one row per
    \\session, so one branch can be selected without mixing in its siblings.
    \\
    \\verify reads the hash chain each log carries: every event holds the hash of the
    \\line before it, so an event changed after the fact is found and named. A hash
    \\chain is not a signature. Whoever can rewrite the whole file can write a chain
    \\that agrees with it. What it finds is an edit in the middle. verify also reads
    \\the seal beside each log and says which of the three levels made it, or says
    \\there is none. A log with no seal is never reported as passing.
    \\
    \\seal signs the head of a log's chain and writes the signature into a file beside
    \\it, which is what a rewrite of the whole log cannot forge. It changes no log and
    \\takes no log's lock, and it refuses a session that is running now, because that
    \\log's head moves with the next event.
    \\
    \\seal signs with a card key when a card will give one, and with this installation's
    \\software key when no card is there or when Enter is pressed at the PIN prompt. It
    \\writes nothing and ends with a fault when somebody answered the PIN question and
    \\the card did not sign, because that person asked for a card seal and did not get
    \\one. Pass --require-card to refuse every software seal, whatever the reason.
    \\
    \\export copies a log, byte for byte, into a directory a collector reads, and then
    \\verifies the copy. A log that never leaves this machine can still be rewritten
    \\here; one that has left cannot. `chock run --export-dir` does the same thing
    \\line by line as a session runs, which is what an installation should use.
    \\
    \\fork makes a new session from an idle session's audited transcript. By default it
    \\forks at the last completed turn; --at names a session.end event byte offset. The
    \\inherited prefix stays byte-for-byte identical and a session.fork event records its
    \\source and head digest. A Git workspace is restored at that exact turn, including
    \\its commits and staged or unstaged changes. Unsupported or unavailable workspace
    \\checkpoints start fresh. A latest-turn fork may also restore the source's quiescent
    \\microVM; historical forks start a fresh guest.
    \\
    \\A session log is the only record of what an agent did, so removing one asks
    \\first. It takes the session's workspace and sandbox root with it.
    \\
    \\An organisation can require this project's logs to be kept, with a rule for
    \\session.remove or session.prune in the org policy bundle. Such a rule refuses a
    \\removal before anything is asked, and --yes does not answer it.
    \\
    \\Options:
    \\  --project <dir>      The project. Defaults to the current directory.
    \\  --to <dir>           For export: where the copies go. Made if it is not there.
    \\  --at <event>         For fork: a session.end event byte offset. Defaults to the last.
    \\  --older-than <days>  For prune: remove sessions that started before this.
    \\  --format <kind>       For show or tree: human (default), compact, or json.
    \\  --only <groups>       For show: comma-separated lifecycle, messages, tools,
    \\                        approvals, policy, diffs, subagents, usage, context, workspace,
    \\                        sandbox, or network. Unknown events are always shown.
    \\  --full                For human show: do not shorten large recorded bodies.
    \\  --require-card       For seal: sign on a card or write nothing. Refuses every
    \\                       software seal, including the one a machine with no reader
    \\                       would otherwise write.
    \\  --yes                Do not ask. Only for a caller that has already decided.
    \\  --org-bundle <path>  Read this org policy bundle instead of the one this
    \\                       installation holds.
    \\
++ tty.options_text;

const Options = struct {
    project: ?[]const u8 = null,
    action: Action = .list,
    session: []const u8 = "",
    older_than_days: ?u32 = null,
    yes: bool = false,
    org_bundle: ?[]const u8 = null,
    to: ?[]const u8 = null,
    require_card: bool = false,
    at: ?u64 = null,
    show_format: show_cmd.Format = .human,
    show_filters: show_cmd.Filters = .{},
    show_full: bool = false,
    show_options_named: bool = false,
    tree_incompatible_options: bool = false,
};

pub const Action = enum {
    list,
    show,
    tree,
    verify,
    seal,
    @"export",
    fork,
    remove,
    prune,

    fn takesSession(self: Action) bool {
        return switch (self) {
            .show, .tree, .verify, .seal, .@"export", .fork, .remove => true,
            .list, .prune => false,
        };
    }
};

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) anyerror!u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map.*;

    _ = exe_path;

    const options = parseOptions(args) catch |err| switch (err) {
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        else => {
            tty.print(.err, "{s}", .{usage_text});
            return Exit.usage.code();
        },
    };

    const project_root = try resolveProject(arena, io, options.project);
    const dir = session_paths.projectDir(arena, &env, project_root) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("sessions", .state);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    if (options.action == .list) return listSessions(arena, io, dir, project_root);

    if (options.action == .show) {
        if (!session_paths.isValidId(options.session)) {
            tty.print(.err, "chock sessions show: \"{s}\" is not a session identifier\n", .{options.session});
            return Exit.usage.code();
        }
        return switch (try show_cmd.show(arena, gpa, io, dir, options.session, .{
            .format = options.show_format,
            .filters = options.show_filters,
            .full = options.show_full,
        })) {
            .shown => Exit.finished.code(),
            .invalid => Exit.audit_gap.code(),
            .not_found => {
                tty.print(.err, "chock sessions show: there is no session {s} in this project\n", .{options.session});
                return Exit.usage.code();
            },
        };
    }

    if (options.action == .tree) {
        if (!session_paths.isValidId(options.session)) {
            tty.print(.err, "chock sessions tree: \"{s}\" is not a session identifier\n", .{options.session});
            return Exit.usage.code();
        }
        const format: tree_cmd.Format = switch (options.show_format) {
            .human => .human,
            .compact => .compact,
            .json => .json,
        };
        return switch (try tree_cmd.show(arena, gpa, io, dir, options.session, format)) {
            .shown => Exit.finished.code(),
            .invalid => Exit.audit_gap.code(),
            .not_found => {
                tty.print(.err, "chock sessions tree: there is no session {s} in this project\n", .{options.session});
                return Exit.usage.code();
            },
        };
    }

    if (options.action == .verify) {
        if (options.session.len != 0 and !session_paths.isValidId(options.session)) {
            tty.print(
                .err,
                "chock sessions verify: \"{s}\" is not a session identifier\n",
                .{options.session},
            );
            return Exit.usage.code();
        }
        const pins = pinsPath(arena, &env) catch |err| switch (err) {
            error.NoHomeDirectory => {
                directory_help.report("sessions", .state);
                return Exit.usage.code();
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
        return verifySessions(arena, io, dir, pins, project_root, options.session);
    }

    if (options.action == .seal) {
        if (options.session.len != 0 and !session_paths.isValidId(options.session)) {
            tty.print(
                .err,
                "chock sessions seal: \"{s}\" is not a session identifier\n",
                .{options.session},
            );
            return Exit.usage.code();
        }
        return sealMain(arena, gpa, io, &env, dir, project_root, options.session, options.require_card);
    }

    if (options.action == .@"export") {
        if (options.session.len != 0 and !session_paths.isValidId(options.session)) {
            tty.print(
                .err,
                "chock sessions export: \"{s}\" is not a session identifier\n",
                .{options.session},
            );
            return Exit.usage.code();
        }
        return exportSessions(arena, io, dir, options.session, options.to.?);
    }

    if (options.action == .fork) {
        if (!session_paths.isValidId(options.session)) {
            tty.print(
                .err,
                "chock sessions fork: \"{s}\" is not a session identifier\n",
                .{options.session},
            );
            return Exit.usage.code();
        }
        var forked: Forked = undefined;
        const code = try forkSession(
            arena,
            io,
            &env,
            dir,
            project_root,
            options.session,
            options.at,
            &forked,
        );
        if (code != Exit.finished.code()) return code;
        const guest = forked.latest and forked.workspace and copyStoredGuestSnapshotForFork(
            arena,
            io,
            &env,
            options.session,
            &forked.id,
        );
        reportFork(options.session, forked, guest);
        return code;
    }

    if (options.action == .remove and !session_paths.isValidId(options.session)) {
        tty.print(
            .err,
            "chock sessions remove: \"{s}\" is not a session identifier\n",
            .{options.session},
        );
        return Exit.usage.code();
    }

    const org_rules = (try loadOrgRules(arena, io, &env, options.org_bundle)) orelse
        return Exit.refused.code();
    const action = switch (options.action) {
        .remove => remove_action,
        .prune => prune_action,
        .list, .show, .tree, .verify, .seal, .@"export", .fork => unreachable,
    };
    if (try retentionRefusal(arena, org_rules, action)) |why| {
        tty.print(.warn, "chock sessions {s}: {s}\n", .{ @tagName(options.action), why });
        return Exit.refused.code();
    }

    if (!canAsk(options.yes, approval.hasTerminal(io))) {
        tty.print(
            .warn,
            "chock sessions: removing a session destroys the only record of what it did, " ++
                "and there is nobody here to ask. Run this at a terminal, or pass --yes.\n",
            .{},
        );
        return Exit.refused.code();
    }

    var stdin = approval.Stdin{};
    const console = stdin.console();

    return switch (options.action) {
        .list, .show, .tree, .verify, .seal, .@"export", .fork => unreachable,
        .remove => removeSession(
            arena,
            io,
            &env,
            console,
            !options.yes,
            dir,
            project_root,
            options.session,
        ),
        .prune => pruneSessions(
            arena,
            io,
            &env,
            console,
            !options.yes,
            dir,
            project_root,
            @intCast(@max(0, std.Io.Timestamp.now(io, .real).toMilliseconds())),
            options.older_than_days.?,
        ),
    };
}

pub fn canAsk(assume_yes: bool, at_terminal: bool) bool {
    return assume_yes or at_terminal;
}

pub const remove_action = "session.remove";

pub const prune_action = "session.prune";

pub const retention_kind = "main";

pub const retention_tool = "sessions";

pub const retention_model = "none";

pub fn retentionAllows(decision: chock_policy.table.Decision) bool {
    return switch (decision) {
        .allow => true,
        .ask => true,
        .deny => false,
        .agent_review, .agent_then_human => false,
    };
}

pub fn retentionRefusal(
    arena: std.mem.Allocator,
    org_rules: []const chock_policy.table.Rule,
    action: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    if (org_rules.len == 0) return null;

    const table = chock_policy.table.Table.parseUnder(arena, ".{}", org_rules, null) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return "the organisation's policy could not be read, so nothing was removed",
    };

    const decision = table.ceilingChain(&.{retention_kind}, .{
        .agent_kind = retention_kind,
        .model = retention_model,
        .tool = retention_tool,
        .action = action,
    }, null);
    if (retentionAllows(decision)) return null;

    return try std.fmt.allocPrint(
        arena,
        "this installation's organisation requires session logs to be kept: its policy answers " ++
            "{s} for {s}. Nothing was removed, and --yes does not answer this. A session log is " ++
            "the only record of what an agent did, and the organisation that issued this " ++
            "installation's policy says it stays.",
        .{ @tagName(decision), action },
    );
}

fn loadOrgRules(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    given: ?[]const u8,
) std.mem.Allocator.Error!?[]const chock_policy.table.Rule {
    const path = if (given) |named|
        named
    else path: {
        const data_dir = chock_auth.paths.dataDir(arena, env) catch |err| switch (err) {
            error.NoHomeDirectory => {
                directory_help.report("sessions", .data);
                tty.print(
                    .err,
                    "chock sessions: without that directory, Chock cannot tell whether an " ++
                        "organisation requires these logs to be kept\n",
                    .{},
                );
                return null;
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
        break :path try std.fs.path.join(arena, &.{ data_dir, chock_policy.org.file_name });
    };

    var diag: ?chock_policy.org.Diagnostic = null;
    const bundle = chock_policy.org.load(arena, io, path, &diag) catch |err| switch (err) {
        error.NoBundleFile => {
            if (given == null) return &.{};
            tty.print(.err, "chock sessions: there is no org policy bundle at {s}\n", .{path});
            return null;
        },
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (diag) |*one| {
                tty.print(.err, "chock sessions: {f}\n", .{one});
            } else {
                tty.print(.err, "chock sessions: the org policy bundle could not be read: {s}\n", .{@errorName(err)});
            }
            return null;
        },
    };
    return bundle.rules;
}

pub const Liveness = enum {
    live,
    idle,
    unknown,
};

// A timestamp cannot answer this: a killed session leaves a log written a moment ago and no process, so the lock is what is checked.
pub fn livenessOf(io: std.Io, log_path: [:0]const u8) Liveness {
    var one = probe(io, log_path) orelse return .unknown;
    defer one.release(io);
    return if (one.acquired) .idle else .live;
}

// Shared, and the choice is load bearing: two probes must not contend.
pub const probe_lock: std.Io.File.Lock = .shared;

pub const Fingerprint = [Sha256.digest_length]u8;

pub fn fingerprintOf(key: []const u8) Fingerprint {
    var out: Fingerprint = undefined;
    Sha256.hash(key, &out, .{});
    return out;
}

pub const max_pin_bytes = 1 << 20;

/// The file of seal key fingerprints this person has signed with. It sits in the state directory and outside every project's log directory, so a rewrite of a log and its seal cannot reach it.
pub fn pinsPath(arena: std.mem.Allocator, env: *const std.process.Environ.Map) ![]u8 {
    const state_dir = try chock_auth.paths.stateDir(arena, env);
    return std.fs.path.join(arena, &.{ state_dir, "seal-keys" });
}

pub fn contains(names: []const []const u8, name: []const u8) bool {
    for (names) |seen| {
        if (std.mem.eql(u8, seen, name)) return true;
    }
    return false;
}

pub fn olderFirst(_: void, a: Session, b: Session) bool {
    return std.mem.order(u8, a.id, b.id) == .lt;
}

pub const time_text_bytes: usize = 32;

pub const year_10000_ms: u64 = 253402300800000;

pub const title_marker = "      | ";

pub const title_legend = "The indented line under a session is the title the agent gave it, in " ++
    "the agent's own words.";

pub const title_not_text = "(a title that is not text)";

pub fn stateText(one: Session) []const u8 {
    if (one.live == .live) return "running";
    if (one.end) |reason| return reason.wireName();
    if (one.live == .unknown) return "no end recorded, lock not tested";
    return "no end recorded";
}

pub fn turnWord(count: u64) []const u8 {
    return if (count == 1) "turn" else "turns";
}

pub fn eventWord(count: u64) []const u8 {
    return if (count == 1) "event" else "events";
}

pub const ForkPoint = struct {
    event: u64,
    after: u64,
    head: chain.Digest,
};

pub const Forked = struct {
    id: [session_paths.id_length]u8,
    source_event: u64,
    latest: bool,
    workspace: bool,
};

pub const RemoveError = error{
    CheckpointKept,
    WorkspaceKept,
    SandboxRootKept,
    LogKept,
};

const ParseError = error{ HelpWanted, BadArguments };

pub fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};
    var index: usize = 0;
    var saw_action = false;

    while (index < args.len) : (index += 1) {
        const argument = args[index];
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;
        if (std.mem.eql(u8, argument, "--project")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.project = args[index];
            continue;
        }
        if (std.mem.eql(u8, argument, "--older-than")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.older_than_days = std.fmt.parseInt(u32, args[index], 10) catch return error.BadArguments;
            continue;
        }
        if (std.mem.eql(u8, argument, "--org-bundle")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.org_bundle = args[index];
            continue;
        }
        if (std.mem.eql(u8, argument, "--to")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.to = args[index];
            continue;
        }
        if (std.mem.eql(u8, argument, "--at")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.at = std.fmt.parseInt(u64, args[index], 10) catch return error.BadArguments;
            continue;
        }
        if (std.mem.eql(u8, argument, "--require-card")) {
            options.require_card = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--format")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.show_format = show_cmd.Format.parse(args[index]) orelse return error.BadArguments;
            options.show_options_named = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--only")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.show_filters = show_cmd.Filters.parse(args[index]) orelse return error.BadArguments;
            options.show_options_named = true;
            options.tree_incompatible_options = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--full")) {
            options.show_full = true;
            options.show_options_named = true;
            options.tree_incompatible_options = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--yes")) {
            options.yes = true;
            continue;
        }
        if (argument.len != 0 and argument[0] == '-') return error.BadArguments;

        if (!saw_action) {
            options.action = std.meta.stringToEnum(Action, argument) orelse return error.BadArguments;
            saw_action = true;
            continue;
        }
        if (options.session.len != 0) return error.BadArguments;
        options.session = argument;
    }

    if ((options.action == .remove or options.action == .fork or options.action == .show or options.action == .tree) and options.session.len == 0)
        return error.BadArguments;
    if (!options.action.takesSession() and options.session.len != 0) return error.BadArguments;
    if (options.action == .prune and options.older_than_days == null) return error.BadArguments;
    if (options.action != .prune and options.older_than_days != null) return error.BadArguments;
    if (options.action == .@"export" and options.to == null) return error.BadArguments;
    if (options.action != .@"export" and options.to != null) return error.BadArguments;
    if (options.action != .fork and options.at != null) return error.BadArguments;
    if (options.action != .seal and options.require_card) return error.BadArguments;
    if (options.action != .show and options.action != .tree and options.show_options_named) return error.BadArguments;
    if (options.action == .tree and options.tree_incompatible_options) return error.BadArguments;
    if (options.show_full and options.show_format != .human) return error.BadArguments;
    return options;
}

fn resolveProject(arena: std.mem.Allocator, io: std.Io, given: ?[]const u8) ![]const u8 {
    if (given) |path| {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return arena.dupe(u8, path);
        defer dir.close(io);
        const len = dir.realPath(io, &buffer) catch return arena.dupe(u8, path);
        return arena.dupe(u8, buffer[0..len]);
    }
    return std.process.currentPathAlloc(io, arena);
}

const testing = std.testing;

pub fn scratchDir(arena: std.mem.Allocator, tmp: *testing.TmpDir, leaf: []const u8) ![]const u8 {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(testing.io, &buffer);
    return std.fmt.allocPrint(arena, "{s}/{s}", .{ buffer[0..len], leaf });
}

test "a removal with nobody to ask and no --yes never happens" {
    try testing.expect(!canAsk(false, false));
    try testing.expect(canAsk(false, true));
    try testing.expect(canAsk(true, false));
    try testing.expect(canAsk(true, true));

    try testing.expect(!session_paths.isValidId("nope"));
    try testing.expect(session_paths.isValidId("01M0" ++ @as([22]u8, @splat('A'))));
}

pub fn readLog(arena: std.mem.Allocator, io: std.Io, dir: []const u8, id: []const u8) ![]u8 {
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(4 * 1024 * 1024));
}

pub fn writeLog(arena: std.mem.Allocator, io: std.Io, dir: []const u8, id: []const u8, bytes: []const u8) !void {
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    var file = try std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
}

pub fn pinsFor(arena: std.mem.Allocator, dir: []const u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "{s}.pins", .{dir});
}

pub const test_seal_seed = @as([32]u8, @splat(0x5e));

pub fn sealPathIn(arena: std.mem.Allocator, dir: []const u8, id: []const u8) ![]u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}" ++ log_suffix ++ sidecar.suffix, .{ dir, id });
}

pub fn retentionBundle(arena: std.mem.Allocator, body: []const u8) !*const chock_policy.org.Bundle {
    const source = try std.fmt.allocPrintSentinel(arena, ".{{{s}}}", .{body}, 0);
    return chock_policy.org.parse(arena, source, null);
}

test "retention checks refuse safely when the data home is unknown" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    var capture: tty.Capture = undefined;
    capture.start(testing.io, testing.allocator);
    defer capture.stop(testing.io);

    try testing.expect((try loadOrgRules(testing.allocator, testing.io, &env, null)) == null);
    try testing.expect(std.mem.indexOf(u8, capture.err(), "XDG_DATA_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, capture.err(), "requires these logs to be kept") != null);
    try testing.expect(std.mem.indexOf(u8, capture.err(), "NoHomeDirectory") == null);
}

test "an installation with no org bundle removes and prunes exactly as it always did" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqual(@as(?[]const u8, null), try retentionRefusal(arena, &.{}, remove_action));
    try testing.expectEqual(@as(?[]const u8, null), try retentionRefusal(arena, &.{}, prune_action));

    const elsewhere = try retentionBundle(arena,
        \\ .rules = .{
        \\   .{ .action = "git.push", .decision = .deny },
        \\   .{ .action = "provider.public.*", .decision = .deny },
        \\ },
    );
    try testing.expectEqual(
        @as(?[]const u8, null),
        try retentionRefusal(arena, elsewhere.rules, remove_action),
    );
    try testing.expectEqual(
        @as(?[]const u8, null),
        try retentionRefusal(arena, elsewhere.rules, prune_action),
    );
}

test "every decision a retention row can hold is answered, and only two of them let a removal go" {
    try testing.expect(retentionAllows(.allow));
    try testing.expect(retentionAllows(.ask));
    try testing.expect(!retentionAllows(.deny));
    try testing.expect(!retentionAllows(.agent_review));
    try testing.expect(!retentionAllows(.agent_then_human));

    const named = [_]chock_policy.table.Decision{
        .allow, .ask, .deny, .agent_review, .agent_then_human,
    };
    try testing.expectEqual(
        @typeInfo(chock_policy.table.Decision).@"enum".field_names.len,
        named.len,
    );
    for (named) |one| _ = retentionAllows(one);
}
