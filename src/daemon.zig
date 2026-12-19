//! `chock daemon`: the process that owns sessions and is the only thing a
//! frontend talks to. Agent turns run on owned worker threads; tools and sandbox
//! supervisors remain separate processes where their isolation belongs.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const chock_policy = @import("chock-policy");
const vmm = @import("chock-vmm");
const chock_proto = @import("chock-proto");

const run_cmd = @import("run.zig");
const session_paths = @import("session.zig");
const sessions_cmd = @import("sessions.zig");
const workspace_cmd = @import("workspace.zig");
const Exit = @import("exit.zig").Exit;
const directory_help = @import("directory_help.zig");
const tty = @import("tty.zig");
const guest_limits = @import("guest_limits.zig");
const daemon_state = @import("chock-daemon").state;
const oidc_transport = @import("oidc_transport.zig");
const service_oidc_config = @import("service_oidc_config.zig");
const oauth = @import("oauth-core");

const control = chock_proto.control;
const daemon_reading = @import("daemon/reading.zig");
const handleAnswer = daemon_reading.handleAnswer;
const handleList = daemon_reading.handleList;
const handleProjects = daemon_reading.handleProjects;
const handleRead = daemon_reading.handleRead;
const handleWatch = daemon_reading.handleWatch;
const daemon_turns = @import("daemon/turns.zig");
const beginSession = daemon_turns.beginSession;
const checkedSession = daemon_turns.checkedSession;
const handleAuthAgentAnswer = daemon_turns.handleAuthAgentAnswer;
const handleAuthAnswer = daemon_turns.handleAuthAnswer;
const handleAuthCancel = daemon_turns.handleAuthCancel;
const handleAuthPrompt = daemon_turns.handleAuthPrompt;
const withoutPassword = daemon_turns.withoutPassword;
const daemon_projects = @import("daemon/projects.zig");
const handleAuthProjectCreate = daemon_projects.handleAuthProjectCreate;
const handleAuthProjectList = daemon_projects.handleAuthProjectList;
const handleAuthSessionCreate = daemon_projects.handleAuthSessionCreate;
const handleAuthSessionHost = daemon_projects.handleAuthSessionHost;
const handleAuthSessionMember = daemon_projects.handleAuthSessionMember;
const handleAuthSessionPeople = daemon_projects.handleAuthSessionPeople;
const handleAuthSessionPresence = daemon_projects.handleAuthSessionPresence;
const handleAuthSessionRegister = daemon_projects.handleAuthSessionRegister;
const handleAuthWorkerEvent = daemon_projects.handleAuthWorkerEvent;
const handleAuthWorkerRead = daemon_projects.handleAuthWorkerRead;
const handleAuthWorkerToken = daemon_projects.handleAuthWorkerToken;
const daemon_auth = @import("daemon/auth.zig");
const handleAuthAcl = daemon_auth.handleAuthAcl;
const handleAuthAuthorize = daemon_auth.handleAuthAuthorize;
const handleAuthLocal = daemon_auth.handleAuthLocal;
const handleAuthLogout = daemon_auth.handleAuthLogout;
const handleAuthOidcBegin = daemon_auth.handleAuthOidcBegin;
const handleAuthOidcExchange = daemon_auth.handleAuthOidcExchange;
const handleAuthOidcSetup = daemon_auth.handleAuthOidcSetup;
const handleAuthPeople = daemon_auth.handleAuthPeople;
const handleAuthProvider = daemon_auth.handleAuthProvider;
const handleAuthSession = daemon_auth.handleAuthSession;
const handleAuthStatus = daemon_auth.handleAuthStatus;
const handleAuthTeam = daemon_auth.handleAuthTeam;
const daemon_guest = @import("daemon/guest.zig");
const grant = daemon_guest.grant;

// Keep the daemon-owned platform state in the daemon's compilation and test
// boundary. It is not a public Chock library.
comptime {
    _ = daemon_state;
}

const max_events_per_read: usize = 100_000;
pub const max_worker_events_per_read: usize = 64;

const max_listeners: usize = 2;

const max_connections: usize = 64;

pub const max_pending_oidc_attempts: usize = 128;

/// An attempt only lives from the redirect to the identity provider until the callback. Five minutes covers a password and a second factor.
pub const oidc_attempt_seconds: i64 = 300;

/// Attempts without a login session may hold this many slots. The other 32 wait for a caller that has one.
pub const max_pending_oidc_anonymous: usize = 96;

/// One caller holds at most this many pending sign-ins. A caller over it replaces its own oldest.
pub const max_pending_oidc_per_client: usize = 8;

test "service OIDC configuration persistence module is linked" {
    _ = service_oidc_config.Config;
}
pub const max_oidc_callback_url: usize = 2048;

pub const PendingOidcAttempt = struct {
    attempt: oauth.Attempt,
    expires: i64,
    callback_url: [max_oidc_callback_url]u8,
    callback_url_len: usize,
    client: u64,
    credentialed: bool,

    pub fn wipe(self: *PendingOidcAttempt) void {
        self.attempt.wipe();
        std.crypto.secureZero(u8, &self.callback_url);
        self.* = undefined;
    }
};

pub const watch_idle_ms: u64 = 250;

const usage_text =
    \\Usage: chock daemon [options]
    \\
    \\Owns sessions and answers `chock serve`, `chock detach`, and any other
    \\client. Listens on a unix socket in the state directory, and on nothing
    \\else until --host names an address.
    \\
    \\The unix socket serves the user that started this daemon. --socket-group
    \\can grant access to one dedicated local group; all other peers are refused
    \\using credentials the kernel puts on the connection.
    \\
    \\Options:
    \\  --socket <path>  The unix socket. Default is daemon.sock in the state directory.
    \\  --socket-group <group> Give this local primary group access to the socket.
    \\  --host <addr>    Also listen on this address, over TCP. Off by default.
    \\  --unauthenticated-host Accept --host while this daemon has no OIDC. Every
    \\                   session verb on that address is then open to anything
    \\                   that can route to it.
    \\  --port <n>       The TCP port, with --host. 0 asks the system for one and
    \\                   prints it. Default 7373.
    \\  --database <url> Quarry database URL. Defaults to daemon.sqlite in the
    \\                   state directory. CHOCK_DATABASE_URL is the environment default.
    \\  --oidc-provider <name> generic, kanidm, authentik, or authelia. Also CHOCK_OIDC_PROVIDER.
    \\  --oidc-issuer <url>   Exact issuer URL. Also CHOCK_OIDC_ISSUER.
    \\  --oidc-client-id <id> Public OIDC client ID. Also CHOCK_OIDC_CLIENT_ID.
    \\  --oidc-discovery-url <url> Override discovery metadata URL when needed.
    \\  --oidc-admin-subject <sub> Explicit OIDC subject to grant instance admin. Also CHOCK_OIDC_ADMIN_SUBJECT.
    \\  --oidc-admin-claim <name> ID token claim that names the instance role. Also CHOCK_OIDC_ADMIN_CLAIM.
    \\  --oidc-admin-values <a,b> Claim values that give instance admin. Also CHOCK_OIDC_ADMIN_VALUES.
    \\  --oidc-session-max-age <seconds> Login session lifetime for OIDC logins. Also CHOCK_OIDC_SESSION_MAX_AGE.
    \\  CHOCK_GIT_ALLOWED_HOSTS Comma-separated exact HTTPS Git host allowlist for project provisioning.
    \\
    \\Chock does no authentication over a network, and a TCP connection carries
    \\no credential to check. Anything that can route to a --host address can
    \\drive this daemon, so put a reverse proxy such as Authelia in front of it.
    \\With OIDC off, --host needs --unauthenticated-host as well, so that nothing
    \\is left open by a command line that only meant to choose an address.
    \\
++ tty.options_text;

const Session = struct {
    id: [session_paths.id_length]u8,
    log_path: [:0]u8,
    snapshot_path: [:0]u8,
    project: []u8,
    turn: ?*Turn = null,
    guest: ?Guest = null,
    has_snapshot: bool = false,
    snapshotting: bool = false,
};

pub const Turn = struct {
    stop: std.atomic.Value(bool) = .init(false),
};

pub const Guest = struct {
    running: *Running,
    socket: [:0]u8,
    turns: u64 = 0,
    /// Unique for the life of the daemon, so a timer made for one guest never acts on a later one.
    instance: u64 = 0,
};

pub const GuestTurn = struct {
    instance: u64,
    count: u64,
};

const ForkSnapshot = union(enum) {
    none,
    wait,
    file,
    guest: Guest,
};

// PR_SET_PDEATHSIG fires when the thread that forked the guest ends, not when its process does, so the thread lives as long as the guest.
pub const Running = struct {
    thread: std.Thread,
    ready: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    snapshotting: std.atomic.Value(bool) = .init(false),
    snapshot_saved: std.atomic.Value(bool) = .init(false),
    snapshot_allowed: std.atomic.Value(bool) = .init(false),
    ended: std.atomic.Value(bool) = .init(false),
    /// Set when a call found the guest unresponsive and its process was killed.
    dead: std.atomic.Value(bool) = .init(false),
    instance: u64 = 0,
};

pub const guest_idle_ms: u64 = 5 * std.time.ms_per_min;

pub const guest_boot_ms: u64 = 30 * std.time.ms_per_s;

pub const guest_look_ms: u64 = 100;

pub const max_guests: usize = 4;

pub const Daemon = struct {
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator = std.heap.page_allocator,
    io: std.Io,
    exe_path: []const u8,
    environ: std.process.Environ = .empty,
    env: *const std.process.Environ.Map,
    /// Null reads `secret://` out of the environment, which is what the command
    /// line daemon does. See `SecretResolver`.
    secret_resolver: ?SecretResolver = null,
    owner_uid: std.posix.uid_t = 0,
    socket_group_gid: ?std.posix.gid_t = null,
    mutex: std.Io.Mutex = .init,
    oidc_mutex: std.Io.Mutex = .init,
    pending_oidc: [max_pending_oidc_attempts]?PendingOidcAttempt = @splat(null),
    sessions: std.ArrayList(Session) = .empty,
    live: std.atomic.Value(usize) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),
    head_deadline_ms: i64 = 10_000,
    max_request_bytes: usize = control.max_request_bytes,
    sandbox: chock_policy.sandbox.Block = .{},
    socket_dir: []const u8 = "",
    project_store_dir: []const u8 = "",
    snapshot_dir: []const u8 = "",
    oidc_config_path: []const u8 = "",
    persisted_oidc_config: ?service_oidc_config.Config = null,
    oidc_admin_subject: ?[]const u8 = null,
    database: ?daemon_state.Database = null,
    oidc: ?daemon_state.Oidc = null,
    oidc_metadata: ?oauth.oidc.Metadata = null,

    pub fn deinit(self: *Daemon) void {
        for (&self.pending_oidc) |*entry| if (entry.*) |*pending| {
            pending.wipe();
            entry.* = null;
        };
        for (self.sessions.items) |entry| {
            var keep_snapshot = entry.has_snapshot;
            if (entry.guest) |one| {
                if (one.running.snapshot_allowed.load(.acquire)) {
                    one.running.snapshotting.store(true, .release);
                } else {
                    one.running.stopping.store(true, .release);
                }
                one.running.thread.join();
                keep_snapshot = one.running.snapshot_saved.load(.acquire);
                self.gpa.destroy(one.running);
                self.gpa.free(one.socket);
            }
            self.gpa.free(entry.log_path);
            if (!keep_snapshot) std.Io.Dir.deleteFileAbsolute(self.io, entry.snapshot_path) catch {};
            self.gpa.free(entry.snapshot_path);
            self.gpa.free(entry.project);
        }
        if (self.persisted_oidc_config) |*config| config.deinit(self.gpa);
        self.sessions.deinit(self.gpa);
        self.sandbox.deinit(self.gpa);
        if (self.database) |*database| database.close();
    }

    pub fn guestFor(self: *Daemon, id: []const u8) ?Guest {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |entry| {
            if (std.mem.eql(u8, &entry.id, id)) return entry.guest;
        }
        return null;
    }

    const GuestState = union(enum) {
        none,
        snapshotting,
        ready: Guest,
    };

    pub fn guestState(self: *Daemon, id: []const u8) GuestState {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            if (entry.guest) |one| return .{ .ready = one };
            if (entry.snapshotting) return .snapshotting;
            return .none;
        }
        return .none;
    }

    pub fn rememberGuest(self: *Daemon, id: []const u8, one: Guest) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            if (entry.guest != null) return false;
            entry.guest = one;
            return true;
        }
        return false;
    }

    pub fn takeSnapshot(self: *Daemon, id: []const u8) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            const had = entry.has_snapshot;
            entry.has_snapshot = false;
            return had;
        }
        return false;
    }

    pub fn noteSnapshot(self: *Daemon, id: []const u8, saved: bool) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            entry.has_snapshot = saved;
            entry.snapshotting = false;
            return;
        }
    }

    pub fn claimForkSnapshot(self: *Daemon, id: []const u8) ForkSnapshot {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            if (entry.snapshotting) return .wait;
            if (entry.has_snapshot) {
                entry.has_snapshot = false;
                entry.snapshotting = true;
                return .file;
            }
            const guest = entry.guest orelse return .none;
            if (!guest.running.snapshot_allowed.load(.acquire)) return .none;
            entry.guest = null;
            entry.snapshotting = true;
            return .{ .guest = guest };
        }
        return .none;
    }

    pub fn finishForkSnapshot(self: *Daemon, id: []const u8, kept: bool) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            entry.has_snapshot = kept;
            entry.snapshotting = false;
            return;
        }
    }

    pub fn snapshotPathFor(self: *Daemon, id: []const u8) ?[]const u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |entry| {
            if (std.mem.eql(u8, &entry.id, id)) return entry.snapshot_path;
        }
        return null;
    }

    pub fn noteTurn(self: *Daemon, id: []const u8) ?GuestTurn {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            const one = &(entry.guest orelse return null);
            one.turns += 1;
            return .{ .instance = one.instance, .count = one.turns };
        }
        return null;
    }

    pub fn takeGuest(self: *Daemon, id: []const u8, turn: GuestTurn) ?Guest {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            const one = entry.guest orelse return null;
            if (one.instance != turn.instance or one.turns != turn.count) return null;
            entry.guest = null;
            entry.snapshotting = true;
            return one;
        }
        return null;
    }

    pub fn guestCount(self: *Daemon) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var count: usize = 0;
        for (self.sessions.items) |entry| {
            if (entry.guest != null) count += 1;
        }
        return count;
    }

    /// Register a session once. Requests for later turns reuse that entry
    /// instead of growing the daemon's table once per prompt.
    pub fn remember(self: *Daemon, entry: Session) !bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |known| {
            if (std.mem.eql(u8, &known.id, &entry.id)) return false;
        }
        try self.sessions.append(self.gpa, entry);
        return true;
    }

    /// Forget a just-created idle session after its registry transaction needs
    /// compensation. A live turn or guest always keeps its session entry.
    pub fn forgetIdleSession(self: *Daemon, id: []const u8) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items, 0..) |entry, index| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            if (entry.turn != null or entry.guest != null or entry.snapshotting) return false;
            const forgotten = self.sessions.orderedRemove(index);
            self.gpa.free(forgotten.log_path);
            self.gpa.free(forgotten.snapshot_path);
            self.gpa.free(forgotten.project);
            return true;
        }
        return false;
    }

    pub fn noteTurnWorker(self: *Daemon, id: []const u8, turn: ?*Turn) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            if (turn != null and entry.turn != null) return false;
            entry.turn = turn;
            return true;
        }
        return false;
    }

    pub fn cancelTurn(self: *Daemon, id: []const u8) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |*entry| {
            if (!std.mem.eql(u8, &entry.id, id)) continue;
            const turn = entry.turn orelse return false;
            turn.stop.store(true, .monotonic);
            return true;
        }
        return false;
    }

    pub fn logPathFor(self: *Daemon, id: []const u8) !?[:0]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.sessions.items) |entry| {
            if (std.mem.eql(u8, &entry.id, id)) return try self.gpa.dupeSentinel(u8, entry.log_path, 0);
        }
        return null;
    }
};

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map.*;

    const options = parseOptions(args) catch |err| switch (err) {
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        error.BadArguments => return Exit.usage.code(),
    };

    var socket_group_gid: ?std.posix.gid_t = null;
    if (options.socket_group) |name| {
        socket_group_gid = groupId(gpa, io, name) orelse {
            tty.print(.err, "chock daemon: --socket-group does not name a local group: {s}\n", .{name});
            return Exit.usage.code();
        };
    }

    const sandbox = readSandbox(gpa, io, arena, &env) orelse return Exit.usage.code();
    if (sandbox.missing()) |key| {
        tty.print(
            .err,
            "chock daemon: config.zon chose the microvm sandbox driver and names no {s}. " ++
                "Add .sandbox = .{{ .{s} = \"...\" }} to it. The guest images are the flake's " ++
                "own guest-kernel and guest-initrd outputs.\n",
            .{ key, key },
        );
        return Exit.usage.code();
    }
    if (sandbox.chosen() == .microvm) {
        tty.print(.plain, "chock daemon: tool calls run in a microVM guest, one a session\n", .{});
    }

    const state_dir = chock_auth.paths.stateDir(arena, &env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("daemon", .state);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    const database_url = options.database orelse env.get("CHOCK_DATABASE_URL") orelse
        (std.fmt.allocPrint(arena, "sqlite:{f}/daemon.sqlite", .{std.fmt.alt(
            @as(std.Uri.Component, .{ .raw = state_dir }),
            .formatEscaped,
        )}) catch return Exit.faulted.code());

    const oidc = configuredOidc(arena, options, &env) catch |err| switch (err) {
        error.IncompleteOidcConfiguration => {
            tty.print(.err, "chock daemon: OIDC needs a provider, issuer, and client ID.\n", .{});
            return Exit.usage.code();
        },
        error.InvalidOidcProvider => {
            tty.print(.err, "chock daemon: OIDC provider must be generic, kanidm, authentik, or authelia.\n", .{});
            return Exit.usage.code();
        },
        error.InvalidOidcConfiguration => {
            tty.print(.err, "chock daemon: OIDC issuer and discovery URLs must use HTTPS (HTTP is allowed only for loopback development).\n", .{});
            return Exit.usage.code();
        },
        error.OutOfMemory => return Exit.faulted.code(),
    };

    var where: Diagnostic = .{};
    const handle = start(gpa, io, .{
        .exe_path = exe_path,
        .env = &env,
        .environ = init.minimal.environ,
        .state_dir = state_dir,
        .database_url = database_url,
        .sandbox = sandbox,
        .socket_path = options.socket,
        .socket_group_gid = socket_group_gid,
        .host = options.host,
        .unauthenticated_host = options.unauthenticated_host,
        .port = options.port,
        .oidc = oidc,
        .oidc_cert_file = env.get("SSL_CERT_FILE"),
        .oidc_admin_subject = options.oidc_admin_subject orelse env.get("CHOCK_OIDC_ADMIN_SUBJECT"),
    }, &where) catch |err| {
        reportStartFailure(where, err, database_url);
        return if (err == error.OutOfMemory) Exit.faulted.code() else Exit.usage.code();
    };
    defer handle.deinit();

    for (handle.addresses()) |address| {
        tty.print(.plain, "chock daemon: listening on {f}\n", .{address});
        if (address == .ip and handle.daemon.oidc == null) tty.print(
            .warn,
            "chock daemon: that address has no authentication. Anything that can route to it " ++
                "can drive every session on this daemon.\n",
            .{},
        );
    }

    handle.wait();
    return Exit.finished.code();
}

/// Say why `start` stopped. The command line owns the words, because `start`
/// itself writes nothing to a terminal it may not have.
fn reportStartFailure(where: Diagnostic, err: anyerror, database_url: []const u8) void {
    switch (where.stage) {
        .none => tty.print(.err, "chock daemon: could not start: {t}\n", .{err}),
        .state_dir => tty.print(.err, "chock daemon: {s} could not be made: {t}\n", .{ where.path.?, err }),
        .project_store => tty.print(
            .err,
            "chock daemon: project storage {s} could not be made: {t}\n",
            .{ where.path.?, err },
        ),
        .database => tty.print(.err, "chock daemon: database {s} could not be opened: {t}\n", .{
            withoutPassword(database_url),
            err,
        }),
        .oidc_config => tty.print(
            .err,
            "chock daemon: private OIDC configuration {s} could not be loaded: {t}\n",
            .{ where.path.?, err },
        ),
        .oidc_discovery => tty.print(
            .err,
            "chock daemon: OIDC discovery for {s} failed: {t}\n",
            .{ where.path.?, err },
        ),
        .unauthenticated_host => tty.print(
            .err,
            "chock daemon: --host {s} opens a listener with no authentication. TCP carries no " ++
                "peer credential and this daemon has no OIDC configuration, so anything that can " ++
                "route to that address could start, prompt, read and cancel every session. " ++
                "Configure OIDC, or serve the unix socket and admit a proxy with --socket-group. " ++
                "Add --unauthenticated-host if an open address is what you want.\n",
            .{where.path.?},
        ),
        .listen => {
            tty.print(.err, "chock daemon: {f} could not be listened on: {t}\n", .{ where.address.?, err });
            if (err == error.PathTooLong) tty.print(
                .err,
                "chock daemon: a unix socket path is at most {d} bytes on this platform. " ++
                    "Name a shorter one with --socket.\n",
                .{control.max_socket_path},
            );
        },
        .socket_group => if (err == error.SocketGroupFailed)
            tty.print(.err, "chock daemon: could not assign the control socket group.\n", .{})
        else
            tty.print(.err, "chock daemon: could not make the control socket group-accessible: {t}\n", .{err}),
    }
}

/// What a caller in the same process gives `start`. Every value is in memory,
/// so a caller parses no arguments and reads no environment to find one.
pub const StartOptions = struct {
    exe_path: []const u8,
    /// Where a provider credential comes from when `secret_resolver` is null.
    env: *const std.process.Environ.Map,
    environ: std.process.Environ = .empty,
    /// Holds the session snapshots, the project store, and the default socket.
    state_dir: []const u8,
    database_url: []const u8,
    database: daemon_state.Database.OpenOptions = .{},
    sandbox: chock_policy.sandbox.Block = .{},
    secret_resolver: ?SecretResolver = null,
    /// Null puts the control socket in `state_dir`.
    socket_path: ?[]const u8 = null,
    socket_group_gid: ?std.posix.gid_t = null,
    /// The longest control request this daemon reads. One connection holds a
    /// buffer this size while it reads, because a reader only gives back a line
    /// that fits in its buffer. A `start` or `prompt` message is base64url, so
    /// a prompt costs four bytes for every three it carries.
    max_request_bytes: usize = control.max_request_bytes,
    /// Null listens on the control socket alone.
    host: ?[]const u8 = null,
    /// Opens `host` although no OIDC configuration authenticates it. TCP
    /// carries no peer credential, so without this a `host` with no OIDC is
    /// refused rather than opened. The caller says it means to be reachable.
    unauthenticated_host: bool = false,
    /// Zero asks the system for a free port, which `Handle.port` then reports.
    port: u16 = control.default_port,
    oidc: ?daemon_state.Oidc = null,
    /// The certificate bundle OIDC discovery trusts. Null takes the system set.
    oidc_cert_file: ?[]const u8 = null,
    oidc_admin_subject: ?[]const u8 = null,
};

/// Where `start` stopped, so the caller can name it. `path` carries whichever
/// of the paths the stage works on.
pub const Diagnostic = struct {
    pub const Stage = enum {
        none,
        state_dir,
        project_store,
        database,
        oidc_config,
        oidc_discovery,
        unauthenticated_host,
        listen,
        socket_group,
    };

    stage: Stage = .none,
    path: ?[]const u8 = null,
    address: ?control.Address = null,
};

/// A daemon in the caller's process. `wait` serves until `stop`, and `deinit`
/// gives back everything, the listening sockets with it.
pub const Handle = struct {
    gpa: std.mem.Allocator,
    arena_state: std.heap.ArenaAllocator,
    daemon: Daemon,
    listeners: [max_listeners]control.Listener,
    bound: [max_listeners]control.Address,
    opened: usize,

    /// Every address the daemon listens on, carrying the port it was given.
    pub fn addresses(self: *const Handle) []const control.Address {
        return self.bound[0..self.opened];
    }

    /// The TCP port, for a caller that asked for port 0.
    pub fn port(self: *const Handle) ?u16 {
        for (self.addresses()) |address| switch (address) {
            .ip => |ip| return ip.port,
            .unix => {},
        };
        return null;
    }

    /// Serve until `stop`. One thread goes to each client, so this one only
    /// accepts.
    pub fn wait(self: *Handle) void {
        accept(&self.daemon, self.listeners[0..self.opened]);
    }

    /// Ask `wait` to return. The accept loop polls on a one second timeout, so
    /// it answers within that.
    pub fn stop(self: *Handle) void {
        self.daemon.stopping.store(true, .monotonic);
    }

    pub fn deinit(self: *Handle) void {
        const gpa = self.gpa;
        const io = self.daemon.io;
        for (self.listeners[0..self.opened]) |*one| one.close(io);
        self.daemon.deinit();
        self.arena_state.deinit();
        gpa.destroy(self);
    }
};

/// Open the database, read back a private OIDC configuration, and listen.
/// Nothing here parses an argument, reads a variable, or writes to a terminal:
/// `main` does that and hands the answers over.
pub fn start(
    gpa: std.mem.Allocator,
    io: std.Io,
    options: StartOptions,
    diagnostic: ?*Diagnostic,
) !*Handle {
    const handle = try gpa.create(Handle);
    errdefer gpa.destroy(handle);
    handle.* = .{
        .gpa = gpa,
        .arena_state = .init(gpa),
        .daemon = undefined,
        .listeners = undefined,
        .bound = undefined,
        .opened = 0,
    };
    errdefer handle.arena_state.deinit();
    const arena = handle.arena_state.allocator();

    handle.daemon = .{
        .gpa = gpa,
        .arena = arena,
        .io = io,
        .exe_path = options.exe_path,
        .environ = options.environ,
        .env = options.env,
        .secret_resolver = options.secret_resolver,
        .owner_uid = std.posix.system.getuid(),
        .socket_group_gid = options.socket_group_gid,
        .sandbox = options.sandbox,
        .snapshot_dir = options.state_dir,
        .oidc = options.oidc,
        .oidc_admin_subject = options.oidc_admin_subject,
        .max_request_bytes = options.max_request_bytes,
    };
    const daemon = &handle.daemon;
    errdefer daemon.deinit();
    errdefer for (handle.listeners[0..handle.opened]) |*one| one.close(io);

    var where: Diagnostic = .{};
    errdefer if (diagnostic) |out| {
        out.* = where;
    };

    makeDirAll(io, options.state_dir) catch |err| {
        where = .{ .stage = .state_dir, .path = options.state_dir };
        return err;
    };
    daemon.oidc_config_path = try std.fs.path.join(arena, &.{ options.state_dir, "service-oidc.json" });
    daemon.project_store_dir = try std.fs.path.join(arena, &.{ options.state_dir, "projects" });
    makeDirAll(io, daemon.project_store_dir) catch |err| {
        where = .{ .stage = .project_store, .path = daemon.project_store_dir };
        return err;
    };

    const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
    daemon.database = daemon_state.Database.open(
        gpa,
        io,
        options.database_url,
        options.env,
        now_ms,
        options.database,
    ) catch |err| {
        where = .{ .stage = .database };
        return err;
    };

    if (daemon.oidc == null) {
        daemon.persisted_oidc_config = service_oidc_config.load(gpa, io, daemon.oidc_config_path) catch |err| switch (err) {
            error.FileNotFound => null,
            else => {
                where = .{ .stage = .oidc_config, .path = daemon.oidc_config_path };
                return err;
            },
        };
        if (daemon.persisted_oidc_config) |stored| {
            daemon.oidc = .{
                .provider = stored.provider,
                .issuer = stored.issuer,
                .client_id = stored.client_id,
                .client_secret = stored.client_secret,
                .discovery_url = stored.discovery_url,
                .admin_claim = stored.admin_claim,
                .admin_values = stored.admin_values,
                .session_max_age = stored.session_max_age,
            };
            if (daemon.oidc_admin_subject == null) daemon.oidc_admin_subject = stored.admin_subject;
        }
    }

    if (daemon.oidc) |config| {
        var transport = oidc_transport.init(io, options.oidc_cert_file);
        daemon.oidc_metadata = config.discover(arena, transport.transport()) catch |err| {
            where = .{ .stage = .oidc_discovery, .path = config.issuer };
            return err;
        };
    }

    // The OIDC answer is settled only here, because a configuration on disk
    // counts as much as one the caller passed. A refusal is the safe answer:
    // nothing opens a listener that checks nobody by accident.
    if (options.host != null and daemon.oidc == null and !options.unauthenticated_host) {
        where = .{ .stage = .unauthenticated_host, .path = options.host.? };
        return error.UnauthenticatedHost;
    }

    const socket_path = options.socket_path orelse try control.socketPathIn(arena, options.state_dir);
    daemon.socket_dir = std.fs.path.dirname(socket_path) orelse ".";

    var wanted_buffer: [max_listeners]control.Address = undefined;
    const wanted = listenSet(&wanted_buffer, socket_path, options.host, options.port);

    for (wanted) |address| {
        handle.listeners[handle.opened] = address.listen(io) catch |err| {
            where = .{ .stage = .listen, .address = address };
            return err;
        };
        handle.opened += 1;
        if (address == .unix and options.socket_group_gid != null) {
            const path = address.unix;
            const path_z = try arena.dupeSentinel(u8, path, 0);
            const group_set = switch (builtin.os.tag) {
                .linux => std.posix.errno(std.os.linux.fchownat(
                    std.posix.AT.FDCWD,
                    path_z.ptr,
                    std.math.maxInt(std.posix.uid_t),
                    options.socket_group_gid.?,
                    std.posix.AT.SYMLINK_NOFOLLOW,
                )) == .SUCCESS,
                .macos => std.c.fchownat(
                    std.posix.AT.FDCWD,
                    path_z.ptr,
                    std.math.maxInt(std.c.uid_t),
                    options.socket_group_gid.?,
                    std.posix.AT.SYMLINK_NOFOLLOW,
                ) == 0,
                else => false,
            };
            if (!group_set) {
                where = .{ .stage = .socket_group, .path = path };
                return error.SocketGroupFailed;
            }
            std.Io.Dir.cwd().setFilePermissions(
                io,
                path,
                @fromBackingInt(@intCast(0o770)),
                .{ .follow_symlinks = false },
            ) catch |err| {
                where = .{ .stage = .socket_group, .path = path };
                return err;
            };
        }
        handle.bound[handle.opened - 1] = reportable(address, handle.listeners[handle.opened - 1]);
    }

    return handle;
}

fn readSandbox(
    gpa: std.mem.Allocator,
    io: std.Io,
    arena: std.mem.Allocator,
    env: *const std.process.Environ.Map,
) ?chock_policy.sandbox.Block {
    const dir = chock_auth.paths.configDir(arena, env) catch return .{};
    const path = std.fs.path.joinZ(arena, &.{ dir, chock_auth.config.file_name }) catch return .{};

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        arena,
        .limited(chock_auth.config.max_file_bytes),
        .of(u8),
        0,
    ) catch return .{};

    var diag: ?chock_policy.sandbox.Diagnostic = null;
    defer if (diag) |*one| one.deinit(gpa);
    defer std.crypto.secureZero(u8, source);
    return chock_policy.sandbox.parse(gpa, source, &diag) catch {
        if (diag) |*one| {
            tty.print(.err, "chock daemon: {s}: {f}\n", .{ path, one });
        } else {
            tty.print(.err, "chock daemon: {s} could not be read\n", .{path});
        }
        return null;
    };
}

pub fn makeDirAll(io: std.Io, path: []const u8) !void {
    if (path.len == 0) return;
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

fn groupId(gpa: std.mem.Allocator, io: std.Io, name: []const u8) ?std.posix.gid_t {
    if (std.fmt.parseInt(std.posix.gid_t, name, 10)) |gid| return gid else |_| {}
    const text = std.Io.Dir.readFileAlloc(.cwd(), io, "/etc/group", gpa, .limited(1 << 20)) catch return null;
    defer gpa.free(text);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const group_name = fields.next() orelse continue;
        _ = fields.next() orelse continue;
        const gid_text = fields.next() orelse continue;
        if (std.mem.eql(u8, group_name, name)) return std.fmt.parseInt(std.posix.gid_t, gid_text, 10) catch null;
    }
    return null;
}

fn listenSet(
    buffer: *[max_listeners]control.Address,
    socket_path: []const u8,
    host: ?[]const u8,
    port: u16,
) []const control.Address {
    buffer[0] = .{ .unix = socket_path };
    const named = host orelse return buffer[0..1];
    buffer[1] = .{ .ip = .{ .host = named, .port = port } };
    return buffer[0..2];
}

const peerAllowed = control.peerAllowed;

fn daemonPeerAllowed(daemon: *const Daemon, handle: std.posix.fd_t) bool {
    return control.peerAllowed(control.peerUid(handle), daemon.owner_uid) or
        control.peerGroupAllowed(control.peerGid(handle), daemon.socket_group_gid);
}

fn reportable(address: control.Address, listener: control.Listener) control.Address {
    return switch (address) {
        .unix => address,
        .ip => |ip| .{ .ip = .{ .host = ip.host, .port = listener.server.socket.address.getPort() } },
    };
}

fn accept(daemon: *Daemon, listeners: []control.Listener) void {
    var fds: [4]std.posix.pollfd = undefined;
    std.debug.assert(listeners.len <= fds.len);

    while (!daemon.stopping.load(.monotonic)) {
        for (listeners, 0..) |*one, index| {
            fds[index] = .{ .fd = one.server.socket.handle, .events = std.posix.POLL.IN, .revents = 0 };
        }
        const ready = std.posix.poll(fds[0..listeners.len], 1000) catch continue;
        if (ready == 0) continue;

        for (fds[0..listeners.len], listeners) |entry, *one| {
            if (entry.revents == 0) continue;
            var stream = one.server.accept(daemon.io) catch |err| {
                tty.print(.warn, "chock daemon: an incoming connection failed: {t}\n", .{err});
                continue;
            };

            if (one.unix_path != null and !daemonPeerAllowed(daemon, stream.socket.handle)) {
                var buffer: [256]u8 = undefined;
                var writer = stream.writer(daemon.io, &buffer);
                fail(&writer.interface, "this daemon serves the user that started it, and you are not that user");
                tty.print(.warn, "chock daemon: a client of another user was refused.\n", .{});
                stream.close(daemon.io);
                continue;
            }

            if (daemon.live.load(.monotonic) >= max_connections) {
                var buffer: [256]u8 = undefined;
                var writer = stream.writer(daemon.io, &buffer);
                fail(&writer.interface, "this daemon is serving as many clients as it can");
                stream.close(daemon.io);
                continue;
            }

            _ = daemon.live.fetchAdd(1, .monotonic);
            const thread = std.Thread.spawn(.{}, runConnection, .{Connection{
                .daemon = daemon,
                .stream = stream,
            }}) catch {
                _ = daemon.live.fetchSub(1, .monotonic);
                stream.close(daemon.io);
                continue;
            };
            thread.detach();
        }
    }
}

const Connection = struct {
    daemon: *Daemon,
    stream: std.Io.net.Stream,
};

fn runConnection(conn: Connection) void {
    const daemon = conn.daemon;
    var stream = conn.stream;
    defer {
        stream.close(daemon.io);
        _ = daemon.live.fetchSub(1, .monotonic);
    }

    var arena = std.heap.ArenaAllocator.init(daemon.gpa);
    defer arena.deinit();

    serve(daemon, arena.allocator(), &stream);
}

fn serve(daemon: *Daemon, arena: std.mem.Allocator, stream: *std.Io.net.Stream) void {
    var write_buffer: [64 * 1024]u8 = undefined;
    var stream_writer = stream.writer(daemon.io, &write_buffer);
    const writer = &stream_writer.interface;
    // The buffer is local, so a handler that returns without flushing leaves its answer here and the client gets nothing back.
    defer writer.flush() catch {};

    // One byte over the limit, so a request of exactly the limit still has room
    // for its line break. A reader gives back no line that its buffer cannot
    // hold, so this size and not a check is what bounds a request.
    const read_buffer = arena.alloc(u8, daemon.max_request_bytes + 1) catch {
        fail(writer, "this daemon has no room to read another request");
        return;
    };
    var stream_reader = stream.reader(daemon.io, read_buffer);
    const reader = &stream_reader.interface;

    // The deadline covers the greeting and the request line. A reply that streams after them has none.
    const deadline_ms = std.Io.Timestamp.now(daemon.io, .awake).toMilliseconds() + daemon.head_deadline_ms;
    if (!control.awaitDelimiter(daemon.io, stream.socket.handle, reader, "\n", deadline_ms)) return;
    if (!greet(reader, writer)) return;

    if (!control.awaitDelimiter(daemon.io, stream.socket.handle, reader, "\n", deadline_ms)) {
        fail(writer, "the request had no line to read");
        return;
    }
    // takeDelimiterExclusive stops before the line break, so a second read on one connection would see an empty line forever.
    const line = (reader.takeDelimiter('\n') catch |err| switch (err) {
        // The buffer filled with no line break in it, so the request is longer
        // than this daemon reads. Say that, because "no line to read" sends the
        // caller looking for a connection fault that is not there.
        error.StreamTooLong => {
            fail(writer, "the request is too long");
            return;
        },
        error.ReadFailed => null,
    }) orelse {
        fail(writer, "the request had no line to read");
        return;
    };

    const request = control.Request.parse(std.mem.trimEnd(u8, line, "\r")) catch |err| switch (err) {
        error.NoVerb => {
            fail(writer, control.no_verb_text);
            return;
        },
        error.BadArguments => {
            fail(writer, "that verb does not take those arguments");
            return;
        },
    };

    if (!enforceWorkerCredentialScope(daemon, arena, writer, request)) return;

    // The current platform gateway and browser authorization path run beside
    // the daemon and use its private Unix socket. Legacy v1 worker commands do
    // not carry an identity, so never accept them from a network peer while
    // OIDC is enabled; client-hosted workers need an authenticated extension.
    if (daemon.oidc != null and !daemonPeerAllowed(daemon, stream.socket.handle)) {
        fail(writer, "OIDC-enabled daemon control currently accepts requests only from its owner's local socket");
        return;
    }

    if (request == .auth_status or request == .auth_local_setup or request == .auth_local_login or request == .auth_oidc_setup or request == .auth_oidc_begin or request == .auth_oidc_exchange or request == .auth_session or request == .auth_logout or request == .auth_authorize or request == .auth_project_create or request == .auth_project_list or request == .auth_session_create or request == .auth_session_register or request == .auth_session_register_placed or request == .auth_session_member or request == .auth_session_people or request == .auth_session_presence or request == .auth_session_host or request == .auth_worker_event or request == .auth_worker_read or request == .auth_worker_token or request == .auth_people or request == .auth_team or request == .auth_acl or request == .auth_provider or request == .auth_prompt or request == .auth_cancel or request == .auth_answer or request == .auth_agent_answer) {
        if (!daemonPeerAllowed(daemon, stream.socket.handle)) {
            fail(writer, "authentication handoff is accepted only from the daemon owner's local socket");
            return;
        }
    }

    switch (request) {
        .auth_status => handleAuthStatus(daemon, writer),
        .auth_local_setup => |one| handleAuthLocal(daemon, arena, writer, one, true),
        .auth_local_login => |one| handleAuthLocal(daemon, arena, writer, one, false),
        .auth_oidc_setup => |one| handleAuthOidcSetup(daemon, arena, writer, one),
        .start => |one| handleStart(daemon, writer, one),
        .adopt => |one| handleAdopt(daemon, writer, one),
        .create => |one| handleCreate(daemon, writer, one),
        .fork => |one| handleFork(daemon, writer, one),
        .review => |one| handleReview(daemon, arena, writer, one),
        .select => |one| handleSelect(daemon, arena, writer, one),
        .undo_selection => |one| handleUndoSelection(daemon, arena, writer, one),
        .prompt => |one| handlePrompt(daemon, arena, writer, one),
        .cancel => |one| handleCancel(daemon, writer, one),
        .read => |one| handleRead(daemon, arena, writer, one, false, max_events_per_read),
        .list => |one| handleList(daemon, arena, writer, one),
        .projects => handleProjects(daemon, arena, writer),
        .watch => |one| handleWatch(daemon, arena, writer, stream.socket.handle, one),
        .answer => |one| handleAnswer(daemon, arena, writer, one),
        .auth_oidc_begin => |one| handleAuthOidcBegin(daemon, arena, writer, one, control.peerUid(stream.socket.handle)),
        .auth_oidc_exchange => |one| handleAuthOidcExchange(daemon, arena, writer, one),
        .auth_session => |one| handleAuthSession(daemon, arena, writer, one),
        .auth_logout => |one| handleAuthLogout(daemon, writer, one),
        .auth_authorize => |one| handleAuthAuthorize(daemon, arena, writer, one),
        .auth_project_create => |one| handleAuthProjectCreate(daemon, arena, writer, one),
        .auth_project_list => |one| handleAuthProjectList(daemon, arena, writer, one),
        .auth_session_create => |one| handleAuthSessionCreate(daemon, arena, writer, one),
        .auth_session_register => |one| handleAuthSessionRegister(daemon, arena, writer, .{
            .token = one.token,
            .session = one.session,
            .project = one.project,
            .placement = "daemon",
        }),
        .auth_session_register_placed => |one| handleAuthSessionRegister(daemon, arena, writer, one),
        .auth_session_member => |one| handleAuthSessionMember(daemon, arena, writer, one),
        .auth_session_people => |one| handleAuthSessionPeople(daemon, arena, writer, one),
        .auth_session_presence => |one| handleAuthSessionPresence(daemon, arena, writer, one),
        .auth_session_host => |one| handleAuthSessionHost(daemon, arena, writer, one),
        .auth_worker_event => |one| handleAuthWorkerEvent(daemon, arena, writer, one),
        .auth_worker_read => |one| handleAuthWorkerRead(daemon, arena, writer, one),
        .auth_worker_token => |one| handleAuthWorkerToken(daemon, arena, writer, one),
        .auth_people => |one| handleAuthPeople(daemon, arena, writer, one),
        .auth_team => |one| handleAuthTeam(daemon, arena, writer, one),
        .auth_acl => |one| handleAuthAcl(daemon, arena, writer, one),
        .auth_provider => |one| handleAuthProvider(daemon, arena, writer, one),
        .auth_prompt => |one| handleAuthPrompt(daemon, arena, writer, one),
        .auth_cancel => |one| handleAuthCancel(daemon, arena, writer, one),
        .auth_answer => |one| handleAuthAnswer(daemon, arena, writer, one),
        .auth_agent_answer => |one| handleAuthAgentAnswer(daemon, arena, writer, one),
    }
}

/// A worker bearer is a capability for one client-hosted session, not a
/// shorter-lived copy of a user's browser login. Enforce that restriction at
/// the control boundary, including requests that would otherwise accept any
/// authenticated identity.
fn enforceWorkerCredentialScope(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    request: control.Request,
) bool {
    const token = authRequestToken(request) orelse return true;
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return false;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return false;
    } orelse return true;
    defer arena.free(principal.instance_role);
    const scope = principal.workerScope() orelse return true;
    if (!workerScopeAllows(scope, request)) {
        fail(writer, "this worker credential is restricted to its assigned client-hosted session");
        return false;
    }
    return true;
}

fn workerScopeAllows(scope: []const u8, request: control.Request) bool {
    return switch (request) {
        .auth_logout => true,
        .auth_session_host => |one| (std.mem.eql(u8, one.action, "claim") or std.mem.eql(u8, one.action, "release")) and
            std.mem.eql(u8, one.placement, "client") and std.mem.eql(u8, scope, one.session),
        .auth_worker_read => |one| std.mem.eql(u8, scope, one.session),
        .auth_worker_event => |one| std.mem.eql(u8, scope, one.session),
        else => false,
    };
}

fn authRequestToken(request: control.Request) ?[]const u8 {
    return switch (request) {
        .auth_session => |one| one.token,
        .auth_logout => |one| one.token,
        .auth_authorize => |one| one.token,
        .auth_project_create => |one| one.token,
        .auth_project_list => |one| one.token,
        .auth_session_create => |one| one.token,
        .auth_session_register => |one| one.token,
        .auth_session_register_placed => |one| one.token,
        .auth_session_member => |one| one.token,
        .auth_session_people => |one| one.token,
        .auth_session_presence => |one| one.token,
        .auth_session_host => |one| one.token,
        .auth_worker_event => |one| one.token,
        .auth_worker_read => |one| one.token,
        .auth_worker_token => |one| one.token,
        .auth_people => |one| one.token,
        .auth_team => |one| one.token,
        .auth_acl => |one| one.token,
        .auth_provider => |one| one.token,
        .auth_prompt => |one| one.token,
        .auth_cancel => |one| one.token,
        .auth_answer => |one| one.token,
        .auth_agent_answer => |one| one.token,
        else => null,
    };
}

test "worker credentials stay inside their one client-hosted session" {
    const credential = "01JQ0000000000000000000000";
    try std.testing.expect(workerScopeAllows(credential, .{ .auth_worker_read = .{
        .token = "bearer",
        .session = credential,
        .host_id = "00000000-0000-4000-8000-000000000099",
        .generation = 1,
        .after = 0,
    } }));
    try std.testing.expect(!workerScopeAllows(credential, .{ .auth_worker_read = .{
        .token = "bearer",
        .session = "01JQ0000000000000000000001",
        .host_id = "00000000-0000-4000-8000-000000000099",
        .generation = 1,
        .after = 0,
    } }));
    try std.testing.expect(!workerScopeAllows(credential, .{ .auth_prompt = .{
        .token = "bearer",
        .project = "/work",
        .session = credential,
        .message = "dGVzdA",
    } }));
    try std.testing.expect(!workerScopeAllows(credential, .{ .auth_cancel = .{
        .token = "bearer",
        .project = "/work",
        .session = credential,
    } }));
    try std.testing.expect(!workerScopeAllows(credential, .{ .auth_agent_answer = .{
        .token = "bearer",
        .project = "/work",
        .session = credential,
        .request_id = 128,
        .answer = "dGVzdA",
    } }));
    try std.testing.expect(workerScopeAllows(credential, .{ .auth_logout = .{ .token = "bearer" } }));
}

pub const LocalCredentials = struct { username: []const u8, password: []const u8 };
pub const OidcSetupInput = service_oidc_config.Config;

pub const login_session_ms: i64 = 30 * std.time.ms_per_day;

pub const OidcBeginInput = struct {
    redirect_uri: []const u8,
    allow_http: bool = false,
    client: []const u8 = "",
    token: []const u8 = "",
};
pub const OidcExchangeInput = struct { target: []const u8, cookie_state: []const u8 };

pub fn evictOidcSlot(daemon: *Daemon, index: ?usize) ?usize {
    const found = index orelse return null;
    daemon.pending_oidc[found].?.wipe();
    daemon.pending_oidc[found] = null;
    return found;
}

pub fn gitRepositoryHost(url: []const u8) []const u8 {
    const authority_end = std.mem.indexOfScalarPos(u8, url, 8, '/') orelse url.len;
    return url[8..authority_end];
}

pub const SessionHostLeaseReply = struct { generation: u64, expires_ms: i64 };
pub const WorkerTokenReply = struct { token: []const u8, expires_ms: i64 };
pub const worker_login_session_ms: i64 = 24 * std.time.ms_per_hour;

pub const TeamCreateInput = struct { name: []const u8 };
pub const TeamInvitationCreateReply = struct { id: []const u8, token: []const u8, expires_ms: i64 };
pub const team_invitation_lifetime_ms: i64 = 7 * 24 * 60 * 60 * 1000;

fn greet(reader: *std.Io.Reader, writer: *std.Io.Writer) bool {
    const line = (reader.takeDelimiter('\n') catch null) orelse {
        fail(writer, "the connection carried no greeting");
        return false;
    };
    const asked = control.Greeting.parse(.ask, std.mem.trimEnd(u8, line, "\r")) catch {
        fail(writer, control.no_greeting_text);
        return false;
    };
    if (!control.accepts(control.protocol_version, asked.version)) {
        control.writeMismatch(writer, control.protocol_version, asked.version) catch return false;
        writer.flush() catch return false;
        return false;
    }
    (control.Greeting{}).write(.answer, writer) catch return false;
    writer.flush() catch return false;
    return true;
}

fn handleStart(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.Start) void {
    if (one.project.len == 0 or one.message.len == 0) {
        fail(writer, "start needs a project directory and a message, and neither can be empty");
        return;
    }
    if (!std.fs.path.isAbsolute(one.project)) {
        fail(writer, "the project directory has to be an absolute path");
        return;
    }

    const id = session_paths.newId(daemon.io);
    beginSession(daemon, writer, one.project, id, .{ .say = one.message });
}

fn handleAdopt(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.Adopt) void {
    const id = checkedSession(writer, one.project, one.session) orelse return;

    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, one.project, &id) catch {
        fail(writer, "the session path could not be built");
        return;
    };
    defer paths.deinit();

    switch (sessions_cmd.readinessOf(daemon.gpa, daemon.io, paths.log, &id)) {
        .ready => {},
        .no_such_session => {
            fail(writer, "this machine holds no session with that identifier under that project");
            return;
        },
        .nothing_to_carry_on => {
            fail(writer, "that session holds nothing to carry on from");
            return;
        },
        .running => {
            fail(writer, "that session is running now, and the process holding its log's lock owns it");
            return;
        },
        .unknown => {
            fail(writer, "that session could not be read, or its lock could not be tested");
            return;
        },
    }

    beginSession(daemon, writer, one.project, id, .carry_on);
}

fn handleCreate(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.Create) void {
    if (one.project.len == 0) {
        fail(writer, "create needs a project directory, and it cannot be empty");
        return;
    }
    if (!std.fs.path.isAbsolute(one.project)) {
        fail(writer, "the project directory has to be an absolute path");
        return;
    }

    beginSession(daemon, writer, one.project, session_paths.newId(daemon.io), .nothing);
}

fn handleFork(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.Fork) void {
    const source_id = checkedSession(writer, one.project, one.session) orelse return;

    var room = std.heap.ArenaAllocator.init(daemon.gpa);
    defer room.deinit();
    const arena = room.allocator();

    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };
    var forked: sessions_cmd.Forked = undefined;
    const code = sessions_cmd.forkSession(
        arena,
        daemon.io,
        daemon.env,
        dir,
        one.project,
        &source_id,
        one.at,
        &forked,
    ) catch {
        fail(writer, "that session could not be forked");
        return;
    };
    if (code != Exit.finished.code()) {
        fail(writer, "that session could not be forked at the requested completed turn");
        return;
    }

    beginSession(
        daemon,
        writer,
        one.project,
        forked.id,
        .{ .forked = if (forked.latest and forked.workspace) source_id else null },
    );
}

fn handleReview(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.Review) void {
    _ = checkedSession(writer, one.project, one.session) orelse return;
    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };
    const payload = workspace_cmd.reviewJson(arena, daemon.gpa, daemon.io, one.project, dir, one.session) catch |err| {
        fail(writer, @errorName(err));
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = payload } });
}

fn handleSelect(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.Select) void {
    _ = checkedSession(writer, one.project, one.session) orelse return;
    const Choice = struct {
        paths: []const []const u8 = &.{},
        hunks: []const workspace_cmd.HunkSelector = &.{},
        rejected_paths: []const []const u8 = &.{},
        rejected_hunks: []const workspace_cmd.HunkSelector = &.{},
    };
    const choice = std.json.parseFromSliceLeaky(Choice, arena, one.payload, .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch {
        fail(writer, "the workspace selection is not valid JSON");
        return;
    };
    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };
    const code = workspace_cmd.selectWorkspace(arena, daemon.gpa, daemon.io, one.project, dir, .{
        .session = one.session,
        .paths = choice.paths,
        .hunks = choice.hunks,
        .rejected_paths = choice.rejected_paths,
        .rejected_hunks = choice.rejected_hunks,
    });
    if (code != Exit.finished.code()) {
        fail(writer, "the workspace selection was refused; the source or selected result may have changed");
        return;
    }
    say(writer, .{ .ok = "selected" });
}

fn handleUndoSelection(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.UndoSelection) void {
    _ = checkedSession(writer, one.project, one.session) orelse return;
    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };
    const code = workspace_cmd.undoSelection(arena, daemon.io, one.project, dir, one.session);
    if (code != Exit.finished.code()) {
        fail(writer, "the selected workspace result could not be removed");
        return;
    }
    say(writer, .{ .ok = "undone" });
}

fn handlePrompt(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.Prompt) void {
    const id = checkedSession(writer, one.project, one.session) orelse return;
    const message = control.decodeMessage(arena, one.message) catch {
        fail(writer, "the prompt message is malformed");
        return;
    };
    if (message.len == 0) {
        fail(writer, "prompt needs a message, and it cannot be empty");
        return;
    }

    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, one.project, &id) catch {
        fail(writer, "the session path could not be built");
        return;
    };
    defer paths.deinit();

    switch (sessions_cmd.readinessOf(daemon.gpa, daemon.io, paths.log, &id)) {
        .running => {
            fail(writer, "that session is running now, and the process holding its log's lock owns it");
            return;
        },
        .ready, .no_such_session, .nothing_to_carry_on, .unknown => {},
    }

    beginSession(daemon, writer, one.project, id, .{ .say = message });
}

pub const PromptAppendResult = union(enum) {
    appended,
    not_written: []const u8,
    uncertain: []const u8,
};

const DaemonProviderConfiguration = struct {
    base_url: ?[]const u8 = null,
    model: []const u8 = "",
    context_tokens: ?u64 = null,
    capabilities: chock_auth.config.Capabilities = .{},
};

/// Resolve opaque secret UUIDs only inside the daemon process. Service managers
/// can inject the corresponding value into this process without placing it in
/// Quarry, the browser, or the control protocol.
fn providerCredentialEnvironmentName(arena: std.mem.Allocator, credential_ref: []const u8) !?[]const u8 {
    if (std.mem.startsWith(u8, credential_ref, "env://")) return credential_ref[6..];
    if (!std.mem.startsWith(u8, credential_ref, "secret://") or
        !daemon_state.isUuid(credential_ref[9..])) return null;
    const variable = try arena.alloc(u8, "CHOCK_SECRET_".len + credential_ref.len - 9);
    @memcpy(variable[0.."CHOCK_SECRET_".len], "CHOCK_SECRET_");
    for (credential_ref[9..], 0..) |byte, index| {
        variable["CHOCK_SECRET_".len + index] = std.ascii.toLower(byte);
    }
    return variable;
}

/// How a `secret://` reference becomes a value. A program that composes the
/// daemon gives one of these, so the value never has to sit in that process's
/// environment. `resolve` writes into `out` and answers how many bytes it wrote.
pub const SecretResolver = struct {
    ctx: *anyopaque,
    resolve: *const fn (ctx: *anyopaque, uuid: []const u8, out: []u8) anyerror!usize,
};

/// The most a provider credential may be, which is what this held it to before
/// a resolver could answer one.
const max_credential_bytes = 16 * 1024;

/// A credential, and whether the memory under it is ours. A resolver writes into
/// memory of ours, which is wiped once the turn holds its own copy. An `env://`
/// value is a slice of the process environment, and wiping that would take the
/// variable away from every later read.
const Credential = struct {
    value: []const u8,
    ours: bool,
};

/// The value behind a credential reference. `env://` always reads the daemon's
/// environment. `secret://` asks the resolver when a caller gave one, and reads
/// the environment the same way when none was given.
fn credentialValue(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    credential_ref: []const u8,
) !?Credential {
    if (daemon.secret_resolver) |held| {
        if (std.mem.startsWith(u8, credential_ref, "secret://") and
            daemon_state.isUuid(credential_ref[9..]))
        {
            const out = try arena.alloc(u8, max_credential_bytes);
            errdefer std.crypto.secureZero(u8, out);
            const wrote = held.resolve(held.ctx, credential_ref[9..], out) catch {
                std.crypto.secureZero(u8, out);
                return null;
            };
            if (wrote == 0 or wrote > out.len) {
                std.crypto.secureZero(u8, out);
                return null;
            }
            return .{ .value = out[0..wrote], .ours = true };
        }
    }
    const variable = try providerCredentialEnvironmentName(arena, credential_ref) orelse return null;
    const value = daemon.env.get(variable) orelse return null;
    return .{ .value = value, .ours = false };
}

test "a resolver answers a secret reference, and an env reference still reads the environment" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("OPENAI_KEY", "from-the-environment");

    var daemon = Daemon{ .gpa = gpa, .io = std.testing.io, .exe_path = "/nowhere/chock", .env = &env };

    const from_env = (try credentialValue(&daemon, arena, "env://OPENAI_KEY")).?;
    try testing.expectEqualStrings("from-the-environment", from_env.value);
    try testing.expect(!from_env.ours);

    const uuid = "00000000-0000-4000-8000-000000000123";
    // No resolver, so a secret reference still reads the environment.
    try testing.expect((try credentialValue(&daemon, arena, "secret://" ++ uuid)) == null);

    const Fake = struct {
        fn resolve(_: *anyopaque, asked: []const u8, out: []u8) anyerror!usize {
            @memcpy(out[0..asked.len], asked);
            return asked.len;
        }
    };
    var anchor: u8 = 0;
    daemon.secret_resolver = .{ .ctx = &anchor, .resolve = Fake.resolve };

    const answered = (try credentialValue(&daemon, arena, "secret://" ++ uuid)).?;
    try testing.expectEqualStrings(uuid, answered.value);
    try testing.expect(answered.ours);

    // An `env://` reference never reaches the resolver.
    const still_env = (try credentialValue(&daemon, arena, "env://OPENAI_KEY")).?;
    try testing.expectEqualStrings("from-the-environment", still_env.value);
    try testing.expect(!still_env.ours);
}

pub fn resolveDaemonProvider(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    database: *daemon_state.Database,
    identity_id: []const u8,
    /// Set when the token is memory of ours, which the caller wipes once the
    /// turn has its own copy.
    wipe: *bool,
) ?run_cmd.DaemonProvider {
    const record = database.defaultLlmProvider(arena, identity_id) catch {
        fail(writer, "the provider ACL could not be checked");
        return null;
    } orelse {
        fail(writer, "no provider is available to this identity; ask a provider manager to configure one");
        return null;
    };
    const credential_ref = database.llmProviderCredentialRef(arena, &record.id) catch {
        fail(writer, "the selected provider credential reference could not be loaded");
        return null;
    };
    const kind = chock_auth.config.Kind.fromWireName(record.provider_kind) orelse {
        fail(writer, "the selected provider kind is not supported by this daemon");
        return null;
    };
    const configuration = std.json.parseFromSliceLeaky(DaemonProviderConfiguration, arena, record.configuration, .{}) catch {
        fail(writer, "the selected provider configuration is malformed");
        return null;
    };
    if (configuration.model.len == 0 or configuration.model.len > 256) {
        fail(writer, "the selected provider needs a model in its non-secret configuration");
        return null;
    }
    const base_url = configuration.base_url orelse kind.defaultBaseUrl();
    if (!std.mem.startsWith(u8, base_url, "https://") and
        !std.mem.startsWith(u8, base_url, "http://127.0.0.1") and
        !std.mem.startsWith(u8, base_url, "http://localhost") and
        !std.mem.startsWith(u8, base_url, "http://[::1]"))
    {
        fail(writer, "provider endpoints must use HTTPS except for loopback development");
        return null;
    }
    const credential = credentialValue(daemon, arena, credential_ref) catch {
        fail(writer, "the provider credential reference could not be resolved");
        return null;
    } orelse {
        fail(writer, "the selected provider's credential is not injected into the daemon environment");
        return null;
    };
    wipe.* = credential.ours;
    const token = credential.value;
    if (token.len == 0 or token.len > 16 * 1024) {
        fail(writer, "the selected provider credential is empty or too large");
        return null;
    }
    return .{
        .name = record.name,
        .kind = kind,
        .base_url = base_url,
        .token = token,
        .model = configuration.model,
        .context_tokens = configuration.context_tokens,
        .capabilities = configuration.capabilities,
    };
}

test "secret UUID references resolve only to daemon-side environment names" {
    const arena = std.testing.allocator;
    try std.testing.expectEqualStrings("OPENAI_KEY", (try providerCredentialEnvironmentName(arena, "env://OPENAI_KEY")).?);
    const secret_name = (try providerCredentialEnvironmentName(
        arena,
        "secret://00000000-0000-4000-8000-000000000123",
    )).?;
    defer arena.free(secret_name);
    try std.testing.expectEqualStrings("CHOCK_SECRET_00000000-0000-4000-8000-000000000123", secret_name);
    try std.testing.expect((try providerCredentialEnvironmentName(arena, "secret://not-a-uuid")) == null);
}

fn handleCancel(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.Cancel) void {
    const id = checkedSession(writer, one.project, one.session) orelse return;

    if (!daemon.cancelTurn(&id)) {
        say(writer, .{ .ok = "that session is running nothing" });
        return;
    }
    say(writer, .{ .ok = "interrupted" });
}

pub fn logEnd(io: std.Io, log_path: [:0]const u8, id: []const u8) !u64 {
    var log = try chock_proto.log.Log.open(io, log_path, id);
    defer log.close(io);
    return log.file.length(io);
}

pub fn releaseShares(daemon: *Daemon, room: *std.heap.ArenaAllocator) void {
    room.deinit();
    daemon.gpa.destroy(room);
}

pub const max_granted_roots = guest_limits.max_granted_roots;

pub fn isDirectory(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .directory;
}

pub fn resolvedOr(io: std.Io, path: []const u8, buffer: []u8) []const u8 {
    return realPathOf(io, path, buffer) orelse path;
}

pub fn realPathOf(io: std.Io, path: []const u8, buffer: []u8) ?[]const u8 {
    var dir = std.Io.Dir.openDirAbsolute(io, path, .{}) catch return null;
    defer dir.close(io);
    const length = dir.realPath(io, buffer) catch return null;
    return buffer[0..length];
}

pub const guest_name_bytes = session_paths.guest_name_bytes;

pub fn snapshotOnDisk(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .file;
}

pub fn say(writer: *std.Io.Writer, reply: control.Reply) void {
    reply.write(writer) catch return;
}

pub fn fail(writer: *std.Io.Writer, what: []const u8) void {
    say(writer, .{ .failed = what });
    writer.flush() catch return;
}

pub fn failWith(writer: *std.Io.Writer, what: []const u8, reason: []const u8) void {
    writer.print(control.error_prefix ++ "{s}: {s}\n", .{ what, reason }) catch return;
    writer.flush() catch return;
}

const ParseError = error{ HelpWanted, BadArguments };

pub const Options = struct {
    socket: ?[]const u8 = null,
    socket_group: ?[]const u8 = null,
    host: ?[]const u8 = null,
    unauthenticated_host: bool = false,
    port: u16 = control.default_port,
    database: ?[]const u8 = null,
    oidc_provider: ?[]const u8 = null,
    oidc_issuer: ?[]const u8 = null,
    oidc_client_id: ?[]const u8 = null,
    oidc_discovery_url: ?[]const u8 = null,
    oidc_admin_subject: ?[]const u8 = null,
    oidc_admin_claim: ?[]const u8 = null,
    oidc_admin_values: ?[]const u8 = null,
    oidc_session_max_age: ?u32 = null,
};

/// Split a comma separated list of claim values. An empty element is a
/// mistake in the configuration and not an empty list.
fn claimValueList(
    arena: std.mem.Allocator,
    text: []const u8,
) error{ InvalidOidcConfiguration, OutOfMemory }![]const []const u8 {
    var values: std.ArrayList([]const u8) = .empty;
    var parts = std.mem.splitScalar(u8, text, ',');
    while (parts.next()) |part| {
        const value = std.mem.trim(u8, part, " \t");
        if (value.len == 0) return error.InvalidOidcConfiguration;
        try values.append(arena, value);
    }
    return values.toOwnedSlice(arena);
}

fn configuredOidc(
    arena: std.mem.Allocator,
    options: Options,
    env: *const std.process.Environ.Map,
) error{ IncompleteOidcConfiguration, InvalidOidcProvider, InvalidOidcConfiguration, OutOfMemory }!?daemon_state.Oidc {
    const provider_name = options.oidc_provider orelse env.get("CHOCK_OIDC_PROVIDER");
    const issuer = options.oidc_issuer orelse env.get("CHOCK_OIDC_ISSUER");
    const client_id = options.oidc_client_id orelse env.get("CHOCK_OIDC_CLIENT_ID");
    const discovery_url = options.oidc_discovery_url orelse env.get("CHOCK_OIDC_DISCOVERY_URL");
    const admin_subject = options.oidc_admin_subject orelse env.get("CHOCK_OIDC_ADMIN_SUBJECT");
    const admin_claim = options.oidc_admin_claim orelse env.get("CHOCK_OIDC_ADMIN_CLAIM");
    const admin_values_text = options.oidc_admin_values orelse env.get("CHOCK_OIDC_ADMIN_VALUES");
    var session_max_age = options.oidc_session_max_age;
    if (session_max_age == null) {
        if (env.get("CHOCK_OIDC_SESSION_MAX_AGE")) |text|
            session_max_age = std.fmt.parseInt(u32, text, 10) catch return error.InvalidOidcConfiguration;
    }
    if (provider_name == null and issuer == null and client_id == null and discovery_url == null and
        admin_subject == null and admin_claim == null and admin_values_text == null and
        session_max_age == null) return null;
    if (admin_subject) |subject| if (subject.len == 0 or subject.len > 512 or
        std.mem.indexOfAny(u8, subject, "\t\r\n\x00") != null) return error.InvalidOidcConfiguration;
    const provider_text = provider_name orelse return error.IncompleteOidcConfiguration;
    const configured_issuer = issuer orelse return error.IncompleteOidcConfiguration;
    const configured_client_id = client_id orelse return error.IncompleteOidcConfiguration;
    const provider = std.meta.stringToEnum(daemon_state.Provider, provider_text) orelse return error.InvalidOidcProvider;
    const config: daemon_state.Oidc = .{
        .provider = provider,
        .issuer = configured_issuer,
        .client_id = configured_client_id,
        .client_secret = env.get("CHOCK_OIDC_CLIENT_SECRET"),
        .discovery_url = discovery_url,
        .admin_claim = admin_claim,
        .admin_values = if (admin_values_text) |text| try claimValueList(arena, text) else &.{},
        .session_max_age = session_max_age,
    };
    try config.validate();
    return config;
}

fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};
    var port_named = false;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const argument = args[index];
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;

        if (std.mem.eql(u8, argument, "--port")) {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock daemon: --port needs a value.\n\n", .{});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            options.port = std.fmt.parseInt(u16, args[index], 10) catch {
                tty.print(.err, "chock daemon: --port takes a number, and \"{s}\" is not one.\n", .{args[index]});
                return error.BadArguments;
            };
            port_named = true;
            continue;
        }

        if (std.mem.eql(u8, argument, "--unauthenticated-host")) {
            options.unauthenticated_host = true;
            continue;
        }

        if (std.mem.eql(u8, argument, "--host") or std.mem.eql(u8, argument, "--address") or
            std.mem.eql(u8, argument, "--bind"))
        {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock daemon: {s} needs a value.\n\n", .{argument});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            options.host = args[index];
            continue;
        }

        if (std.mem.eql(u8, argument, "--socket")) {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock daemon: --socket needs a value.\n\n", .{});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            if (!std.fs.path.isAbsolute(args[index])) {
                tty.print(
                    .err,
                    "chock daemon: --socket takes an absolute path, and \"{s}\" is not one.\n",
                    .{args[index]},
                );
                return error.BadArguments;
            }
            options.socket = args[index];
            continue;
        }

        if (std.mem.eql(u8, argument, "--socket-group")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) {
                tty.print(.err, "chock daemon: --socket-group needs a value.\\n\\n", .{});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            options.socket_group = args[index];
            continue;
        }

        if (std.mem.eql(u8, argument, "--database")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) {
                tty.print(.err, "chock daemon: --database needs a URL.\n\n", .{});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            options.database = args[index];
            continue;
        }

        if (std.mem.eql(u8, argument, "--oidc-session-max-age")) {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock daemon: --oidc-session-max-age needs a value.\n\n", .{});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            options.oidc_session_max_age = std.fmt.parseInt(u32, args[index], 10) catch {
                tty.print(.err, "chock daemon: --oidc-session-max-age takes seconds, and \"{s}\" is not a count.\n", .{args[index]});
                return error.BadArguments;
            };
            continue;
        }

        const oidc_option: ?*?[]const u8 = if (std.mem.eql(u8, argument, "--oidc-provider")) &options.oidc_provider else if (std.mem.eql(u8, argument, "--oidc-issuer")) &options.oidc_issuer else if (std.mem.eql(u8, argument, "--oidc-client-id")) &options.oidc_client_id else if (std.mem.eql(u8, argument, "--oidc-discovery-url")) &options.oidc_discovery_url else if (std.mem.eql(u8, argument, "--oidc-admin-subject")) &options.oidc_admin_subject else if (std.mem.eql(u8, argument, "--oidc-admin-claim")) &options.oidc_admin_claim else if (std.mem.eql(u8, argument, "--oidc-admin-values")) &options.oidc_admin_values else null;
        if (oidc_option) |destination| {
            index += 1;
            if (index >= args.len or args[index].len == 0) {
                tty.print(.err, "chock daemon: {s} needs a value.\n\n", .{argument});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            destination.* = args[index];
            continue;
        }

        tty.print(.err, "chock daemon: there is no option named {s}.\n\n", .{argument});
        tty.print(.err, "{s}", .{usage_text});
        return error.BadArguments;
    }

    if (port_named and options.host == null) {
        tty.print(
            .err,
            "chock daemon: --port names the port of the TCP listener --host turns on, and there " ++
                "is no TCP listener without --host. Write `--host 127.0.0.1 --port <n>`, or drop " ++
                "--port and use the unix socket.\n",
            .{},
        );
        return error.BadArguments;
    }
    return options;
}

const testing = std.testing;

test "nothing but the unix socket is listened on until --host says so" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var buffer: [max_listeners]control.Address = undefined;

    {
        const plain = try parseOptions(&.{});
        try testing.expect(plain.host == null);
        try testing.expect(plain.socket == null);
        try testing.expectEqual(control.default_port, plain.port);
        try testing.expect(plain.database == null);

        const set = listenSet(&buffer, "/state/daemon.sock", plain.host, plain.port);
        try testing.expectEqual(@as(usize, 1), set.len);
        try testing.expectEqualStrings("/state/daemon.sock", set[0].unix);
        for (set) |address| try testing.expect(address != .ip);
    }

    {
        const configured = try parseOptions(&.{ "--database", "postgresql://chock@db/chock" });
        try testing.expectEqualStrings("postgresql://chock@db/chock", configured.database.?);
    }

    {
        const bound = try parseOptions(&.{ "--host", "0.0.0.0", "--port", "9999" });
        try testing.expectEqualStrings("0.0.0.0", bound.host.?);
        const set = listenSet(&buffer, "/state/daemon.sock", bound.host, bound.port);
        try testing.expectEqual(@as(usize, 2), set.len);
        try testing.expectEqualStrings("/state/daemon.sock", set[0].unix);
        try testing.expectEqualStrings("0.0.0.0", set[1].ip.host);
        try testing.expectEqual(@as(u16, 9999), set[1].ip.port);
    }

    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());

    for ([_][]const u8{ "--address", "--bind" }) |spelling| {
        const same = try parseOptions(&.{ spelling, "10.0.0.4" });
        try testing.expectEqualStrings("10.0.0.4", same.host.?);
    }

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--port", "9999" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--host") != null);
}

test "OIDC provider configuration is explicit and validates the selected issuer" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expect((try configuredOidc(arena, Options{}, &env)) == null);

    const options = try parseOptions(&.{
        "--oidc-provider",      "authentik",
        "--oidc-issuer",        "https://auth.example/application/o/chock/",
        "--oidc-client-id",     "chock-mobile-and-web",
        "--oidc-discovery-url", "https://auth.example/application/o/chock/.well-known/openid-configuration",
        "--oidc-admin-subject", "a4e0d-owner-subject",
    });
    const configured = (try configuredOidc(arena, options, &env)).?;
    try testing.expectEqual(daemon_state.Provider.authentik, configured.provider);
    try testing.expectEqualStrings("https://auth.example/application/o/chock/", configured.issuer);
    try testing.expectEqualStrings("chock-mobile-and-web", configured.client_id);
    try testing.expectEqualStrings("https://auth.example/application/o/chock/.well-known/openid-configuration", configured.discovery_url.?);
    try testing.expectEqualStrings("a4e0d-owner-subject", options.oidc_admin_subject.?);
    try testing.expect(configured.admin_claim == null);
    try testing.expect(configured.session_max_age == null);

    const by_claim = try parseOptions(&.{
        "--oidc-provider",        "authentik",
        "--oidc-issuer",          "https://auth.example",
        "--oidc-client-id",       "chock",
        "--oidc-admin-claim",     "chock_role",
        "--oidc-admin-values",    "owner, admin",
        "--oidc-session-max-age", "300",
    });
    const claimed = (try configuredOidc(arena, by_claim, &env)).?;
    try testing.expectEqualStrings("chock_role", claimed.admin_claim.?);
    try testing.expectEqual(@as(usize, 2), claimed.admin_values.len);
    try testing.expectEqualStrings("owner", claimed.admin_values[0]);
    try testing.expectEqualStrings("admin", claimed.admin_values[1]);
    try testing.expectEqual(@as(?u32, 300), claimed.session_max_age);
    try testing.expectEqual(daemon_state.RoleDecision.admin, claimed.roleForClaim(&.{"admin"}));
    try testing.expectEqual(daemon_state.RoleDecision.member, claimed.roleForClaim(&.{"viewer"}));

    // A claim with nothing to match, and a list with a hole in it, are refused.
    try testing.expectError(error.InvalidOidcConfiguration, configuredOidc(arena, .{
        .oidc_provider = "authentik",
        .oidc_issuer = "https://auth.example",
        .oidc_client_id = "chock",
        .oidc_admin_claim = "chock_role",
    }, &env));
    try testing.expectError(error.InvalidOidcConfiguration, configuredOidc(arena, .{
        .oidc_provider = "authentik",
        .oidc_issuer = "https://auth.example",
        .oidc_client_id = "chock",
        .oidc_admin_claim = "chock_role",
        .oidc_admin_values = "owner,,admin",
    }, &env));

    for ([_][]const u8{ "generic", "kanidm", "authentik", "authelia" }) |provider_name| {
        const provider_config = (try configuredOidc(arena, .{
            .oidc_provider = provider_name,
            .oidc_issuer = "https://identity.example",
            .oidc_client_id = "chock-service",
        }, &env)).?;
        try testing.expectEqualStrings(provider_name, @tagName(provider_config.provider));
        try testing.expectEqualStrings("https://identity.example", provider_config.issuer);
    }
    try testing.expectError(error.IncompleteOidcConfiguration, configuredOidc(
        arena,
        try parseOptions(&.{ "--oidc-admin-subject", "owner-subject" }),
        &env,
    ));

    const partial = try parseOptions(&.{ "--oidc-issuer", "https://auth.example" });
    try testing.expectError(error.IncompleteOidcConfiguration, configuredOidc(arena, partial, &env));
    const bad_provider = try parseOptions(&.{
        "--oidc-provider",  "other",
        "--oidc-issuer",    "https://auth.example",
        "--oidc-client-id", "chock",
    });
    try testing.expectError(error.InvalidOidcProvider, configuredOidc(arena, bad_provider, &env));
}

test "the control socket serves the user that started the daemon and nobody else" {
    const io = testing.io;
    const mine = std.posix.system.getuid();

    try testing.expect(peerAllowed(mine, mine));
    try testing.expect(!peerAllowed(mine +% 1, mine));
    try testing.expect(!peerAllowed(0, mine +% 1));
    try testing.expect(!peerAllowed(null, mine));

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const socket_path = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/d.sock",
        .{dir_buffer[0..dir_len]},
    );
    defer testing.allocator.free(socket_path);

    var listener = try (control.Address{ .unix = socket_path }).listen(io);
    defer listener.close(io);
    try testing.expect(listener.unix_path != null);

    const client = try (control.Address{ .unix = socket_path }).connect(io);
    defer client.close(io);
    const served = try listener.server.accept(io);
    defer served.close(io);

    const said_uid = control.peerUid(served.socket.handle);
    try testing.expectEqual(@as(?std.posix.uid_t, mine), said_uid);
    try testing.expect(peerAllowed(said_uid, mine));
    try testing.expect(!peerAllowed(said_uid, mine +% 1));
}

test "the daemon greets a client of its own number and refuses every other first line" {
    const agreed = std.fmt.comptimePrint(
        "{s}{d}\n",
        .{ control.Greeting.ask_prefix, control.protocol_version },
    );

    {
        var reader = std.Io.Reader.fixed(agreed ++ "list /p\n");
        var buffer: [512]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try testing.expect(greet(&reader, &writer));
        try testing.expectEqualStrings(
            std.fmt.comptimePrint(
                "{s}{d}\n",
                .{ control.Greeting.answer_prefix, control.protocol_version },
            ),
            writer.buffered(),
        );
        try testing.expectEqualStrings("list /p", (try reader.takeDelimiter('\n')).?);
    }

    {
        const other = control.protocol_version + 1;
        var line_buffer: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(
            &line_buffer,
            "{s}{d}\nstart /p\tgo\n",
            .{ control.Greeting.ask_prefix, other },
        );
        var reader = std.Io.Reader.fixed(line);
        var buffer: [512]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try testing.expect(!greet(&reader, &writer));

        const said = writer.buffered();
        try testing.expect(std.mem.startsWith(u8, said, control.error_prefix));
        var ours: [16]u8 = undefined;
        var theirs: [16]u8 = undefined;
        try testing.expect(std.mem.indexOf(
            u8,
            said,
            try std.fmt.bufPrint(&ours, "{d}", .{control.protocol_version}),
        ) != null);
        try testing.expect(std.mem.indexOf(
            u8,
            said,
            try std.fmt.bufPrint(&theirs, "{d}", .{other}),
        ) != null);
    }

    for ([_][]const u8{
        "start /p\tgo\n",
        "list /p\n",
        "adopt /p\t01JQ\n",
        "GET / HTTP/1.1\n",
        "hello chock-control\n",
        "hello something-else 1\n",
        "\n",
    }) |first| {
        var reader = std.Io.Reader.fixed(first);
        var buffer: [1024]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try testing.expect(!greet(&reader, &writer));
        try testing.expect(std.mem.startsWith(u8, writer.buffered(), control.error_prefix));
        try testing.expect(std.mem.indexOf(u8, writer.buffered(), "greeting") != null);
    }

    {
        var reader = std.Io.Reader.fixed("");
        var buffer: [512]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try testing.expect(!greet(&reader, &writer));
        try testing.expect(std.mem.startsWith(u8, writer.buffered(), control.error_prefix));
    }
}

test "the port and the socket parse, and a value that is not one is refused by name" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(
        @as(u16, 9999),
        (try parseOptions(&.{ "--host", "127.0.0.1", "--port", "9999" })).port,
    );
    try testing.expectEqual(
        @as(u16, 0),
        (try parseOptions(&.{ "--host", "127.0.0.1", "--port", "0" })).port,
    );
    try testing.expectEqualStrings(
        "/run/user/1000/chock/d.sock",
        (try parseOptions(&.{ "--socket", "/run/user/1000/chock/d.sock" })).socket.?,
    );
    try testing.expectEqualStrings(
        "chock-web",
        (try parseOptions(&.{ "--socket-group", "chock-web" })).socket_group.?,
    );
    try testing.expectEqualStrings("", said.err());

    for ([_][]const u8{ "seventy", "70000" }) |value| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(&.{ "--port", value }));
        try testing.expect(std.mem.indexOf(u8, said.err(), value) != null);
    }

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--socket", "d.sock" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "absolute") != null);

    for ([_][]const u8{ "--port", "--host", "--socket", "--socket-group", "--oidc-session-max-age" }) |flag| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(&.{flag}));
        try testing.expect(std.mem.indexOf(u8, said.err(), flag) != null);
    }

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--oidc-session-max-age", "soon" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--oidc-session-max-age") != null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{"--nonsense"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--nonsense") != null);
    try testing.expectEqualStrings("", said.out());
}

const Probe = struct {
    answer: []const u8,
    remembered: usize,
};

pub fn probeRequest(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    buffer: []u8,
    line: []const u8,
) Probe {
    var writer = std.Io.Writer.fixed(buffer);
    const request = control.Request.parse(line) catch {
        return .{ .answer = "error the request did not parse", .remembered = daemon.sessions.items.len };
    };
    switch (request) {
        .adopt => |one| handleAdopt(daemon, &writer, one),
        .fork => |one| handleFork(daemon, &writer, one),
        .prompt => |one| handlePrompt(daemon, arena, &writer, one),
        .list => |one| handleList(daemon, arena, &writer, one),
        .answer => |one| handleAnswer(daemon, arena, &writer, one),
        .read => |one| handleRead(daemon, arena, &writer, one, false, max_events_per_read),
        else => unreachable,
    }
    return .{ .answer = writer.buffered(), .remembered = daemon.sessions.items.len };
}

test "the daemon fork request creates an idle child at the requested turn" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var home_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const home_len = try tmp.dir.realPath(io, &home_buffer);
    const home = home_buffer[0..home_len];
    const project = try std.fmt.allocPrint(arena, "{s}/project", .{home});
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", home);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const source_id = "01JQ" ++ @as([22]u8, @splat('F'));
    var source_paths = try session_paths.pathsFor(gpa, &env, project, source_id);
    defer source_paths.deinit();
    try session_paths.create(io, source_paths);

    var end_at: u64 = 0;
    {
        const log = try chock_proto.log.Log.open(io, source_paths.log, source_id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "branch here" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        end_at = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 2);
        try locked.unlock(io);
    }

    var request_buffer: [std.fs.max_path_bytes + 128]u8 = undefined;
    const request = try std.fmt.bufPrint(
        &request_buffer,
        "fork {s}\t{s}\t{d}",
        .{ project, source_id, end_at },
    );
    var answer_buffer: [64 * 1024]u8 = undefined;
    const got = probeRequest(&daemon, arena, &answer_buffer, request);
    try testing.expectEqual(@as(usize, 1), got.remembered);

    const reply = try control.Reply.parse(std.mem.trimEnd(u8, got.answer, "\n"));
    const answer = switch (reply) {
        .ok => |text| text,
        else => return error.TestUnexpectedResult,
    };
    const separator = std.mem.indexOfScalar(u8, answer, '\t') orelse return error.TestUnexpectedResult;
    const child_id = answer[0..separator];
    try testing.expect(session_paths.isValidId(child_id));
    try testing.expect(!std.mem.eql(u8, source_id, child_id));

    const remembered = daemon.sessions.items[0];
    try testing.expectEqualStrings(child_id, &remembered.id);
    try testing.expect(remembered.turn == null);
    try testing.expect(remembered.guest == null);

    const sessions_dir = try session_paths.projectDir(arena, &env, project);
    const child = (try sessions_cmd.fold(arena, io, sessions_dir, child_id)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqualStrings(source_id, child.forked_from);
    try testing.expectEqual(end_at, child.forked_at);
    try testing.expect(child.end == null);
    try testing.expectEqual(@as(u64, 0), child.spend.turns);
}

test "remembering another turn does not duplicate a daemon session" {
    const gpa = testing.allocator;
    const io = testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const id = "01JQ" ++ @as([22]u8, @splat('R'));
    try testing.expect(try daemon.remember(.{
        .id = id.*,
        .log_path = try gpa.dupeSentinel(u8, "/nowhere/session.jsonl", 0),
        .snapshot_path = try gpa.dupeSentinel(u8, "/nowhere/session.snapshot", 0),
        .project = try gpa.dupe(u8, "/project"),
    }));

    const duplicate_log = try gpa.dupeSentinel(u8, "/nowhere/session.jsonl", 0);
    defer gpa.free(duplicate_log);
    const duplicate_snapshot = try gpa.dupeSentinel(u8, "/nowhere/session.snapshot", 0);
    defer gpa.free(duplicate_snapshot);
    const duplicate_project = try gpa.dupe(u8, "/project");
    defer gpa.free(duplicate_project);
    try testing.expect(!(try daemon.remember(.{
        .id = id.*,
        .log_path = duplicate_log,
        .snapshot_path = duplicate_snapshot,
        .project = duplicate_project,
    })));
    try testing.expectEqual(@as(usize, 1), daemon.sessions.items.len);
}

test "a quiescent checkpoint survives daemon teardown and is discoverable again" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const snapshot_path = try std.fmt.allocPrintSentinel(
        gpa,
        "{s}/session.snapshot",
        .{dir_buffer[0..dir_len]},
        0,
    );
    defer gpa.free(snapshot_path);
    var snapshot = try std.Io.Dir.createFileAbsolute(io, snapshot_path, .{});
    try snapshot.writeStreamingAll(io, "guest state");
    snapshot.close(io);
    try testing.expect(snapshotOnDisk(io, snapshot_path));
    try testing.expect(!snapshotOnDisk(io, dir_buffer[0..dir_len]));

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    const id = "01JQ" ++ @as([22]u8, @splat('Q'));
    try testing.expect(try daemon.remember(.{
        .id = id.*,
        .log_path = try gpa.dupeSentinel(u8, "/nowhere/session.jsonl", 0),
        .snapshot_path = try gpa.dupeSentinel(u8, snapshot_path, 0),
        .project = try gpa.dupe(u8, "/project"),
        .has_snapshot = true,
    }));
    daemon.deinit();

    try testing.expect(snapshotOnDisk(io, snapshot_path));
}

test "adopt refuses a session it may not take, and starts nothing when it does" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const home = dir_buffer[0..dir_len];

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", home);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const project = "/some/project";
    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    var answer_buffer: [4096]u8 = undefined;

    {
        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt " ++ project);
        try testing.expect(std.mem.startsWith(u8, got.answer, "error"));
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }

    {
        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt project\t" ++ id);
        try testing.expect(std.mem.indexOf(u8, got.answer, "absolute path") != null);
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }

    {
        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt " ++ project ++ "\t../../../etc/passwd");
        try testing.expect(std.mem.indexOf(u8, got.answer, "not a session identifier") != null);
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }

    {
        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt " ++ project ++ "\t" ++ id);
        try testing.expect(std.mem.indexOf(u8, got.answer, "holds no session") != null);
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }

    var paths = try session_paths.pathsFor(gpa, &env, project, id);
    defer paths.deinit();
    try session_paths.create(io, paths);

    {
        var seed = try chock_proto.log.Log.open(io, paths.log, id);
        seed.close(io);
        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt " ++ project ++ "\t" ++ id);
        try testing.expect(std.mem.indexOf(u8, got.answer, "nothing to carry on from") != null);
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }

    {
        const log = try chock_proto.log.Log.open(io, paths.log, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "carry this on" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        try locked.unlock(io);
    }

    {
        var owner = try chock_proto.log.Log.open(io, paths.log, id);
        defer owner.close(io);
        var held = try owner.lock(io);
        defer held.unlock(io) catch {};

        const got = probeRequest(&daemon, arena, &answer_buffer, "adopt " ++ project ++ "\t" ++ id);
        try testing.expect(std.mem.indexOf(u8, got.answer, "running now") != null);
        try testing.expectEqual(@as(usize, 0), got.remembered);
    }
}

test "a listing over the wire says what the local fold says" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const home = dir_buffer[0..dir_len];

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", home);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const project = "/some/project";
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    var paths = try session_paths.pathsFor(gpa, &env, project, id);
    defer paths.deinit();
    try session_paths.create(io, paths);
    {
        const log = try chock_proto.log.Log.open(io, paths.log, id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "hello" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 2);
        try locked.unlock(io);
    }

    var answer_buffer: [64 * 1024]u8 = undefined;
    const got = probeRequest(&daemon, arena, &answer_buffer, "list " ++ project);
    try testing.expect(!std.mem.startsWith(u8, got.answer, "error"));

    const line = std.mem.trimEnd(u8, got.answer, "\n");
    const reply = try control.Reply.parse(line);
    var parsed = try control.SessionRow.fromJson(gpa, reply.record.payload);
    defer parsed.deinit();

    const dir = try session_paths.projectDir(arena, &env, project);
    const local = try sessions_cmd.list(arena, io, dir);
    try testing.expectEqual(@as(usize, 1), local.len);

    const wire = parsed.value;
    try testing.expectEqualStrings(local[0].id, wire.id);
    try testing.expectEqual(local[0].started_ms, wire.started_ms);
    try testing.expectEqualStrings(local[0].forked_from, wire.forked_from);
    try testing.expectEqual(local[0].forked_at, wire.forked_at);
    try testing.expectEqualStrings(local[0].model, wire.model);
    try testing.expectEqual(local[0].model_count, wire.model_count);
    try testing.expectEqualStrings(local[0].model_alias, wire.model_alias);
    try testing.expectEqualStrings(@tagName(local[0].live), wire.live);
    try testing.expectEqualStrings(local[0].end.?.wireName(), wire.end.?);
    try testing.expectEqual(local[0].spend.turns, wire.turns);
    try testing.expectEqual(local[0].spend.input_tokens, wire.input_tokens);
    try testing.expectEqual(local[0].spend.output_tokens, wire.output_tokens);
    try testing.expectEqual(local[0].spend.enforceable(), wire.spend_enforceable);
    try testing.expectEqual(local[0].readable, wire.readable);
    try testing.expectEqual(local[0].complete, wire.complete);
    try testing.expectEqualStrings(@tagName(local[0].chain.verdict), wire.chain);
    try testing.expectEqual(local[0].chain.events, wire.chain_events);
    try testing.expectEqual(local[0].chain.chained, wire.chain_chained);
    try testing.expectEqual(local[0].has_work, wire.has_work);
    try testing.expectEqual(local[0].has_root, wire.has_root);

    try testing.expectEqualStrings("idle", wire.live);
    try testing.expectEqualStrings("finished", wire.end.?);
}

test "a listing of a project with no sessions is an empty answer and not a refusal" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", dir_buffer[0..dir_len]);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    var answer_buffer: [4096]u8 = undefined;
    const got = probeRequest(&daemon, arena_state.allocator(), &answer_buffer, "list /never/run/here");
    try testing.expectEqualStrings("", got.answer);

    const relative = probeRequest(&daemon, arena_state.allocator(), &answer_buffer, "list project");
    try testing.expect(std.mem.indexOf(u8, relative.answer, "absolute path") != null);
}

test "answering a session that is not listening is a refusal and never a silent yes" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", dir_buffer[0..dir_len]);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    var answer_buffer: [4096]u8 = undefined;

    const got = probeRequest(
        &daemon,
        arena_state.allocator(),
        &answer_buffer,
        "answer /some/project\t" ++ id ++ "\t128\tyes",
    );
    try testing.expect(std.mem.startsWith(u8, got.answer, control.error_prefix));
    try testing.expect(std.mem.indexOf(u8, got.answer, "answered") == null);
    try testing.expect(std.mem.indexOf(u8, got.answer, control.ok_prefix) == null);

    const traversal = probeRequest(
        &daemon,
        arena_state.allocator(),
        &answer_buffer,
        "answer /some/project\t../../../etc\t1\tyes",
    );
    try testing.expect(std.mem.indexOf(u8, traversal.answer, "not a session identifier") != null);
}

test "the sandbox block holds no pointer into the file it was read from" {
    const gpa = testing.allocator;

    const source = try gpa.dupeSentinel(u8,
        \\.{
        \\    .providers = .{ .anthropic = .{ .token = "sk-not-a-real-one" } },
        \\    .sandbox = .{ .driver = "microvm", .kernel = "/opt/chock/Image", .initrd = "/opt/chock/initrd" },
        \\}
    , 0);
    defer gpa.free(source);

    var block = try chock_policy.sandbox.parse(gpa, source, null);
    defer block.deinit(gpa);

    std.crypto.secureZero(u8, source);

    try testing.expectEqual(chock_policy.sandbox.Driver.microvm, block.chosen());
    try testing.expectEqualStrings("/opt/chock/Image", block.kernel.?);
    try testing.expectEqualStrings("/opt/chock/initrd", block.initrd.?);
}

test "a guest can only be reached through the fork" {
    try testing.expect(!@hasDecl(vmm, "host"));
    try testing.expect(@hasDecl(vmm, "forkHost"));
}

test "a connection that sends nothing does not hold its slot for good" {
    const io = testing.io;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    var daemon: Daemon = .{ .gpa = testing.allocator, .io = io, .exe_path = "chock", .env = &env, .head_deadline_ms = 200 };
    defer daemon.deinit();

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const client = try (control.Address{ .ip = .{
        .host = "127.0.0.1",
        .port = server.socket.address.getPort(),
    } }).connect(io);
    var client_open = true;
    defer if (client_open) client.close(io);
    const accepted = try server.accept(io);

    _ = daemon.live.fetchAdd(1, .monotonic);
    const thread = try std.Thread.spawn(.{}, runConnection, .{Connection{
        .daemon = &daemon,
        .stream = accepted,
    }});

    var waited_ms: u32 = 0;
    while (waited_ms < 5000 and daemon.live.load(.monotonic) != 0) : (waited_ms += 50) {
        std.Io.sleep(io, .fromMilliseconds(50), .awake) catch break;
    }
    const released = daemon.live.load(.monotonic) == 0;

    client.close(io);
    client_open = false;
    thread.join();
    try testing.expect(released);
}

/// Drives one request the way a client does: the greeting, one line, then
/// everything the daemon says back. The caller owns the answer.
fn overTheWire(daemon: *Daemon, gpa: std.mem.Allocator, line: []const u8) ![]u8 {
    const io = daemon.io;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const client = try (control.Address{ .ip = .{
        .host = "127.0.0.1",
        .port = server.socket.address.getPort(),
    } }).connect(io);
    defer client.close(io);
    const accepted = try server.accept(io);

    _ = daemon.live.fetchAdd(1, .monotonic);
    const thread = try std.Thread.spawn(.{}, runConnection, .{Connection{
        .daemon = daemon,
        .stream = accepted,
    }});
    defer thread.join();

    var write_buffer: [4096]u8 = undefined;
    var writer = client.writer(io, &write_buffer);
    try writer.interface.print(
        "{s}{d}\n",
        .{ control.Greeting.ask_prefix, control.protocol_version },
    );
    try writer.interface.writeAll(line);
    try writer.interface.writeAll("\n");
    try writer.interface.flush();

    var read_buffer: [8192]u8 = undefined;
    var reader = client.reader(io, &read_buffer);
    var said: std.ArrayList(u8) = .empty;
    errdefer said.deinit(gpa);
    var greeted = false;
    while (reader.interface.takeDelimiter('\n') catch null) |one| {
        // The daemon answers the greeting first. The caller asked about the
        // request, so that line is not part of the answer.
        if (!greeted) {
            greeted = true;
            continue;
        }
        try said.appendSlice(gpa, one);
        try said.append(gpa, '\n');
    }
    return said.toOwnedSlice(gpa);
}

test "a request longer than this daemon reads is refused for its length and not for its line" {
    const gpa = testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon: Daemon = .{
        .gpa = gpa,
        .io = testing.io,
        .exe_path = "chock",
        .env = &env,
        .head_deadline_ms = 2000,
        .max_request_bytes = 64,
    };
    defer daemon.deinit();

    const long = "list /" ++ @as([200]u8, @splat('p'));
    const said = try overTheWire(&daemon, gpa, long);
    defer gpa.free(said);

    try testing.expect(std.mem.startsWith(u8, said, control.error_prefix));
    try testing.expect(std.mem.indexOf(u8, said, "too long") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, said, "no line to read"));
}

test "a prompt as long as the protocol allows reaches the parser, whatever its wire size" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon: Daemon = .{
        .gpa = gpa,
        .io = testing.io,
        .exe_path = "chock",
        .env = &env,
        .head_deadline_ms = 5000,
    };
    defer daemon.deinit();

    // 64 KiB of prompt is about 88 KiB of base64url, which no stack buffer in
    // this file would have held.
    const text = try arena.alloc(u8, 64 * 1024);
    @memset(text, 'q');
    const wire = try control.encodeMessage(arena, text);
    try testing.expect(wire.len > 87_000);

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const request = control.Request{ .prompt = .{
        .project = "/some/project",
        .session = id,
        .message = wire,
    } };

    var built: std.Io.Writer.Allocating = .init(arena);
    try request.write(&built.writer);
    const whole = std.mem.trimEnd(u8, built.written(), "\n");

    const said = try overTheWire(&daemon, gpa, whole);
    defer gpa.free(said);

    // The session is not there, so a refusal is the right answer. What matters
    // is that the daemon read the line at all.
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, said, "too long"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, said, "no line to read"));
}

test "a TCP listener with no OIDC is refused until the caller says it means to be reachable" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var home_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const home_len = try tmp.dir.realPath(io, &home_buffer);
    const home = home_buffer[0..home_len];

    const state_dir = try std.fs.path.join(arena, &.{ home, "state" });
    const socket_path = try std.fmt.allocPrint(arena, "{s}/c", .{home});
    const database_url = try std.fmt.allocPrint(arena, "sqlite:{s}/daemon.sqlite", .{state_dir});

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    var where: Diagnostic = .{};
    try testing.expectError(error.UnauthenticatedHost, start(gpa, io, .{
        .exe_path = "/nowhere/chock",
        .env = &env,
        .state_dir = state_dir,
        .database_url = database_url,
        .socket_path = socket_path,
        .host = "127.0.0.1",
        .port = 0,
    }, &where));
    try testing.expectEqual(Diagnostic.Stage.unauthenticated_host, where.stage);
    try testing.expectEqualStrings("127.0.0.1", where.path.?);

    // The socket alone needs no such word, because the kernel names that peer.
    var second: Diagnostic = .{};
    const handle = try start(gpa, io, .{
        .exe_path = "/nowhere/chock",
        .env = &env,
        .state_dir = state_dir,
        .database_url = database_url,
        .socket_path = socket_path,
    }, &second);
    defer handle.deinit();
    try testing.expectEqual(@as(usize, 1), handle.addresses().len);
}

test "the unauthenticated host word is a flag of its own, and off until it is typed" {
    try testing.expect(!(try parseOptions(&.{ "--host", "127.0.0.1" })).unauthenticated_host);
    try testing.expect((try parseOptions(&.{ "--host", "127.0.0.1", "--unauthenticated-host" })).unauthenticated_host);
    try testing.expect(std.mem.indexOf(u8, usage_text, "--unauthenticated-host") != null);
}

test "a daemon starts in this process, reports the port it was given, and stops" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var home_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const home_len = try tmp.dir.realPath(io, &home_buffer);
    const home = home_buffer[0..home_len];

    const state_dir = try std.fs.path.join(arena, &.{ home, "state" });
    // One letter, because a unix socket path is bounded at `control.max_socket_path`.
    const socket_path = try std.fmt.allocPrint(arena, "{s}/c", .{home});
    const database_url = try std.fmt.allocPrint(arena, "sqlite:{s}/daemon.sqlite", .{state_dir});

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    var where: Diagnostic = .{};
    const handle = try start(gpa, io, .{
        .exe_path = "/nowhere/chock",
        .env = &env,
        .state_dir = state_dir,
        .database_url = database_url,
        .socket_path = socket_path,
        .host = "127.0.0.1",
        .unauthenticated_host = true,
        .port = 0,
    }, &where);
    defer handle.deinit();

    try testing.expectEqual(@as(usize, 2), handle.addresses().len);
    try testing.expectEqualStrings(socket_path, handle.addresses()[0].unix);
    // Port 0 asks the system to choose, so the caller can only learn it here.
    try testing.expect(handle.port().? != 0);

    const serving = try std.Thread.spawn(.{}, Handle.wait, .{handle});
    handle.stop();
    serving.join();
}
