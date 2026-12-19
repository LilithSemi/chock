//! `chock serve`: a browser in front of a daemon.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const chock_proto = @import("chock-proto");
const daemon_state = @import("chock-daemon").state;

const Exit = @import("exit.zig").Exit;
const directory_help = @import("directory_help.zig");
const tty = @import("tty.zig");

const control = chock_proto.control;
const event = chock_proto.event;

const serve_work = @import("serve/work.zig");
const projectOf = serve_work.projectOf;
const sendMember = serve_work.sendMember;
const serveRegisterProject = serve_work.serveRegisterProject;
const serveRegisterSession = serve_work.serveRegisterSession;
const serveSessionMembers = serve_work.serveSessionMembers;
const serveSessionPresence = serve_work.serveSessionPresence;
const serveSessionHost = serve_work.serveSessionHost;
const serveWorkerRevoke = serve_work.serveWorkerRevoke;
const serveWorkerToken = serve_work.serveWorkerToken;
const serveWorkerEvent = serve_work.serveWorkerEvent;
const serveWorkerCommands = serve_work.serveWorkerCommands;
const serveCreate = serve_work.serveCreate;
const serveFork = serve_work.serveFork;
const serveSelect = serve_work.serveSelect;
const serveUndoSelection = serve_work.serveUndoSelection;
const servePrompt = serve_work.servePrompt;
const serveCancel = serve_work.serveCancel;
const serveAnswer = serve_work.serveAnswer;
const serveAgentAnswer = serve_work.serveAgentAnswer;
const serve_auth = @import("serve/auth.zig");
const authEnabled = serve_auth.authEnabled;
const AuthMode = serve_auth.AuthMode;
const authModeOf = serve_auth.authModeOf;
const beginLogin = serve_auth.beginLogin;
const daemonAuthStatus = serve_auth.daemonAuthStatus;
const daemonAuthorize = serve_auth.daemonAuthorize;
const finishLogin = serve_auth.finishLogin;
const finishLogout = serve_auth.finishLogout;
const recheckAuth = serve_auth.recheckAuth;
const refuseUnauthenticated = serve_auth.refuseUnauthenticated;
const sendSetupPage = serve_auth.sendSetupPage;
const serveAuthStatus = serve_auth.serveAuthStatus;
const serveLocalAuth = serve_auth.serveLocalAuth;
const serveLocalPassword = serve_auth.serveLocalPassword;
const serveOidcSetup = serve_auth.serveOidcSetup;
const validCookieToken = serve_auth.validCookieToken;
const serve_directory = @import("serve/directory.zig");
const eventPayloadWithId = serve_directory.eventPayloadWithId;
const memberNamed = serve_directory.memberNamed;
const isSessionName = serve_directory.isSessionName;
const max_session_export_bytes = serve_directory.max_session_export_bytes;
const max_session_export_events = serve_directory.max_session_export_events;
const sessionExportWithinLimits = serve_directory.sessionExportWithinLimits;
const sessionExportJson = serve_directory.sessionExportJson;
const sendRecords = serve_directory.sendRecords;
const serveAccountExport = serve_directory.serveAccountExport;
const serveAclRules = serve_directory.serveAclRules;
const serveInstanceExport = serve_directory.serveInstanceExport;
const servePeople = serve_directory.servePeople;
const serveProviders = serve_directory.serveProviders;
const serveTeamInvites = serve_directory.serveTeamInvites;
const serveTeamMembers = serve_directory.serveTeamMembers;
const serveTeams = serve_directory.serveTeams;

fn daemonAuthMode(serve: *Serve, arena: std.mem.Allocator) !AuthMode {
    const status = try daemonAuthStatus(serve, arena);
    return authModeOf(status) orelse error.AuthStatusUnrecognised;
}

/// The browser interface, built by `build/web_bundle.zig` and carried here.
///
/// A tar of the page, each member compressed on its own. Nothing is
/// decompressed on this side: a member goes to the browser as it is, with
/// `Content-Encoding: gzip`, and the browser does the work.
pub const web_bundle = @embedFile("web-bundle");

pub const default_port: u16 = control.default_port + 1;

pub const socket_name = "serve.sock";

const max_connections: usize = 32;

const max_head_bytes: usize = 16 * 1024;

/// The longest name a file of the page may have. `routeOf` refuses anything
/// longer, so the dispatch below can decode into a buffer this size and the two
/// never disagree about what fits.
const max_asset_name: usize = 512;

const usage_text =
    \\Usage: chock serve [options]
    \\
    \\Puts a browser in front of a daemon. This owns no session: it is a client
    \\of `chock daemon`, which may be on this machine or on another one.
    \\
    \\Binds a unix socket in the state directory, and nothing else until --host
    \\names an address. The socket serves the user that started this command.
    \\--socket-group can also admit a reverse proxy group, which is the supported
    \\way to put nginx, Caddy or Authelia authentication in front of this.
    \\
    \\Options:
    \\  --daemon <address>  Where the daemon is. `unix:/path` or `host:port`.
    \\                      Default is the socket in the state directory, or
    \\                      $CHOCK_DAEMON when that is set.
    \\  --project <dir>     The project to show. Default is the working directory.
    \\  --socket <path>     The unix socket. Default is serve.sock in the state
    \\                      directory.
    \\  --socket-group <g>  Let this group connect to the unix socket. A group
    \\                      name or numeric gid. The socket is made mode 0660.
    \\  --host <addr>       Bind this address, over TCP, instead of the socket.
    \\                      Off by default. Requires CHOCK_EXTERNAL_URL,
    \\                      even on loopback; OIDC is optional for local accounts.
    \\  --port <n>          The TCP port, with --host. 0 asks the system for one
    \\                      and prints it. Default 7374.
    \\  --external-url <u>  Browser-facing base URL used to build the OIDC callback.
    \\  --allow-http        Permit a non-loopback HTTP external URL (unsafe).
    \\
    \\TCP-bound browser routes require an external URL so cookie origins can
    \\be checked. Use HTTPS; --allow-http is only for a trusted private network
    \\where the browser-facing URL itself is HTTP. Keep daemon control on its socket.
    \\
++ tty.options_text;

const Options = struct {
    daemon: ?[]const u8 = null,
    project: ?[]const u8 = null,
    socket: ?[]const u8 = null,
    socket_group: ?[]const u8 = null,
    host: ?[]const u8 = null,
    port: u16 = default_port,
    external_url: ?[]const u8 = null,
    allow_http: bool = false,
};

pub const Serve = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    daemon: control.Address,
    project: []const u8,
    owner_uid: std.posix.uid_t,
    oidc_enabled: std.atomic.Value(bool) = .init(false),
    callback_url: ?[]const u8 = null,
    external_url: ?[]const u8 = null,
    allow_http: bool = false,
    group_socket: bool = false,
    service_auth: std.atomic.Value(bool) = .init(false),
    /// Required in `x-chock-setup-token` by both setup routes. Null refuses every setup request.
    setup_token: ?[]const u8 = null,
    /// True when the listener is TCP, so the `Host` header can name only the external URL.
    check_host: bool = false,
    auth_asked_ms: std.atomic.Value(i64) = .init(0),
    live: std.atomic.Value(usize) = .init(0),
    head_deadline_ms: i64 = 10_000,
};

pub const auth_recheck_ms: i64 = 2000;
const min_setup_token_bytes = 16;

fn setupTokenAllowed(serve: *const Serve, request: *std.http.Server.Request) bool {
    const want = serve.setup_token orelse return false;
    const got = requestHeader(request, "x-chock-setup-token") orelse return false;
    if (got.len != want.len) return false;
    var difference: u8 = 0;
    for (got, want) |one, other| difference |= one ^ other;
    return difference == 0;
}

fn hostAllowed(serve: *const Serve, request: *std.http.Server.Request, arena: std.mem.Allocator) bool {
    if (!serve.check_host) return true;
    const external = serve.external_url orelse return false;
    const host = requestHeader(request, "host") orelse return false;
    const scheme_end = std.mem.indexOf(u8, external, "://") orelse return false;
    const as_origin = std.fmt.allocPrint(arena, "{s}://{s}", .{ external[0..scheme_end], host }) catch return false;
    return originMatchesExternal(external, as_origin, arena);
}

/// A name that reaches the daemon holds no control byte, and a session name is plain letters and digits.
fn cleanField(value: []const u8) bool {
    for (value) |byte| if (byte < 0x20 or byte == 0x7f) return false;
    return true;
}

fn requestNamesClean(target: []const u8, arena: std.mem.Allocator) bool {
    if (queryValue(target, "session")) |session| if (!isSessionName(session)) return false;
    if (queryValue(target, "project")) |project| {
        const copy = arena.dupe(u8, project) catch return false;
        if (!cleanField(std.Uri.percentDecodeInPlace(copy))) return false;
    }
    return true;
}

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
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
        error.BadArguments => return Exit.usage.code(),
    };

    const daemon_text = options.daemon orelse env.get(control.address_env) orelse text: {
        const state = chock_auth.paths.stateDir(arena, &env) catch |err| switch (err) {
            error.NoHomeDirectory => {
                directory_help.report("serve", .state);
                return Exit.usage.code();
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
        const path = control.socketPathIn(arena, state) catch return Exit.faulted.code();
        break :text try std.fmt.allocPrint(arena, "unix:{s}", .{path});
    };
    const daemon = control.Address.parse(daemon_text) catch |err| {
        tty.print(
            .err,
            "chock serve: \"{s}\" is not a daemon address ({t}). Write `unix:/path` or `host:port`.\n",
            .{ daemon_text, err },
        );
        return Exit.usage.code();
    };

    const project = if (options.project) |named| absolute: {
        if (std.fs.path.isAbsolute(named)) break :absolute named;
        tty.print(
            .err,
            "chock serve: --project takes an absolute path, and \"{s}\" is not one.\n",
            .{named},
        );
        return Exit.usage.code();
    } else cwd: {
        var here = std.Io.Dir.cwd().openDir(io, ".", .{}) catch |err| {
            tty.print(.err, "chock serve: the working directory could not be opened: {t}\n", .{err});
            return Exit.usage.code();
        };
        defer here.close(io);
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const length = here.realPath(io, &buffer) catch |err| {
            tty.print(.err, "chock serve: the working directory could not be read: {t}\n", .{err});
            return Exit.usage.code();
        };
        break :cwd try arena.dupe(u8, buffer[0..length]);
    };

    var serve_state = Serve{
        .gpa = gpa,
        .io = io,
        .daemon = daemon,
        .project = project,
        .owner_uid = std.posix.system.getuid(),
        .allow_http = options.allow_http,
    };

    if (options.external_url orelse env.get("CHOCK_EXTERNAL_URL")) |external| {
        if (!daemon_state.isWebBaseUrl(external, options.allow_http)) {
            tty.print(.err, "chock serve: the external URL must be browser-reachable HTTPS (or HTTP only on loopback; use --allow-http to opt in to remote HTTP), and cannot be a bind address such as 0.0.0.0.\n", .{});
            return Exit.usage.code();
        }
        serve_state.external_url = external;
        serve_state.callback_url = try std.fmt.allocPrint(arena, "{s}/auth/callback", .{std.mem.trimEnd(u8, external, "/")});
        if (options.allow_http and std.mem.startsWith(u8, external, "http://") and
            !daemon_state.isSecureWebBaseUrl(external))
        {
            tty.print(.warn, "chock serve: remote HTTP is enabled; browser credentials and OIDC callbacks are not protected in transit.\n", .{});
        }
    }
    if (options.host != null and serve_state.external_url == null) {
        tty.print(.err, "chock serve: binding TCP requires CHOCK_EXTERNAL_URL (or --external-url), using HTTPS unless --allow-http is set or the URL is loopback.\n", .{});
        return Exit.usage.code();
    }

    // Said before it is tried: std.Io.net cannot bound a connect, and an address that drops packets waits out the kernel's own timeout.
    tty.print(.plain, "chock serve: reaching the daemon at {f}\n", .{daemon});
    const probe = daemon.connect(io) catch |err| {
        var buffer: [1024]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        writer.writeAll("chock serve: ") catch {};
        control.refusalFor(&writer, daemon, err) catch {};
        tty.print(.err, "{s}", .{writer.buffered()});
        return Exit.usage.code();
    };
    probe.close(io);

    const auth_mode = daemonAuthMode(&serve_state, arena) catch |err| {
        tty.print(.err, "chock serve: the daemon's authentication mode could not be read ({t}), so nothing is served.\n", .{err});
        return Exit.usage.code();
    };
    serve_state.oidc_enabled.store(auth_mode.oidc, .release);
    serve_state.service_auth.store(auth_mode.service, .release);
    serve_state.check_host = options.host != null;
    if (env.get("CHOCK_SETUP_TOKEN")) |given| {
        if (given.len < min_setup_token_bytes) {
            tty.print(.err, "chock serve: CHOCK_SETUP_TOKEN must hold at least {d} bytes.\n", .{min_setup_token_bytes});
            return Exit.usage.code();
        }
        serve_state.setup_token = given;
    } else {
        var raw: [32]u8 = undefined;
        io.randomSecure(&raw) catch return Exit.faulted.code();
        serve_state.setup_token = try arena.dupe(u8, &std.fmt.bytesToHex(raw, .lower));
    }
    if (!auth_mode.service) tty.print(
        .plain,
        "chock serve: first setup needs the setup token {s}\nSend it in the x-chock-setup-token header of the setup request.\n",
        .{serve_state.setup_token.?},
    );
    if (auth_mode.oidc and serve_state.callback_url == null) {
        tty.print(.err, "chock serve: configure CHOCK_EXTERNAL_URL (or --external-url) for the daemon's OIDC callback.\n", .{});
        return Exit.usage.code();
    }

    const socket_path = options.socket orelse path: {
        const state = chock_auth.paths.stateDir(arena, &env) catch |err| switch (err) {
            error.NoHomeDirectory => {
                directory_help.report("serve", .state);
                return Exit.usage.code();
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
        makeDirAll(io, state) catch |err| {
            tty.print(.err, "chock serve: {s} could not be made: {t}\n", .{ state, err });
            return Exit.usage.code();
        };
        break :path std.fs.path.join(arena, &.{ state, socket_name }) catch
            return Exit.faulted.code();
    };

    const bind = bindAddress(socket_path, options);
    // Keep the bind private until a requested group owns the socket. This
    // closes the interval between bind and chmod in which the process umask
    // might otherwise make a connection possible.
    const old_umask = if (options.socket_group != null and options.host == null)
        changeUmask(0o077)
    else
        null;
    var listener = bind.listen(io) catch |err| {
        if (old_umask) |mode| _ = changeUmask(mode);
        tty.print(.err, "chock serve: {f} could not be listened on: {t}\n", .{ bind, err });
        if (err == error.PathTooLong) tty.print(
            .err,
            "chock serve: a unix socket path is at most {d} bytes on this platform. " ++
                "Name a shorter one with --socket.\n",
            .{control.max_socket_path},
        );
        return Exit.usage.code();
    };
    if (old_umask) |mode| _ = changeUmask(mode);
    defer listener.close(io);

    if (options.socket_group) |named| {
        const gid = groupId(arena, io, named) orelse {
            tty.print(.err, "chock serve: --socket-group names no group: {s}\n", .{named});
            return Exit.usage.code();
        };
        configureGroupSocket(arena, io, socket_path, gid) catch |err| {
            tty.print(
                .err,
                "chock serve: {s} could not be made available to group {s}: {t}\n",
                .{ socket_path, named, err },
            );
            return Exit.usage.code();
        };
        serve_state.group_socket = true;
    }

    if (options.host) |host| {
        tty.print(.plain, "chock serve: open http://{s}:{d}/\n", .{
            host,
            listener.server.socket.address.getPort(),
        });
    } else {
        tty.print(.plain, "chock serve: listening on {f}\n", .{bind});
        tty.print(
            .plain,
            "chock serve: a browser reaches this through a reverse proxy that proxies to " ++
                "that socket. For a browser to open it directly, run " ++
                "`chock serve --host 127.0.0.1`.\n",
            .{},
        );
    }
    tty.print(.plain, "chock serve: showing {s} from the daemon at {f}\n", .{ project, daemon });

    while (true) {
        var stream = listener.server.accept(io) catch |err| {
            tty.print(.warn, "chock serve: an incoming connection failed: {t}\n", .{err});
            continue;
        };

        if (listener.unix_path != null and !serve_state.group_socket and
            !control.peerAllowed(control.peerUid(stream.socket.handle), serve_state.owner_uid))
        {
            var buffer: [forbidden_response.len]u8 = undefined;
            var writer = stream.writer(io, &buffer);
            writer.interface.writeAll(forbidden_response) catch {};
            writer.interface.flush() catch {};
            tty.print(.warn, "chock serve: a client of another user was refused.\n", .{});
            stream.close(io);
            continue;
        }

        if (serve_state.live.load(.monotonic) >= max_connections) {
            stream.close(io);
            continue;
        }
        _ = serve_state.live.fetchAdd(1, .monotonic);
        const thread = std.Thread.spawn(.{}, runConnection, .{Connection{
            .serve = &serve_state,
            .stream = stream,
        }}) catch {
            _ = serve_state.live.fetchSub(1, .monotonic);
            stream.close(io);
            continue;
        };
        thread.detach();
    }
}

fn bindAddress(socket_path: []const u8, options: Options) control.Address {
    const host = options.host orelse return .{ .unix = socket_path };
    return .{ .ip = .{ .host = host, .port = options.port } };
}

fn changeUmask(mode: std.c.mode_t) std.c.mode_t {
    return switch (builtin.os.tag) {
        .linux => @intCast(std.os.linux.syscall1(.umask, mode)),
        .macos => std.c.umask(mode),
        else => @compileError("chock serve has no unix socket support for this target"),
    };
}

fn groupId(gpa: std.mem.Allocator, io: std.Io, named: []const u8) ?std.c.gid_t {
    if (std.fmt.parseInt(std.c.gid_t, named, 10)) |gid| return gid else |_| {}
    if (named.len == 0) return null;
    const text = std.Io.Dir.readFileAlloc(.cwd(), io, "/etc/group", gpa, .limited(1 << 20)) catch return null;
    defer gpa.free(text);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next() orelse continue;
        _ = fields.next() orelse continue;
        const gid_text = fields.next() orelse continue;
        if (!std.mem.eql(u8, name, named)) continue;
        return std.fmt.parseInt(std.c.gid_t, gid_text, 10) catch null;
    }
    return null;
}

fn configureGroupSocket(arena: std.mem.Allocator, io: std.Io, path: []const u8, gid: std.c.gid_t) !void {
    const path_z = try arena.dupeSentinel(u8, path, 0);
    const group_set = switch (builtin.os.tag) {
        .linux => std.posix.errno(std.os.linux.fchownat(
            std.posix.AT.FDCWD,
            path_z.ptr,
            std.math.maxInt(std.posix.uid_t),
            gid,
            std.posix.AT.SYMLINK_NOFOLLOW,
        )) == .SUCCESS,
        .macos => std.c.fchownat(
            std.posix.AT.FDCWD,
            path_z.ptr,
            std.math.maxInt(std.c.uid_t),
            gid,
            std.posix.AT.SYMLINK_NOFOLLOW,
        ) == 0,
        else => false,
    };
    if (!group_set) return error.AccessDenied;
    try std.Io.Dir.cwd().setFilePermissions(
        io,
        path,
        @fromBackingInt(@intCast(0o660)),
        .{ .follow_symlinks = false },
    );
}

const forbidden_response = forbidden: {
    const body = "this socket serves the user that started chock serve, " ++
        "and you are not that user\n";
    break :forbidden std.fmt.comptimePrint(
        "HTTP/1.1 403 Forbidden\r\n" ++
            "content-type: text/plain; charset=utf-8\r\n" ++
            "content-length: {d}\r\n" ++
            "connection: close\r\n" ++
            "\r\n{s}",
        .{ body.len, body },
    );
};

fn makeDirAll(io: std.Io, path: []const u8) !void {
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

const Connection = struct {
    serve: *Serve,
    stream: std.Io.net.Stream,
};

/// A body that arrives slower than this runs out of time.
const min_body_bytes_per_second: i64 = 4096;

/// A stream reader that gives up when the peer sends nothing before a deadline.
/// The reader must stay where `init` put it, because its vtable finds this struct from the reader.
const GuardedReader = struct {
    reader: std.Io.net.Stream.Reader,
    original: *const std.Io.Reader.VTable,
    /// Absolute time on the awake clock. The read fails after it.
    deadline_ms: i64,
    /// When above zero, every read gets this long and `deadline_ms` is ignored.
    idle_ms: i64,

    const vtable: std.Io.Reader.VTable = .{ .stream = streamGuarded, .readVec = readVecGuarded };

    fn init(self: *GuardedReader, stream: std.Io.net.Stream, io: std.Io, buffer: []u8) void {
        self.reader = stream.reader(io, buffer);
        self.original = self.reader.interface.vtable;
        self.reader.interface.vtable = &vtable;
        self.deadline_ms = std.math.maxInt(i64);
        self.idle_ms = 0;
    }

    /// Reads from now on must finish `total_ms` from now, or take at most `idle_ms` each.
    fn expect(self: *GuardedReader, total_ms: i64, idle_ms: i64) void {
        self.deadline_ms = std.Io.Timestamp.now(self.reader.io, .awake).toMilliseconds() + total_ms;
        self.idle_ms = idle_ms;
    }

    fn wait(io_r: *std.Io.Reader) std.Io.Reader.Error!*GuardedReader {
        const reader: *std.Io.net.Stream.Reader = @alignCast(@fieldParentPtr("interface", io_r));
        const self: *GuardedReader = @alignCast(@fieldParentPtr("reader", reader));
        const now_ms = std.Io.Timestamp.now(reader.io, .awake).toMilliseconds();
        const left = if (self.idle_ms > 0) self.idle_ms else self.deadline_ms -| now_ms;
        if (left <= 0) return error.ReadFailed;
        var fds = [1]std.posix.pollfd{.{ .fd = reader.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, @intCast(@min(left, std.math.maxInt(i32)))) catch return error.ReadFailed;
        if (ready == 0) return error.ReadFailed;
        return self;
    }

    fn streamGuarded(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self = try wait(io_r);
        return self.original.stream(io_r, io_w, limit);
    }

    fn readVecGuarded(io_r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
        const self = try wait(io_r);
        return self.original.readVec(io_r, data);
    }
};

/// The address of a peer as hex, without the port. A local socket has no address, and all of those share one text.
fn clientText(buffer: *[32]u8, address: std.Io.net.IpAddress) []const u8 {
    switch (address) {
        .ip4 => |one| {
            buffer[0..8].* = std.fmt.bytesToHex(one.bytes, .lower);
            return buffer[0..8];
        },
        .ip6 => |one| {
            buffer.* = std.fmt.bytesToHex(one.bytes, .lower);
            return buffer[0..];
        },
    }
}

fn runConnection(conn: Connection) void {
    const serve = conn.serve;
    var stream = conn.stream;
    defer {
        stream.close(serve.io);
        _ = serve.live.fetchSub(1, .monotonic);
    }

    var arena = std.heap.ArenaAllocator.init(serve.gpa);
    defer arena.deinit();

    var read_buffer: [max_head_bytes]u8 = undefined;
    var guarded: GuardedReader = undefined;
    guarded.init(stream, serve.io, &read_buffer);
    var write_buffer: [64 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);

    var http = std.http.Server.init(&guarded.reader.interface, &stream_writer.interface);
    var client_text: [32]u8 = undefined;
    const client = clientText(&client_text, stream.socket.address);
    while (true) {
        // A read has a deadline while the client is still sending. A reply that the host writes, such as an event stream, has none.
        guarded.expect(serve.head_deadline_ms, 0);
        var request = http.receiveHead() catch return;
        if (request.head.transfer_encoding == .chunked) {
            guarded.expect(0, serve.head_deadline_ms);
        } else {
            const length: i64 = @intCast(@min(request.head.content_length orelse 0, 1 << 30));
            guarded.expect(serve.head_deadline_ms + @divTrunc(length * 1000, min_body_bytes_per_second), 0);
        }
        handle(serve, arena.allocator(), &request, client) catch return;
        _ = arena.reset(.retain_capacity);
    }
}

pub const Route = enum {
    setup_page,
    auth_status,
    local_setup,
    oidc_setup,
    local_login,
    local_password,
    auth_login,
    auth_callback,
    auth_logout,
    page,
    sessions,
    projects,
    teams,
    people,
    team_members,
    team_invites,
    acl_rules,
    providers,
    session_register,
    session_members,
    session_presence,
    session_host,
    worker_token,
    worker_revoke,
    worker_events,
    worker_commands,
    create,
    fork,
    review,
    select,
    undo_selection,
    prompt,
    events,
    /// The same events as `events`, read once and answered whole. A browser
    /// reads this: a page built on phantom's web backend gets one response per
    /// request and cannot hold a stream open.
    lines,
    export_session,
    export_account,
    export_instance,
    answer,
    agent_answer,
    cancel,
    asset,
};

pub fn cookieValue(request: *std.http.Server.Request, name: []const u8) ?[]const u8 {
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "cookie")) continue;
        var pairs = std.mem.splitScalar(u8, header.value, ';');
        while (pairs.next()) |pair_raw| {
            const pair = std.mem.trim(u8, pair_raw, " \t");
            const equals = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            if (std.mem.eql(u8, pair[0..equals], name)) return pair[equals + 1 ..];
        }
    }
    return null;
}

fn requestHeader(request: *std.http.Server.Request, wanted: []const u8) ?[]const u8 {
    var found: ?[]const u8 = null;
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, wanted)) continue;
        if (found != null) return null;
        found = header.value;
    }
    return found;
}

pub fn bearerToken(request: *std.http.Server.Request) ?[]const u8 {
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "authorization")) continue;
        if (!std.mem.startsWith(u8, header.value, "Bearer ")) return null;
        const token = header.value[7..];
        return if (validCookieToken(token)) token else null;
    }
    return null;
}

pub const Access = enum { allow, deny, unauthenticated, unavailable };

pub fn validUuid(text: []const u8) bool {
    if (text.len != 36) return false;
    for (text, 0..) |byte, index| {
        if (index == 8 or index == 13 or index == 18 or index == 23) {
            if (byte != '-') return false;
        } else if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

pub fn routeOf(target: []const u8) ?Route {
    const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
    if (std.mem.eql(u8, path, "/auth/login")) return .auth_login;
    if (std.mem.eql(u8, path, "/setup")) return .setup_page;
    if (std.mem.eql(u8, path, "/api/auth/status")) return .auth_status;
    if (std.mem.eql(u8, path, "/api/setup/local")) return .local_setup;
    if (std.mem.eql(u8, path, "/api/setup/oidc")) return .oidc_setup;
    if (std.mem.eql(u8, path, "/api/auth/local")) return .local_login;
    if (std.mem.eql(u8, path, "/api/auth/password")) return .local_password;
    if (std.mem.eql(u8, path, "/auth/callback")) return .auth_callback;
    if (std.mem.eql(u8, path, "/auth/logout")) return .auth_logout;
    if (std.mem.eql(u8, path, "/")) return .page;
    if (std.mem.eql(u8, path, "/account")) return .page;
    if (std.mem.eql(u8, path, "/api/sessions")) return .sessions;
    if (std.mem.eql(u8, path, "/api/projects")) return .projects;
    if (std.mem.eql(u8, path, "/api/teams")) return .teams;
    if (std.mem.eql(u8, path, "/api/people")) return .people;
    if (std.mem.eql(u8, path, "/api/team-members")) return .team_members;
    if (std.mem.eql(u8, path, "/api/team-invites")) return .team_invites;
    if (std.mem.eql(u8, path, "/api/acl-rules")) return .acl_rules;
    if (std.mem.eql(u8, path, "/api/providers")) return .providers;
    if (std.mem.eql(u8, path, "/api/session/register")) return .session_register;
    if (std.mem.eql(u8, path, "/api/session-members")) return .session_members;
    if (std.mem.eql(u8, path, "/api/session-presence")) return .session_presence;
    if (std.mem.eql(u8, path, "/api/session-host")) return .session_host;
    if (std.mem.eql(u8, path, "/api/worker/token")) return .worker_token;
    if (std.mem.eql(u8, path, "/api/worker/revoke")) return .worker_revoke;
    if (std.mem.eql(u8, path, "/api/worker/events")) return .worker_events;
    if (std.mem.eql(u8, path, "/api/worker/commands")) return .worker_commands;
    if (std.mem.eql(u8, path, "/api/create")) return .create;
    if (std.mem.eql(u8, path, "/api/events")) return .events;
    if (std.mem.eql(u8, path, "/api/lines")) return .lines;
    if (std.mem.eql(u8, path, "/api/export/session")) return .export_session;
    if (std.mem.eql(u8, path, "/api/export/account")) return .export_account;
    if (std.mem.eql(u8, path, "/api/export/instance")) return .export_instance;
    if (std.mem.eql(u8, path, "/api/answer")) return .answer;
    if (std.mem.eql(u8, path, "/api/agent-answer")) return .agent_answer;
    if (std.mem.eql(u8, path, "/api/cancel")) return .cancel;
    if (std.mem.eql(u8, path, "/api/fork")) return .fork;
    if (std.mem.eql(u8, path, "/api/workspace/review")) return .review;
    if (std.mem.eql(u8, path, "/api/workspace/select")) return .select;
    if (std.mem.eql(u8, path, "/api/workspace/undo")) return .undo_selection;
    if (std.mem.eql(u8, path, "/api/prompt")) return .prompt;
    // Everything else is a file of the page, or nothing. The name is matched
    // against the bundle rather than against a directory, so a request can
    // never reach outside what was built.
    // A browser escapes a name before it asks for it, so `fonts/Mesmerize Rg.otf`
    // arrives as `fonts/Mesmerize%20Rg.otf` and matches no member until it is
    // decoded.
    // The page's own routes. A browser asks for these on a reload or a link,
    // and the page sorts out what to draw from the address itself.
    if (std.mem.startsWith(u8, path, app_route) and isSessionName(path[app_route.len..])) return .page;

    if (path.len > 1 and path.len - 1 <= max_asset_name) {
        var room: [max_asset_name]u8 = undefined;
        const raw = path[1..];
        @memcpy(room[0..raw.len], raw);
        if (memberNamed(std.Uri.percentDecodeInPlace(room[0..raw.len])) != null) return .asset;
    }
    return null;
}

/// Where the page puts a session it has open.
const app_route = "/s/";

fn handle(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request, client: []const u8) !void {
    const route = routeOf(request.head.target) orelse {
        try sendWhole(request, "not found\n", .{ .status = .not_found });
        return;
    };
    recheckAuth(serve, arena);

    // A route that changes what a session does is a POST, so nothing that
    // prefetches a link can drive it.
    const wanted: std.http.Method = switch (route) {
        .auth_logout, .local_setup, .oidc_setup, .local_login, .local_password => .POST,
        .auth_callback => .GET,
        .answer, .agent_answer, .cancel, .create, .fork, .prompt, .select, .undo_selection, .session_register, .session_members, .session_presence, .session_host, .worker_token, .worker_revoke, .worker_events => .POST,
        .setup_page, .auth_status, .auth_login, .page, .asset, .sessions, .projects, .teams, .people, .team_members, .team_invites, .acl_rules, .providers, .events, .lines, .export_session, .export_account, .export_instance, .review, .worker_commands => .GET,
    };
    const method_ok = if (route == .people or route == .projects or route == .teams or route == .team_members)
        request.head.method == .GET or request.head.method == .POST or request.head.method == .HEAD
    else if (route == .team_invites)
        request.head.method == .GET or request.head.method == .POST or request.head.method == .DELETE
    else if (route == .acl_rules)
        request.head.method == .GET or request.head.method == .POST or request.head.method == .DELETE
    else if (route == .providers)
        request.head.method == .GET or request.head.method == .POST or request.head.method == .DELETE
    else if (route == .session_members)
        request.head.method == .GET or request.head.method == .POST
    else if (route == .session_presence)
        request.head.method == .GET or request.head.method == .POST
    else
        request.head.method == wanted or (wanted == .GET and request.head.method == .HEAD);
    if (!method_ok) {
        try sendWhole(request, "that route does not take that method\n", .{ .status = .method_not_allowed });
        return;
    }

    // Read this before any handler consumes the body and advances the request
    // reader past its headers. It changes only the response shape for Phantom's
    // fetch client; normal form/API callers keep the browser redirect.
    const phantom_auth_response = if (requestHeader(request, "x-chock-phantom-auth")) |value|
        std.mem.eql(u8, value, "true")
    else
        false;

    if (!hostAllowed(serve, request, arena)) {
        try sendWhole(request, "that host is not served here\n", .{ .status = .misdirected_request });
        return;
    }
    if (!requestNamesClean(request.head.target, arena)) {
        try sendWhole(request, "a session or project name is invalid\n", .{ .status = .bad_request });
        return;
    }

    // OIDC browser sessions authenticate with ambient cookies. Check the
    // initiating origin before any state-changing route, including logout.
    // Bearer-only worker requests and native clients without browser metadata
    // remain usable; browsers that send Origin must match the configured
    // public origin exactly (the configured path prefix is not part of Origin).
    const has_bearer = bearerToken(request) != null;
    const browser_mutation = (request.head.method == .POST or request.head.method == .DELETE) and
        (cookieValue(request, "chock_session") != null or route == .local_setup or route == .oidc_setup or route == .local_login);
    if (browser_mutation and (route == .local_setup or route == .oidc_setup or route == .local_login or
        (authEnabled(serve) and cookieMutationNeedsOrigin(route, has_bearer))) and
        (serve.external_url == null or !requestOriginAllowed(request, serve.external_url.?, arena)))
    {
        try sendWhole(request, "request origin is not allowed\n", .{
            .status = .forbidden,
            .extra_headers = &.{.{ .name = "cache-control", .value = "no-store" }},
        });
        return;
    }

    if ((route == .local_setup or route == .oidc_setup) and !setupTokenAllowed(serve, request)) {
        try sendWhole(request, "the setup token is missing or wrong\n", .{
            .status = .unauthorized,
            .extra_headers = &.{.{ .name = "cache-control", .value = "no-store" }},
        });
        return;
    }

    if (route == .auth_logout) {
        try finishLogout(serve, arena, request);
        return;
    }

    if (authEnabled(serve) and requiresBrowserSession(route, bearerToken(request) != null)) {
        const token = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, route, false);
            return;
        };
        const access = accessForRoute(serve, arena, route, request.head.target) catch {
            try sendWhole(request, "a session or project name is invalid\n", .{ .status = .bad_request });
            return;
        };
        const decision = if (access) |target|
            daemonAuthorize(serve, token, target.resource_kind, target.resource_id, target.capability) catch .unavailable
        else
            .allow;
        switch (decision) {
            .allow => {},
            .unauthenticated => {
                try refuseUnauthenticated(serve, request, route, true);
                return;
            },
            .deny => {
                try sendWhole(request, "access denied\n", .{ .status = .forbidden, .extra_headers = &.{.{ .name = "cache-control", .value = "no-store" }} });
                return;
            },
            .unavailable => {
                try sendWhole(request, "authorization service unavailable\n", .{ .status = .bad_gateway });
                return;
            },
        }
    }

    switch (route) {
        .setup_page => try sendSetupPage(request),
        .auth_status => try serveAuthStatus(serve, arena, request),
        .local_setup => try serveLocalAuth(serve, arena, request, true, phantom_auth_response),
        .oidc_setup => try serveOidcSetup(serve, arena, request),
        .local_login => try serveLocalAuth(serve, arena, request, false, phantom_auth_response),
        .local_password => try serveLocalPassword(serve, arena, request),
        .auth_login => {
            const mode = daemonAuthMode(serve, arena) catch {
                try sendWhole(request, "authentication status unavailable\n", .{ .status = .bad_gateway });
                return;
            };
            serve.oidc_enabled.store(mode.oidc, .release);
            serve.service_auth.store(mode.service, .release);
            if (mode.oidc)
                try beginLogin(serve, arena, request, client)
            else
                try sendMember(request, "index.html");
        },
        .auth_callback => try finishLogin(serve, arena, request),
        .auth_logout => unreachable,
        .page => try sendMember(request, "index.html"),
        .asset => {
            const target = request.head.target;
            const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
            var room: [max_asset_name]u8 = undefined;
            const raw = path[1..];
            @memcpy(room[0..raw.len], raw);
            try sendMember(request, std.Uri.percentDecodeInPlace(room[0..raw.len]));
        },
        .sessions => try serveSessions(serve, arena, request),
        .projects => if (request.head.method == .POST)
            try serveRegisterProject(serve, arena, request)
        else
            try serveProjects(serve, arena, request),
        .teams => try serveTeams(serve, arena, request),
        .people => try servePeople(serve, arena, request),
        .team_members => try serveTeamMembers(serve, arena, request),
        .team_invites => try serveTeamInvites(serve, arena, request),
        .acl_rules => try serveAclRules(serve, arena, request),
        .providers => try serveProviders(serve, arena, request),
        .session_register => try serveRegisterSession(serve, arena, request),
        .session_members => try serveSessionMembers(serve, arena, request),
        .session_presence => try serveSessionPresence(serve, request),
        .session_host => try serveSessionHost(serve, arena, request),
        .worker_token => try serveWorkerToken(serve, arena, request),
        .worker_revoke => try serveWorkerRevoke(serve, request),
        .worker_events => try serveWorkerEvent(serve, arena, request),
        .worker_commands => try serveWorkerCommands(serve, arena, request),
        .create => try serveCreate(serve, arena, request),
        .events => try serveEvents(serve, arena, request),
        .lines => try serveLines(serve, arena, request, false),
        .export_session => try serveLines(serve, arena, request, true),
        .export_account => try serveAccountExport(serve, arena, request),
        .export_instance => try serveInstanceExport(serve, arena, request),
        .answer => try serveAnswer(serve, arena, request),
        .agent_answer => try serveAgentAnswer(serve, arena, request),
        .cancel => try serveCancel(serve, arena, request),
        .fork => try serveFork(serve, arena, request),
        .review => try serveReview(serve, arena, request),
        .select => try serveSelect(serve, arena, request),
        .undo_selection => try serveUndoSelection(serve, arena, request),
        .prompt => try servePrompt(serve, arena, request),
    }
}

fn requestOriginAllowed(
    request: *std.http.Server.Request,
    external_url: []const u8,
    arena: std.mem.Allocator,
) bool {
    var origin: ?[]const u8 = null;
    var fetch_site: ?[]const u8 = null;
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "origin")) {
            if (origin != null) return false;
            origin = header.value;
        } else if (std.ascii.eqlIgnoreCase(header.name, "sec-fetch-site")) {
            if (fetch_site != null) return false;
            fetch_site = header.value;
        }
    }
    if (origin) |value| return originMatchesExternal(external_url, value, arena);
    // Native clients generally send neither header. A browser that does send
    // Fetch Metadata but omits Origin must not get a cross-site mutation pass.
    if (fetch_site) |value|
        return std.ascii.eqlIgnoreCase(value, "same-origin");
    return true;
}

fn originMatchesExternal(external_url: []const u8, origin_value: []const u8, arena: std.mem.Allocator) bool {
    const external = std.Uri.parse(external_url) catch return false;
    const origin = std.Uri.parse(origin_value) catch return false;
    if (origin.user != null or origin.password != null or origin.query != null or origin.fragment != null or
        !origin.path.isEmpty() or origin.host == null or external.host == null or
        !std.ascii.eqlIgnoreCase(origin.scheme, external.scheme))
        return false;
    if (!std.ascii.eqlIgnoreCase(origin.scheme, "http") and !std.ascii.eqlIgnoreCase(origin.scheme, "https"))
        return false;
    const origin_host = origin.host.?.toRawMaybeAlloc(arena) catch return false;
    const external_host = external.host.?.toRawMaybeAlloc(arena) catch return false;
    if (!std.ascii.eqlIgnoreCase(origin_host, external_host)) return false;
    return effectiveOriginPort(origin) == effectiveOriginPort(external);
}

fn effectiveOriginPort(uri: std.Uri) ?u16 {
    if (uri.port) |port| return port;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "http")) return 80;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return 443;
    return null;
}

fn requiresLogin(route: Route) bool {
    return switch (route) {
        .sessions, .projects, .teams, .people, .team_members, .team_invites, .acl_rules, .providers, .session_register, .session_members, .session_presence, .session_host, .worker_token, .worker_revoke, .worker_events, .worker_commands, .local_password, .create, .fork, .review, .select, .undo_selection, .prompt, .events, .lines, .export_session, .export_account, .export_instance, .answer, .agent_answer, .cancel => true,
        .setup_page, .auth_status, .local_setup, .oidc_setup, .local_login, .auth_login, .auth_callback, .auth_logout, .asset => false,
        .page => true,
    };
}

/// Worker bearer credentials are accepted by the session-host handler, where
/// the daemon further limits them to the credential's one client session.
/// Keep the browser-cookie gate from rejecting that bearer before dispatch.
pub fn requiresBrowserSession(route: Route, has_bearer: bool) bool {
    return requiresLogin(route) and route != .worker_events and route != .worker_commands and route != .worker_revoke and
        !(route == .session_host and has_bearer);
}

fn cookieMutationNeedsOrigin(route: Route, has_bearer: bool) bool {
    // These routes authenticate exclusively with a worker bearer. Session
    // host accepts either credential, and prefers bearer when one is present.
    if (route == .worker_events or route == .worker_commands or route == .worker_revoke)
        return false;
    if (route == .session_host and has_bearer) return false;
    return true;
}

const AccessTarget = struct {
    resource_kind: []const u8,
    resource_id: []const u8,
    capability: daemon_state.Capability,
};

fn accessForRoute(
    serve: *Serve,
    arena: std.mem.Allocator,
    route: Route,
    target: []const u8,
) error{BadName}!?AccessTarget {
    // The application shell holds no project data of its own, and everything it then
    // asks for is checked on its own. So a login is all it takes to see the page, and
    // a person with no project yet gets the interface instead of a refusal.
    if (route == .page and !std.mem.startsWith(u8, target, app_route)) return null;
    if (route == .sessions) {
        if (queryValue(target, "all") != null) return null;
        const resource_id = serve.project;
        return .{ .resource_kind = "project", .resource_id = resource_id, .capability = .project_view };
    }
    if (route == .create)
        return .{ .resource_kind = "project", .resource_id = projectOf(serve, arena, target), .capability = .project_manage };
    if (route == .session_register)
        return .{ .resource_kind = "project", .resource_id = projectOf(serve, arena, target), .capability = .project_manage };

    const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
    const session_route = switch (route) {
        .answer, .agent_answer, .fork, .prompt, .cancel, .select, .undo_selection, .events, .lines, .export_session, .review, .session_presence, .page => true,
        else => false,
    };
    if (!session_route) return null;
    const session = queryValue(target, "session") orelse if (std.mem.startsWith(u8, path, app_route))
        path[app_route.len..]
    else
        return error.BadName;
    if (!isSessionName(session)) return error.BadName;
    const capability: daemon_state.Capability = switch (route) {
        .answer => .session_approve,
        .agent_answer => .session_prompt,
        .fork => .session_share,
        .prompt, .cancel, .select, .undo_selection => .session_prompt,
        .events, .lines, .export_session, .review, .session_presence, .page => .session_view,
        else => return null,
    };
    return .{ .resource_kind = "session", .resource_id = session, .capability = capability };
}

fn serveSessions(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    // `all=1` asks past the project this was started for. A browser is not
    // inside one project, and the rows then say which one each belongs to.
    const everything = queryValue(request.head.target, "all") != null;
    const project = if (everything) "" else serve.project;
    try sendRecords(serve, arena, request, .{ .list = .{ .project = project } });
}

fn serveProjects(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .projects, false);
        return;
    };
    try sendRecords(serve, arena, request, .{ .auth_project_list = .{ .token = token } });
}

fn serveLines(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request, download: bool) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "a session is required\n", .{ .status = .bad_request });
        return;
    };
    if (download and !isSessionName(session)) {
        try sendWhole(request, "the session identifier is invalid\n", .{ .status = .bad_request });
        return;
    }
    const after = if (download) 0 else parseAfter(queryValue(request.head.target, "after"));

    const stream = serve.daemon.connect(serve.io) catch |err| {
        try respondUnreachable(arena, request, serve.daemon, err);
        return;
    };
    defer stream.close(serve.io);

    var read_buffer: [256 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);

    var body: std.ArrayList(u8) = .empty;
    const Gather = struct {
        gpa: std.mem.Allocator,
        body: *std.ArrayList(u8),
        failed: ?[]const u8 = null,
        too_large: bool = false,
        event_count: usize = 0,
        limit: usize = 0,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| {
                    self.event_count += 1;
                    if (self.limit != 0 and self.event_count > max_session_export_events) {
                        self.too_large = true;
                        return false;
                    }
                    const payload = try eventPayloadWithId(self.gpa, one.payload, one.id);
                    const separator: usize = @intFromBool(self.body.items.len != 0);
                    if (self.limit != 0 and !sessionExportWithinLimits(
                        self.body.items.len + separator + payload.len,
                        self.event_count,
                    )) {
                        self.too_large = true;
                        return false;
                    }
                    if (separator != 0) try self.body.append(self.gpa, ',');
                    try self.body.appendSlice(self.gpa, payload);
                },
                .failed => |text| {
                    self.failed = text;
                    return false;
                },
                .ok => {},
            }
            return true;
        }
    };
    var gather = Gather{ .gpa = arena, .body = &body, .limit = if (download) max_session_export_bytes else 0 };
    var said: control.Handshake = .{ .unreadable = "" };

    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .read = .{ .session = session, .after = after } },
        &said,
        &gather,
        Gather.take,
    ) catch |err| {
        if (!said.ok()) {
            try respondHandshake(arena, request, serve.daemon, said);
            return;
        }
        try respondDaemonFault(arena, request, @errorName(err));
        return;
    };

    // The daemon bounds a single read at max_events_per_read. If an export
    // reaches that ceiling, there may be later events that this response
    // cannot see, so refuse it instead of presenting a possibly truncated
    // archive as complete.
    if (download and !sessionExportWithinLimits(body.items.len, gather.event_count))
        gather.too_large = true;

    if (gather.too_large) {
        try sendWhole(request, "the session export reaches the download limit (8 MiB or 100,000 events)\n", .{ .status = .payload_too_large });
        return;
    }
    if (gather.failed) |text| {
        try respondDaemonRefusal(arena, request, text);
        return;
    }

    if (download) {
        const json = try sessionExportJson(arena, session, body.items);
        const disposition = try std.fmt.allocPrint(arena, "attachment; filename=\"chock-{s}.json\"", .{session});
        const headers = [_]std.http.Header{
            .{ .name = "content-type", .value = "application/json; charset=utf-8" },
            .{ .name = "content-disposition", .value = disposition },
            .{ .name = "cache-control", .value = "no-store" },
        };
        try sendWhole(request, json, .{ .extra_headers = &headers });
    } else {
        const json = try std.fmt.allocPrint(arena, "[{s}]", .{body.items});
        try sendWhole(request, json, .{ .extra_headers = &json_headers });
    }
}

fn serveEvents(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session_head = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "that needs a session\n", .{ .status = .bad_request });
        return;
    };
    const after = lastEventId(request) orelse parseAfter(queryValue(request.head.target, "after"));
    const project = projectOf(serve, arena, request.head.target);
    // The head is freed once the response starts, so the session and the cookie are copied first.
    const session = try arena.dupe(u8, session_head);
    const token: ?[]const u8 = if (authEnabled(serve)) if (cookieValue(request, "chock_session")) |value|
        try arena.dupe(u8, value)
    else
        null else null;

    const stream = serve.daemon.connect(serve.io) catch |err| {
        try respondUnreachable(arena, request, serve.daemon, err);
        return;
    };
    defer stream.close(serve.io);

    var read_buffer: [256 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);

    var body_buffer: [64 * 1024]u8 = undefined;
    var body = try request.respondStreaming(&body_buffer, .{
        .respond_options = .{
            .extra_headers = &.{
                .{ .name = "content-type", .value = "text/event-stream" },
                .{ .name = "cache-control", .value = "no-cache" },
                .{ .name = "x-accel-buffering", .value = "no" },
            },
        },
    });

    const Pump = struct {
        out: *std.http.BodyWriter,
        serve: *Serve,
        token: ?[]const u8,
        session: []const u8,
        checked_ms: i64,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| {
                    if (self.token) |value| {
                        const now_ms = std.Io.Timestamp.now(self.serve.io, .real).toMilliseconds();
                        if (streamRecheckDue(self.checked_ms, now_ms)) {
                            const access = daemonAuthorize(self.serve, value, "session", self.session, .session_view) catch .unavailable;
                            if (!streamKeeps(access)) {
                                if (access != .unavailable) {
                                    self.out.writer.writeAll("event: refused\ndata: access to this session ended\n\n") catch {};
                                    self.out.flush() catch {};
                                }
                                return false;
                            }
                            self.checked_ms = now_ms;
                        }
                    }
                    writeFrame(&self.out.writer, one) catch return false;
                    self.out.flush() catch return false;
                },
                .failed => |text| {
                    self.out.writer.print("event: refused\ndata: {s}\n\n", .{text}) catch return false;
                    self.out.flush() catch return false;
                    return false;
                },
                .ok => {},
            }
            return true;
        }
    };
    var pump = Pump{
        .out = &body,
        .serve = serve,
        .token = token,
        .session = session,
        .checked_ms = std.Io.Timestamp.now(serve.io, .real).toMilliseconds(),
    };
    var said: control.Handshake = .{ .unreadable = "" };

    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .watch = .{
            .project = project,
            .session = session,
            .after = after,
        } },
        &said,
        &pump,
        Pump.take,
    ) catch {};

    if (!said.ok()) {
        var text: std.Io.Writer.Allocating = .init(arena);
        defer text.deinit();
        if (control.handshakeRefusal(&text.writer, serve.daemon, said)) {
            body.writer.print("event: refused\ndata: {s}\n\n", .{
                std.mem.trimEnd(u8, text.written(), "\n"),
            }) catch {};
            body.flush() catch {};
        } else |_| {}
    }

    body.end() catch {};
}

/// An open event stream asks the daemon again at most this often. Revocation reaches a viewer within this bound.
const stream_recheck_ms: i64 = 5000;

fn streamRecheckDue(last_ms: i64, now_ms: i64) bool {
    return now_ms < last_ms or now_ms - last_ms >= stream_recheck_ms;
}

/// Only an explicit allow keeps a stream open. An unreachable daemon ends it, and the browser reconnects through the full check.
fn streamKeeps(access: Access) bool {
    return access == .allow;
}

pub fn writeFrame(writer: *std.Io.Writer, record: control.Reply.Record) std.Io.Writer.Error!void {
    try writer.print("id: {d}\ndata: {s}\n\n", .{ record.id, record.payload });
}

fn serveReview(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "a session is required\n", .{ .status = .bad_request });
        return;
    };
    const project = projectOf(serve, arena, request.head.target);
    try sendRecords(serve, arena, request, .{ .review = .{ .project = project, .session = session } });
}

pub const json_headers = [_]std.http.Header{
    .{ .name = "content-type", .value = "application/json" },
    .{ .name = "cache-control", .value = "no-store" },
};

/// What a browser should read a member as. A name the page does not use answers
/// a stream of bytes rather than a guess.
pub fn contentTypeOf(name: []const u8) []const u8 {
    if (std.mem.endsWith(u8, name, ".html")) return "text/html; charset=utf-8";
    if (std.mem.endsWith(u8, name, ".js")) return "text/javascript; charset=utf-8";
    if (std.mem.endsWith(u8, name, ".wasm")) return "application/wasm";
    if (std.mem.endsWith(u8, name, ".otf")) return "font/otf";
    if (std.mem.endsWith(u8, name, ".json")) return "application/json";
    return "application/octet-stream";
}

pub fn sendWhole(
    request: *std.http.Server.Request,
    content: []const u8,
    options: std.http.Server.Request.RespondOptions,
) !void {
    var with = options;
    with.keep_alive = options.keep_alive and mayKeepAlive(
        request.head.method,
        request.head.transfer_encoding,
        request.head.content_length,
    );
    try request.respond(content, with);
}

pub fn mayKeepAlive(
    method: std.http.Method,
    transfer_encoding: std.http.TransferEncoding,
    content_length: ?u64,
) bool {
    if (!method.requestHasBody()) return true;
    return transfer_encoding != .none or content_length != null;
}

pub const AnswerError = error{ NoSession, NoRequest, NoDecision };

pub fn answerFrom(target: []const u8, project: []const u8) AnswerError!control.Request {
    const session = queryValue(target, "session") orelse return error.NoSession;
    const request_text = queryValue(target, "request") orelse return error.NoRequest;
    const request_id = std.fmt.parseInt(u64, request_text, 10) catch return error.NoRequest;
    const word = queryValue(target, "decision") orelse return error.NoDecision;
    const decision = control.Answer.parse(word) orelse return error.NoDecision;
    return .{ .answer = .{
        .project = project,
        .session = session,
        .request_id = request_id,
        .decision = decision,
    } };
}

pub fn queryValue(target: []const u8, name: []const u8) ?[]const u8 {
    const start = std.mem.indexOfScalar(u8, target, '?') orelse return null;
    var parts = std.mem.splitScalar(u8, target[start + 1 ..], '&');
    while (parts.next()) |part| {
        const equals = std.mem.indexOfScalar(u8, part, '=') orelse continue;
        if (!std.mem.eql(u8, part[0..equals], name)) continue;
        const value = part[equals + 1 ..];
        if (value.len == 0) return null;
        return value;
    }
    return null;
}

fn parseAfter(text: ?[]const u8) u64 {
    const given = text orelse return 0;
    return std.fmt.parseInt(u64, given, 10) catch 0;
}

fn lastEventId(request: *std.http.Server.Request) ?u64 {
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "last-event-id")) continue;
        return std.fmt.parseInt(u64, header.value, 10) catch null;
    }
    return null;
}

pub fn respondUnreachable(
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    address: control.Address,
    err: control.Address.ConnectError,
) !void {
    const text = try unreachableText(arena, address, err);
    try sendWhole(request, text, .{ .status = .bad_gateway, .extra_headers = &.{
        .{ .name = "content-type", .value = "text/plain; charset=utf-8" },
    } });
}

pub fn unreachableText(
    gpa: std.mem.Allocator,
    address: control.Address,
    err: control.Address.ConnectError,
) std.mem.Allocator.Error![]u8 {
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    control.refusalFor(&text.writer, address, err) catch return error.OutOfMemory;
    return text.toOwnedSlice();
}

pub fn respondHandshake(
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    address: control.Address,
    said: control.Handshake,
) !void {
    const text = try handshakeText(arena, address, said);
    try sendWhole(request, text, .{ .status = .bad_gateway, .extra_headers = &.{
        .{ .name = "content-type", .value = "text/plain; charset=utf-8" },
    } });
}

pub fn handshakeText(
    gpa: std.mem.Allocator,
    address: control.Address,
    said: control.Handshake,
) std.mem.Allocator.Error![]u8 {
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    control.handshakeRefusal(&text.writer, address, said) catch return error.OutOfMemory;
    return text.toOwnedSlice();
}

pub fn respondDaemonRefusal(
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    what: []const u8,
) !void {
    const text = try std.fmt.allocPrint(arena, "the daemon would not: {s}\n", .{what});
    try sendWhole(request, text, .{ .status = .conflict, .extra_headers = &.{
        .{ .name = "content-type", .value = "text/plain; charset=utf-8" },
    } });
}

pub fn respondDaemonFault(
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    what: []const u8,
) !void {
    const text = try std.fmt.allocPrint(arena, "the daemon could not be read: {s}\n", .{what});
    try sendWhole(request, text, .{ .status = .bad_gateway, .extra_headers = &.{
        .{ .name = "content-type", .value = "text/plain; charset=utf-8" },
    } });
}

const ParseError = error{ HelpWanted, BadArguments };

fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};
    var port_named = false;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const argument = args[index];
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;
        if (std.mem.eql(u8, argument, "--allow-http")) {
            options.allow_http = true;
            continue;
        }

        const takes_value = [_][]const u8{ "--daemon", "--project", "--socket", "--socket-group", "--host", "--port", "--external-url" };
        var named: ?[]const u8 = null;
        for (takes_value) |one| {
            if (std.mem.eql(u8, argument, one)) named = one;
        }
        if (named) |flag| {
            index += 1;
            if (index >= args.len) {
                tty.print(.err, "chock serve: {s} needs a value.\n\n", .{flag});
                tty.print(.err, "{s}", .{usage_text});
                return error.BadArguments;
            }
            const value = args[index];
            if (std.mem.eql(u8, flag, "--daemon")) options.daemon = value;
            if (std.mem.eql(u8, flag, "--project")) options.project = value;
            if (std.mem.eql(u8, flag, "--socket")) options.socket = value;
            if (std.mem.eql(u8, flag, "--socket-group")) options.socket_group = value;
            if (std.mem.eql(u8, flag, "--host")) options.host = value;
            if (std.mem.eql(u8, flag, "--external-url")) options.external_url = value;
            if (std.mem.eql(u8, flag, "--port")) {
                port_named = true;
                options.port = std.fmt.parseInt(u16, value, 10) catch {
                    tty.print(
                        .err,
                        "chock serve: --port takes a number, and \"{s}\" is not one.\n",
                        .{value},
                    );
                    return error.BadArguments;
                };
            }
            continue;
        }

        tty.print(.err, "chock serve: there is no option named {s}.\n\n", .{argument});
        tty.print(.err, "{s}", .{usage_text});
        return error.BadArguments;
    }

    if (port_named and options.host == null) {
        tty.print(
            .err,
            "chock serve: --port names the port of the TCP listener --host turns on, and there " ++
                "is no TCP listener without --host. Write `--host 127.0.0.1 --port <n>`, or drop " ++
                "--port and use the unix socket.\n",
            .{},
        );
        return error.BadArguments;
    }
    if (options.socket_group != null and options.host != null) {
        tty.print(
            .err,
            "chock serve: --socket-group controls a unix socket, and --host selects TCP. " ++
                "Use one or the other.\n",
            .{},
        );
        return error.BadArguments;
    }
    return options;
}

const testing = std.testing;

test "serve reaches a daemon and never a session on disk" {
    const source = @embedFile("serve.zig");
    const opening = "@im" ++ "port(\"";
    const forbidden = [_][]const u8{
        opening ++ "chock-broker\")",
        opening ++ "chock-core\")",
        opening ++ "chock-workspace\")",
        opening ++ "session.zig\")",
        opening ++ "sessions.zig\")",
        "Log." ++ "open",
        "." ++ "lock(",
        "paths" ++ "For(",
    };
    for (forbidden) |needle| {
        try testing.expect(std.mem.indexOf(u8, source, needle) == null);
    }

    try testing.expect(std.mem.indexOf(u8, source, "chock serve") != null);
    try testing.expect(std.mem.indexOf(u8, source, "control.exchange") != null);

    for ([_][]const u8{
        "SO" ++ ".PEERCRED",
        "LOCAL" ++ "_PEERCRED",
        "U" ++ "cred",
        "X" ++ "ucred",
    }) |copied| {
        try testing.expect(std.mem.indexOf(u8, source, copied) == null);
    }
    try testing.expect(std.mem.indexOf(u8, source, "control." ++ "peerUid") != null);
    try testing.expect(std.mem.indexOf(u8, source, "control." ++ "peerAllowed") != null);
}

test "nothing but the unix socket is bound until --host says so" {
    const plain = bindAddress("/state/serve.sock", .{});
    try testing.expect(plain == .unix);
    try testing.expectEqualStrings("/state/serve.sock", plain.unix);

    const direct = bindAddress("/state/serve.sock", .{ .host = "127.0.0.1", .port = 7374 });
    try testing.expect(direct == .ip);
    try testing.expectEqualStrings("127.0.0.1", direct.ip.host);
    try testing.expectEqual(@as(u16, 7374), direct.ip.port);

    const wide = bindAddress("/state/serve.sock", .{ .host = "0.0.0.0", .port = 8080 });
    try testing.expect(wide == .ip);
    try testing.expectEqualStrings("0.0.0.0", wide.ip.host);

    const named = bindAddress("/run/chock/other.sock", .{ .socket = "/run/chock/other.sock" });
    try testing.expect(named == .unix);
    try testing.expectEqualStrings("/run/chock/other.sock", named.unix);

    try testing.expect(!std.mem.eql(u8, socket_name, control.socket_name));
}

test "a peer that is not this user is refused on the socket, and a TCP peer is never claimed to be checked" {
    const mine = std.posix.system.getuid();
    try testing.expect(control.peerAllowed(mine, mine));
    try testing.expect(!control.peerAllowed(mine +% 1, mine));
    // An absent answer is a refusal and never a pass: a null uid must not read as allowed.
    try testing.expect(!control.peerAllowed(null, mine));

    const io = testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const socket_path = try std.fmt.bufPrint(
        &path_buffer,
        "{s}/serve.sock",
        .{dir_buffer[0..dir_len]},
    );

    var listener = try (control.Address{ .unix = socket_path }).listen(io);
    defer listener.close(io);
    try testing.expect(listener.unix_path != null);

    const client = try (control.Address{ .unix = socket_path }).connect(io);
    defer client.close(io);
    var served = try listener.server.accept(io);
    defer served.close(io);

    const said_uid = control.peerUid(served.socket.handle);
    try testing.expectEqual(@as(?std.posix.uid_t, mine), said_uid);
    try testing.expect(control.peerAllowed(said_uid, mine));
    try testing.expect(!control.peerAllowed(said_uid, mine +% 1));

    try testing.expect(std.mem.startsWith(u8, forbidden_response, "HTTP/1.1 403 Forbidden\r\n"));
    try testing.expect(std.mem.indexOf(u8, forbidden_response, "\r\n\r\n") != null);
    const head_end = std.mem.indexOf(u8, forbidden_response, "\r\n\r\n").? + 4;
    var length_buffer: [32]u8 = undefined;
    const declared = try std.fmt.bufPrint(
        &length_buffer,
        "content-length: {d}\r\n",
        .{forbidden_response.len - head_end},
    );
    try testing.expect(std.mem.indexOf(u8, forbidden_response, declared) != null);
}

test "a browser can decide exactly two things, and neither of them is the policy's" {
    const project = "/home/ross/chock";
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    const yes = try answerFrom("/api/answer?session=" ++ id ++ "&request=128&decision=yes", project);
    try testing.expectEqual(control.Answer.yes, yes.answer.decision);
    try testing.expectEqual(@as(u64, 128), yes.answer.request_id);
    try testing.expectEqualStrings(id, yes.answer.session);
    try testing.expectEqualStrings(project, yes.answer.project);

    const no = try answerFrom("/api/answer?session=" ++ id ++ "&request=1&decision=no", project);
    try testing.expectEqual(control.Answer.no, no.answer.decision);

    for ([_][]const u8{
        "allowed_by_policy",
        "approved_by_policy",
        "approved_by_review",
        "approved_by_user",
        "YES",
        "y",
        "true",
    }) |word| {
        var target_buffer: [256]u8 = undefined;
        const target = try std.fmt.bufPrint(
            &target_buffer,
            "/api/answer?session={s}&request=1&decision={s}",
            .{ id, word },
        );
        try testing.expectError(error.NoDecision, answerFrom(target, project));
    }

    try testing.expectError(
        error.NoSession,
        answerFrom("/api/answer?request=1&decision=yes", project),
    );
    try testing.expectError(
        error.NoRequest,
        answerFrom("/api/answer?session=" ++ id ++ "&decision=yes", project),
    );
    try testing.expectError(
        error.NoRequest,
        answerFrom("/api/answer?session=" ++ id ++ "&request=x&decision=yes", project),
    );
    try testing.expectError(
        error.NoDecision,
        answerFrom("/api/answer?session=" ++ id ++ "&request=1", project),
    );
}

test "a browser cannot name a project, so it cannot ask about a directory it was not shown" {
    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const asked = try answerFrom(
        "/api/answer?session=" ++ id ++ "&request=1&decision=yes&project=/etc",
        "/home/ross/chock",
    );
    try testing.expectEqualStrings("/home/ross/chock", asked.answer.project);
}

test "every route is one the dispatch has a case for, and a query does not make a new one" {
    try testing.expectEqual(Route.page, routeOf("/").?);
    try testing.expectEqual(Route.page, routeOf("/account").?);
    try testing.expectEqual(Route.local_password, routeOf("/api/auth/password").?);
    // The page's own route, so a reload or a link lands back in the session.
    try testing.expectEqual(Route.page, routeOf("/s/01M2GPTA3SSYQ9X0KGRRNVY0MT").?);
    try testing.expectEqual(Route.page, routeOf("/s/01M2GPTA3SSYQ9X0KGRRNVY0MT?x=1").?);
    try testing.expectEqual(Route.sessions, routeOf("/api/sessions").?);
    try testing.expectEqual(Route.projects, routeOf("/api/projects").?);
    try testing.expectEqual(Route.people, routeOf("/api/people").?);
    try testing.expectEqual(Route.session_members, routeOf("/api/session-members?session=01JQ").?);
    try testing.expectEqual(Route.session_presence, routeOf("/api/session-presence?session=01JQ").?);
    try testing.expectEqual(Route.session_host, routeOf("/api/session-host").?);
    try testing.expectEqual(Route.worker_token, routeOf("/api/worker/token").?);
    try testing.expectEqual(Route.worker_revoke, routeOf("/api/worker/revoke").?);
    try testing.expectEqual(Route.worker_commands, routeOf("/api/worker/commands?session=01JQ").?);
    try testing.expectEqual(Route.create, routeOf("/api/create").?);
    try testing.expectEqual(Route.events, routeOf("/api/events").?);
    try testing.expectEqual(Route.answer, routeOf("/api/answer").?);
    try testing.expectEqual(Route.agent_answer, routeOf("/api/agent-answer?session=01JQ&request=128").?);
    try testing.expectEqual(Route.cancel, routeOf("/api/cancel?session=01JQ").?);
    try testing.expectEqual(Route.fork, routeOf("/api/fork?session=01JQ").?);
    try testing.expectEqual(Route.prompt, routeOf("/api/prompt?session=01JQ").?);

    try testing.expectEqual(Route.events, routeOf("/api/events?session=01&after=0").?);
    try testing.expectEqual(Route.sessions, routeOf("/api/sessions?").?);

    // A file of the page answers by its own name, because the name is matched
    // against the bundle.
    try testing.expectEqual(Route.asset, routeOf("/index.html").?);
    try testing.expectEqual(Route.asset, routeOf("/boot.js").?);
    try testing.expectEqual(Route.asset, routeOf("/chock-web.wasm").?);

    for ([_][]const u8{
        "/api",
        "/api/",
        "/api/sessions/1",
        // Nothing after `/s/`, and a name of a shape no session has.
        "/s/",
        "/s/not a session",
        "/s/../etc/passwd",
        // A name no member has, which is every path outside the page. Nothing
        // here reads a directory, so a traversal names nothing rather than
        // being cleaned up and then read.
        "/../etc/passwd",
        "/etc/passwd",
        "/fonts/",
        "",
    }) |target| try testing.expect(routeOf(target) == null);

    try testing.expectEqual(Route.lines, routeOf("/api/lines?session=01JQ&after=0").?);
    try testing.expectEqual(Route.export_session, routeOf("/api/export/session?session=01JQ").?);
    try testing.expectEqual(Route.export_account, routeOf("/api/export/account").?);
    try testing.expectEqual(Route.export_instance, routeOf("/api/export/instance").?);

    var reached = std.EnumSet(Route).empty;
    for ([_][]const u8{
        "/setup",
        "/api/auth/status",
        "/api/setup/local",
        "/api/setup/oidc",
        "/api/auth/local",
        "/api/auth/password",
        "/auth/login",
        "/auth/callback?code=x&state=y",
        "/auth/logout",
        "/",
        "/api/sessions",
        "/api/projects",
        "/api/teams",
        "/api/people",
        "/api/team-members?team=01JQ0000-0000-0000-0000-000000000000",
        "/api/team-invites?team=01JQ0000-0000-0000-0000-000000000000",
        "/api/acl-rules?resource_kind=project&resource_id=00000000-0000-4000-8000-000000000001",
        "/api/providers",
        "/api/session/register",
        "/api/session-members?session=01JQ",
        "/api/session-presence?session=01JQ",
        "/api/session-host",
        "/api/worker/token",
        "/api/worker/revoke",
        "/api/worker/events",
        "/api/worker/commands",
        "/api/create",
        "/api/events",
        "/api/lines",
        "/api/export/session?session=01JQ",
        "/api/export/account",
        "/api/export/instance",
        "/api/answer",
        "/api/agent-answer?session=01JQ&request=128",
        "/api/cancel?session=01JQ",
        "/api/fork",
        "/api/workspace/review",
        "/api/workspace/select",
        "/api/workspace/undo",
        "/api/prompt",
        "/boot.js",
    }) |target| {
        reached.insert(routeOf(target).?);
    }
    try testing.expectEqual(std.enums.values(Route).len, reached.count());
    try testing.expect(!requiresLogin(.setup_page));
    try testing.expect(!requiresLogin(.auth_status));
    try testing.expect(!requiresLogin(.local_setup));
    try testing.expect(!requiresLogin(.oidc_setup));
    try testing.expect(!requiresLogin(.local_login));
    try testing.expect(requiresLogin(.local_password));
    try testing.expect(requiresLogin(.projects));
    try testing.expect(requiresLogin(.teams));
    try testing.expect(requiresLogin(.people));
    try testing.expect(requiresLogin(.team_members));
    try testing.expect(requiresLogin(.team_invites));
    try testing.expect(requiresLogin(.acl_rules));
    try testing.expect(requiresLogin(.providers));
    try testing.expect(requiresLogin(.session_register));
    try testing.expect(requiresLogin(.session_members));
    try testing.expect(requiresLogin(.session_presence));
    try testing.expect(requiresLogin(.worker_commands));
    try testing.expect(requiresLogin(.worker_token));
    try testing.expect(requiresLogin(.session_host));
    try testing.expect(requiresBrowserSession(.session_host, false));
    try testing.expect(!requiresBrowserSession(.session_host, true));
    try testing.expect(!requiresBrowserSession(.worker_events, true));
    try testing.expect(!requiresBrowserSession(.worker_commands, true));
    try testing.expect(cookieMutationNeedsOrigin(.session_members, true));
    try testing.expect(cookieMutationNeedsOrigin(.session_presence, true));
    try testing.expect(cookieMutationNeedsOrigin(.providers, true));
    try testing.expect(cookieMutationNeedsOrigin(.session_host, false));
    try testing.expect(!cookieMutationNeedsOrigin(.session_host, true));
    try testing.expect(!cookieMutationNeedsOrigin(.worker_events, false));
    try testing.expect(!cookieMutationNeedsOrigin(.worker_commands, false));
    try testing.expect(!cookieMutationNeedsOrigin(.worker_revoke, false));
    try testing.expect(requiresLogin(.page));
    try testing.expect(requiresLogin(.cancel));
    try testing.expect(!requiresLogin(.auth_login));
    try testing.expect(!requiresLogin(.asset));
}

test "an open event stream asks again on a bound and keeps only an allow" {
    try testing.expect(!streamRecheckDue(10_000, 10_000));
    try testing.expect(!streamRecheckDue(10_000, 10_000 + stream_recheck_ms - 1));
    try testing.expect(streamRecheckDue(10_000, 10_000 + stream_recheck_ms));
    try testing.expect(streamRecheckDue(10_000, 5_000));
    try testing.expect(streamKeeps(.allow));
    try testing.expect(!streamKeeps(.deny));
    try testing.expect(!streamKeeps(.unauthenticated));
    try testing.expect(!streamKeeps(.unavailable));
}

test "browser routes ask the daemon for resource-specific capabilities" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var serve: Serve = .{
        .gpa = testing.allocator,
        .io = testing.io,
        .daemon = .{ .unix = "/unused" },
        .project = "/work/project",
        .owner_uid = 0,
    };
    const view = (try accessForRoute(&serve, arena, .review, "/api/workspace/review?session=01JQ&project=%2Fwork%2Fproject")).?;
    try testing.expectEqualStrings("session", view.resource_kind);
    try testing.expectEqualStrings("01JQ", view.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_view, view.capability);

    const presence = (try accessForRoute(&serve, arena, .session_presence, "/api/session-presence?session=01JQ")).?;
    try testing.expectEqualStrings("session", presence.resource_kind);
    try testing.expectEqualStrings("01JQ", presence.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_view, presence.capability);

    const approval = (try accessForRoute(&serve, arena, .answer, "/api/answer?session=01JQ")).?;
    try testing.expectEqualStrings("session", approval.resource_kind);
    try testing.expectEqualStrings("01JQ", approval.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_approve, approval.capability);
    const agent_answer = (try accessForRoute(&serve, arena, .agent_answer, "/api/agent-answer?session=01JQ&request=128")).?;
    try testing.expectEqualStrings("session", agent_answer.resource_kind);
    try testing.expectEqualStrings("01JQ", agent_answer.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_prompt, agent_answer.capability);
    const cancel = (try accessForRoute(&serve, arena, .cancel, "/api/cancel?session=01JQ")).?;
    try testing.expectEqual(daemon_state.Capability.session_prompt, cancel.capability);
    const export_access = (try accessForRoute(&serve, arena, .export_session, "/api/export/session?session=01JQ")).?;
    try testing.expectEqualStrings("session", export_access.resource_kind);
    try testing.expectEqualStrings("01JQ", export_access.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_view, export_access.capability);
    const project = (try accessForRoute(&serve, arena, .create, "/api/create")).?;
    try testing.expectEqualStrings("/work/project", project.resource_id);
    try testing.expectEqual(daemon_state.Capability.project_manage, project.capability);
    const selected_project = (try accessForRoute(&serve, arena, .create, "/api/create?project=%2Fmanaged%2Fproject&placement=client")).?;
    try testing.expectEqualStrings("/managed/project", selected_project.resource_id);
    try testing.expectEqual(daemon_state.Capability.project_manage, selected_project.capability);
    try testing.expect((try accessForRoute(&serve, arena, .projects, "/api/projects")) == null);
    const sessions = (try accessForRoute(&serve, arena, .sessions, "/api/sessions?project=/other")).?;
    try testing.expectEqualStrings("/work/project", sessions.resource_id);

    // The shell is the same page whatever the person can reach, so a login is the
    // whole of its gate. A session page still names the session it opens.
    try testing.expect((try accessForRoute(&serve, arena, .page, "/")) == null);
    try testing.expect((try accessForRoute(&serve, arena, .page, "/account")) == null);
    const session_page = (try accessForRoute(&serve, arena, .page, "/s/01JQ")).?;
    try testing.expectEqualStrings("session", session_page.resource_kind);
    try testing.expectEqualStrings("01JQ", session_page.resource_id);
    try testing.expectEqual(daemon_state.Capability.session_view, session_page.capability);
}

test "browser mutation origins match the configured public origin and reject lookalikes" {
    const arena = testing.allocator;
    try testing.expect(originMatchesExternal("https://chock.example/service/", "https://chock.example", arena));
    try testing.expect(originMatchesExternal("https://CHOCK.example", "https://chock.example:443", arena));
    try testing.expect(originMatchesExternal("http://localhost:7374", "http://localhost:7374", arena));
    try testing.expect(!originMatchesExternal("https://chock.example", "https://chock.example.evil.test", arena));
    try testing.expect(!originMatchesExternal("https://chock.example", "http://chock.example", arena));
    try testing.expect(!originMatchesExternal("https://chock.example:8443", "https://chock.example", arena));
    try testing.expect(!originMatchesExternal("https://chock.example", "https://chock.example/admin", arena));
    try testing.expect(!originMatchesExternal("https://chock.example", "https://user@chock.example", arena));
    try testing.expect(!originMatchesExternal("https://chock.example", "null", arena));
}

test "a query value is read by name and an empty one is no value at all" {
    const target = "/api/events?session=01JQ&after=4096&empty=";
    try testing.expectEqualStrings("01JQ", queryValue(target, "session").?);
    try testing.expectEqualStrings("4096", queryValue(target, "after").?);
    try testing.expect(queryValue(target, "empty") == null);
    try testing.expect(queryValue(target, "missing") == null);
    try testing.expect(queryValue(target, "aft") == null);
    try testing.expect(queryValue(target, "sess") == null);
    try testing.expect(queryValue("/api/sessions", "session") == null);
}

test "an event frame carries the log's own identifier and the log's own bytes" {
    var buffer: [512]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    const line = "{\"id\":4096,\"session\":\"01JQ\",\"time_ms\":1,\"event\":{\"message\":{}}}";
    try writeFrame(&writer, .{ .id = 4096, .payload = line });

    try testing.expectEqualStrings("id: 4096\ndata: " ++ line ++ "\n\n", writer.buffered());
    try testing.expect(std.mem.endsWith(u8, writer.buffered(), "\n\n"));
}

test "a daemon that is not running is a plain refusal that names what to do" {
    const gpa = testing.allocator;

    const said = try unreachableText(
        gpa,
        .{ .unix = "/run/user/1000/chock/daemon.sock" },
        error.NotListening,
    );
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "chock daemon") != null);
    try testing.expect(std.mem.indexOf(u8, said, "daemon.sock") != null);

    const remote = try unreachableText(
        gpa,
        .{ .ip = .{ .host = "10.0.0.4", .port = 7373 } },
        error.NotListening,
    );
    defer gpa.free(remote);
    try testing.expect(std.mem.indexOf(u8, remote, "10.0.0.4:7373") != null);
    try testing.expect(std.mem.indexOf(u8, remote, "--host") != null);
}

test "a daemon of another control protocol number reaches the browser as words" {
    const gpa = testing.allocator;

    const mismatch = try handshakeText(gpa, .{ .ip = .{ .host = "10.0.0.4", .port = 7373 } }, .{
        .mismatch = .{ .ours = 1, .theirs = 4 },
    });
    defer gpa.free(mismatch);
    try testing.expect(std.mem.indexOf(u8, mismatch, "10.0.0.4:7373") != null);
    try testing.expect(std.mem.indexOf(u8, mismatch, " 4 ") != null);
    try testing.expect(std.mem.indexOf(u8, mismatch, " 1") != null);

    const refused = try handshakeText(
        gpa,
        .{ .unix = "/run/user/1000/chock/daemon.sock" },
        .{ .refused = control.no_verb_text },
    );
    defer gpa.free(refused);
    try testing.expect(std.mem.indexOf(u8, refused, control.no_verb_text) != null);
    try testing.expect(std.mem.indexOf(u8, refused, "daemon.sock") != null);
}

test "the options parse, and a value that is not one is refused by name" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const plain = try parseOptions(&.{});
    try testing.expect(plain.daemon == null);
    try testing.expect(plain.project == null);
    try testing.expect(plain.socket == null);
    try testing.expect(plain.socket_group == null);
    try testing.expect(plain.host == null);
    try testing.expectEqual(default_port, plain.port);
    try testing.expect(default_port != control.default_port);

    const named = try parseOptions(&.{
        "--daemon",     "10.0.0.4:7373",
        "--project",    "/home/ross/chock",
        "--socket",     "/run/chock/other.sock",
        "--host",       "0.0.0.0",
        "--port",       "8080",
        "--allow-http",
    });
    try testing.expectEqualStrings("10.0.0.4:7373", named.daemon.?);
    try testing.expectEqualStrings("/home/ross/chock", named.project.?);
    try testing.expectEqualStrings("/run/chock/other.sock", named.socket.?);
    try testing.expect(named.socket_group == null);
    try testing.expectEqualStrings("0.0.0.0", named.host.?);
    try testing.expectEqual(@as(u16, 8080), named.port);
    try testing.expect(named.allow_http);
    try testing.expectEqualStrings("", said.err());

    const grouped = try parseOptions(&.{ "--socket", "/run/chock/serve.sock", "--socket-group", "chock-web" });
    try testing.expectEqualStrings("/run/chock/serve.sock", grouped.socket.?);
    try testing.expectEqualStrings("chock-web", grouped.socket_group.?);

    for ([_][]const u8{ "--daemon", "--project", "--socket", "--socket-group", "--host", "--port" }) |flag| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(&.{flag}));
        try testing.expect(std.mem.indexOf(u8, said.err(), flag) != null);
    }

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--host", "127.0.0.1", "--port", "seventy" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "seventy") != null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--port", "8080" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--host") != null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{
        "--host",
        "127.0.0.1",
        "--socket-group",
        "chock-web",
    }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--socket-group") != null);

    try testing.expectEqual(
        @as(u16, 0),
        (try parseOptions(&.{ "--host", "127.0.0.1", "--port", "0" })).port,
    );

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{"--nonsense"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--nonsense") != null);
    try testing.expectEqualStrings("", said.out());
}

test "a numeric socket group is read exactly" {
    try testing.expectEqual(@as(std.c.gid_t, 123), groupId(testing.allocator, testing.io, "123").?);
    try testing.expect(groupId(testing.allocator, testing.io, "") == null);
    try testing.expect(groupId(
        testing.allocator,
        testing.io,
        "a-group-that-does-not-exist-in-this-test",
    ) == null);
}

test "a request whose body cannot be discarded gets an answer and not a panic" {
    try testing.expect(!mayKeepAlive(.POST, .none, null));
    try testing.expect(!mayKeepAlive(.PUT, .none, null));

    try testing.expect(mayKeepAlive(.POST, .none, 0));
    try testing.expect(mayKeepAlive(.POST, .none, 12));
    try testing.expect(mayKeepAlive(.POST, .chunked, null));

    try testing.expect(mayKeepAlive(.GET, .none, null));
    try testing.expect(mayKeepAlive(.HEAD, .none, null));
}

/// A member, expanded. Only a test does this: the server never decompresses.
fn expandedForTest(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    const one = memberNamed(name) orelse return error.MemberMissing;
    var reading: std.Io.Reader = .fixed(one.bytes);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var expand: std.compress.flate.Decompress = .init(&reading, .gzip, &window);
    return expand.reader.allocRemaining(gpa, .limited(32 * 1024 * 1024));
}

test "the page fetches nothing from anywhere else" {
    const gpa = testing.allocator;
    // The page and the script it loads. A dependency on a CDN would be a tool
    // call reaching the network through the interface rather than through the
    // broker, so it is refused here rather than reviewed by eye.
    for ([_][]const u8{ "index.html", "boot.js" }) |name| {
        const said = try expandedForTest(gpa, name);
        defer gpa.free(said);
        for ([_][]const u8{ "http://", "https://", "//cdn" }) |outside| {
            try testing.expect(std.mem.indexOf(u8, said, outside) == null);
        }
    }

    const page = try expandedForTest(gpa, "index.html");
    defer gpa.free(page);
    try testing.expect(std.mem.indexOf(u8, page, "<!doctype html>") != null or
        std.mem.indexOf(u8, page, "<!DOCTYPE html>") != null);
}

const token_43 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A daemon that allows everything and keeps the bytes of each request it is sent.
const RecordingDaemon = struct {
    io: std.Io,
    server: std.Io.net.Server,
    stop: std.atomic.Value(bool) = .init(false),
    seen: [8192]u8 = undefined,
    seen_len: usize = 0,
    auth_status: []const u8 = "configured",

    fn start(self: *RecordingDaemon, io: std.Io) !std.Thread {
        const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        self.* = .{ .io = io, .server = try address.listen(io, .{ .reuse_address = true }) };
        return std.Thread.spawn(.{}, run, .{self});
    }

    fn port(self: *RecordingDaemon) u16 {
        return self.server.socket.address.getPort();
    }

    fn finish(self: *RecordingDaemon, thread: std.Thread) void {
        self.stop.store(true, .release);
        const wake = self.server.socket.address.connect(self.io, .{ .mode = .stream }) catch null;
        if (wake) |stream| stream.close(self.io);
        thread.join();
        self.server.deinit(self.io);
    }

    fn keep(self: *RecordingDaemon, bytes: []const u8) void {
        const room = @min(bytes.len, self.seen.len - self.seen_len);
        @memcpy(self.seen[self.seen_len..][0..room], bytes[0..room]);
        self.seen_len += room;
    }

    fn run(self: *RecordingDaemon) void {
        while (!self.stop.load(.acquire)) {
            var stream = self.server.accept(self.io) catch return;
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) return;
            var read_buffer: [8 * 1024]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            var write_buffer: [4 * 1024]u8 = undefined;
            var writer = stream.writer(self.io, &write_buffer);
            _ = (reader.interface.takeDelimiter('\n') catch null) orelse continue;
            (control.Greeting{}).write(.answer, &writer.interface) catch continue;
            writer.interface.flush() catch continue;
            const line = (reader.interface.takeDelimiter('\n') catch null) orelse continue;
            self.keep(line);
            self.keep("\n");
            self.keep(reader.interface.buffered());
            self.keep("|\n");
            const trimmed = std.mem.trimEnd(u8, line, "\r");
            const answer: []const u8 = if (std.mem.startsWith(u8, trimmed, "auth_status"))
                self.auth_status
            else if (std.mem.startsWith(u8, trimmed, "auth_authorize"))
                "allow"
            else if (std.mem.startsWith(u8, trimmed, "auth_local_setup"))
                "123e4567-e89b-42d3-a456-426614174000\tmember\t" ++ token_43 ++ "\t1800000000000"
            else
                "done";
            writer.interface.print("ok {s}\n", .{answer}) catch continue;
            writer.interface.flush() catch continue;
        }
    }

    fn saw(self: *const RecordingDaemon, verb: []const u8) bool {
        var lines = std.mem.splitScalar(u8, self.seen[0..self.seen_len], '|');
        while (lines.next()) |one| {
            if (std.mem.startsWith(u8, std.mem.trimStart(u8, one, "\n"), verb)) return true;
        }
        return false;
    }
};

/// Sends the raw bytes through a gateway connection and returns the status code.
fn gatewayStatus(serve: *Serve, raw: []const u8) !u16 {
    const io = serve.io;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const Accept = struct {
        fn run(gate: *Serve, from: *std.Io.net.Server) void {
            const stream = from.accept(gate.io) catch return;
            _ = gate.live.fetchAdd(1, .monotonic);
            runConnection(.{ .serve = gate, .stream = stream });
        }
    };
    const thread = try std.Thread.spawn(.{}, Accept.run, .{ serve, &listener });
    defer thread.join();

    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    var read_buffer: [4096]u8 = undefined;
    var reader = client.reader(io, &read_buffer);
    var write_buffer: [4096]u8 = undefined;
    var writer = client.writer(io, &write_buffer);
    try writer.interface.writeAll(raw);
    try writer.interface.flush();
    const status_line = (try reader.interface.takeDelimiter('\n')) orelse return error.NoResponse;
    const space = std.mem.indexOfScalar(u8, status_line, ' ') orelse return error.NoResponse;
    return std.fmt.parseInt(u16, status_line[space + 1 ..][0..3], 10);
}

fn gatewayFor(daemon: *RecordingDaemon, io: std.Io) Serve {
    return .{
        .gpa = testing.allocator,
        .io = io,
        .daemon = .{ .ip = .{ .host = "127.0.0.1", .port = daemon.port() } },
        .project = "/project",
        .owner_uid = 0,
        .service_auth = .init(true),
        .external_url = "http://127.0.0.1:7374",
        .check_host = true,
        .setup_token = "setup-token-for-the-test",
    };
}

test "a session value with a trailing space is refused before the daemon is asked to read it" {
    var daemon: RecordingDaemon = undefined;
    const thread = try daemon.start(testing.io);
    defer daemon.finish(thread);
    var serve = gatewayFor(&daemon, testing.io);

    // Two spaces before the version leave a space at the end of the target.
    const status = try gatewayStatus(
        &serve,
        "GET /api/lines?session=01JQ  HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nCookie: chock_session=junk\r\n\r\n",
    );
    try testing.expect(status == 400 or status == 401);
    try testing.expect(!daemon.saw("read"));
}

test "a project value cannot carry a tab or a newline into the daemon request" {
    var daemon: RecordingDaemon = undefined;
    const thread = try daemon.start(testing.io);
    defer daemon.finish(thread);
    var serve = gatewayFor(&daemon, testing.io);

    for ([_][]const u8{ "%09", "%0A" }) |escape| {
        var raw: [256]u8 = undefined;
        const request = try std.fmt.bufPrint(
            &raw,
            "POST /api/fork?session=01JQ&project=%2Fwork{s}injected HTTP/1.1\r\nHost: 127.0.0.1:7374\r\n" ++
                "Cookie: chock_session=" ++ token_43 ++ "\r\nContent-Length: 0\r\n\r\n",
            .{escape},
        );
        const status = try gatewayStatus(&serve, request);
        try testing.expectEqual(@as(u16, 400), status);
        try testing.expect(!daemon.saw("fork"));
    }
}

test "the first local setup is refused without a setup token, with and without an Origin" {
    var daemon: RecordingDaemon = undefined;
    const thread = try daemon.start(testing.io);
    defer daemon.finish(thread);
    daemon.auth_status = "setup-required";
    var serve = gatewayFor(&daemon, testing.io);
    serve.service_auth = .init(false);

    const body = "{\"username\":\"intruder\",\"password\":\"correct horse battery\"}";
    const heads = [_][]const u8{
        "POST /api/setup/local HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nContent-Length: 58\r\n\r\n",
        "POST /api/setup/local HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nOrigin: http://127.0.0.1:7374\r\nContent-Length: 58\r\n\r\n",
        "POST /api/setup/local HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nX-Chock-Setup-Token: wrong\r\nContent-Length: 58\r\n\r\n",
    };
    comptime std.debug.assert(body.len == 58);
    inline for (heads) |head| {
        const status = try gatewayStatus(&serve, head ++ body);
        try testing.expect(status == 401 or status == 403);
        try testing.expect(!daemon.saw("auth_local_setup"));
    }

    const status = try gatewayStatus(
        &serve,
        "POST /api/setup/local HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nX-Chock-Setup-Token: setup-token-for-the-test\r\n" ++
            "Content-Length: 58\r\n\r\n" ++ body,
    );
    try testing.expectEqual(@as(u16, 303), status);
    try testing.expect(daemon.saw("auth_local_setup"));
}

test "a Host header that is not the external URL is refused" {
    var daemon: RecordingDaemon = undefined;
    const thread = try daemon.start(testing.io);
    defer daemon.finish(thread);
    var serve = gatewayFor(&daemon, testing.io);

    const status = try gatewayStatus(&serve, "GET /api/auth/status HTTP/1.1\r\nHost: attacker.example\r\n\r\n");
    try testing.expectEqual(@as(u16, 421), status);
    try testing.expect(!daemon.saw("auth_status"));
}

test "a two line prompt reaches the daemon as one line and decodes whole" {
    var daemon: RecordingDaemon = undefined;
    const thread = try daemon.start(testing.io);
    defer daemon.finish(thread);
    daemon.auth_status = "single-user";
    var serve = gatewayFor(&daemon, testing.io);
    serve.service_auth = .init(false);

    const text = "first paragraph\n\nsecond paragraph\n";
    const status = try gatewayStatus(
        &serve,
        "POST /api/prompt?session=01JQ&project=%2Fwork HTTP/1.1\r\nHost: 127.0.0.1:7374\r\nContent-Length: 34\r\n\r\n" ++ text,
    );
    try testing.expectEqual(@as(u16, 200), status);
    try testing.expect(daemon.saw("prompt"));

    var lines = std.mem.splitScalar(u8, daemon.seen[0..daemon.seen_len], '\n');
    const line = while (lines.next()) |one| {
        if (std.mem.startsWith(u8, one, "prompt ")) break one;
    } else return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, line, "second") == null);
    const parsed = try control.Request.parse(line);
    var room = std.heap.ArenaAllocator.init(testing.allocator);
    defer room.deinit();
    try testing.expectEqualStrings(text, try control.decodeMessage(room.allocator(), parsed.prompt.message));
}

test "an event stream asks the daemon for the session its request named, whatever the body held" {
    const io = testing.io;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var gateway_server = try address.listen(io, .{ .reuse_address = true });
    defer gateway_server.deinit(io);

    var daemon: RecordingDaemon = undefined;
    const daemon_thread = try daemon.start(io);
    var daemon_finished = false;
    defer if (!daemon_finished) daemon.finish(daemon_thread);

    const Gateway = struct {
        io: std.Io,
        server: *std.Io.net.Server,
        serve: *Serve,

        fn run(self: *@This()) void {
            var stream = self.server.accept(self.io) catch return;
            defer stream.close(self.io);
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            var read_buffer: [max_head_bytes]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            var write_buffer: [4 * 1024]u8 = undefined;
            var writer = stream.writer(self.io, &write_buffer);
            var http = std.http.Server.init(&reader.interface, &writer.interface);
            var request = http.receiveHead() catch return;
            serveEvents(self.serve, arena.allocator(), &request) catch return;
        }
    };

    var serve = gatewayFor(&daemon, io);
    serve.service_auth = .init(false);
    var gateway = Gateway{ .io = io, .server = &gateway_server, .serve = &serve };
    const gateway_thread = try std.Thread.spawn(.{}, Gateway.run, .{&gateway});

    const client = try (control.Address{ .ip = .{
        .host = "127.0.0.1",
        .port = gateway_server.socket.address.getPort(),
    } }).connect(io);
    defer client.close(io);
    var client_write: [4 * 1024]u8 = undefined;
    var client_writer = client.writer(io, &client_write);
    const body_len = 2 * max_head_bytes;
    try client_writer.interface.print(
        "GET /events?session=named-session HTTP/1.1\r\nhost: x\r\ncontent-length: {d}\r\n\r\n",
        .{body_len},
    );
    try client_writer.interface.splatByteAll('Z', body_len);
    try client_writer.interface.flush();

    var client_read: [4 * 1024]u8 = undefined;
    var client_reader = client.reader(io, &client_read);
    _ = client_reader.interface.discardRemaining() catch {};
    gateway_thread.join();
    daemon.finish(daemon_thread);
    daemon_finished = true;

    try testing.expect(std.mem.indexOf(u8, daemon.seen[0..daemon.seen_len], "named-session") != null);
}

test "a gateway connection that sends nothing does not hold its slot for good" {
    const io = testing.io;
    var serve: Serve = .{
        .gpa = testing.allocator,
        .io = io,
        .daemon = .{ .unix = "/nonexistent" },
        .project = "/project",
        .owner_uid = std.posix.system.getuid(),
        .head_deadline_ms = 200,
    };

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

    _ = serve.live.fetchAdd(1, .monotonic);
    const thread = try std.Thread.spawn(.{}, runConnection, .{Connection{
        .serve = &serve,
        .stream = accepted,
    }});

    var waited_ms: u32 = 0;
    while (waited_ms < 5000 and serve.live.load(.monotonic) != 0) : (waited_ms += 50) {
        std.Io.sleep(io, .fromMilliseconds(50), .awake) catch break;
    }
    const released = serve.live.load(.monotonic) == 0;

    client.close(io);
    client_open = false;
    thread.join();
    try testing.expect(released);
}

test "a gateway connection that sends a head and then no body does not hold its slot for good" {
    const io = testing.io;
    var serve: Serve = .{
        .gpa = testing.allocator,
        .io = io,
        .daemon = .{ .unix = "/nonexistent" },
        .project = "/project",
        .owner_uid = std.posix.system.getuid(),
        .head_deadline_ms = 200,
    };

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

    var write_buffer: [256]u8 = undefined;
    var writer = client.writer(io, &write_buffer);
    try writer.interface.writeAll("POST /nothing HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\n");
    try writer.interface.flush();

    _ = serve.live.fetchAdd(1, .monotonic);
    const thread = try std.Thread.spawn(.{}, runConnection, .{Connection{
        .serve = &serve,
        .stream = accepted,
    }});

    var waited_ms: u32 = 0;
    while (waited_ms < 5000 and serve.live.load(.monotonic) != 0) : (waited_ms += 50) {
        std.Io.sleep(io, .fromMilliseconds(50), .awake) catch break;
    }
    const released = serve.live.load(.monotonic) == 0;

    client.close(io);
    client_open = false;
    thread.join();
    try testing.expect(released);
}

test "the client text of an accepted connection is the address of its peer" {
    const io = testing.io;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const client = try (control.Address{ .ip = .{
        .host = "127.0.0.1",
        .port = server.socket.address.getPort(),
    } }).connect(io);
    defer client.close(io);
    const accepted = try server.accept(io);
    defer accepted.close(io);

    var text: [32]u8 = undefined;
    try testing.expectEqualStrings("7f000001", clientText(&text, accepted.socket.address));
}
