//! What a frontend reads back out of the daemon: a session's log, the sessions
//! and projects it may see, and the answer it gives to an approval.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_proto = @import("chock-proto");
const control = chock_proto.control;

const session_paths = @import("../session.zig");
const sessions_cmd = @import("../sessions.zig");
const daemon_cmd = @import("../daemon.zig");
const Daemon = daemon_cmd.Daemon;
const Session = daemon_cmd.Session;
const fail = daemon_cmd.fail;
const failWith = daemon_cmd.failWith;
const say = daemon_cmd.say;
const probeRequest = daemon_cmd.probeRequest;
const watch_idle_ms = daemon_cmd.watch_idle_ms;
const checkedSession = @import("turns.zig").checkedSession;

const testing = std.testing;

pub fn handleRead(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.Read,
    include_end_offset: bool,
    event_limit: usize,
) void {
    if (!session_paths.isValidId(one.session)) {
        fail(writer, "that is not a session identifier");
        return;
    }

    const remembered = daemon.logPathFor(one.session) catch {
        fail(writer, "out of memory");
        return;
    };
    defer if (remembered) |path| daemon.gpa.free(path);

    // Session identifiers are globally unique. A daemon can therefore recover
    // an older session after a restart by looking through the same project
    // directories its `list` request already exposes; the version-1 read API
    // does not need a project field.
    const log_path = remembered orelse logPathAnywhere(daemon, arena, one.session) orelse {
        fail(writer, "no project has a session with that identifier");
        return;
    };

    var opened = openLog(daemon, writer, log_path, one.session) orelse return;
    defer opened.close(daemon.io);

    var feed = control.Feed{ .after = one.after };
    _ = feed.events(arena, daemon.io, opened.storage(), writer, event_limit) catch |err| {
        failWith(writer, "the session log could not be read from there", @errorName(err));
        return;
    };
    if (include_end_offset) writer.print(control.ok_prefix ++ "offset {d}\n", .{feed.end_offset}) catch return;
    writer.flush() catch return;
}

pub fn logPathAnywhere(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    session: []const u8,
) ?[:0]const u8 {
    const projects = session_paths.listProjects(arena, daemon.io, daemon.env) catch return null;
    for (projects) |project| {
        const candidate = std.fmt.allocPrintSentinel(
            arena,
            "{s}/{s}.jsonl",
            .{ project.dir, session },
            0,
        ) catch return null;
        const file = std.Io.Dir.openFileAbsolute(daemon.io, candidate, .{}) catch continue;
        file.close(daemon.io);
        return candidate;
    }
    return null;
}

pub fn handleWatch(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    handle: std.posix.fd_t,
    one: control.Request.Watch,
) void {
    const id = checkedSession(writer, one.project, one.session) orelse return;

    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, one.project, &id) catch {
        fail(writer, "the session path could not be built");
        return;
    };
    defer paths.deinit();

    _ = std.Io.Dir.cwd().statFile(daemon.io, paths.log, .{}) catch {
        fail(writer, "this machine holds no session with that identifier under that project");
        return;
    };

    var feed = control.Feed{ .after = one.after };
    if (one.after == 0) {
        var opened = openLog(daemon, writer, paths.log, &id) orelse return;
        defer opened.close(daemon.io);
        feed.header(daemon.io, opened.storage(), writer) catch |err| {
            failWith(writer, "the session log's header could not be read", @errorName(err));
            return;
        };
    }

    while (true) {
        const grew = grow: {
            var opened = openLog(daemon, writer, paths.log, &id) orelse return;
            defer opened.close(daemon.io);
            break :grow feed.events(arena, daemon.io, opened.storage(), writer, 0) catch |err| {
                failWith(writer, "the session log could not be read", @errorName(err));
                return;
            };
        };
        writer.flush() catch return;

        if (feed.ended and sessions_cmd.livenessOf(daemon.io, paths.log) != .live) return;

        if (!grew) {
            if (peerGone(handle, watch_idle_ms)) return;
        }
    }
}

pub const Opened = struct {
    backing: chock_proto.storage.JsonLines,

    pub fn storage(self: *Opened) chock_proto.storage.Storage {
        return self.backing.storage();
    }

    pub fn close(self: *Opened, io: std.Io) void {
        self.backing.log.close(io);
    }
};

pub fn openLog(
    daemon: *Daemon,
    writer: *std.Io.Writer,
    log_path: [:0]const u8,
    id: []const u8,
) ?Opened {
    const log = chock_proto.log.Log.open(daemon.io, log_path, id) catch |err| {
        failWith(writer, "the session log could not be opened", @errorName(err));
        return null;
    };
    return .{ .backing = .{ .log = log } };
}

pub fn peerGone(handle: std.posix.fd_t, timeout_ms: u64) bool {
    var fds = [_]std.posix.pollfd{.{
        .fd = handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const bounded: i32 = if (timeout_ms > std.math.maxInt(i32))
        std.math.maxInt(i32)
    else
        @intCast(timeout_ms);
    const ready = std.posix.poll(&fds, bounded) catch return false;
    if (ready == 0) return false;
    if (fds[0].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) return true;

    var scratch: [64]u8 = undefined;
    const read = std.posix.read(handle, &scratch) catch return true;
    return read == 0;
}

pub fn handleList(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.List,
) void {
    // Empty asks for every project, which is what a picker covering more than
    // one needs. A named project still has to be a real path.
    if (one.project.len == 0) {
        const found = session_paths.listProjects(arena, daemon.io, daemon.env) catch {
            fail(writer, "the projects could not be read");
            return;
        };
        for (found) |project| {
            if (!listInto(daemon, arena, writer, project.dir, project.name, project.root)) return;
        }
        writer.flush() catch return;
        return;
    }

    if (!std.fs.path.isAbsolute(one.project)) {
        fail(writer, "the project directory has to be an absolute path");
        return;
    }

    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };

    if (!listInto(daemon, arena, writer, dir, "", one.project)) return;
    writer.flush() catch return;
}

/// Write out every session in one directory. False when something refused and
/// the caller has already been told.
pub fn listInto(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    dir: []const u8,
    project: []const u8,
    root: []const u8,
) bool {
    const found = sessions_cmd.list(arena, daemon.io, dir) catch {
        fail(writer, "out of memory");
        return false;
    };

    for (found) |session| {
        var row = rowOf(session);
        row.project = project;
        row.project_root = root;
        const text = row.toJson(arena) catch {
            fail(writer, "a session could not be written out");
            return false;
        };
        say(writer, .{ .record = .{ .id = session.started_ms, .payload = text } });
    }
    return true;
}

/// Every project this daemon can see, one record each.
pub fn handleProjects(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer) void {
    if (daemon.oidc != null) {
        const database = if (daemon.database) |*value| value else {
            fail(writer, "the daemon database is not available");
            return;
        };
        const registered = database.listProjects(arena) catch {
            fail(writer, "the registered projects could not be read");
            return;
        };
        for (registered, 0..) |one, index| {
            const row: control.ProjectRow = .{
                .id = &one.id,
                .root = one.root,
                .source_kind = one.source_kind,
                .source_locator = one.source_locator,
                .name = one.name,
                .status = one.status,
            };
            const text = row.toJson(arena) catch {
                fail(writer, "a project could not be written out");
                return;
            };
            say(writer, .{ .record = .{ .id = index, .payload = text } });
        }
        writer.flush() catch return;
        return;
    }

    const found = session_paths.listProjects(arena, daemon.io, daemon.env) catch {
        fail(writer, "the projects could not be read");
        return;
    };

    for (found, 0..) |one, index| {
        const row: control.ProjectRow = .{
            .root = one.root,
            .name = one.name,
            .sessions = one.sessions,
        };
        const text = row.toJson(arena) catch {
            fail(writer, "a project could not be written out");
            return;
        };
        say(writer, .{ .record = .{ .id = index, .payload = text } });
    }
    writer.flush() catch return;
}

pub fn rowOf(session: sessions_cmd.Session) control.SessionRow {
    return .{
        .id = session.id,
        .started_ms = session.started_ms,
        .forked_from = session.forked_from,
        .forked_at = session.forked_at,
        .model = session.model,
        .model_count = session.model_count,
        .model_alias = session.model_alias,
        .title = session.title,
        .live = @tagName(session.live),
        .end = if (session.end) |reason| reason.wireName() else null,
        .turns = session.spend.turns,
        .input_tokens = session.spend.input_tokens,
        .output_tokens = session.spend.output_tokens,
        .amount = session.spend.amount,
        .currency = session.spend.currency,
        .spend_enforceable = session.spend.enforceable(),
        .readable = session.readable,
        .complete = session.complete,
        .chain = control.verdictName(session.chain.verdict),
        .chain_events = session.chain.events,
        .chain_chained = session.chain.chained,
        .has_work = session.has_work,
        .has_root = session.has_root,
    };
}

pub fn handleAnswer(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.Answer_,
) void {
    handleAnswerWithAuthor(daemon, arena, writer, one, "");
}

pub fn handleAnswerWithAuthor(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.Answer_,
    responder_id: []const u8,
) void {
    const id = checkedSession(writer, one.project, one.session) orelse return;

    if (daemon.database) |*database| {
        const placement = database.sessionPlacement(&id) catch {
            fail(writer, "the session execution placement could not be checked");
            return;
        };
        if (placement == .client) {
            answerClientHostedApproval(daemon, writer, one, id, responder_id);
            return;
        }
    }

    const dir = session_paths.projectDir(arena, daemon.env, one.project) catch {
        fail(writer, "the session directory could not be built");
        return;
    };
    var paths = chock_broker.socket.pathsFor(arena, dir, &id) catch {
        fail(writer, "the approval socket path could not be built");
        return;
    };
    defer paths.deinit();

    const address = control.unixAddress(paths.socket) catch {
        fail(writer, "the approval socket path is too long for a socket");
        return;
    };
    const stream = address.connect(daemon.io) catch {
        fail(writer, "that session is not listening for an answer, so it has ended or asked nothing");
        return;
    };
    defer stream.close(daemon.io);

    const text = chock_proto.event.toJson(arena, .{
        .id = 0,
        .session = &id,
        .time_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds(),
        .event = .{
            .approval_response = .{
                .request_id = one.request_id,
                .decision = one.decision.decision(),
                .responder = "",
                .responder_id = responder_id,
            },
        },
    }) catch {
        fail(writer, "the answer could not be written out");
        return;
    };

    if (!chock_broker.socket.writeAll(stream.socket.handle, text) or
        !chock_broker.socket.writeAll(stream.socket.handle, "\n"))
    {
        fail(writer, "that session went away before it could be answered");
        return;
    }
    say(writer, .{ .ok = "answered" });
}

/// Client-hosted turns have no daemon-local approval socket. Record their
/// authenticated answer in the canonical transcript; the active worker tails
/// that log and the local Broker observes the same response event.
pub fn answerClientHostedApproval(
    daemon: *Daemon,
    writer: *std.Io.Writer,
    one: control.Request.Answer_,
    id: [session_paths.id_length]u8,
    responder_id: []const u8,
) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, one.project, &id) catch {
        fail(writer, "the client-hosted session log path could not be built");
        return;
    };
    defer paths.deinit();
    var opened = openLog(daemon, writer, paths.log, &id) orelse return;
    defer opened.close(daemon.io);
    var locked = opened.storage().lock(daemon.io) catch {
        fail(writer, "the session log is busy; retry the approval");
        return;
    };
    defer locked.unlock(daemon.io) catch {};

    const active = database.clientTurnActive(&id) catch {
        fail(writer, "the client-hosted turn state could not be checked");
        return;
    };
    if (!active) {
        fail(writer, "there is no active client-hosted turn to approve");
        return;
    }
    const request_id = chock_broker.Broker.openRequest(daemon.gpa, daemon.io, opened.storage()) catch {
        fail(writer, "the open approval request could not be read");
        return;
    } orelse {
        fail(writer, "that approval has already been answered or is no longer open");
        return;
    };
    if (request_id != one.request_id) {
        fail(writer, "that approval is no longer the active request");
        return;
    }
    const action = chock_broker.Broker.requestAction(daemon.gpa, daemon.io, opened.storage(), request_id) catch {
        fail(writer, "the approval action could not be read");
        return;
    } orelse {
        fail(writer, "the approval request is missing from the session log");
        return;
    };
    defer daemon.gpa.free(action);
    const recorded = chock_broker.Broker.recordableDecision(
        daemon.gpa,
        daemon.io,
        opened.storage(),
        request_id,
        one.decision.decision(),
    ) catch {
        fail(writer, "the approval request could not be read");
        return;
    };
    _ = locked.append(daemon.gpa, daemon.io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = recorded,
        .responder = "",
        .action = action,
        .responder_id = responder_id,
    } }, std.Io.Timestamp.now(daemon.io, .real).toMilliseconds()) catch {
        fail(writer, "the approval response could not be recorded");
        return;
    };
    say(writer, .{ .ok = "answered" });
}

test "read keeps its version 1 shape and can find a session after daemon restart" {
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
    const project = try std.fs.path.join(arena, &.{ home, "project" });

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", home);

    var daemon = Daemon{ .gpa = gpa, .io = io, .exe_path = "/nowhere/chock", .env = &env };
    defer daemon.deinit();

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    var paths = try session_paths.pathsFor(gpa, &env, project, id);
    defer paths.deinit();
    try session_paths.create(io, paths);
    session_paths.markProject(io, paths, project);
    const file = try std.Io.Dir.createFileAbsolute(io, paths.log, .{});
    file.close(io);

    try testing.expectEqualStrings(paths.log, logPathAnywhere(&daemon, arena, id).?);

    var answer_buffer: [4096]u8 = undefined;
    const bad = probeRequest(
        &daemon,
        arena,
        &answer_buffer,
        "read ../../etc/passwd 0",
    );
    try testing.expect(std.mem.indexOf(u8, bad.answer, "not a session identifier") != null);
}
