//! A session's turns, as the daemon runs them. A prompt is appended under the
//! author who sent it, the worker thread takes the turn, and an answer to an
//! approval goes back into the same log.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const control = chock_proto.control;
const daemon_state = @import("chock-daemon").state;

const interrupt = @import("../interrupt.zig");
const run_cmd = @import("../run.zig");
const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const telemetry = @import("chock-telemetry");
const daemon_cmd = @import("../daemon.zig");
const Daemon = daemon_cmd.Daemon;
const Opened = @import("reading.zig").Opened;
const PromptAppendResult = daemon_cmd.PromptAppendResult;
const Turn = daemon_cmd.Turn;
const fail = daemon_cmd.fail;
const say = daemon_cmd.say;
const handleAnswerWithAuthor = @import("reading.zig").handleAnswerWithAuthor;
const logEnd = daemon_cmd.logEnd;
const makeDirAll = daemon_cmd.makeDirAll;
const openLog = @import("reading.zig").openLog;
const resolveDaemonProvider = daemon_cmd.resolveDaemonProvider;
const snapshotOnDisk = daemon_cmd.snapshotOnDisk;
const start = daemon_cmd.start;
const daemon_guest = @import("guest.zig");
const copyForkSnapshot = daemon_guest.copyForkSnapshot;
const guestSnapshotPath = daemon_guest.guestSnapshotPath;
const releaseGuestLater = daemon_guest.releaseGuestLater;
const startGuest = daemon_guest.startGuest;

const testing = std.testing;

pub fn handleAuthPrompt(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthPrompt) void {
    if (!std.fs.path.isAbsolute(one.project) or one.session.len == 0 or one.session.len > 128) {
        fail(writer, "the authenticated prompt needs an absolute project and session identifier");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    const allowed = database.authorizeSession(&principal.id, one.session, .session_prompt) catch {
        fail(writer, "session authorization could not be checked");
        return;
    };
    const project_matches = database.sessionBelongsToProject(one.session, one.project) catch {
        fail(writer, "session project authorization could not be checked");
        return;
    };
    if (!allowed or !project_matches) {
        fail(writer, "session access does not allow prompting");
        return;
    }
    const placement = database.sessionPlacement(one.session) catch {
        fail(writer, "the session execution placement could not be checked");
        return;
    } orelse {
        fail(writer, "the session is not registered with this daemon");
        return;
    };
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.message) catch {
        fail(writer, "the authenticated message is malformed");
        return;
    };
    if (decoded_len == 0 or decoded_len > 64 * 1024) {
        fail(writer, "the authenticated message is empty or too large");
        return;
    }
    const message = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the authenticated message could not be read");
        return;
    };
    decoder.decode(message, one.message) catch {
        fail(writer, "the authenticated message is malformed");
        return;
    };
    if (placement == .client) {
        const id = checkedSession(writer, one.project, one.session) orelse return;
        const admitted = database.beginClientTurn(one.session) catch {
            fail(writer, "the client-hosted turn could not be admitted");
            return;
        };
        if (!admitted) {
            fail(writer, "the client worker is already processing a turn; wait for it to finish before prompting again");
            return;
        }
        switch (appendAuthenticatedPrompt(daemon, one.project, id, message, &principal.id)) {
            .appended => {},
            .not_written => |reason| {
                const released = database.finishClientTurn(one.session) catch {
                    fail(writer, "the prompt was not appended and the client turn guard could not be released");
                    return;
                };
                if (!released) {
                    fail(writer, "the prompt was not appended and its client turn guard was no longer active");
                    return;
                }
                fail(writer, reason);
                return;
            },
            .uncertain => |reason| {
                fail(writer, reason);
                return;
            },
        }
        say(writer, .{ .ok = "queued for client host" });
        const attributes = [_]telemetry.Attribute{
            .{ .key = "session.placement", .value = .{ .string = "client" } },
        };
        telemetry.event("chock.session.turn.queued", .info, &attributes);
        return;
    }
    var wipe = false;
    const provider = resolveDaemonProvider(daemon, arena, writer, database, &principal.id, &wipe) orelse return;
    // `beginSession` takes its own copy of the token, and frees that one zeroed,
    // so the copy a resolver wrote is wiped here rather than left for the arena.
    defer if (wipe) std.crypto.secureZero(u8, @constCast(provider.token));
    const id = checkedSession(writer, one.project, one.session) orelse return;
    beginSession(daemon, writer, one.project, id, .{ .auth_say = .{
        .message = message,
        .author_id = principal.id,
        .provider = provider,
    } });
}

pub fn handleAuthCancel(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthCancel) void {
    if (!std.fs.path.isAbsolute(one.project) or !session_paths.isValidId(one.session)) {
        fail(writer, "the authenticated cancellation needs an absolute project and valid session identifier");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    const allowed = database.authorizeSession(&principal.id, one.session, .session_prompt) catch {
        fail(writer, "session authorization could not be checked");
        return;
    };
    const project_matches = database.sessionBelongsToProject(one.session, one.project) catch {
        fail(writer, "session project authorization could not be checked");
        return;
    };
    if (!allowed or !project_matches) {
        fail(writer, "session access does not allow cancellation");
        return;
    }
    const placement = database.sessionPlacement(one.session) catch {
        fail(writer, "the session execution placement could not be checked");
        return;
    } orelse {
        fail(writer, "the session is not registered with this daemon");
        return;
    };
    const id = checkedSession(writer, one.project, one.session) orelse return;
    if (placement == .daemon) {
        if (daemon.cancelTurn(&id)) {
            say(writer, .{ .ok = "interrupted" });
        } else {
            say(writer, .{ .ok = "that session is running nothing" });
        }
        return;
    }

    switch (appendClientCancellation(daemon, arena, database, writer, one.project, id, &principal.id)) {
        .appended => say(writer, .{ .ok = "cancellation requested" }),
        .not_written => |reason| fail(writer, reason),
        .uncertain => |reason| fail(writer, reason),
    }
}

pub fn appendAuthenticatedPrompt(
    daemon: *Daemon,
    project: []const u8,
    id: [session_paths.id_length]u8,
    message: []const u8,
    author_id: []const u8,
) PromptAppendResult {
    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, project, &id) catch {
        return .{ .not_written = "the client-hosted session path could not be built" };
    };
    defer paths.deinit();
    makeDirAll(daemon.io, paths.dir) catch {
        return .{ .not_written = "the client-hosted session directory could not be made" };
    };
    const log = chock_proto.log.Log.open(daemon.io, paths.log, &id) catch
        return .{ .not_written = "the client-hosted session log could not be opened" };
    var opened = Opened{ .backing = .{ .log = log } };
    defer opened.close(daemon.io);
    var locked = opened.storage().lock(daemon.io) catch {
        return .{ .not_written = "the client-hosted session log could not be locked" };
    };
    defer locked.unlock(daemon.io) catch {};
    const content = [_]chock_proto.event.ContentPart{.{ .text = message }};
    _ = locked.append(daemon.gpa, daemon.io, .{ .message = .{
        .role = .user,
        .content = &content,
        .author_id = author_id,
    } }, std.Io.Timestamp.now(daemon.io, .real).toMilliseconds()) catch {
        return .{ .uncertain = "the client-hosted prompt append failed ambiguously; the turn remains locked to protect event order" };
    };
    return .appended;
}

pub fn appendClientCancellation(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    database: *daemon_state.Database,
    writer: *std.Io.Writer,
    project: []const u8,
    id: [session_paths.id_length]u8,
    identity_id: []const u8,
) PromptAppendResult {
    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, project, &id) catch {
        return .{ .not_written = "the client-hosted session path could not be built" };
    };
    defer paths.deinit();
    var opened = openLog(daemon, writer, paths.log, &id) orelse {
        return .{ .not_written = "the client-hosted session log could not be opened" };
    };
    defer opened.close(daemon.io);
    var locked = opened.storage().lock(daemon.io) catch {
        return .{ .not_written = "the client-hosted session log could not be locked" };
    };
    defer locked.unlock(daemon.io) catch {};
    const active = database.clientTurnActive(&id) catch {
        return .{ .not_written = "the client-hosted turn state could not be checked" };
    };
    if (!active) return .{ .not_written = "there is no active client-hosted turn to cancel" };
    var replay = opened.backing.log.replayFrom(arena, daemon.io, 0) catch {
        return .{ .not_written = "the client-hosted session history could not be read" };
    };
    defer replay.deinit();
    var latest_is_end = false;
    while (replay.next(daemon.io) catch {
        return .{ .not_written = "the client-hosted session history could not be read" };
    }) |parsed| {
        defer parsed.deinit();
        latest_is_end = parsed.value.event == .session_end;
    }
    if (latest_is_end) return .{ .not_written = "the client-hosted turn has already ended" };
    _ = locked.append(daemon.gpa, daemon.io, .{ .worker_cancel = .{
        .requested_by = identity_id,
    } }, std.Io.Timestamp.now(daemon.io, .real).toMilliseconds()) catch {
        return .{ .uncertain = "the cancellation record could not be appended unambiguously" };
    };
    return .appended;
}

pub fn appendAgentAnswer(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    project: []const u8,
    id: [session_paths.id_length]u8,
    request_id: u64,
    answer: []const u8,
    identity_id: []const u8,
) PromptAppendResult {
    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, project, &id) catch {
        return .{ .not_written = "the session path could not be built" };
    };
    defer paths.deinit();
    const log = chock_proto.log.Log.open(daemon.io, paths.log, &id) catch
        return .{ .not_written = "the session log could not be opened" };
    var opened = Opened{ .backing = .{ .log = log } };
    defer opened.close(daemon.io);
    var locked = opened.storage().lock(daemon.io) catch {
        return .{ .not_written = "the session log could not be locked" };
    };
    defer locked.unlock(daemon.io) catch {};

    var replay = opened.backing.log.replayFrom(arena, daemon.io, 0) catch {
        return .{ .not_written = "the session history could not be read" };
    };
    defer replay.deinit();
    var question_pending = false;
    while (replay.next(daemon.io) catch {
        return .{ .not_written = "the session history could not be read" };
    }) |parsed| {
        defer parsed.deinit();
        if (parsed.value.id == request_id and parsed.value.event == .agent_question) {
            question_pending = true;
            continue;
        }
        switch (parsed.value.event) {
            .agent_answer => |prior| {
                if (prior.request_id == request_id) question_pending = false;
            },
            .session_end => {
                if (question_pending) question_pending = false;
            },
            else => {},
        }
    }
    if (!question_pending) return .{ .not_written = "that agent question is no longer waiting for an answer" };
    _ = locked.append(daemon.gpa, daemon.io, .{ .agent_answer = .{
        .request_id = request_id,
        .answer = answer,
        .responder_id = identity_id,
    } }, std.Io.Timestamp.now(daemon.io, .real).toMilliseconds()) catch {
        return .{ .uncertain = "the agent answer could not be appended unambiguously" };
    };
    return .appended;
}

pub fn handleAuthAnswer(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthAnswer) void {
    if (!std.fs.path.isAbsolute(one.project) or one.session.len == 0 or one.session.len > 128) {
        fail(writer, "the authenticated approval needs an absolute project and session identifier");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    const allowed = database.authorizeSession(&principal.id, one.session, .session_approve) catch {
        fail(writer, "session authorization could not be checked");
        return;
    };
    const project_matches = database.sessionBelongsToProject(one.session, one.project) catch {
        fail(writer, "session project authorization could not be checked");
        return;
    };
    if (!allowed or !project_matches) {
        fail(writer, "session access does not allow answering approvals");
        return;
    }
    handleAnswerWithAuthor(daemon, arena, writer, .{
        .project = one.project,
        .session = one.session,
        .request_id = one.request_id,
        .decision = one.decision,
    }, &principal.id);
}

pub fn handleAuthAgentAnswer(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthAgentAnswer) void {
    if (!std.fs.path.isAbsolute(one.project) or !session_paths.isValidId(one.session) or one.request_id == 0) {
        fail(writer, "the agent answer needs an absolute project, valid session, and question identifier");
        return;
    }
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const answer_len = decoder.calcSizeForSlice(one.answer) catch {
        fail(writer, "the agent answer is malformed");
        return;
    };
    if (answer_len == 0 or answer_len > chock_core.ask.max_answer_bytes) {
        fail(writer, "the agent answer is empty or too long");
        return;
    }
    const answer = arena.alloc(u8, answer_len) catch {
        fail(writer, "the agent answer could not be read");
        return;
    };
    decoder.decode(answer, one.answer) catch {
        fail(writer, "the agent answer is malformed");
        return;
    };
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    const allowed = database.authorizeSession(&principal.id, one.session, .session_prompt) catch {
        fail(writer, "session authorization could not be checked");
        return;
    };
    const project_matches = database.sessionBelongsToProject(one.session, one.project) catch {
        fail(writer, "session project authorization could not be checked");
        return;
    };
    if (!allowed or !project_matches) {
        fail(writer, "session access does not allow answering agent questions");
        return;
    }
    const id = checkedSession(writer, one.project, one.session) orelse return;
    const appended = appendAgentAnswer(daemon, arena, one.project, id, one.request_id, answer, &principal.id);
    switch (appended) {
        .appended => say(writer, .{ .ok = "answered" }),
        .not_written => |reason| fail(writer, reason),
        .uncertain => |reason| fail(writer, reason),
    }
}

pub fn checkedSession(
    writer: *std.Io.Writer,
    project: []const u8,
    given: []const u8,
) ?[session_paths.id_length]u8 {
    if (project.len == 0) {
        fail(writer, "that needs a project directory, and it cannot be empty");
        return null;
    }
    if (!std.fs.path.isAbsolute(project)) {
        fail(writer, "the project directory has to be an absolute path");
        return null;
    }
    if (!session_paths.isValidId(given)) {
        fail(writer, "that is not a session identifier");
        return null;
    }
    return given[0..session_paths.id_length].*;
}

pub const Begin = union(enum) {
    say: []const u8,
    auth_say: struct { message: []const u8, author_id: [36]u8, provider: run_cmd.DaemonProvider },
    carry_on,
    /// The source id is present only when this is its latest completed turn,
    /// the one an idle guest can represent.
    forked: ?[session_paths.id_length]u8,
    nothing,

    fn startsChild(self: Begin) bool {
        return switch (self) {
            .say, .auth_say, .carry_on => true,
            .forked, .nothing => false,
        };
    }
};

pub fn cloneDaemonProvider(gpa: std.mem.Allocator, provider: run_cmd.DaemonProvider) std.mem.Allocator.Error!run_cmd.DaemonProvider {
    const name = try gpa.dupe(u8, provider.name);
    errdefer gpa.free(name);
    const base_url = try gpa.dupe(u8, provider.base_url);
    errdefer gpa.free(base_url);
    const token = try gpa.dupe(u8, provider.token);
    errdefer {
        std.crypto.secureZero(u8, token);
        gpa.free(token);
    }
    const model = try gpa.dupe(u8, provider.model);
    return .{
        .name = name,
        .kind = provider.kind,
        .base_url = base_url,
        .token = token,
        .model = model,
        .context_tokens = provider.context_tokens,
        .capabilities = provider.capabilities,
    };
}

/// What a message may hold of a database URL. Everything before `@` is the user
/// and the password, so a failure that names the whole URL puts the password in
/// the log and, for a daemon in a guest, in whatever reads that guest's console.
pub fn withoutPassword(url: []const u8) []const u8 {
    const scheme = std.mem.indexOf(u8, url, "://") orelse return url;
    const at = std.mem.indexOfScalarPos(u8, url, scheme + 3, '@') orelse return url;
    return url[at + 1 ..];
}

test "a database URL is named without the password it carries" {
    try testing.expectEqualStrings(
        "db.example:5432/chock",
        withoutPassword("postgresql://chock:hunter2@db.example:5432/chock"),
    );
    // Nothing to hide, so the whole URL still names the database.
    try testing.expectEqualStrings("sqlite:/var/lib/chock.sqlite", withoutPassword("sqlite:/var/lib/chock.sqlite"));
    try testing.expectEqualStrings("postgresql://db.example/chock", withoutPassword("postgresql://db.example/chock"));
}

pub fn freeDaemonProvider(gpa: std.mem.Allocator, provider: run_cmd.DaemonProvider) void {
    std.crypto.secureZero(u8, @constCast(provider.token));
    gpa.free(provider.token);
    gpa.free(provider.name);
    gpa.free(provider.base_url);
    gpa.free(provider.model);
}

pub fn beginSession(
    daemon: *Daemon,
    writer: *std.Io.Writer,
    project: []const u8,
    id: [session_paths.id_length]u8,
    begin: Begin,
) void {
    if (daemon.sandbox.chosen() == .microvm and refuseChockOwn(daemon, writer, project)) return;

    if (daemon.database) |*database| {
        const placement = database.sessionPlacement(&id) catch {
            fail(writer, "the session execution placement could not be checked");
            return;
        };
        if (placement == .client and begin != .nothing) {
            fail(writer, "this session is client-hosted and must be run by its client worker; no daemon worker was started");
            return;
        }
    }

    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, project, &id) catch {
        fail(writer, "the session path could not be built");
        return;
    };
    defer paths.deinit();

    makeDirAll(daemon.io, paths.dir) catch {
        fail(writer, "the session directory could not be made");
        return;
    };

    const log_path = daemon.gpa.dupeSentinel(u8, paths.log, 0) catch {
        fail(writer, "out of memory");
        return;
    };
    const project_copy = daemon.gpa.dupe(u8, project) catch {
        daemon.gpa.free(log_path);
        fail(writer, "out of memory");
        return;
    };
    const snapshot_path = guestSnapshotPath(daemon, &id) orelse {
        daemon.gpa.free(log_path);
        daemon.gpa.free(project_copy);
        fail(writer, "out of memory");
        return;
    };
    const remembered = daemon.remember(.{
        .id = id,
        .log_path = log_path,
        .snapshot_path = snapshot_path,
        .project = project_copy,
        .has_snapshot = snapshotOnDisk(daemon.io, snapshot_path),
    }) catch {
        daemon.gpa.free(log_path);
        daemon.gpa.free(snapshot_path);
        daemon.gpa.free(project_copy);
        fail(writer, "out of memory");
        return;
    };
    if (!remembered) {
        daemon.gpa.free(log_path);
        daemon.gpa.free(snapshot_path);
        daemon.gpa.free(project_copy);
    }

    if (begin == .forked) {
        if (begin.forked) |source_id| {
            const target_path = if (remembered)
                snapshot_path
            else
                daemon.snapshotPathFor(&id) orelse {
                    fail(writer, "the fork's microVM checkpoint path was lost");
                    return;
                };
            if (copyForkSnapshot(daemon, &source_id, target_path)) {
                daemon.noteSnapshot(&id, true);
            }
        }
    }

    if (begin == .nothing) {
        var opened = openLog(daemon, writer, paths.log, &id) orelse return;
        opened.backing.log.close(daemon.io);
    }

    // A fork is already a complete, open child session. It stays idle until a
    // person sends the first divergent prompt; starting an adopted run here
    // would answer the inherited source prompt a second time.
    if (begin.startsChild()) {
        const child_project = daemon.gpa.dupe(u8, project) catch {
            fail(writer, "out of memory");
            return;
        };
        const child_log_path = (daemon.logPathFor(&id) catch {
            daemon.gpa.free(child_project);
            fail(writer, "out of memory");
            return;
        }) orelse {
            daemon.gpa.free(child_project);
            fail(writer, "the session log path was lost");
            return;
        };
        const owned_message: ?[]u8 = switch (begin) {
            .say => |text| daemon.gpa.dupe(u8, text) catch {
                daemon.gpa.free(child_project);
                daemon.gpa.free(child_log_path);
                fail(writer, "out of memory");
                return;
            },
            .auth_say => |auth| daemon.gpa.dupe(u8, auth.message) catch {
                daemon.gpa.free(child_project);
                daemon.gpa.free(child_log_path);
                fail(writer, "out of memory");
                return;
            },
            .carry_on => null,
            .forked, .nothing => unreachable,
        };
        const owned_provider: ?run_cmd.DaemonProvider = switch (begin) {
            .auth_say => |auth| cloneDaemonProvider(daemon.gpa, auth.provider) catch {
                daemon.gpa.free(child_project);
                daemon.gpa.free(child_log_path);
                if (owned_message) |text| daemon.gpa.free(text);
                fail(writer, "the provider configuration could not be retained for the turn");
                return;
            },
            else => null,
        };

        const turn = daemon.gpa.create(Turn) catch {
            daemon.gpa.free(child_project);
            daemon.gpa.free(child_log_path);
            if (owned_message) |text| daemon.gpa.free(text);
            if (owned_provider) |provider| freeDaemonProvider(daemon.gpa, provider);
            fail(writer, "out of memory");
            return;
        };
        turn.* = .{};
        if (!daemon.noteTurnWorker(&id, turn)) {
            daemon.gpa.destroy(turn);
            daemon.gpa.free(child_project);
            daemon.gpa.free(child_log_path);
            if (owned_message) |text| daemon.gpa.free(text);
            if (owned_provider) |provider| freeDaemonProvider(daemon.gpa, provider);
            fail(writer, "that session is already running a turn");
            return;
        }

        const worker = TurnWorker{
            .daemon = daemon,
            .id = id,
            .project = child_project,
            .log_path = child_log_path,
            .message = owned_message,
            .turn = turn,
            .author_identity_id = if (begin == .auth_say) begin.auth_say.author_id else null,
            .provider = owned_provider,
            .adopt = switch (begin) {
                .carry_on => true,
                .say, .auth_say => false,
                .forked, .nothing => unreachable,
            },
        };
        const thread = std.Thread.spawn(.{}, runTurn, .{worker}) catch {
            _ = daemon.noteTurnWorker(&id, null);
            daemon.gpa.destroy(turn);
            daemon.gpa.free(child_project);
            daemon.gpa.free(child_log_path);
            if (owned_message) |text| daemon.gpa.free(text);
            if (owned_provider) |provider| freeDaemonProvider(daemon.gpa, provider);
            fail(writer, "the session could not be started");
            return;
        };
        thread.detach();
    }

    var text_buffer: [std.fs.max_path_bytes + session_paths.id_length + 8]u8 = undefined;
    const text = std.fmt.bufPrint(&text_buffer, "{s}\t{s}", .{ id, paths.log }) catch {
        fail(writer, "the answer was longer than this daemon can write");
        return;
    };
    say(writer, .{ .ok = text });
    if (begin == .auth_say) {
        const attributes = [_]telemetry.Attribute{
            .{ .key = "session.placement", .value = .{ .string = "daemon" } },
        };
        telemetry.event("chock.session.turn.queued", .info, &attributes);
    }
}

pub fn refuseChockOwn(daemon: *Daemon, writer: *std.Io.Writer, project: []const u8) bool {
    var room = std.heap.ArenaAllocator.init(daemon.gpa);
    defer room.deinit();
    const arena = room.allocator();

    const held = run_cmd.chockOwnInProject(arena, daemon.io, daemon.env, project) catch {
        fail(writer, "whether a guest for that project would hold one of Chock's own directories " ++
            "cannot be answered, so no session runs for it");
        return true;
    } orelse return false;

    const said = std.fmt.allocPrint(
        arena,
        "the project {s} holds {s}, which is Chock's own, so no session runs for it. A guest " ++
            "granted that directory reads this user's credentials. Name the project itself.",
        .{ held.project, held.own },
    ) catch {
        fail(writer, "that project holds one of Chock's own directories, so no session runs for it");
        return true;
    };
    tty.print(.err, "chock daemon: {s}\n", .{said});
    fail(writer, said);
    return true;
}

pub const TurnWorker = struct {
    daemon: *Daemon,
    id: [session_paths.id_length]u8,
    project: []u8,
    log_path: [:0]u8,
    message: ?[]u8,
    turn: *Turn,
    author_identity_id: ?[36]u8 = null,
    provider: ?run_cmd.DaemonProvider = null,
    adopt: bool,
};

pub fn runTurn(child: TurnWorker) void {
    const daemon = child.daemon;
    defer {
        _ = daemon.noteTurnWorker(&child.id, null);
        daemon.gpa.destroy(child.turn);
    }
    defer daemon.gpa.free(child.project);
    defer daemon.gpa.free(child.log_path);
    defer if (child.message) |text| daemon.gpa.free(text);
    defer if (child.provider) |provider| freeDaemonProvider(daemon.gpa, provider);

    const before = logEnd(daemon.io, child.log_path, &child.id) catch |err| {
        tty.print(
            .err,
            "chock daemon: session {s} log could not be read before starting it: {t}\n",
            .{ child.id, err },
        );
        return;
    };

    const guest = startGuest(daemon, &child.id, child.project);
    const turn = daemon.noteTurn(&child.id);
    defer if (turn) |which| releaseGuestLater(daemon, child.id, which);

    var argv_buffer: [8][]const u8 = undefined;
    var argv_len: usize = 0;
    for ([_][]const u8{ "--project", child.project, "--session", &child.id }) |word| {
        argv_buffer[argv_len] = word;
        argv_len += 1;
    }
    if (guest) |socket| {
        argv_buffer[argv_len] = "--guest";
        argv_buffer[argv_len + 1] = socket;
        argv_len += 2;
    }
    if (child.message) |text| {
        argv_buffer[argv_len] = "--";
        argv_buffer[argv_len + 1] = text;
        argv_len += 2;
    } else if (child.adopt) {
        argv_buffer[argv_len] = "--adopt";
        argv_len += 1;
    }
    const argv = argv_buffer[0..argv_len];

    var arena_state = std.heap.ArenaAllocator.init(daemon.gpa);
    defer arena_state.deinit();

    const previous_stop = interrupt.useScopedStop(&child.turn.stop);
    defer _ = interrupt.useScopedStop(previous_stop);
    const previous_human_out = tty.useScopedHumanOut(false);
    defer _ = tty.useScopedHumanOut(previous_human_out);

    const status = (if (child.provider) |provider| blk: {
        const author_id = child.author_identity_id orelse return;
        break :blk run_cmd.mainForDaemonWithProviderAs(
            arena_state.allocator(),
            daemon.gpa,
            daemon.environ,
            daemon.exe_path,
            argv,
            &author_id,
            provider,
        );
    } else if (child.author_identity_id) |author_id|
        run_cmd.mainForDaemonAs(
            arena_state.allocator(),
            daemon.gpa,
            daemon.environ,
            daemon.exe_path,
            argv,
            &author_id,
        )
    else
        run_cmd.mainForDaemon(
            arena_state.allocator(),
            daemon.gpa,
            daemon.environ,
            daemon.exe_path,
            argv,
        )) catch |err| {
        tty.print(.err, "chock daemon: session {s} failed: {t}\n", .{ child.id, err });
        publishChildFailure(child, before, "the session runner failed", @errorName(err));
        return;
    };

    tty.print(.plain, "chock daemon: session {s} exited {d}\n", .{ child.id, status });
    if (status != 0) {
        var detail_buffer: [96]u8 = undefined;
        const detail = std.fmt.bufPrint(
            &detail_buffer,
            "the session runner exited with status {d}",
            .{status},
        ) catch "the session runner failed";
        publishChildFailure(child, before, detail, "");
    }
}

pub fn publishChildFailure(child: TurnWorker, before: u64, message: []const u8, suffix: []const u8) void {
    var detail_buffer: [512]u8 = undefined;
    const detail = if (suffix.len == 0)
        message
    else
        std.fmt.bufPrint(&detail_buffer, "{s}: {s}", .{ message, suffix }) catch message;

    const appended = appendChildFailure(
        child.daemon.gpa,
        child.daemon.io,
        child.log_path,
        &child.id,
        before,
        detail,
    ) catch |err| {
        tty.print(
            .err,
            "chock daemon: session {s} error could not be written to its log: {t}\n",
            .{ child.id, err },
        );
        return;
    };
    _ = appended;
}

/// Adds the ending the child could not add itself. An ending written at or after `before`
/// wins, even when the process later returns a non-zero cleanup status.
pub fn appendChildFailure(
    gpa: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    id: []const u8,
    before: u64,
    detail: []const u8,
) !bool {
    var log = try chock_proto.log.Log.open(io, log_path, id);
    defer log.close(io);

    var locked = try log.lock(io);
    defer locked.unlock(io) catch {};

    const end = try log.file.length(io);
    if (end > before) {
        var replay = try log.replayFrom(gpa, io, before);
        defer replay.deinit();
        while (try replay.next(io)) |parsed| {
            defer parsed.deinit();
            if (parsed.value.event == .session_end) return false;
        }
    }

    _ = try locked.append(gpa, io, .{
        .session_end = .{ .reason = .errored, .detail = detail },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds());
    return true;
}

test "a child failure ends its attempted turn without duplicating the child's ending" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buffer);
    const path = try std.fs.path.joinZ(arena, &.{ root_buffer[0..root_len], "session.jsonl" });
    const id = "01JQ" ++ @as([22]u8, @splat('F'));

    {
        var log = try chock_proto.log.Log.open(io, path, id);
        defer log.close(io);
        var locked = try log.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{
            .session_end = .{ .reason = .finished, .detail = "an older turn" },
        }, 1);
    }

    const before_failed_turn = try logEnd(io, path, id);
    try testing.expect(try appendChildFailure(
        gpa,
        io,
        path,
        id,
        before_failed_turn,
        "the credential collection is locked",
    ));

    const before_ended_turn = try logEnd(io, path, id);
    {
        var log = try chock_proto.log.Log.open(io, path, id);
        defer log.close(io);
        var locked = try log.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{
            .session_end = .{ .reason = .finished, .detail = "the child handled this turn" },
        }, 2);
    }
    try testing.expect(!try appendChildFailure(
        gpa,
        io,
        path,
        id,
        before_ended_turn,
        "this must not be appended",
    ));

    var log = try chock_proto.log.Log.open(io, path, id);
    defer log.close(io);
    var replay = try log.replayFrom(gpa, io, 0);
    defer replay.deinit();
    var endings: usize = 0;
    var saw_daemon_error = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .session_end) {
            endings += 1;
            const ended = parsed.value.event.session_end;
            if (ended.reason == .errored) {
                try testing.expectEqualStrings("the credential collection is locked", ended.detail);
                saw_daemon_error = true;
            }
            try testing.expect(!std.mem.eql(u8, ended.detail, "this must not be appended"));
        }
    }
    try testing.expectEqual(@as(usize, 3), endings);
    try testing.expect(saw_daemon_error);
}

test "a daemon fork stays idle until its first divergent prompt" {
    const id = "01JQ" ++ @as([22]u8, @splat('F'));
    try testing.expect(!((Begin{ .forked = id.* }).startsChild()));
    try testing.expect(!((Begin{ .forked = null }).startsChild()));
    try testing.expect(!((Begin{ .nothing = {} }).startsChild()));
    try testing.expect((Begin{ .carry_on = {} }).startsChild());
    try testing.expect((Begin{ .say = "new prompt" }).startsChild());
}

test "no session starts for a project that holds one of Chock's own directories" {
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

    const each = [_][]const u8{ "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME" };
    for (each) |variable| {
        var env = std.process.Environ.Map.init(arena);
        try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
        try env.put("XDG_CONFIG_HOME", try std.fs.path.join(arena, &.{ base, "away", "config" }));
        try env.put("XDG_DATA_HOME", try std.fs.path.join(arena, &.{ base, "away", "data" }));
        try env.put("XDG_STATE_HOME", try std.fs.path.join(arena, &.{ base, "away", "state" }));
        try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

        const project = try std.fs.path.join(arena, &.{ base, "project" });
        try session_paths.createDirAll(io, project);
        try env.put(variable, try std.fs.path.join(arena, &.{ project, "inside" }));

        var daemon: Daemon = .{
            .gpa = gpa,
            .io = io,
            .exe_path = "/nonexistent/chock",
            .env = &env,
            .sandbox = .{ .driver = .microvm },
        };
        defer daemon.deinit();

        var buffer: [4096]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        beginSession(&daemon, &writer, project, session_paths.newId(io), .nothing);

        const answer = writer.buffered();
        if (!std.mem.startsWith(u8, answer, control.error_prefix)) {
            const message = try std.fmt.allocPrint(arena, "{s} inside the project was answered: {s}\n", .{ variable, answer });
            try testing.expectEqualStrings("", message);
        }
        const own = try std.fs.path.join(arena, &.{ project, "inside", "chock" });
        try testing.expect(std.mem.indexOf(u8, answer, own) != null);
        try testing.expect(std.mem.indexOf(u8, answer, project) != null);
        try testing.expectEqual(@as(usize, 0), daemon.sessions.items.len);
    }
}
