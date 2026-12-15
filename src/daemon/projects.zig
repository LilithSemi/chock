//! The projects an instance holds and the sessions people open in them,
//! including the worker a session hands its turns to.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const ziggit = @import("ziggit");
const control = chock_proto.control;
const daemon_state = @import("chock-daemon").state;

const session_paths = @import("../session.zig");
const sessions_cmd = @import("../sessions.zig");
const tty = @import("../tty.zig");
const telemetry = @import("chock-telemetry");
const daemon_cmd = @import("../daemon.zig");
const Daemon = daemon_cmd.Daemon;
const Diagnostic = daemon_cmd.Diagnostic;
const SessionHostLeaseReply = daemon_cmd.SessionHostLeaseReply;
const WorkerTokenReply = daemon_cmd.WorkerTokenReply;
const beginSession = @import("turns.zig").beginSession;
const fail = daemon_cmd.fail;
const gitRepositoryHost = daemon_cmd.gitRepositoryHost;
const handleRead = @import("reading.zig").handleRead;
const openLog = @import("reading.zig").openLog;
const say = daemon_cmd.say;
const max_worker_events_per_read = daemon_cmd.max_worker_events_per_read;
const worker_login_session_ms = daemon_cmd.worker_login_session_ms;

const testing = std.testing;

pub const ProjectRequest = struct {
    action: []const u8 = "create",
    project_id: ?[]const u8 = null,
    status: ?[]const u8 = null,
    name: ?[]const u8 = null,
    root: ?[]const u8 = null,
    repository_url: ?[]const u8 = null,
};

pub fn validGitRepositoryUrl(url: []const u8) bool {
    if (url.len < 13 or url.len > 2048 or !std.mem.startsWith(u8, url, "https://")) return false;
    if (std.mem.indexOfAny(u8, url, "\t\r\n\x00 \\?#") != null) return false;
    const authority_end = std.mem.indexOfScalarPos(u8, url, 8, '/') orelse url.len;
    const authority = url[8..authority_end];
    return authority.len != 0 and std.mem.indexOfScalar(u8, authority, '@') == null;
}

pub fn gitHostAllowed(url: []const u8, configured_hosts: ?[]const u8) bool {
    const allowlist = configured_hosts orelse return false;
    var entries = std.mem.splitScalar(u8, allowlist, ',');
    while (entries.next()) |entry_raw| {
        const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
        if (entry.len != 0 and std.ascii.eqlIgnoreCase(entry, gitRepositoryHost(url))) return true;
    }
    return false;
}

test "project cloning accepts credential-free HTTPS repositories only" {
    try std.testing.expect(validGitRepositoryUrl("https://code.example/team/chock.git"));
    try std.testing.expect(!validGitRepositoryUrl("http://code.example/team/chock.git"));
    try std.testing.expect(!validGitRepositoryUrl("https://user:password@code.example/chock.git"));
    try std.testing.expect(!validGitRepositoryUrl("https://code.example/chock.git?token=secret"));
    try std.testing.expect(!validGitRepositoryUrl("https://code.example/chock.git#branch"));
    try std.testing.expect(!validGitRepositoryUrl("https:///chock.git"));
    try std.testing.expect(gitHostAllowed("https://code.example/team/chock.git", "forge.example, code.example"));
    try std.testing.expect(!gitHostAllowed("https://code.example.evil/team/chock.git", "code.example"));
    try std.testing.expect(!gitHostAllowed("https://code.example/team/chock.git", null));
}

pub fn cloneGitProject(daemon: *Daemon, arena: std.mem.Allocator, repository_url: []const u8) ![]const u8 {
    if (!validGitRepositoryUrl(repository_url)) return error.InvalidRepositoryUrl;
    if (!gitHostAllowed(repository_url, daemon.env.get("CHOCK_GIT_ALLOWED_HOSTS")))
        return error.RepositoryHostNotAllowed;
    const directory_id = session_paths.newId(daemon.io);
    const destination = try std.fs.path.join(arena, &.{ daemon.project_store_dir, &directory_id });
    errdefer std.Io.Dir.cwd().deleteTree(daemon.io, destination) catch {};
    // ziggit reads no environment of its own, and the git this replaced took
    // its proxy from one, so a daemon behind a proxy keeps working.
    const proxy = daemon.env.get("HTTPS_PROXY") orelse daemon.env.get("https_proxy");
    cloneRepository(
        daemon.gpa,
        daemon.io,
        repository_url,
        destination,
        daemon.env.get("SSL_CERT_FILE"),
        proxy,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            // The reply to the caller says a clone failed and may not say more, so this is
            // the only account of which leg of it did.
            tty.print(.err, "chock daemon: cloning {s} failed: {t}\n", .{ repository_url, err });
            return error.GitCloneFailed;
        },
    };
    return destination;
}

/// Clones every branch of `url` into `destination` the way `git clone` leaves
/// it: the default branch checked out with an index, and its upstream set.
/// The caller has already checked the URL. Reads no gitconfig and no credential.
pub fn cloneRepository(
    gpa: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    destination: []const u8,
    ca_cert_file: ?[]const u8,
    proxy_url: ?[]const u8,
) !void {
    const branch_prefix = "refs/heads/";
    const fetch_spec = "+refs/heads/*:refs/remotes/origin/*";
    try std.Io.Dir.cwd().createDirPath(io, destination);
    var dir = try std.Io.Dir.cwd().openDir(io, destination, .{});
    defer dir.close(io);

    try ziggit.Repository.init(gpa, io, dir, .{});
    const layout = try ziggit.discover(gpa, io, dir, .{}, null);
    var repo = try ziggit.Repository.open(gpa, io, layout, .{}, null);
    defer repo.deinit();
    try repo.createRemote("origin", url, fetch_spec);

    var refspec = try ziggit.Refspec.parse(gpa, fetch_spec);
    defer refspec.deinit(gpa);
    const refspecs = [_]ziggit.Refspec{refspec};
    // ziggit says which step of the exchange failed, and the error name alone does not.
    var fault: ?ziggit.Diagnostic = null;
    defer if (fault) |*it| it.deinit(gpa);
    var fetched = ziggit.fetch(gpa, io, &repo, url, .{
        .refspecs = &refspecs,
        .remote_url = url,
        .transport = .{ .ca_cert_file = ca_cert_file, .proxy_url = proxy_url },
    }, &fault) catch |err| {
        if (fault) |it| tty.print(.err, "chock daemon: fetching {s}: {t} {s}\n", .{
            url,
            it.kind,
            it.detail orelse "",
        });
        return err;
    };
    defer fetched.deinit(gpa);
    if (fetched.firstFailure() != null) return error.FetchRefFailed;

    const head_ref = fetched.head_symref orelse return error.NoDefaultBranch;
    if (!std.mem.startsWith(u8, head_ref, branch_prefix)) return error.NoDefaultBranch;
    const branch = head_ref[branch_prefix.len..];

    const remote_ref = try std.fmt.allocPrint(gpa, "refs/remotes/origin/{s}", .{branch});
    defer gpa.free(remote_ref);
    const tip = try repo.refs.resolve(remote_ref, null);
    try repo.refs.update(head_ref, tip, null, null, null);

    const commit_oid = try ziggit.peel(gpa, &repo, tip, .commit);
    const bytes = try repo.odb.readAlloc(gpa, commit_oid, 1 << 24, null);
    defer gpa.free(bytes);
    var commit = try ziggit.Commit.parse(gpa, repo.format, bytes);
    defer commit.deinit(gpa);
    try ziggit.checkoutTree(gpa, io, &repo.odb, dir, commit.tree, .{ .write_index_to = repo.layout.git_dir }, null);
    try repo.refs.setHead(head_ref, null, null);

    // ziggit has no config setter, so the upstream section is appended by hand.
    const config = try repo.layout.common_dir.readFileAlloc(io, "config", gpa, .limited(1 << 20));
    defer gpa.free(config);
    const updated = try std.fmt.allocPrint(gpa, "{s}[branch \"{s}\"]\n\tremote = origin\n\tmerge = {s}\n", .{ config, branch, head_ref });
    defer gpa.free(updated);
    try repo.layout.common_dir.writeFile(io, .{ .sub_path = "config", .data = updated });
}

test "a cloned repository is one real git accepts" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source = try std.fs.path.join(arena, &.{ root, "source" });
    const clone = try std.fs.path.join(arena, &.{ root, "clone" });
    const worktree = try std.fs.path.join(arena, &.{ root, "worktree" });

    try std.Io.Dir.cwd().createDirPath(io, source);
    _ = try testGit(arena, io, source, &.{ "init", "--quiet", "--initial-branch=trunk" });
    try tmp.dir.writeFile(io, .{ .sub_path = "source/hello.txt", .data = "hello from the source\n" });
    _ = try testGit(arena, io, source, &.{ "add", "hello.txt" });
    _ = try testGit(arena, io, source, &.{ "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "--quiet", "-m", "first" });

    try cloneRepository(gpa, io, source, clone, null, null);

    try std.testing.expectEqualStrings("", try testGit(arena, io, clone, &.{ "status", "--porcelain" }));
    try std.testing.expectEqualStrings("trunk\n", try testGit(arena, io, clone, &.{ "rev-parse", "--abbrev-ref", "HEAD" }));
    try std.testing.expectEqualStrings("origin/trunk\n", try testGit(arena, io, clone, &.{ "rev-parse", "--abbrev-ref", "@{upstream}" }));
    try std.testing.expectEqualStrings("hello from the source\n", try tmp.dir.readFileAlloc(io, "clone/hello.txt", arena, .limited(1024)));
    _ = try testGit(arena, io, clone, &.{ "fsck", "--strict" });
    _ = try testGit(arena, io, clone, &.{ "worktree", "add", "--detach", worktree });
}

pub fn testGit(arena: std.mem.Allocator, io: std.Io, cwd: []const u8, args: []const []const u8) ![]const u8 {
    const argv = try std.mem.concat(arena, []const u8, &.{ &.{ "git", "-C", cwd }, args });
    const result = try std.process.run(arena, io, .{ .argv = argv });
    // The fixture's own git must succeed, and what it wrote is the reason when
    // it does not, so the assertion carries it.
    if (result.term != .exited or result.term.exited != 0) {
        try std.testing.expectEqualStrings("", try std.mem.concat(arena, u8, &.{ result.stdout, result.stderr }));
        return error.GitFailed;
    }
    return result.stdout;
}

pub fn handleAuthProjectCreate(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthProjectCreate) void {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.project_json) catch {
        fail(writer, "project details were malformed");
        return;
    };
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "project details could not be read");
        return;
    };
    decoder.decode(decoded, one.project_json) catch {
        fail(writer, "project details were malformed");
        return;
    };
    const asked = std.json.parseFromSliceLeaky(ProjectRequest, arena, decoded, .{ .ignore_unknown_fields = true }) catch {
        fail(writer, "project details were malformed");
        return;
    };
    if (std.mem.eql(u8, asked.action, "set_status")) {
        const project_id = asked.project_id orelse {
            fail(writer, "project status changes need a project UUID");
            return;
        };
        const status = asked.status orelse {
            fail(writer, "project status is required");
            return;
        };
        if (!std.mem.eql(u8, status, "ready") and !std.mem.eql(u8, status, "archived")) {
            fail(writer, "project status must be ready or archived");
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
        database.setProjectArchived(&principal.id, project_id, std.mem.eql(u8, status, "archived")) catch |err| {
            fail(writer, switch (err) {
                error.NotProjectManager => "only a project manager may change project status",
                error.InvalidProject => "the project or status is invalid",
                else => "the project status could not be changed",
            });
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "project.status", .value = .{ .string = status } },
        };
        telemetry.event("chock.project.status.changed", .info, &attributes);
        say(writer, .{ .ok = "project status changed" });
        return;
    }
    if (!std.mem.eql(u8, asked.action, "create")) {
        fail(writer, "the project action is unknown");
        return;
    }
    const name = std.mem.trim(u8, asked.name orelse "", " \t\r\n");
    if (name.len == 0 or name.len > 128 or (asked.root == null) == (asked.repository_url == null)) {
        fail(writer, "project needs a name and exactly one local directory or HTTPS repository URL");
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
    if (asked.root != null and !std.mem.eql(u8, principal.instance_role, "instance_admin")) {
        fail(writer, "registering an existing daemon path is reserved for instance administrators; provision a project from an HTTPS repository instead");
        return;
    }

    var cloned_root: ?[]const u8 = null;
    var project_registered = false;
    defer if (!project_registered) {
        if (cloned_root) |root| std.Io.Dir.cwd().deleteTree(daemon.io, root) catch {};
    };
    const requested_root = if (asked.root) |root|
        root
    else blk: {
        const repository_url = asked.repository_url.?;
        const clone = cloneGitProject(daemon, arena, repository_url) catch |err| {
            fail(writer, if (err == error.InvalidRepositoryUrl)
                "project clone requires an HTTPS repository URL without credentials or a query"
            else if (err == error.RepositoryHostNotAllowed)
                "repository host is not allowed; add its exact hostname to CHOCK_GIT_ALLOWED_HOSTS"
            else if (err == error.GitCloneFailed)
                "Git could not clone the repository on the daemon; check repository access and daemon network access"
            else
                "the repository could not be cloned on the daemon");
            return;
        };
        cloned_root = clone;
        break :blk clone;
    };
    if (!std.fs.path.isAbsolute(requested_root)) {
        fail(writer, "project directories must be absolute paths");
        return;
    }
    var dir = std.Io.Dir.openDirAbsolute(daemon.io, requested_root, .{ .iterate = true }) catch {
        fail(writer, "the daemon could not open the project directory; verify it exists and is accessible to the daemon account");
        return;
    };
    defer dir.close(daemon.io);
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0 .. dir.realPath(daemon.io, &root_buffer) catch {
        fail(writer, "the project directory could not be resolved");
        return;
    }];
    const id = (if (asked.repository_url) |repository_url|
        database.registerGitProject(daemon.io, &principal.id, name, repository_url, root, now_ms)
    else
        database.registerLocalProject(daemon.io, &principal.id, name, root, now_ms)) catch {
        fail(writer, "the project could not be registered");
        return;
    };
    project_registered = true;
    const project_attributes = [_]telemetry.Attribute{
        .{ .key = "project.source_kind", .value = .{ .string = if (asked.repository_url != null) "git" else "local" } },
    };
    telemetry.event("chock.project.created", .info, &project_attributes);
    const row: control.ProjectRow = .{
        .id = &id,
        .name = name,
        .root = root,
        .source_kind = if (asked.repository_url != null) "git" else "local",
        .source_locator = asked.repository_url orelse root,
        .status = "ready",
        .can_manage = true,
    };
    const json = row.toJson(arena) catch {
        fail(writer, "the project record could not be encoded");
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = json } });
}

pub fn handleAuthProjectList(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthProjectList) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const projects = database.listProjects(arena) catch {
        fail(writer, "the registered projects could not be read");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    for (projects) |project| {
        const allowed = database.authorizeLoginSession(
            arena,
            one.token,
            now_ms,
            "project",
            &project.id,
            .project_view,
        ) catch {
            fail(writer, "the project access list could not be checked");
            return;
        } orelse {
            fail(writer, "the login session is invalid or expired");
            return;
        };
        if (!allowed) continue;
        const can_manage = database.authorizeLoginSession(
            arena,
            one.token,
            now_ms,
            "project",
            &project.id,
            .project_manage,
        ) catch {
            fail(writer, "the project management permissions could not be checked");
            return;
        } orelse {
            fail(writer, "the login session is invalid or expired");
            return;
        };
        const row: control.ProjectRow = .{
            .id = &project.id,
            .root = project.root,
            .source_kind = project.source_kind,
            .source_locator = project.source_locator,
            .name = project.name,
            .status = project.status,
            .can_manage = can_manage,
        };
        const json = row.toJson(arena) catch {
            fail(writer, "a project could not be written out");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
    }
    writer.flush() catch return;
}

pub fn handleAuthSessionCreate(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionCreate) void {
    if (one.token.len != 43 or !std.fs.path.isAbsolute(one.project)) {
        fail(writer, "session creation needs a login token and absolute registered project directory");
        return;
    }
    const placement = std.meta.stringToEnum(daemon_state.SessionPlacement, one.placement) orelse {
        fail(writer, "the requested session placement is invalid");
        return;
    };
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const allowed = database.authorizeLoginSession(
        arena,
        one.token,
        now_ms,
        "project",
        one.project,
        .project_manage,
    ) catch {
        fail(writer, "project authorization could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    if (!allowed) {
        fail(writer, "project access does not allow creating a session");
        return;
    }
    const accepts_sessions = database.projectAcceptsNewSessions(one.project) catch {
        fail(writer, "the project status could not be checked");
        return;
    };
    if (!accepts_sessions) {
        fail(writer, "the project is archived or unavailable for new sessions");
        return;
    }
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(principal.instance_role);

    const id = session_paths.newId(daemon.io);
    database.registerSession(&principal.id, one.project, &id, placement, now_ms) catch {
        fail(writer, "the session owner and project could not be recorded");
        return;
    };

    var response: std.Io.Writer.Allocating = .init(arena);
    beginSession(daemon, &response.writer, one.project, id, .nothing);
    const result = response.written();
    if (!std.mem.startsWith(u8, result, control.ok_prefix)) {
        _ = daemon.forgetIdleSession(&id);
        _ = database.unregisterSession(&principal.id, &id) catch false;
    } else {
        const attributes = [_]telemetry.Attribute{
            .{ .key = "session.placement", .value = .{ .string = @tagName(placement) } },
        };
        telemetry.event("chock.session.created", .info, &attributes);
    }
    writer.writeAll(result) catch return;
    writer.flush() catch return;
}

pub fn handleAuthSessionRegister(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionRegisterPlaced) void {
    if (!session_paths.isValidId(one.session) or !std.fs.path.isAbsolute(one.project)) {
        fail(writer, "session registration needs a session identifier and absolute project directory");
        return;
    }
    const placement = std.meta.stringToEnum(daemon_state.SessionPlacement, one.placement) orelse {
        fail(writer, "the requested session placement is invalid");
        return;
    };
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const allowed = database.authorizeLoginSession(
        arena,
        one.token,
        now_ms,
        "project",
        one.project,
        .project_manage,
    ) catch {
        fail(writer, "project authorization could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    if (!allowed) {
        fail(writer, "project access does not allow creating a session");
        return;
    }
    if (!importableLocalSession(daemon.io, arena, daemon.env, one.project, one.session)) {
        fail(writer, "there is no readable, complete session log with that identifier in this project");
        return;
    }
    const accepts_sessions = database.projectAcceptsNewSessions(one.project) catch {
        fail(writer, "the project status could not be checked");
        return;
    };
    if (!accepts_sessions) {
        fail(writer, "the project is archived or unavailable for new sessions");
        return;
    }
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    database.registerSession(&principal.id, one.project, one.session, placement, now_ms) catch |err| {
        std.log.err("could not register imported session {s}: {s}", .{ one.session, @errorName(err) });
        fail(writer, "the session owner could not be recorded");
        return;
    };
    say(writer, .{ .ok = "registered" });
}

pub fn importableLocalSession(
    io: std.Io,
    arena: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    project: []const u8,
    session: []const u8,
) bool {
    if (!session_paths.isValidId(session) or !std.fs.path.isAbsolute(project)) return false;
    const directory = session_paths.projectDir(arena, env, project) catch return false;
    const existing = sessions_cmd.fold(arena, io, directory, session) catch return false;
    const found = existing orelse return false;
    return found.readable and found.complete;
}

test "a local session can be imported only from its complete project log" {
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

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("HOME", home);

    const project = "/registered/project";
    const complete_id = "01JQ" ++ @as([22]u8, @splat('A'));
    const incomplete_id = "01JQ" ++ @as([22]u8, @splat('B'));
    var complete_paths = try session_paths.pathsFor(gpa, &env, project, complete_id);
    defer complete_paths.deinit();
    try session_paths.create(io, complete_paths);
    {
        const log = try chock_proto.log.Log.open(io, complete_paths.log, complete_id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "completed" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 2);
        try locked.unlock(io);
    }

    var incomplete_paths = try session_paths.pathsFor(gpa, &env, project, incomplete_id);
    defer incomplete_paths.deinit();
    try session_paths.create(io, incomplete_paths);
    {
        const log = try chock_proto.log.Log.open(io, incomplete_paths.log, incomplete_id);
        var backing = chock_proto.storage.JsonLines{ .log = log };
        const store = backing.storage();
        defer store.close(io);
        var locked = try store.lock(io);
        const content = [_]chock_proto.event.ContentPart{.{ .text = "unfinished" }};
        _ = try locked.append(gpa, io, .{ .message = .{ .role = .user, .content = &content } }, 1);
        try locked.unlock(io);
        const original = try std.Io.Dir.cwd().readFileAlloc(io, incomplete_paths.log, gpa, .limited(1 << 20));
        defer gpa.free(original);
        const torn = try std.fmt.allocPrint(arena, "{s}{{\"id\":0,\"sessi", .{original});
        var damaged = try std.Io.Dir.createFileAbsolute(io, incomplete_paths.log, .{ .truncate = true });
        defer damaged.close(io);
        try damaged.writeStreamingAll(io, torn);
    }

    try testing.expect(importableLocalSession(io, arena, &env, project, complete_id));
    try testing.expect(!importableLocalSession(io, arena, &env, "/another/project", complete_id));
    try testing.expect(!importableLocalSession(io, arena, &env, project, incomplete_id));
    try testing.expect(!importableLocalSession(io, arena, &env, project, "../../outside"));
}

pub fn handleAuthSessionMember(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionMember) void {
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
    const removing = std.mem.eql(u8, one.role, "remove");
    const update_result = if (removing) blk: {
        database.removeSessionMember(one.session, &principal.id, one.identity) catch |err| {
            fail(writer, switch (err) {
                error.NotSessionOwner => "only a session owner may change members",
                error.InvalidSession => "the session member details are invalid",
                else => "the session membership could not be updated",
            });
            return;
        };
        break :blk true;
    } else blk: {
        const role = std.meta.stringToEnum(daemon_state.MemberRole, one.role) orelse {
            fail(writer, "the session member role is unknown");
            return;
        };
        database.setSessionMember(one.session, &principal.id, one.identity, role, now_ms) catch |err| {
            fail(writer, switch (err) {
                error.NotSessionOwner => "only a session owner may change members",
                error.InvalidSession => "the session member details are invalid",
                else => "the session membership could not be updated",
            });
            return;
        };
        break :blk false;
    };
    const attributes = [_]telemetry.Attribute{
        .{ .key = "membership.resource", .value = .{ .string = "session" } },
        .{ .key = "membership.action", .value = .{ .string = if (removing) "removed" else "updated" } },
        .{ .key = "membership.role", .value = .{ .string = if (removing) "none" else one.role } },
    };
    telemetry.event("chock.membership.changed", .info, &attributes);
    if (update_result) {
        say(writer, .{ .ok = "member removed" });
    } else {
        say(writer, .{ .ok = "member updated" });
    }
}

pub fn handleAuthSessionPeople(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionPeople) void {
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
    const people = database.listSessionPeople(arena, one.session, &principal.id) catch |err| {
        fail(writer, if (err == error.NotSessionOwner)
            "only a session owner may view its available people"
        else
            "the session people could not be read");
        return;
    };
    const json = std.json.Stringify.valueAlloc(arena, people, .{}) catch {
        fail(writer, "the session people response could not be encoded");
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = json } });
}

pub fn handleAuthSessionPresence(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionPresence) void {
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
    if (std.mem.eql(u8, one.action, "touch")) {
        database.touchSessionPresence(one.session, &principal.id, now_ms) catch |err| {
            fail(writer, if (err == error.NotSessionViewer)
                "session access does not allow presence"
            else
                "the session presence could not be refreshed");
            return;
        };
        say(writer, .{ .ok = "present" });
        return;
    }
    if (!std.mem.eql(u8, one.action, "list")) {
        fail(writer, "unknown session presence action");
        return;
    }
    const people = database.listSessionPresence(arena, one.session, &principal.id, now_ms) catch |err| {
        fail(writer, if (err == error.NotSessionViewer)
            "session access does not allow presence"
        else
            "the session presence could not be read");
        return;
    };
    const json = std.json.Stringify.valueAlloc(arena, people, .{}) catch {
        fail(writer, "the session presence response could not be encoded");
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = json } });
}

pub fn handleAuthWorkerToken(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthWorkerToken) void {
    if (!session_paths.isValidId(one.session)) {
        fail(writer, "the worker session id is invalid");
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
    defer arena.free(principal.instance_role);
    const owns_session = database.isClientSessionOwner(one.session, &principal.id) catch {
        fail(writer, "the worker session ownership could not be checked");
        return;
    };
    if (!owns_session) {
        fail(writer, "only the owner of a client-placed session may provision its worker");
        return;
    }
    const expires_ms = std.math.add(i64, now_ms, worker_login_session_ms) catch {
        fail(writer, "the worker credential expiry is invalid");
        return;
    };
    const login = database.createWorkerLoginSession(daemon.io, &principal.id, one.session, now_ms, expires_ms) catch {
        fail(writer, "the scoped worker credential could not be created");
        return;
    };
    const payload = std.json.Stringify.valueAlloc(arena, WorkerTokenReply{
        .token = &login.token,
        .expires_ms = login.expires_ms,
    }, .{}) catch {
        fail(writer, "the scoped worker credential could not be encoded");
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = payload } });
}

pub fn handleAuthSessionHost(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSessionHost) void {
    if (one.session.len == 0 or one.session.len > 128) {
        fail(writer, "the session host request is invalid");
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

    if (std.mem.eql(u8, one.action, "claim")) {
        const placement = std.meta.stringToEnum(daemon_state.SessionPlacement, one.placement) orelse {
            fail(writer, "the requested session placement is invalid");
            return;
        };
        const lease = database.claimSessionHost(
            one.session,
            &principal.id,
            placement,
            one.host_id,
            now_ms,
            std.time.ms_per_min,
        ) catch |err| {
            fail(writer, switch (err) {
                error.NotSessionOwner => "only the session owner may assign an execution host",
                error.SessionLeaseHeld => "another execution host still holds this session",
                error.InvalidHostLease => "the requested host does not match the session placement",
                else => "the session host lease could not be claimed",
            });
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "session.placement", .value = .{ .string = @tagName(placement) } },
        };
        telemetry.event("chock.session.host.claimed", .info, &attributes);
        const json = std.json.Stringify.valueAlloc(arena, SessionHostLeaseReply{
            .generation = lease.generation,
            .expires_ms = lease.expires_ms,
        }, .{}) catch {
            fail(writer, "the session host lease response could not be encoded");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
        return;
    }

    if (std.mem.eql(u8, one.action, "release")) {
        if (one.generation == 0) {
            fail(writer, "releasing a session host requires its lease generation");
            return;
        }
        const released = database.releaseSessionHost(
            one.session,
            &principal.id,
            one.host_id,
            one.generation,
            now_ms,
        ) catch {
            fail(writer, "the session host lease could not be released");
            return;
        };
        if (!released) {
            fail(writer, "that host no longer holds this session lease");
            return;
        }
        telemetry.event("chock.session.host.released", .info, &.{});
        say(writer, .{ .ok = "host released" });
        return;
    }
    fail(writer, "the session host action is unknown");
}

pub fn handleAuthWorkerRead(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthWorkerRead) void {
    if (one.generation == 0 or !session_paths.isValidId(one.session) or !daemon_state.isUuid(one.host_id)) {
        fail(writer, "the worker read lease identity is invalid");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the worker login session could not be checked");
        return;
    } orelse {
        fail(writer, "the worker login session is invalid or expired");
        return;
    };
    const matched = database.sessionHostMatches(
        one.session,
        &principal.id,
        .client,
        one.host_id,
        one.generation,
        now_ms,
    ) catch {
        fail(writer, "the worker lease could not be checked");
        return;
    };
    if (!matched) {
        fail(writer, "the worker no longer holds the active client execution lease");
        return;
    }
    handleRead(
        daemon,
        arena,
        writer,
        .{ .session = one.session, .after = one.after },
        true,
        max_worker_events_per_read,
    );
}

pub fn handleAuthWorkerEvent(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthWorkerEvent) void {
    if (one.generation == 0 or !session_paths.isValidId(one.session) or
        !daemon_state.isUuid(one.host_id))
    {
        fail(writer, "the worker event lease identity is invalid");
        return;
    }
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const event_len = decoder.calcSizeForSlice(one.event_json) catch {
        fail(writer, "the worker event is malformed");
        return;
    };
    if (event_len == 0 or event_len > 128 * 1024) {
        fail(writer, "the worker event is empty or too large");
        return;
    }
    const event_bytes = arena.alloc(u8, event_len) catch {
        fail(writer, "the worker event could not be read");
        return;
    };
    decoder.decode(event_bytes, one.event_json) catch {
        fail(writer, "the worker event is malformed");
        return;
    };
    const parsed_event = std.json.parseFromSliceLeaky(chock_proto.event.Event, arena, event_bytes, .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch {
        fail(writer, "the worker event is not a supported event");
        return;
    };
    switch (parsed_event) {
        .message => |message| if (message.role != .assistant or message.author_id.len != 0) {
            fail(writer, "workers may not author human messages or identity fields; use the authenticated prompt route");
            return;
        },
        .approval_response => {
            fail(writer, "workers may not author human approval responses");
            return;
        },
        .prompt_password => {
            fail(writer, "workers may not author human password responses");
            return;
        },
        .worker_cancel => {
            fail(writer, "workers may not author authenticated cancellation requests");
            return;
        },
        .agent_answer => {
            fail(writer, "workers may not author human answers to agent questions");
            return;
        },
        .agent_question => |question| {
            if (chock_core.ask.check(.{
                .text = question.text,
                .options = question.options,
            }) != null) {
                fail(writer, "the agent question is empty or exceeds the question limits");
                return;
            }
        },
        else => {},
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
    const host_matches = database.sessionHostMatches(
        one.session,
        &principal.id,
        .client,
        one.host_id,
        one.generation,
        now_ms,
    ) catch {
        fail(writer, "the worker lease could not be checked");
        return;
    };
    if (!host_matches) {
        fail(writer, "the worker no longer holds the active client execution lease");
        return;
    }
    const project_root = database.projectRootForSession(arena, one.session) catch {
        fail(writer, "the session project could not be resolved");
        return;
    } orelse {
        fail(writer, "the session has no registered project");
        return;
    };
    var paths = session_paths.pathsFor(daemon.gpa, daemon.env, project_root, one.session) catch {
        fail(writer, "the session log path could not be built");
        return;
    };
    defer paths.deinit();
    var opened = openLog(daemon, writer, paths.log, one.session) orelse return;
    defer opened.close(daemon.io);
    var locked = opened.storage().lock(daemon.io) catch {
        fail(writer, "the session log is already held or could not be locked");
        return;
    };
    const turn_active = database.clientTurnActive(one.session) catch {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the client turn state could not be checked under the session log lock");
        return;
    };
    if (!turn_active) {
        locked.unlock(daemon.io) catch {};
        fail(writer, "there is no active client turn for this worker event");
        return;
    }
    const log_length = opened.backing.log.file.length(daemon.io) catch {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the session log length could not be read");
        return;
    };
    if (log_length != one.event_id) {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the worker event offset does not match the daemon log; synchronize before retrying");
        return;
    }
    const event_id = locked.append(arena, daemon.io, parsed_event, now_ms) catch {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the worker event could not be appended to the session log");
        return;
    };
    if (event_id != one.event_id) {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the session log changed while the worker event was being appended");
        return;
    }
    const next_offset = opened.backing.log.file.length(daemon.io) catch {
        locked.unlock(daemon.io) catch {};
        fail(writer, "the session log append offset could not be read");
        return;
    };
    if (parsed_event == .session_end) {
        const finished = database.finishClientTurnAndFenceHost(one.session) catch {
            locked.unlock(daemon.io) catch {};
            fail(writer, "the terminal worker event was appended but the client turn could not be marked complete");
            return;
        };
        if (!finished) {
            locked.unlock(daemon.io) catch {};
            fail(writer, "the terminal worker event was appended without an active client turn");
            return;
        }
    }
    locked.unlock(daemon.io) catch {
        fail(writer, "the worker event was appended but its log lock could not be released");
        return;
    };
    say(writer, .{ .ok = std.fmt.allocPrint(arena, "event {d} next {d}", .{ event_id, next_offset }) catch "event appended" });
}
