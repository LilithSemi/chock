//! The projects, sessions and workers a browser drives. Each handler turns a
//! request into one control request and nothing more.

const std = @import("std");
const chock_proto = @import("chock-proto");
const control = chock_proto.control;
const event = chock_proto.event;

const serve_cmd = @import("../serve.zig");
const Serve = serve_cmd.Serve;
const answerFrom = serve_cmd.answerFrom;
const bearerToken = serve_cmd.bearerToken;
const contentTypeOf = serve_cmd.contentTypeOf;
const cookieValue = serve_cmd.cookieValue;
const json_headers = serve_cmd.json_headers;
const queryValue = serve_cmd.queryValue;
const respondDaemonFault = serve_cmd.respondDaemonFault;
const respondDaemonRefusal = serve_cmd.respondDaemonRefusal;
const respondHandshake = serve_cmd.respondHandshake;
const respondUnreachable = serve_cmd.respondUnreachable;
const sendWhole = serve_cmd.sendWhole;
const validUuid = serve_cmd.validUuid;
const serve_auth = @import("auth.zig");
const authEnabled = serve_auth.authEnabled;
const daemonAuthorize = serve_auth.daemonAuthorize;
const logoutBrowserSession = serve_auth.logoutBrowserSession;
const refuseUnauthenticated = serve_auth.refuseUnauthenticated;
const safeProtocolField = serve_auth.safeProtocolField;
const validCookieToken = serve_auth.validCookieToken;
const serve_directory = @import("directory.zig");
const eventPayloadWithId = serve_directory.eventPayloadWithId;
const isSessionName = serve_directory.isSessionName;
const memberNamed = serve_directory.memberNamed;

const testing = std.testing;

pub const CreateProjectInput = struct {
    action: []const u8 = "create",
    project_id: ?[]const u8 = null,
    status: ?[]const u8 = null,
    name: ?[]const u8 = null,
    root: ?[]const u8 = null,
    repository_url: ?[]const u8 = null,
};

pub const DaemonProjectCreation = union(enum) {
    registered: control.ProjectRow,
    refused: []const u8,
};

pub fn daemonSetProjectStatus(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    project_id: []const u8,
    status: []const u8,
) !void {
    const payload = try std.json.Stringify.valueAlloc(arena, .{
        .action = "set_status",
        .project_id = project_id,
        .status = status,
    }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(payload.len));
    const project_json = encoder.encode(encoded, payload);
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        good: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .ok => self.good = true,
                .failed, .record => {},
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_project_create = .{ .token = token, .project_json = project_json } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or !capture.good) return error.ProjectStatusRefused;
}

pub fn serveRegisterProject(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "project registration requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .projects, false);
        return;
    };
    const kept_token = try arena.dupe(u8, token);
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "project details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "project details are too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(CreateProjectInput, arena, body, .{}) catch {
        try sendWhole(request, "project details must be JSON with name and a local directory or repository URL\n", .{ .status = .bad_request });
        return;
    };
    if (std.mem.eql(u8, input.action, "set_status")) {
        const project_id = input.project_id orelse "";
        const status = input.status orelse "";
        if (project_id.len != 36 or !std.mem.eql(u8, status, "ready") and !std.mem.eql(u8, status, "archived")) {
            try sendWhole(request, "project status needs a project UUID and ready or archived state\n", .{ .status = .bad_request });
            return;
        }
        daemonSetProjectStatus(serve, arena, token, project_id, status) catch {
            try sendWhole(request, "the project status change was refused\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, "{\"updated\":true}", .{ .extra_headers = &json_headers });
        return;
    }
    if (!std.mem.eql(u8, input.action, "create")) {
        try sendWhole(request, "unknown project action\n", .{ .status = .bad_request });
        return;
    }
    const name_input = input.name orelse "";
    const name = std.mem.trim(u8, name_input, " \t\r\n");
    if (name.len == 0 or name.len > 128 or
        ((input.root == null) == (input.repository_url == null)) or
        (input.root != null and (input.root.?.len == 0 or input.root.?.len > 4096 or !std.fs.path.isAbsolute(input.root.?))) or
        (input.repository_url != null and !validRepositoryUrl(input.repository_url.?)))
    {
        try sendWhole(request, "project needs a name and exactly one absolute local directory or HTTPS repository URL\n", .{ .status = .bad_request });
        return;
    }
    const payload = try std.json.Stringify.valueAlloc(arena, .{ .name = name, .root = input.root, .repository_url = input.repository_url }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(payload.len));
    const project_json = encoder.encode(encoded, payload);
    const created = daemonCreateProject(serve, arena, kept_token, project_json) catch |err| {
        try sendWhole(request, projectCreateFailureMessage(err), .{ .status = .bad_gateway });
        return;
    };
    const row = switch (created) {
        .registered => |registered| registered,
        .refused => |reason| {
            // The daemon's refusal is already a safe, user-facing explanation
            // (it never includes repository credentials or request tokens).
            // Preserve it across the gateway instead of collapsing every
            // provisioning failure into the same opaque 502. A valid
            // application refusal is not itself a gateway failure, though;
            // keep authorization and caller-input errors distinct from a
            // daemon-side clone/transport failure.
            try sendWhole(request, reason, .{ .status = projectRefusalStatus(reason) });
            return;
        },
    };
    const json = try row.toJson(arena);
    try sendWhole(request, json, .{ .extra_headers = &json_headers });
}

pub fn projectCreateFailureMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.ProjectDaemonUnavailable => "the project daemon is unavailable; check that its control socket is running\n",
        error.ProjectDaemonVersionMismatch => "the project daemon does not support this request; restart the daemon and web service from the same Chock build\n",
        error.ProjectDaemonInvalidResponse => "the project daemon returned an invalid response; check that the daemon and web service use the same Chock build\n",
        error.ProjectDaemonRequestFailed => "the project daemon did not complete the request; check daemon logs and restart it if it is still running an older build\n",
        else => "the project daemon could not provision this project; check daemon logs for details\n",
    };
}

pub fn projectRefusalStatus(reason: []const u8) std.http.Status {
    if (std.mem.startsWith(u8, reason, "registering an existing daemon path is reserved for instance administrators") or
        std.mem.startsWith(u8, reason, "repository host is not allowed"))
        return .forbidden;
    if (std.mem.startsWith(u8, reason, "project clone requires") or
        std.mem.startsWith(u8, reason, "the daemon could not open the project directory") or
        std.mem.startsWith(u8, reason, "the project directory could not be resolved"))
        return .unprocessable_entity;
    return .bad_gateway;
}

pub const RegisterSessionInput = struct {
    session: []const u8,
    placement: []const u8 = "daemon",
};

pub fn serveRegisterSession(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "session registration requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .session_register, false);
        return;
    };
    const kept_token = try arena.dupe(u8, token);
    const project = try arena.dupe(u8, projectOf(serve, arena, request.head.target));
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "session details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "session details are too large\n", .{ .status = .payload_too_large });
        return;
    };
    const input = std.json.parseFromSliceLeaky(RegisterSessionInput, arena, body, .{}) catch {
        try sendWhole(request, "session details must be JSON with a session identifier\n", .{ .status = .bad_request });
        return;
    };
    if (!isSessionName(input.session) or !std.fs.path.isAbsolute(project) or
        (!std.mem.eql(u8, input.placement, "daemon") and !std.mem.eql(u8, input.placement, "client")))
    {
        try sendWhole(request, "a valid session, registered project, and daemon or client placement are required\n", .{ .status = .bad_request });
        return;
    }
    try askDaemon(serve, arena, request, .{ .auth_session_register_placed = .{
        .token = kept_token,
        .session = input.session,
        .project = project,
        .placement = input.placement,
    } }, "{\"registered\":true}");
}

pub const SessionMemberInput = struct {
    identity_id: []const u8,
    role: []const u8,
};

pub fn serveSessionMembers(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "session sharing requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .session_members, false);
        return;
    };
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "session membership needs a session identifier\n", .{ .status = .bad_request });
        return;
    };
    const session_copy = try arena.dupe(u8, session);
    if (request.head.method == .GET) {
        const people = daemonSessionPeople(serve, token, session_copy) catch {
            try sendWhole(request, "only a session owner can view the available people\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, people, .{ .extra_headers = &json_headers });
        return;
    }
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "membership details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "membership details are too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(SessionMemberInput, arena, body, .{}) catch {
        try sendWhole(request, "membership details must be JSON with identity_id and role\n", .{ .status = .bad_request });
        return;
    };
    if (!validUuid(input.identity_id) or
        (!std.mem.eql(u8, input.role, "editor") and !std.mem.eql(u8, input.role, "viewer") and
            !std.mem.eql(u8, input.role, "remove")))
    {
        try sendWhole(request, "a member needs a valid identity UUID and editor or viewer role\n", .{ .status = .bad_request });
        return;
    }
    daemonShareSession(serve, token, session_copy, input.identity_id, input.role) catch {
        try sendWhole(request, "only a session owner can update session membership\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, "{\"updated\":true}", .{ .extra_headers = &json_headers });
}

pub fn serveSessionPresence(serve: *Serve, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, if (request.head.method == .POST) "{\"present\":false}" else "[]", .{ .extra_headers = &json_headers });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .session_presence, false);
        return;
    };
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "session presence needs a session identifier\n", .{ .status = .bad_request });
        return;
    };
    if (!safeProtocolField(session) or !isSessionName(session)) {
        try sendWhole(request, "session presence needs a valid session identifier\n", .{ .status = .bad_request });
        return;
    }
    const action: []const u8 = if (request.head.method == .POST) "touch" else "list";
    const payload = daemonSessionPresence(serve, token, session, action) catch {
        try sendWhole(request, "session presence is unavailable or this identity cannot view the session\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, payload, .{ .extra_headers = &json_headers });
}

pub const SessionHostInput = struct {
    action: []const u8,
    session: []const u8,
    placement: []const u8 = "client",
    host_id: []const u8,
    generation: u64 = 0,
};

pub fn serveSessionHost(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "session host leases require service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = bearerToken(request) orelse cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .session_host, false);
        return;
    };
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the session host request could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "the session host request is too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(SessionHostInput, arena, body, .{}) catch {
        try sendWhole(request, "the session host request must be valid JSON\n", .{ .status = .bad_request });
        return;
    };
    if (!safeProtocolField(input.session) or !validUuid(input.host_id) or
        (!std.mem.eql(u8, input.action, "claim") and !std.mem.eql(u8, input.action, "release")) or
        (std.mem.eql(u8, input.action, "claim") and
            !std.mem.eql(u8, input.placement, "client") and !std.mem.eql(u8, input.placement, "daemon")) or
        (std.mem.eql(u8, input.action, "release") and input.generation == 0))
    {
        try sendWhole(request, "a lease needs claim or release, a session, a host UUID, and the matching placement or generation\n", .{ .status = .bad_request });
        return;
    }
    const payload = daemonSessionHost(serve, arena, token, input) catch {
        try sendWhole(request, "the session host lease was refused or the daemon could not be reached\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, payload, .{ .extra_headers = &json_headers });
}

pub fn daemonSessionHost(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    input: SessionHostInput,
) ![]const u8 {
    if (!validCookieToken(token)) return error.InvalidLogin;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        payload: ?[]const u8 = null,
        released: bool = false,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |record| self.payload = record.payload,
                .ok => |text| self.released = std.mem.eql(u8, text, "host released"),
                .failed => self.failed = true,
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_session_host = .{
            .token = token,
            .action = input.action,
            .session = input.session,
            .placement = input.placement,
            .host_id = input.host_id,
            .generation = input.generation,
        } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.HostLeaseRefused;
    if (std.mem.eql(u8, input.action, "release")) {
        if (!capture.released) return error.HostLeaseRefused;
        return "{\"released\":true}";
    }
    return arena.dupe(u8, capture.payload orelse return error.HostLeaseMissing);
}

pub const WorkerTokenInput = struct { session: []const u8 };

pub fn serveWorkerRevoke(serve: *Serve, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "worker credential revocation requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = bearerToken(request) orelse {
        try sendWhole(request, "the worker bearer credential to revoke is required\n", .{ .status = .unauthorized, .extra_headers = &json_headers });
        return;
    };
    if (!(logoutBrowserSession(serve, token) catch false)) {
        try sendWhole(request, "the worker credential could not be revoked\n", .{ .status = .conflict, .extra_headers = &json_headers });
        return;
    }
    try sendWhole(request, "{\"revoked\":true}", .{ .extra_headers = &json_headers });
}

pub fn serveWorkerToken(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "worker credentials require service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try sendWhole(request, "a browser login is required to provision a worker credential\n", .{ .status = .unauthorized });
        return;
    };
    var body_buffer: [4096]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the worker credential request could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(2048)) catch {
        try sendWhole(request, "the worker credential request is too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(WorkerTokenInput, arena, body, .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the worker credential request is malformed\n", .{ .status = .bad_request });
        return;
    };
    if (!isSessionName(input.session)) {
        try sendWhole(request, "the worker session is invalid\n", .{ .status = .bad_request });
        return;
    }
    const response = daemonWorkerToken(serve, arena, token, input.session) catch {
        try sendWhole(request, "only the owner of a client-placed session may provision its worker\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, response, .{ .extra_headers = &json_headers });
}

pub fn daemonWorkerToken(serve: *Serve, arena: std.mem.Allocator, token: []const u8, session: []const u8) ![]const u8 {
    if (!validCookieToken(token) or !safeProtocolField(session)) return error.InvalidWorkerToken;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        payload: ?[]const u8 = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |record| self.payload = record.payload,
                .failed => self.failed = true,
                .ok => {},
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_worker_token = .{ .token = token, .session = session } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.WorkerTokenRefused;
    return arena.dupe(u8, capture.payload orelse return error.WorkerTokenMissing);
}

pub fn daemonSessionPeople(serve: *Serve, token: []const u8, session: []const u8) ![]const u8 {
    if (!validCookieToken(token) or !safeProtocolField(session)) return error.InvalidSessionPeople;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        payload: ?[]const u8 = null,
        failed: bool = false,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.payload = one.payload,
                .failed => self.failed = true,
                .ok => {},
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_session_people = .{ .token = token, .session = session } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.SessionPeopleRefused;
    return capture.payload orelse error.SessionPeopleMissing;
}

pub fn daemonSessionPresence(serve: *Serve, token: []const u8, session: []const u8, action: []const u8) ![]const u8 {
    if (!validCookieToken(token) or !safeProtocolField(session) or
        (!std.mem.eql(u8, action, "touch") and !std.mem.eql(u8, action, "list")))
        return error.InvalidSessionPresence;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        payload: ?[]const u8 = null,
        good: bool = false,
        failed: bool = false,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.payload = one.payload,
                .ok => |text| self.good = std.mem.eql(u8, text, "present"),
                .failed => self.failed = true,
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_session_presence = .{ .token = token, .action = action, .session = session } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.SessionPresenceRefused;
    if (std.mem.eql(u8, action, "touch")) {
        if (!capture.good) return error.SessionPresenceMissing;
        return "{\"present\":true}";
    }
    return capture.payload orelse error.SessionPresenceMissing;
}

pub fn daemonShareSession(serve: *Serve, token: []const u8, session: []const u8, identity_id: []const u8, role: []const u8) !void {
    if (!validCookieToken(token) or !safeProtocolField(session) or
        !validUuid(identity_id) or !safeProtocolField(role)) return error.InvalidSessionMember;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        updated: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .ok => |text| self.updated = std.mem.eql(u8, text, "member updated") or std.mem.eql(u8, text, "member removed"),
                .failed => {},
                .record => {},
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_session_member = .{ .token = token, .session = session, .identity = identity_id, .role = role } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or !capture.updated) return error.SessionMemberRefused;
}

pub const WorkerEventInput = struct {
    session: []const u8,
    host_id: []const u8,
    generation: u64,
    event_id: u64,
    event: event.Event,
};

pub const WorkerAppendReply = struct { event_id: u64, next_offset: u64 };

pub fn serveWorkerEvent(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "worker event ingress requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = bearerToken(request) orelse {
        try sendWhole(request, "a valid worker bearer session is required\n", .{ .status = .unauthorized, .extra_headers = &json_headers });
        return;
    };
    var body_buffer: [16 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the worker event could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(128 * 1024)) catch {
        try sendWhole(request, "the worker event is too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(WorkerEventInput, arena, body, .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the worker event request is malformed\n", .{ .status = .bad_request });
        return;
    };
    if (!isSessionName(input.session) or !validUuid(input.host_id) or input.generation == 0) {
        try sendWhole(request, "the worker session lease identity is invalid\n", .{ .status = .bad_request });
        return;
    }
    const event_json = std.json.Stringify.valueAlloc(arena, input.event, .{}) catch {
        try sendWhole(request, "the worker event could not be encoded\n", .{ .status = .bad_request });
        return;
    };
    const encoded_len = std.base64.url_safe_no_pad.Encoder.calcSize(event_json.len);
    const encoded = arena.alloc(u8, encoded_len) catch {
        try sendWhole(request, "the worker event could not be encoded\n", .{ .status = .internal_server_error });
        return;
    };
    _ = std.base64.url_safe_no_pad.Encoder.encode(encoded, event_json);
    const appended = daemonWorkerEvent(serve, token, input, encoded) catch {
        try sendWhole(request, "the worker lease was refused or the session log could not accept this offset\n", .{ .status = .conflict, .extra_headers = &json_headers });
        return;
    };
    const response = try std.json.Stringify.valueAlloc(arena, appended, .{});
    try sendWhole(request, response, .{ .extra_headers = &json_headers });
}

pub fn daemonWorkerEvent(
    serve: *Serve,
    token: []const u8,
    input: WorkerEventInput,
    encoded_event: []const u8,
) !WorkerAppendReply {
    if (!validCookieToken(token) or !safeProtocolField(input.session) or !safeProtocolField(encoded_event))
        return error.InvalidWorkerEvent;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        appended: ?WorkerAppendReply = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .ok => |text| {
                    if (!std.mem.startsWith(u8, text, "event ")) return error.MalformedWorkerReply;
                    const next_at = std.mem.indexOf(u8, text, " next ") orelse return error.MalformedWorkerReply;
                    self.appended = .{
                        .event_id = std.fmt.parseInt(u64, text[6..next_at], 10) catch return error.MalformedWorkerReply,
                        .next_offset = std.fmt.parseInt(u64, text[next_at + " next ".len ..], 10) catch return error.MalformedWorkerReply,
                    };
                },
                .failed => self.failed = true,
                .record => return error.MalformedWorkerReply,
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_worker_event = .{
            .token = token,
            .session = input.session,
            .host_id = input.host_id,
            .generation = input.generation,
            .event_id = input.event_id,
            .event_json = encoded_event,
        } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.WorkerEventRefused;
    return capture.appended orelse error.WorkerEventMissing;
}

pub fn serveWorkerCommands(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "worker command polling requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = bearerToken(request) orelse {
        try sendWhole(request, "a valid worker bearer session is required\n", .{ .status = .unauthorized, .extra_headers = &json_headers });
        return;
    };
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "a session is required\n", .{ .status = .bad_request });
        return;
    };
    const host_id = queryValue(request.head.target, "host_id") orelse {
        try sendWhole(request, "a host UUID is required\n", .{ .status = .bad_request });
        return;
    };
    const generation_text = queryValue(request.head.target, "generation") orelse {
        try sendWhole(request, "a lease generation is required\n", .{ .status = .bad_request });
        return;
    };
    const after_text = queryValue(request.head.target, "after") orelse "0";
    const generation = std.fmt.parseInt(u64, generation_text, 10) catch {
        try sendWhole(request, "the lease generation is invalid\n", .{ .status = .bad_request });
        return;
    };
    const after = std.fmt.parseInt(u64, after_text, 10) catch {
        try sendWhole(request, "the event cursor is invalid\n", .{ .status = .bad_request });
        return;
    };
    if (!isSessionName(session) or !validUuid(host_id) or generation == 0) {
        try sendWhole(request, "the worker session lease identity is invalid\n", .{ .status = .bad_request });
        return;
    }
    const response = workerRead(serve, arena, token, session, host_id, generation, after) catch {
        try sendWhole(request, "the worker lease was refused or the session events could not be read\n", .{ .status = .conflict, .extra_headers = &json_headers });
        return;
    };
    try sendWhole(request, response, .{ .extra_headers = &json_headers });
}

pub fn workerRead(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    session: []const u8,
    host_id: []const u8,
    generation: u64,
    after: u64,
) ![]const u8 {
    if (!validCookieToken(token) or !safeProtocolField(session)) return error.InvalidWorkerRead;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [256 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    var body: std.ArrayList(u8) = .empty;
    const Gather = struct {
        gpa: std.mem.Allocator,
        body: *std.ArrayList(u8),
        failed: bool = false,
        end_offset: ?u64 = null,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |record| {
                    if (self.body.items.len != 0) try self.body.append(self.gpa, ',');
                    const payload = try eventPayloadWithId(self.gpa, record.payload, record.id);
                    try self.body.appendSlice(self.gpa, payload);
                },
                .failed => self.failed = true,
                .ok => |text| {
                    if (!std.mem.startsWith(u8, text, "offset ")) return error.MalformedWorkerOffset;
                    self.end_offset = std.fmt.parseInt(u64, text[7..], 10) catch return error.MalformedWorkerOffset;
                    return false;
                },
            }
            return true;
        }
    };
    var gather = Gather{ .gpa = arena, .body = &body };
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_worker_read = .{
            .token = token,
            .session = session,
            .host_id = host_id,
            .generation = generation,
            .after = after,
        } },
        &handshake,
        &gather,
        Gather.take,
    );
    if (!handshake.ok() or gather.failed) return error.WorkerReadRefused;
    return std.fmt.allocPrint(
        arena,
        "{{\"events\":[{s}],\"end_offset\":{d}}}",
        .{ body.items, gather.end_offset orelse return error.WorkerOffsetMissing },
    );
}

// The picker client in src/workspaces_daemon.zig mirrors this check. Change both together.
pub fn validRepositoryUrl(url: []const u8) bool {
    if (url.len < 13 or url.len > 2048 or !std.mem.startsWith(u8, url, "https://")) return false;
    if (std.mem.indexOfAny(u8, url, "\t\r\n\x00 \\?#") != null) return false;
    const authority_end = std.mem.indexOfScalarPos(u8, url, 8, '/') orelse url.len;
    const authority = url[8..authority_end];
    return authority.len != 0 and std.mem.indexOfScalar(u8, authority, '@') == null;
}

pub fn daemonCreateProject(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    project_json: []const u8,
) !DaemonProjectCreation {
    const stream = serve.daemon.connect(serve.io) catch return error.ProjectDaemonUnavailable;
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        arena: std.mem.Allocator,
        row: ?control.ProjectRow = null,
        failure: ?[]const u8 = null,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => |reason| self.failure = try self.arena.dupe(u8, reason),
                .record => |record| {
                    self.row = std.json.parseFromSliceLeaky(control.ProjectRow, self.arena, record.payload, .{
                        .ignore_unknown_fields = true,
                    }) catch return error.MalformedProjectRecord;
                },
                .ok => return error.MalformedProjectResponse,
            }
            return false;
        }
    };
    var capture = Capture{ .arena = arena };
    var handshake: control.Handshake = .{ .unreadable = "" };
    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_project_create = .{ .token = token, .project_json = project_json } },
        &handshake,
        &capture,
        Capture.take,
    ) catch |err| return switch (err) {
        error.MalformedProjectRecord, error.MalformedProjectResponse => error.ProjectDaemonInvalidResponse,
        else => error.ProjectDaemonRequestFailed,
    };
    if (!handshake.ok()) return error.ProjectDaemonVersionMismatch;
    if (capture.failure) |reason| return .{ .refused = reason };
    return .{ .registered = capture.row orelse return error.ProjectDaemonInvalidResponse };
}

/// Which project a request is about: the one it names, or the one this was
/// started for. A browser lists across projects, so it says which.
///
/// Copied into `arena`, and every caller reads it before touching the body or
/// the response. `std.http.Server` invalidates every string in the head the
/// moment a reader or a streaming response is made, so a target read after
/// either one is freed memory.
pub fn projectOf(serve: *Serve, arena: std.mem.Allocator, target: []const u8) []const u8 {
    const said = queryValue(target, "project") orelse return serve.project;
    const copy = arena.dupe(u8, said) catch return serve.project;
    return std.Uri.percentDecodeInPlace(copy);
}

pub fn sendVisibleProjectRecords(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    records: []const u8,
) !void {
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .projects, false);
        return;
    };
    const wrapped = try std.fmt.allocPrint(arena, "[{s}]", .{records});
    const rows = std.json.parseFromSliceLeaky([]const control.ProjectRow, arena, wrapped, .{
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the project list could not be read\n", .{ .status = .bad_gateway });
        return;
    };
    var visible: std.ArrayList(u8) = .empty;
    for (rows) |row| {
        if (!validUuid(row.id)) continue;
        const decision = daemonAuthorize(serve, token, "project", row.id, .project_view) catch .unavailable;
        switch (decision) {
            .allow => {},
            .deny => continue,
            .unauthenticated => {
                try refuseUnauthenticated(serve, request, .projects, true);
                return;
            },
            .unavailable => {
                try sendWhole(request, "authorization service unavailable\n", .{ .status = .bad_gateway });
                return;
            },
        }
        if (visible.items.len != 0) try visible.append(arena, ',');
        const json = try row.toJson(arena);
        try visible.appendSlice(arena, json);
    }
    const json = try std.fmt.allocPrint(arena, "[{s}]", .{visible.items});
    try sendWhole(request, json, .{ .extra_headers = &json_headers });
}

pub fn sendVisibleSessionRecords(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    records: []const u8,
) !void {
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .sessions, false);
        return;
    };
    const wrapped = try std.fmt.allocPrint(arena, "[{s}]", .{records});
    const rows = std.json.parseFromSliceLeaky([]const control.SessionRow, arena, wrapped, .{
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the session list could not be read\n", .{ .status = .bad_gateway });
        return;
    };
    var visible: std.ArrayList(u8) = .empty;
    for (rows) |row| {
        if (!isSessionName(row.id)) continue;
        const decision = daemonAuthorize(serve, token, "session", row.id, .session_view) catch .unavailable;
        switch (decision) {
            .allow => {},
            .deny => continue,
            .unauthenticated => {
                try refuseUnauthenticated(serve, request, .sessions, true);
                return;
            },
            .unavailable => {
                try sendWhole(request, "authorization service unavailable\n", .{ .status = .bad_gateway });
                return;
            },
        }
        if (visible.items.len != 0) try visible.append(arena, ',');
        const json = try row.toJson(arena);
        try visible.appendSlice(arena, json);
    }
    const json = try std.fmt.allocPrint(arena, "[{s}]", .{visible.items});
    try sendWhole(request, json, .{ .extra_headers = &json_headers });
}

pub fn serveAnswer(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const asked = answerFrom(request.head.target, projectOf(serve, arena, request.head.target)) catch |err| {
        const text = switch (err) {
            error.NoSession => "that needs a session\n",
            error.NoRequest => "that needs the identifier of the approval it answers\n",
            error.NoDecision => "a decision is `yes` or `no`, and nothing else\n",
        };
        try sendWhole(request, text, .{ .status = .bad_request });
        return;
    };

    if (authEnabled(serve)) {
        const token = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, .answer, false);
            return;
        };
        try askDaemon(serve, arena, request, .{ .auth_answer = .{
            .token = token,
            .project = asked.answer.project,
            .session = asked.answer.session,
            .request_id = asked.answer.request_id,
            .decision = asked.answer.decision,
        } }, "{\"answered\":true}");
    } else {
        try askDaemon(serve, arena, request, asked, "{\"answered\":true}");
    }
}

pub fn serveAgentAnswer(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "answering shared agent questions requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "that needs a session\n", .{ .status = .bad_request });
        return;
    };
    const request_text = queryValue(request.head.target, "request") orelse {
        try sendWhole(request, "that needs the identifier of the agent question\n", .{ .status = .bad_request });
        return;
    };
    const request_id = std.fmt.parseInt(u64, request_text, 10) catch {
        try sendWhole(request, "the agent question identifier is invalid\n", .{ .status = .bad_request });
        return;
    };
    const token_header = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .agent_answer, false);
        return;
    };
    const token = try arena.dupe(u8, token_header);
    const encoded_session = try arena.dupe(u8, session);
    const project = try arena.dupe(u8, projectOf(serve, arena, request.head.target));
    var body_buffer: [8 * 1024]u8 = undefined;
    const body_reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the answer could not be read\n", .{ .status = .bad_request });
        return;
    };
    const answer = body_reader.allocRemaining(arena, .limited(max_agent_answer_bytes)) catch {
        try sendWhole(request, "the answer is too long\n", .{ .status = .payload_too_large });
        return;
    };
    if (std.mem.trim(u8, answer, " \t\r\n").len == 0 or !std.unicode.utf8ValidateSlice(answer)) {
        try sendWhole(request, "the answer must be non-empty valid UTF-8\n", .{ .status = .bad_request });
        return;
    }
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded_storage = try arena.alloc(u8, encoder.calcSize(answer.len));
    const encoded = encoder.encode(encoded_storage, answer);
    try askDaemon(serve, arena, request, .{ .auth_agent_answer = .{
        .token = token,
        .project = project,
        .session = encoded_session,
        .request_id = request_id,
        .answer = encoded,
    } }, "{\"answered\":true}");
}

pub fn serveCreate(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const placement = queryValue(request.head.target, "placement") orelse "daemon";
    if (!std.mem.eql(u8, placement, "daemon") and !std.mem.eql(u8, placement, "client")) {
        try sendWhole(request, "placement must be daemon or client\n", .{ .status = .bad_request });
        return;
    }
    const project = projectOf(serve, arena, request.head.target);
    if (!std.fs.path.isAbsolute(project)) {
        try sendWhole(request, "session creation needs a registered project directory\n", .{ .status = .bad_request });
        return;
    }
    try askDaemonWithPlacement(serve, arena, request, .{ .create = .{ .project = project } }, null, placement);
}

pub fn serveFork(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "that needs a session\n", .{ .status = .bad_request });
        return;
    };
    const at = if (queryValue(request.head.target, "at")) |text|
        std.fmt.parseInt(u64, text, 10) catch {
            try sendWhole(request, "the fork point must be an event offset\n", .{ .status = .bad_request });
            return;
        }
    else
        null;
    const project = projectOf(serve, arena, request.head.target);
    try askDaemon(serve, arena, request, .{ .fork = .{
        .project = project,
        .session = session,
        .at = at,
    } }, null);
}

pub fn serveSelect(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session_raw = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "a session is required\n", .{ .status = .bad_request });
        return;
    };
    const project = projectOf(serve, arena, request.head.target);
    const session = try arena.dupe(u8, session_raw);
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the selection could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(1024 * 1024)) catch {
        try sendWhole(request, "the selection could not be read\n", .{ .status = .bad_request });
        return;
    };
    try askDaemon(serve, arena, request, .{ .select = .{
        .project = project,
        .session = session,
        .payload = body,
    } }, "selected\n");
}

pub fn serveUndoSelection(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "a session is required\n", .{ .status = .bad_request });
        return;
    };
    const project = projectOf(serve, arena, request.head.target);
    try askDaemon(serve, arena, request, .{ .undo_selection = .{
        .project = project,
        .session = session,
    } }, "undone\n");
}

/// Put one request to the daemon and answer `good` when supplied, or pass the
/// daemon's success text through when the caller needs its result.
pub fn askDaemon(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    asked: control.Request,
    good: ?[]const u8,
) !void {
    return askDaemonWithPlacement(serve, arena, request, asked, good, "daemon");
}

pub fn askDaemonWithPlacement(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    asked: control.Request,
    good: ?[]const u8,
    placement: []const u8,
) !void {
    asked.check() catch {
        try sendWhole(request, "a field holds a character the daemon cannot take\n", .{ .status = .bad_request });
        return;
    };
    var forwarded = asked;
    if (asked == .create and authEnabled(serve)) {
        const cookie = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, .create, false);
            return;
        };
        const token = try arena.dupe(u8, cookie);
        forwarded = .{ .auth_session_create = .{
            .token = token,
            .project = asked.create.project,
            .placement = placement,
        } };
    }
    const stream = serve.daemon.connect(serve.io) catch |err| {
        try respondUnreachable(arena, request, serve.daemon, err);
        return;
    };
    defer stream.close(serve.io);

    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);

    const Answered = struct {
        said: ?[]const u8 = null,
        good: bool = false,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .ok => |text| {
                    self.good = true;
                    self.said = text;
                },
                .failed => |text| self.said = text,
                .record => {},
            }
            return false;
        }
    };
    var answered = Answered{};
    var said: control.Handshake = .{ .unreadable = "" };

    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        forwarded,
        &said,
        &answered,
        Answered.take,
    ) catch |err| {
        if (!said.ok()) {
            try respondHandshake(arena, request, serve.daemon, said);
            return;
        }
        try respondDaemonFault(arena, request, @errorName(err));
        return;
    };

    if (!answered.good) {
        try respondDaemonRefusal(arena, request, answered.said orelse "the daemon said nothing");
        return;
    }
    if (good) |body| {
        try sendWhole(request, body, .{ .extra_headers = &json_headers });
    } else {
        try sendWhole(request, answered.said orelse "", .{});
    }
}

/// The most one message may be. A prompt past this is not a person typing.
const max_message_bytes: usize = 128 * 1024;

const max_agent_answer_bytes: usize = 4096;

/// Send a message to a session that already exists.
///
/// The message is the request body and not a query value: a prompt is as long
/// as a person wants, and a URL is not.
pub fn servePrompt(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "that needs a session\n", .{ .status = .bad_request });
        return;
    };
    // Both read before the body. Making a reader invalidates every string in
    // the head, so a target read after this point is freed memory.
    const project = projectOf(serve, arena, request.head.target);
    const asked = arena.dupe(u8, session) catch return;

    var body_buffer: [8 * 1024]u8 = undefined;
    const body = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "the message could not be read\n", .{ .status = .bad_request });
        return;
    };
    const message = body.allocRemaining(arena, .limited(max_message_bytes)) catch {
        try sendWhole(request, "the message could not be read\n", .{ .status = .bad_request });
        return;
    };
    if (message.len == 0) {
        try sendWhole(request, "that needs a message\n", .{ .status = .bad_request });
        return;
    }

    if (authEnabled(serve)) {
        const token = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, .prompt, false);
            return;
        };
        const encoder = std.base64.url_safe_no_pad.Encoder;
        const encoded = try arena.alloc(u8, encoder.calcSize(message.len));
        const payload = encoder.encode(encoded, message);
        try askDaemon(serve, arena, request, .{ .auth_prompt = .{
            .token = token,
            .project = project,
            .session = asked,
            .message = payload,
        } }, "{\"sent\":true}");
    } else {
        try askDaemon(serve, arena, request, .{ .prompt = .{
            .project = project,
            .session = asked,
            .message = try control.encodeMessage(arena, message),
        } }, "{\"sent\":true}");
    }
}

pub fn serveCancel(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const session = queryValue(request.head.target, "session") orelse {
        try sendWhole(request, "that needs a session\n", .{ .status = .bad_request });
        return;
    };
    if (!isSessionName(session)) {
        try sendWhole(request, "that session identifier is invalid\n", .{ .status = .bad_request });
        return;
    }
    const project = projectOf(serve, arena, request.head.target);
    const session_copy = try arena.dupe(u8, session);
    if (authEnabled(serve)) {
        const token = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, .cancel, false);
            return;
        };
        try askDaemon(serve, arena, request, .{ .auth_cancel = .{
            .token = token,
            .project = project,
            .session = session_copy,
        } }, "{\"canceled\":true}");
    } else {
        try askDaemon(serve, arena, request, .{ .cancel = .{
            .project = project,
            .session = session_copy,
        } }, "{\"canceled\":true}");
    }
}

// std.http.Server.respond asserts the request declared a body length, and a POST with neither header is legal and crashed this.
/// Send one file of the page, still compressed, and let the browser expand it.
pub fn sendMember(request: *std.http.Server.Request, name: []const u8) !void {
    const one = memberNamed(name) orelse {
        try sendWhole(request, "not found\n", .{ .status = .not_found });
        return;
    };
    try sendWhole(request, one.bytes, .{ .extra_headers = &.{
        .{ .name = "content-type", .value = contentTypeOf(name) },
        .{ .name = "content-encoding", .value = "gzip" },
    } });
}

test "project refusals distinguish caller errors from gateway failures" {
    try testing.expectEqual(.forbidden, projectRefusalStatus(
        "registering an existing daemon path is reserved for instance administrators",
    ));
    try testing.expectEqual(.forbidden, projectRefusalStatus(
        "repository host is not allowed; add its exact hostname to CHOCK_GIT_ALLOWED_HOSTS",
    ));
    try testing.expectEqual(.unprocessable_entity, projectRefusalStatus(
        "the daemon could not open the project directory; verify it exists and is accessible to the daemon account",
    ));
    try testing.expectEqual(.bad_gateway, projectRefusalStatus(
        "Git could not clone the repository on the daemon; check repository access and daemon network access",
    ));
}

test "project provisioning handoff failures explain which daemon boundary failed" {
    try testing.expect(std.mem.startsWith(u8, projectCreateFailureMessage(error.ProjectDaemonUnavailable), "the project daemon is unavailable"));
    try testing.expect(std.mem.startsWith(u8, projectCreateFailureMessage(error.ProjectDaemonVersionMismatch), "the project daemon does not support this request"));
    try testing.expect(std.mem.startsWith(u8, projectCreateFailureMessage(error.ProjectDaemonInvalidResponse), "the project daemon returned an invalid response"));
    try testing.expect(std.mem.startsWith(u8, projectCreateFailureMessage(error.ProjectDaemonRequestFailed), "the project daemon did not complete the request"));
    try testing.expect(std.mem.startsWith(u8, projectCreateFailureMessage(error.OutOfMemory), "the project daemon could not provision this project"));
}

test "a project query decodes the path the browser escaped" {
    var room = std.heap.ArenaAllocator.init(testing.allocator);
    defer room.deinit();
    var serve = Serve{
        .gpa = testing.allocator,
        .io = testing.io,
        .daemon = .{ .unix = "/nowhere" },
        .project = "/fallback",
        .owner_uid = 0,
    };

    try testing.expectEqualStrings(
        "/work/a & b/%23#one?two",
        projectOf(
            &serve,
            room.allocator(),
            "/api/fork?session=01JQ&project=%2Fwork%2Fa%20%26%20b%2F%2523%23one%3Ftwo",
        ),
    );
    try testing.expectEqualStrings(
        "/fallback",
        projectOf(&serve, room.allocator(), "/api/fork?session=01JQ"),
    );
}
