//! The browser's view of who an instance holds: the people, the teams, the
//! rules above them, the providers, and the export a person or an operator
//! takes away.

const std = @import("std");
const chock_proto = @import("chock-proto");
const control = chock_proto.control;
const event = chock_proto.event;
const daemon_state = @import("chock-daemon").state;

const serve_cmd = @import("../serve.zig");
const Serve = serve_cmd.Serve;
const serve_auth = @import("auth.zig");
const authEnabled = serve_auth.authEnabled;
const cookieValue = serve_cmd.cookieValue;
const daemonAuthorize = serve_auth.daemonAuthorize;
const json_headers = serve_cmd.json_headers;
const queryValue = serve_cmd.queryValue;
const refuseUnauthenticated = serve_auth.refuseUnauthenticated;
const respondDaemonFault = serve_cmd.respondDaemonFault;
const respondDaemonRefusal = serve_cmd.respondDaemonRefusal;
const respondHandshake = serve_cmd.respondHandshake;
const respondUnreachable = serve_cmd.respondUnreachable;
const sendVisibleProjectRecords = @import("work.zig").sendVisibleProjectRecords;
const sendVisibleSessionRecords = @import("work.zig").sendVisibleSessionRecords;
const sendWhole = serve_cmd.sendWhole;
const validCookieToken = serve_auth.validCookieToken;
const validUuid = serve_cmd.validUuid;
const web_bundle = serve_cmd.web_bundle;

const testing = std.testing;

/// One file of the page, as the browser asks for it.
pub const Member = struct {
    name: []const u8,
    /// Still compressed. See `web_bundle`.
    bytes: []const u8,
};

/// The member a request names, or null. The name has no leading slash, so "/"
/// is asked for as "index.html".
pub fn memberNamed(wanted: []const u8) ?Member {
    var reading: std.Io.Reader = .fixed(web_bundle);
    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var it: std.tar.Iterator = .init(&reading, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    while (it.next() catch return null) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.eql(u8, entry.name, wanted)) continue;
        const at = reading.seek;
        const size: usize = @intCast(entry.size);
        if (at + size > web_bundle.len) return null;
        return .{ .name = entry.name, .bytes = web_bundle[at..][0..size] };
    }
    return null;
}

/// Whether what follows `/s/` could name a session. Not a check that the session
/// exists: the page asks the daemon that, and a name of the wrong shape is a
/// request for something this never serves.
pub fn isSessionName(said: []const u8) bool {
    if (said.len == 0 or said.len > 64) return false;
    for (said) |one| if (!std.ascii.isAlphanumeric(one)) return false;
    return true;
}

pub fn servePeople(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "the people directory requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .people, false);
        return;
    };
    if (request.head.method == .POST) {
        var body_buffer: [8 * 1024]u8 = undefined;
        const reader = request.readerExpectContinue(&body_buffer) catch {
            try sendWhole(request, "identity is required\n", .{ .status = .bad_request });
            return;
        };
        const body = reader.allocRemaining(arena, .limited(8 * 1024)) catch {
            try sendWhole(request, "request is too large\n", .{ .status = .bad_request });
            return;
        };
        const Input = struct {
            action: ?[]const u8 = null,
            identity_id: ?[]const u8 = null,
            role: ?[]const u8 = null,
            enabled: ?bool = null,
            username: ?[]const u8 = null,
            password: ?[]const u8 = null,
        };
        const input = std.json.parseFromSliceLeaky(Input, arena, body, .{}) catch {
            try sendWhole(request, "invalid people action\n", .{ .status = .bad_request });
            return;
        };
        if (input.action) |action| {
            if (std.mem.eql(u8, action, "create_local")) {
                const username = input.username orelse {
                    try sendWhole(request, "username is required\n", .{ .status = .bad_request });
                    return;
                };
                const password = input.password orelse {
                    try sendWhole(request, "password is required\n", .{ .status = .bad_request });
                    return;
                };
                const normalized_username = std.mem.trim(u8, username, " \t\r\n");
                var username_ok = normalized_username.len >= 3 and normalized_username.len <= 64;
                for (normalized_username) |byte| {
                    if (!(std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-' or byte == '.')) username_ok = false;
                }
                if (!username_ok or password.len < 12 or password.len > 1024) {
                    try sendWhole(request, "username must be 3–64 letters, digits, dots, dashes, or underscores; password must be 12–1024 characters\n", .{ .status = .bad_request });
                    return;
                }
                const credential_json = try std.json.Stringify.valueAlloc(arena, .{ .username = username, .password = password }, .{});
                const encoder = std.base64.url_safe_no_pad.Encoder;
                const encoded = try arena.alloc(u8, encoder.calcSize(credential_json.len));
                const payload = encoder.encode(encoded, credential_json);
                const identity_id = daemonPeopleCreateLocal(serve, arena, token, payload) catch {
                    try sendWhole(request, "account creation was refused; check that the username is available and that this is an instance administrator in local-account mode\n", .{ .status = .forbidden });
                    return;
                };
                const json = try std.json.Stringify.valueAlloc(arena, .{ .identity_id = identity_id }, .{});
                try sendWhole(request, json, .{ .extra_headers = &json_headers });
                return;
            }
            if (std.mem.eql(u8, action, "reset_local_password")) {
                const identity_id = input.identity_id orelse {
                    try sendWhole(request, "identity_id is required\n", .{ .status = .bad_request });
                    return;
                };
                const password = input.password orelse {
                    try sendWhole(request, "password is required\n", .{ .status = .bad_request });
                    return;
                };
                if (!daemon_state.isUuid(identity_id) or password.len < 12 or password.len > 1024) {
                    try sendWhole(request, "identity_id must be a UUID and password must be 12–1024 characters\n", .{ .status = .bad_request });
                    return;
                }
                daemonPeopleResetPassword(serve, arena, token, identity_id, password) catch {
                    try sendWhole(request, "password reset was refused; local-account mode and administrator access are required\n", .{ .status = .forbidden });
                    return;
                };
                try sendWhole(request, "{\"reset\":true}\n", .{ .extra_headers = &json_headers });
                return;
            }
            if (std.mem.eql(u8, action, "set_local_account_enabled")) {
                const identity_id = input.identity_id orelse {
                    try sendWhole(request, "identity_id is required\n", .{ .status = .bad_request });
                    return;
                };
                const enabled = input.enabled orelse {
                    try sendWhole(request, "enabled is required\n", .{ .status = .bad_request });
                    return;
                };
                if (!daemon_state.isUuid(identity_id)) {
                    try sendWhole(request, "identity_id must be a UUID\n", .{ .status = .bad_request });
                    return;
                }
                daemonPeopleSetLocalAccountEnabled(serve, arena, token, identity_id, enabled) catch |err| {
                    try sendWhole(request, if (err == error.LastLocalAdministrator)
                        "the last enabled local administrator cannot be disabled\n"
                    else
                        "account status change was refused; local-account mode and administrator access are required\n", .{
                        .status = if (err == error.LastLocalAdministrator) .conflict else .forbidden,
                    });
                    return;
                };
                try sendWhole(request, if (enabled) "{\"enabled\":true}\n" else "{\"enabled\":false}\n", .{ .extra_headers = &json_headers });
                return;
            }
            if (std.mem.eql(u8, action, "set_instance_role")) {
                const identity_id = input.identity_id orelse {
                    try sendWhole(request, "identity_id is required\n", .{ .status = .bad_request });
                    return;
                };
                const role = input.role orelse {
                    try sendWhole(request, "role is required\n", .{ .status = .bad_request });
                    return;
                };
                if (!daemon_state.isUuid(identity_id) or
                    (!std.mem.eql(u8, role, "member") and !std.mem.eql(u8, role, "instance_admin")))
                {
                    try sendWhole(request, "identity_id or role is invalid\n", .{ .status = .bad_request });
                    return;
                }
                const action_name: []const u8 = if (std.mem.eql(u8, role, "instance_admin")) "promote" else "demote";
                _ = daemonPeopleRequest(serve, arena, token, action_name, identity_id) catch |err| {
                    try sendWhole(request, if (err == error.LastInstanceAdministrator)
                        "the last instance administrator cannot be demoted\n"
                    else
                        "instance role change was refused; administrator access is required\n", .{
                        .status = if (err == error.LastInstanceAdministrator) .conflict else .forbidden,
                    });
                    return;
                };
                const response = try std.json.Stringify.valueAlloc(arena, .{ .instance_role = role }, .{});
                try sendWhole(request, response, .{ .extra_headers = &json_headers });
                return;
            }
            try sendWhole(request, "unknown people action\n", .{ .status = .bad_request });
            return;
        }
        const identity_id = input.identity_id orelse {
            try sendWhole(request, "identity_id is required\n", .{ .status = .bad_request });
            return;
        };
        if (!daemon_state.isUuid(identity_id)) {
            try sendWhole(request, "identity_id must be a UUID\n", .{ .status = .bad_request });
            return;
        }
        const count = daemonPeopleRevoke(serve, token, identity_id) catch {
            try sendWhole(request, "credentials could not be revoked; administrator access is required\n", .{ .status = .forbidden });
            return;
        };
        const json = try std.json.Stringify.valueAlloc(arena, .{ .revoked = count }, .{});
        try sendWhole(request, json, .{ .extra_headers = &json_headers });
        return;
    }
    const rows = daemonPeople(serve, arena, token) catch |err| {
        if (err == error.PeopleDirectoryUnreadable) {
            try sendWhole(request, "the people directory could not be read\n", .{ .status = .internal_server_error });
            return;
        }
        try sendWhole(request, "only an instance administrator may view the people directory\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, rows, .{ .extra_headers = &json_headers });
}

pub fn daemonPeopleCreateLocal(serve: *Serve, arena: std.mem.Allocator, token: []const u8, payload: []const u8) ![]const u8 {
    const said = try daemonPeopleRequest(serve, arena, token, "create-local", payload);
    if (!daemon_state.isUuid(said)) return error.MalformedLocalAccountResponse;
    return said;
}

pub fn daemonPeopleResetPassword(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    identity_id: []const u8,
    password: []const u8,
) !void {
    const json = try std.json.Stringify.valueAlloc(arena, .{ .identity_id = identity_id, .password = password }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(json.len));
    const payload = encoder.encode(encoded, json);
    const result = try daemonPeopleRequest(serve, arena, token, "reset-local-password", payload);
    if (!std.mem.eql(u8, result, "reset")) return error.MalformedPasswordResetResponse;
}

pub fn daemonPeopleSetLocalAccountEnabled(
    serve: *Serve,
    arena: std.mem.Allocator,
    token: []const u8,
    identity_id: []const u8,
    enabled: bool,
) !void {
    const action: []const u8 = if (enabled) "enable-local" else "disable-local";
    const result = try daemonPeopleRequest(serve, arena, token, action, identity_id);
    const expected: []const u8 = if (enabled) "enabled" else "disabled";
    if (!std.mem.eql(u8, result, expected)) return error.MalformedLocalAccountStatusResponse;
}

pub fn daemonPeople(serve: *Serve, arena: std.mem.Allocator, token: []const u8) ![]const u8 {
    return daemonPeopleRequest(serve, arena, token, "list", "");
}

pub fn daemonPeopleRevoke(serve: *Serve, token: []const u8, identity: []const u8) !u64 {
    var arena_state = std.heap.ArenaAllocator.init(serve.gpa);
    defer arena_state.deinit();
    const result = try daemonPeopleRequest(serve, arena_state.allocator(), token, "revoke-sessions", identity);
    return std.fmt.parseInt(u64, result, 10);
}

pub fn daemonPeopleRequest(serve: *Serve, arena: std.mem.Allocator, token: []const u8, action: []const u8, identity: []const u8) ![]const u8 {
    if (!validCookieToken(token)) return error.InvalidLogin;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        arena: std.mem.Allocator,
        result: ?[]const u8 = null,
        failed: bool = false,
        failure: ?[]const u8 = null,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.result = try self.arena.dupe(u8, one.payload),
                .ok => |one| self.result = try self.arena.dupe(u8, one),
                .failed => |one| {
                    self.failed = true;
                    self.failure = try self.arena.dupe(u8, one);
                },
            }
            return false;
        }
    };
    var capture = Capture{ .arena = arena };
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_people = .{ .token = token, .action = action, .identity = identity } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok()) return error.PeopleRequestRefused;
    if (capture.failed) {
        if (capture.failure) |failure| {
            if (std.mem.eql(u8, failure, "the last enabled local administrator cannot be disabled"))
                return error.LastLocalAdministrator;
            if (std.mem.eql(u8, failure, "the last instance administrator cannot be demoted"))
                return error.LastInstanceAdministrator;
            if (std.mem.eql(u8, failure, "the people directory could not be read"))
                return error.PeopleDirectoryUnreadable;
            if (std.mem.eql(u8, failure, "the current password is incorrect"))
                return error.InvalidCurrentPassword;
            if (std.mem.eql(u8, failure, "password changes are only available for Chock-managed accounts"))
                return error.LocalAuthDisabled;
        }
        return error.PeopleRequestRefused;
    }
    return capture.result orelse error.PeopleRequestMissing;
}

pub const TeamInput = struct { name: []const u8 };

pub const TeamMemberInput = struct { identity_id: []const u8, role: []const u8 };

pub fn serveTeams(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "team management requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .teams, false);
        return;
    };
    if (request.head.method == .GET) {
        const rows = daemonTeamRequest(serve, arena, .{ .token = token, .action = "list" }) catch {
            try sendWhole(request, "the team list could not be read\n", .{ .status = .bad_gateway });
            return;
        };
        try sendWhole(request, rows, .{ .extra_headers = &json_headers });
        return;
    }
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "team details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "team details are too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(TeamInput, arena, body, .{}) catch {
        try sendWhole(request, "team details must be JSON with a name\n", .{ .status = .bad_request });
        return;
    };
    const name = std.mem.trim(u8, input.name, " \t\r\n");
    if (name.len == 0 or name.len > 128) {
        try sendWhole(request, "team name must be 1 to 128 characters\n", .{ .status = .bad_request });
        return;
    }
    const payload = try std.json.Stringify.valueAlloc(arena, .{ .name = name }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(payload.len));
    const team_json = encoder.encode(encoded, payload);
    const id = daemonTeamRequest(serve, arena, .{ .token = token, .action = "create", .payload = team_json }) catch {
        try sendWhole(request, "the daemon could not create this team\n", .{ .status = .forbidden });
        return;
    };
    const json = try std.json.Stringify.valueAlloc(arena, .{ .id = id[0..], .name = name }, .{});
    try sendWhole(request, json, .{ .extra_headers = &json_headers });
}

pub fn serveTeamMembers(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "team management requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .team_members, false);
        return;
    };
    const team = queryValue(request.head.target, "team") orelse {
        try sendWhole(request, "team membership needs a team UUID\n", .{ .status = .bad_request });
        return;
    };
    if (!validUuid(team)) {
        try sendWhole(request, "team must be a UUID\n", .{ .status = .bad_request });
        return;
    }
    if (request.head.method == .GET) {
        const people = daemonTeamRequest(serve, arena, .{ .token = token, .action = "people", .team = team }) catch {
            try sendWhole(request, "only a team owner can view membership\n", .{ .status = .forbidden });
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
    const input = std.json.parseFromSliceLeaky(TeamMemberInput, arena, body, .{}) catch {
        try sendWhole(request, "membership details must be JSON with identity_id and role\n", .{ .status = .bad_request });
        return;
    };
    if (!validUuid(input.identity_id) or
        (!std.mem.eql(u8, input.role, "manager") and !std.mem.eql(u8, input.role, "member") and
            !std.mem.eql(u8, input.role, "remove")))
    {
        try sendWhole(request, "a team member needs a valid identity UUID and manager or member role\n", .{ .status = .bad_request });
        return;
    }
    _ = daemonTeamRequest(serve, arena, .{ .token = token, .action = "member", .team = team, .identity = input.identity_id, .role = input.role }) catch {
        try sendWhole(request, "only a team owner can update membership\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, "{\"updated\":true}", .{ .extra_headers = &json_headers });
}

pub const TeamInviteInput = struct {
    action: []const u8 = "create",
    team: []const u8 = "",
    role: []const u8 = "member",
    token: []const u8 = "",
};

pub fn serveTeamInvites(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "team invitations require service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .team_invites, false);
        return;
    };
    if (request.head.method == .GET) {
        const team = queryValue(request.head.target, "team") orelse "";
        if (!validUuid(team)) {
            try sendWhole(request, "listing invitations needs a team UUID\n", .{ .status = .bad_request });
            return;
        }
        const rows = daemonTeamRequest(serve, arena, .{ .token = token, .action = "list-invites", .team = team }) catch {
            try sendWhole(request, "only a team owner can view invitations\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, rows, .{ .extra_headers = &json_headers });
        return;
    }
    if (request.head.method == .DELETE) {
        const team = queryValue(request.head.target, "team") orelse "";
        const invitation = queryValue(request.head.target, "invitation") orelse "";
        if (!validUuid(team) or !validUuid(invitation)) {
            try sendWhole(request, "revoking an invitation needs team and invitation UUIDs\n", .{ .status = .bad_request });
            return;
        }
        _ = daemonTeamRequest(serve, arena, .{ .token = token, .action = "revoke-invite", .team = team, .identity = invitation }) catch {
            try sendWhole(request, "only a team owner can revoke an unused invitation\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, "{\"revoked\":true}", .{ .extra_headers = &json_headers });
        return;
    }

    var body_buffer: [4 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "invitation details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(2048)) catch {
        try sendWhole(request, "invitation details are too large\n", .{ .status = .payload_too_large });
        return;
    };
    const input = std.json.parseFromSliceLeaky(TeamInviteInput, arena, body, .{}) catch {
        try sendWhole(request, "invitation details must be JSON\n", .{ .status = .bad_request });
        return;
    };
    if (std.mem.eql(u8, input.action, "redeem")) {
        if (input.token.len != 43 or !validCookieToken(input.token)) {
            try sendWhole(request, "the invitation token is malformed\n", .{ .status = .bad_request });
            return;
        }
        _ = daemonTeamRequest(serve, arena, .{ .token = token, .action = "redeem-invite", .identity = input.token }) catch {
            try sendWhole(request, "the invitation is invalid, expired, revoked, or already used\n", .{ .status = .conflict });
            return;
        };
        try sendWhole(request, "{\"redeemed\":true}", .{ .extra_headers = &json_headers });
        return;
    }
    if (!std.mem.eql(u8, input.action, "create") or !validUuid(input.team) or
        !std.mem.eql(u8, input.role, "member"))
    {
        try sendWhole(request, "creating an invitation needs a team UUID and the member role\n", .{ .status = .bad_request });
        return;
    }
    const created = daemonTeamRequest(serve, arena, .{
        .token = token,
        .action = "create-invite",
        .team = input.team,
        .role = input.role,
    }) catch {
        try sendWhole(request, "only a team owner can create invitations\n", .{ .status = .forbidden });
        return;
    };
    try sendWhole(request, created, .{ .extra_headers = &json_headers });
}

pub const AclRuleInput = struct {
    resource_kind: []const u8,
    resource_id: []const u8,
    principal_kind: []const u8,
    principal_id: []const u8 = "",
    capability: []const u8,
    effect: []const u8,
};

pub fn serveAclRules(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "ACL management requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .acl_rules, false);
        return;
    };
    if (request.head.method == .GET) {
        const kind = queryValue(request.head.target, "resource_kind") orelse "";
        const id = queryValue(request.head.target, "resource_id") orelse "";
        if (!validAclResourceKind(kind) or !validAclResourceId(kind, id)) {
            try sendWhole(request, "ACL listing needs a valid resource kind and resource ID\n", .{ .status = .bad_request });
            return;
        }
        const rows = daemonAclRequest(serve, arena, .{ .token = token, .action = "list", .resource_kind = kind, .resource_id = id }) catch {
            try sendWhole(request, "only a resource manager can list its ACL rules\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, rows, .{ .extra_headers = &json_headers });
        return;
    }
    if (request.head.method == .DELETE) {
        const id = queryValue(request.head.target, "rule_id") orelse "";
        if (!validUuid(id)) {
            try sendWhole(request, "rule_id must be a UUID\n", .{ .status = .bad_request });
            return;
        }
        _ = daemonAclRequest(serve, arena, .{ .token = token, .action = "remove", .rule_id = id }) catch {
            try sendWhole(request, "the ACL rule could not be removed\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, "{\"removed\":true}", .{ .extra_headers = &json_headers });
        return;
    }
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "ACL rule details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(4096)) catch {
        try sendWhole(request, "ACL rule details are too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(AclRuleInput, arena, body, .{}) catch {
        try sendWhole(request, "ACL rule details must be JSON\n", .{ .status = .bad_request });
        return;
    };
    if (!validAclResourceKind(input.resource_kind) or
        !validAclResourceId(input.resource_kind, input.resource_id) or
        std.meta.stringToEnum(daemon_state.PrincipalKind, input.principal_kind) == null or
        std.meta.stringToEnum(daemon_state.Capability, input.capability) == null or
        std.meta.stringToEnum(daemon_state.Effect, input.effect) == null or
        (std.mem.eql(u8, input.principal_kind, "identity") or std.mem.eql(u8, input.principal_kind, "team")) and !validUuid(input.principal_id))
    {
        try sendWhole(request, "ACL resource IDs must match their resource type and principal mappings must use UUIDs\n", .{ .status = .bad_request });
        return;
    }
    const json = try std.json.Stringify.valueAlloc(arena, input, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(json.len));
    const payload = encoder.encode(encoded, json);
    const result = daemonAclRequest(serve, arena, .{ .token = token, .action = "set", .payload = payload }) catch {
        try sendWhole(request, "the ACL rule could not be set; check your resource permissions\n", .{ .status = .forbidden });
        return;
    };
    const response = try std.fmt.allocPrint(arena, "{{\"id\":{}}}", .{std.json.fmt(result, .{})});
    try sendWhole(request, response, .{ .extra_headers = &json_headers });
}

pub fn validAclResourceKind(kind: []const u8) bool {
    return std.mem.eql(u8, kind, "team") or std.mem.eql(u8, kind, "project") or
        std.mem.eql(u8, kind, "session") or std.mem.eql(u8, kind, "provider");
}

pub fn validAclResourceId(kind: []const u8, id: []const u8) bool {
    return if (std.mem.eql(u8, kind, "session")) isSessionName(id) else validUuid(id);
}

pub fn daemonAclRequest(serve: *Serve, arena: std.mem.Allocator, request: control.Request.AuthAcl) ![]const u8 {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        arena: std.mem.Allocator,
        result: ?[]const u8 = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.result = try self.arena.dupe(u8, one.payload),
                .ok => |one| self.result = try self.arena.dupe(u8, one),
                .failed => self.failed = true,
            }
            return false;
        }
    };
    var capture = Capture{ .arena = arena };
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(&stream_reader.interface, &stream_writer.interface, .{ .auth_acl = request }, &handshake, &capture, Capture.take);
    if (!handshake.ok() or capture.failed) return error.AclRequestRefused;
    return capture.result orelse error.AclRequestMissing;
}

pub fn serveProviders(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "provider management requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .providers, false);
        return;
    };
    if (request.head.method == .GET) {
        const rows = daemonProviderRequest(serve, arena, .{ .token = token, .action = "list" }) catch {
            try sendWhole(request, "providers could not be loaded\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, rows, .{ .extra_headers = &json_headers });
        return;
    }
    if (request.head.method == .DELETE) {
        const id = queryValue(request.head.target, "provider_id") orelse "";
        if (!validUuid(id)) {
            try sendWhole(request, "provider_id must be a UUID\n", .{ .status = .bad_request });
            return;
        }
        _ = daemonProviderRequest(serve, arena, .{ .token = token, .action = "remove", .provider_id = id }) catch {
            try sendWhole(request, "only a provider manager can remove this provider\n", .{ .status = .forbidden });
            return;
        };
        try sendWhole(request, "{\"removed\":true}", .{ .extra_headers = &json_headers });
        return;
    }
    var body_buffer: [20 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "provider details could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(18 * 1024)) catch {
        try sendWhole(request, "provider details are too large\n", .{ .status = .bad_request });
        return;
    };
    const Input = struct {
        name: []const u8,
        provider_kind: []const u8,
        scope_kind: []const u8,
        scope_id: []const u8 = "",
        configuration: []const u8,
        credential_ref: []const u8,
    };
    _ = std.json.parseFromSliceLeaky(Input, arena, body, .{}) catch {
        try sendWhole(request, "provider details must be JSON with a scope and credential reference\n", .{ .status = .bad_request });
        return;
    };
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(body.len));
    const payload = encoder.encode(encoded, body);
    const id = daemonProviderRequest(serve, arena, .{ .token = token, .action = "create", .payload = payload }) catch {
        try sendWhole(request, "provider creation was refused; check your scope and credential reference\n", .{ .status = .forbidden });
        return;
    };
    const response = try std.fmt.allocPrint(arena, "{{\"id\":{}}}", .{std.json.fmt(id, .{})});
    try sendWhole(request, response, .{ .extra_headers = &json_headers });
}

pub fn daemonProviderRequest(serve: *Serve, arena: std.mem.Allocator, request: control.Request.AuthProvider) ![]const u8 {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        arena: std.mem.Allocator,
        result: ?[]const u8 = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.result = try self.arena.dupe(u8, one.payload),
                .ok => |one| self.result = try self.arena.dupe(u8, one),
                .failed => self.failed = true,
            }
            return false;
        }
    };
    var capture = Capture{ .arena = arena };
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(&stream_reader.interface, &stream_writer.interface, .{ .auth_provider = request }, &handshake, &capture, Capture.take);
    if (!handshake.ok() or capture.failed) return error.ProviderRequestRefused;
    return capture.result orelse error.ProviderRequestMissing;
}

pub fn daemonTeamRequest(serve: *Serve, arena: std.mem.Allocator, request: control.Request.AuthTeam) ![]const u8 {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        arena: std.mem.Allocator,
        result: ?[]const u8 = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| self.result = try self.arena.dupe(u8, one.payload),
                .ok => |one| self.result = try self.arena.dupe(u8, one),
                .failed => self.failed = true,
            }
            return false;
        }
    };
    var capture = Capture{ .arena = arena };
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(&stream_reader.interface, &stream_writer.interface, .{ .auth_team = request }, &handshake, &capture, Capture.take);
    if (!handshake.ok() or capture.failed) return error.TeamRequestRefused;
    return capture.result orelse error.TeamRequestMissing;
}

/// Ask the daemon something that answers in records, and send them as one JSON
/// array. The records are the daemon's own bytes, joined and not re-encoded.
pub fn sendRecords(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    asked: control.Request,
) !void {
    const stream = serve.daemon.connect(serve.io) catch |err| {
        try respondUnreachable(arena, request, serve.daemon, err);
        return;
    };
    defer stream.close(serve.io);

    var read_buffer: [64 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);

    var body: std.ArrayList(u8) = .empty;
    const Gather = struct {
        gpa: std.mem.Allocator,
        body: *std.ArrayList(u8),
        failed: ?[]const u8 = null,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |one| {
                    if (self.body.items.len != 0) try self.body.append(self.gpa, ',');
                    try self.body.appendSlice(self.gpa, one.payload);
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
    var gather = Gather{ .gpa = arena, .body = &body };
    var said: control.Handshake = .{ .unreadable = "" };

    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        asked,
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

    if (gather.failed) |text| {
        try respondDaemonRefusal(arena, request, text);
        return;
    }

    const project_listing = switch (asked) {
        .projects => true,
        else => false,
    };
    if (project_listing and authEnabled(serve)) {
        try sendVisibleProjectRecords(serve, arena, request, body.items);
        return;
    }
    const session_listing = switch (asked) {
        .list => true,
        else => false,
    };
    if (session_listing and authEnabled(serve)) {
        try sendVisibleSessionRecords(serve, arena, request, body.items);
        return;
    }

    const json = try std.fmt.allocPrint(arena, "[{s}]", .{body.items});
    try sendWhole(request, json, .{ .extra_headers = &json_headers });
}

/// Log lines carry zero in their JSON `id`: their byte offset is known only
/// after the line has been written and travels in the daemon record wrapper.
/// A whole-response reader has no SSE `id:` field, so put that offset back in
/// the envelope before handing it to the client.
pub fn eventPayloadWithId(arena: std.mem.Allocator, payload: []const u8, id: u64) ![]const u8 {
    var parsed = try event.fromJson(arena, payload);
    parsed.value.id = id;
    return event.toJson(arena, parsed.value);
}

/// One session's events after a point, answered whole and then closed.
///
/// `serveEvents` holds a stream open, which a browser on phantom's web backend
/// cannot read: there, one request is one whole response. The daemon already
/// answers a bounded read, so this asks for that rather than asking the page to
/// do something it cannot.
pub const max_session_export_bytes = 8 * 1024 * 1024;

pub const max_session_export_events = 100_000;

pub fn sessionExportWithinLimits(byte_count: usize, event_count: usize) bool {
    return byte_count <= max_session_export_bytes and event_count < max_session_export_events;
}

pub fn sessionExportJson(arena: std.mem.Allocator, session: []const u8, events_json: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{{\"format\":\"chock-session-export-v1\",\"session\":{f},\"events\":[{s}]}}", .{
        std.json.fmt(session, .{}), events_json,
    });
}

pub const max_account_export_bytes = 32 * 1024 * 1024;

pub const max_account_export_events = 200_000;

pub const max_account_export_sessions = 10_000;

pub const InstanceExportProject = struct {
    id: []const u8,
    name: []const u8,
    source_kind: []const u8,
    status: []const u8,
};

pub fn instanceExportProjectJson(arena: std.mem.Allocator, row: control.ProjectRow) std.mem.Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(arena, InstanceExportProject{
        .id = row.id,
        .name = row.name,
        .source_kind = row.source_kind,
        .status = row.status,
    }, .{});
}

pub fn instanceExportJson(
    arena: std.mem.Allocator,
    exported_ms: i64,
    people_json: []const u8,
    projects_json: []const u8,
    providers_json: []const u8,
    access_json: []const u8,
    sessions_json: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        arena,
        "{{\"format\":\"chock-instance-export-v1\",\"exported_ms\":{d},\"people\":{s},\"projects\":[{s}],\"providers\":{s},\"access\":{s},\"sessions\":[{s}]}}",
        .{ exported_ms, people_json, projects_json, providers_json, access_json, sessions_json },
    );
}

pub fn accountExportWithinLimits(byte_count: usize, event_count: usize) bool {
    return byte_count <= max_account_export_bytes and event_count < max_account_export_events;
}

pub fn daemonRecords(serve: *Serve, arena: std.mem.Allocator, asked: control.Request) ![]const u8 {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [256 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    var body: std.ArrayList(u8) = .empty;
    const Gather = struct {
        arena: std.mem.Allocator,
        body: *std.ArrayList(u8),
        failed: bool = false,
        too_large: bool = false,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |record| {
                    const separator: usize = @intFromBool(self.body.items.len != 0);
                    if (self.body.items.len + separator + record.payload.len > max_account_export_bytes) {
                        self.too_large = true;
                        return false;
                    }
                    if (separator != 0) try self.body.append(self.arena, ',');
                    try self.body.appendSlice(self.arena, record.payload);
                },
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => {},
            }
            return true;
        }
    };
    var gather = Gather{ .arena = arena, .body = &body };
    var handshake: control.Handshake = .{ .unreadable = "" };
    control.exchange(&stream_reader.interface, &stream_writer.interface, asked, &handshake, &gather, Gather.take) catch {
        if (gather.too_large) return error.ExportTooLarge;
        return error.DaemonRequestFailed;
    };
    if (!handshake.ok() or gather.failed) return error.DaemonRequestFailed;
    if (gather.too_large) return error.ExportTooLarge;
    return body.toOwnedSlice(arena);
}

pub fn sessionExportEvents(serve: *Serve, arena: std.mem.Allocator, session: []const u8) !struct { json: []const u8, event_count: usize } {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [256 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    var body: std.ArrayList(u8) = .empty;
    const Gather = struct {
        arena: std.mem.Allocator,
        body: *std.ArrayList(u8),
        event_count: usize = 0,
        failed: bool = false,
        too_large: bool = false,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .record => |record| {
                    self.event_count += 1;
                    const payload = try eventPayloadWithId(self.arena, record.payload, record.id);
                    const separator: usize = @intFromBool(self.body.items.len != 0);
                    if (!sessionExportWithinLimits(self.body.items.len + separator + payload.len, self.event_count)) {
                        self.too_large = true;
                        return false;
                    }
                    if (separator != 0) try self.body.append(self.arena, ',');
                    try self.body.appendSlice(self.arena, payload);
                },
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => {},
            }
            return true;
        }
    };
    var gather = Gather{ .arena = arena, .body = &body };
    var handshake: control.Handshake = .{ .unreadable = "" };
    control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .read = .{ .session = session, .after = 0 } },
        &handshake,
        &gather,
        Gather.take,
    ) catch {
        if (gather.too_large) return error.ExportTooLarge;
        return error.DaemonRequestFailed;
    };
    if (!handshake.ok() or gather.failed) return error.DaemonRequestFailed;
    if (gather.too_large) return error.ExportTooLarge;
    return .{ .json = try body.toOwnedSlice(arena), .event_count = gather.event_count };
}

pub fn accountExportJson(
    arena: std.mem.Allocator,
    exported_ms: i64,
    projects_json: []const u8,
    sessions_json: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{{\"format\":\"chock-account-export-v1\",\"exported_ms\":{d},\"projects\":[{s}],\"sessions\":[{s}]}}", .{
        exported_ms, projects_json, sessions_json,
    });
}

pub fn serveAccountExport(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const token: ?[]const u8 = if (authEnabled(serve)) blk: {
        const token_header = cookieValue(request, "chock_session") orelse {
            try refuseUnauthenticated(serve, request, .export_account, false);
            return;
        };
        break :blk try arena.dupe(u8, token_header);
    } else null;
    if (token) |value| {
        // The result (allow or deny) is immaterial; daemonAuthorize resolves
        // the bearer first, so this sentinel resource is only a session check.
        const verified = daemonAuthorize(
            serve,
            value,
            "project",
            "00000000-0000-4000-8000-000000000000",
            .project_view,
        ) catch .unavailable;
        switch (verified) {
            .allow, .deny => {},
            .unauthenticated => {
                try refuseUnauthenticated(serve, request, .export_account, true);
                return;
            },
            .unavailable => {
                try sendWhole(request, "authorization service unavailable\n", .{ .status = .bad_gateway });
                return;
            },
        }
    }
    const projects_request: control.Request = if (token) |value|
        .{ .auth_project_list = .{ .token = value } }
    else
        .{ .projects = {} };
    const projects = daemonRecords(serve, arena, projects_request) catch |err| {
        const status: std.http.Status = if (err == error.ExportTooLarge) .payload_too_large else .bad_gateway;
        try sendWhole(request, "the accessible project records could not be exported within the account export limit\n", .{ .status = status });
        return;
    };
    const listed_sessions = daemonRecords(serve, arena, .{ .list = .{ .project = "" } }) catch |err| {
        const status: std.http.Status = if (err == error.ExportTooLarge) .payload_too_large else .bad_gateway;
        try sendWhole(request, "the session list could not be exported within the account export limit\n", .{ .status = status });
        return;
    };
    const wrapped = try std.fmt.allocPrint(arena, "[{s}]", .{listed_sessions});
    const rows = std.json.parseFromSliceLeaky([]const control.SessionRow, arena, wrapped, .{
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the session list could not be read\n", .{ .status = .bad_gateway });
        return;
    };

    var sessions: std.ArrayList(u8) = .empty;
    var total_events: usize = 0;
    var included_sessions: usize = 0;
    var failed = false;
    for (rows) |row| {
        if (!isSessionName(row.id)) continue;
        if (token) |value| {
            const access = daemonAuthorize(serve, value, "session", row.id, .session_view) catch .unavailable;
            switch (access) {
                .deny => continue,
                .unauthenticated => {
                    try refuseUnauthenticated(serve, request, .export_account, true);
                    return;
                },
                .unavailable => {
                    try sendWhole(request, "session authorization is unavailable\n", .{ .status = .bad_gateway });
                    return;
                },
                .allow => {},
            }
        }
        included_sessions += 1;
        if (included_sessions > max_account_export_sessions) {
            try sendWhole(request, "the account export exceeds 10,000 accessible session records\n", .{ .status = .payload_too_large });
            return;
        }
        if (!row.readable or !row.complete) {
            try sendWhole(request, "an accessible session history is incomplete; retry after it becomes readable\n", .{ .status = .conflict });
            return;
        }
        const transcript = sessionExportEvents(serve, arena, row.id) catch |err| {
            if (err == error.ExportTooLarge) {
                try sendWhole(request, "an accessible session exceeds its complete transcript export limit\n", .{ .status = .payload_too_large });
            } else {
                try sendWhole(request, "an accessible session transcript could not be exported\n", .{ .status = .bad_gateway });
            }
            return;
        };
        total_events += transcript.event_count;
        const session_record = try std.fmt.allocPrint(arena, "{{\"metadata\":{f},\"events\":[{s}]}}", .{
            std.json.fmt(row, .{}), transcript.json,
        });
        const added = session_record.len + @intFromBool(sessions.items.len != 0);
        if (!accountExportWithinLimits(sessions.items.len + added, total_events)) {
            failed = true;
            break;
        }
        if (sessions.items.len != 0) try sessions.append(arena, ',');
        try sessions.appendSlice(arena, session_record);
    }
    if (failed) {
        try sendWhole(request, "the account export exceeds 32 MiB or 200,000 session events\n", .{ .status = .payload_too_large });
        return;
    }
    if (projects.len + sessions.items.len > max_account_export_bytes) {
        try sendWhole(request, "the account export exceeds 32 MiB\n", .{ .status = .payload_too_large });
        return;
    }
    const json = try accountExportJson(
        arena,
        std.Io.Timestamp.now(serve.io, .real).toMilliseconds(),
        projects,
        sessions.items,
    );
    if (json.len > max_account_export_bytes) {
        try sendWhole(request, "the account export exceeds 32 MiB\n", .{ .status = .payload_too_large });
        return;
    }
    const headers = [_]std.http.Header{
        .{ .name = "content-type", .value = "application/json; charset=utf-8" },
        .{ .name = "content-disposition", .value = "attachment; filename=chock-account-export.json" },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, json, .{ .extra_headers = &headers });
}

/// An instance archive crosses every project and session boundary, so it is
/// intentionally available only to an instance administrator. Project source
/// locators are omitted: they can contain repository credentials even though
/// the service rejects credentials for newly provisioned URLs.
pub fn serveInstanceExport(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "instance export requires service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .export_instance, false);
        return;
    };
    // The directory API is administrator-only and also resolves the login
    // token. Its contents are deliberately discarded; this request is solely
    // the authorization check for the archive.
    const people_json = daemonPeople(serve, arena, token) catch {
        try sendWhole(request, "only an instance administrator may export instance data\n", .{
            .status = .forbidden,
            .extra_headers = &.{.{ .name = "cache-control", .value = "no-store" }},
        });
        return;
    };
    const providers_json = daemonProviderRequest(serve, arena, .{ .token = token, .action = "list" }) catch {
        try sendWhole(request, "provider configuration could not be exported\n", .{ .status = .bad_gateway });
        return;
    };
    const access_json = daemonTeamRequest(serve, arena, .{ .token = token, .action = "export-instance-access" }) catch {
        try sendWhole(request, "team, sharing, and ACL configuration could not be exported\n", .{ .status = .bad_gateway });
        return;
    };

    const raw_projects = daemonRecords(serve, arena, .{ .projects = {} }) catch |err| {
        const status: std.http.Status = if (err == error.ExportTooLarge) .payload_too_large else .bad_gateway;
        try sendWhole(request, "the project records could not be exported within the instance export limit\n", .{ .status = status });
        return;
    };
    const wrapped_projects = try std.fmt.allocPrint(arena, "[{s}]", .{raw_projects});
    const project_rows = std.json.parseFromSliceLeaky([]const control.ProjectRow, arena, wrapped_projects, .{
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the project records could not be read\n", .{ .status = .bad_gateway });
        return;
    };
    var projects_json: std.ArrayList(u8) = .empty;
    for (project_rows) |row| {
        const encoded = try instanceExportProjectJson(arena, row);
        const separator: usize = @intFromBool(projects_json.items.len != 0);
        if (projects_json.items.len + separator + encoded.len > max_account_export_bytes) {
            try sendWhole(request, "the instance export exceeds 32 MiB\n", .{ .status = .payload_too_large });
            return;
        }
        if (separator != 0) try projects_json.append(arena, ',');
        try projects_json.appendSlice(arena, encoded);
    }

    const listed_sessions = daemonRecords(serve, arena, .{ .list = .{ .project = "" } }) catch |err| {
        const status: std.http.Status = if (err == error.ExportTooLarge) .payload_too_large else .bad_gateway;
        try sendWhole(request, "the session list could not be exported within the instance export limit\n", .{ .status = status });
        return;
    };
    const wrapped_sessions = try std.fmt.allocPrint(arena, "[{s}]", .{listed_sessions});
    const rows = std.json.parseFromSliceLeaky([]const control.SessionRow, arena, wrapped_sessions, .{
        .ignore_unknown_fields = true,
    }) catch {
        try sendWhole(request, "the session list could not be read\n", .{ .status = .bad_gateway });
        return;
    };

    var sessions: std.ArrayList(u8) = .empty;
    var total_events: usize = 0;
    var session_count: usize = 0;
    for (rows) |row| {
        if (!isSessionName(row.id)) continue;
        session_count += 1;
        if (session_count > max_account_export_sessions) {
            try sendWhole(request, "the instance export exceeds 10,000 session records\n", .{ .status = .payload_too_large });
            return;
        }
        if (!row.readable or !row.complete) {
            try sendWhole(request, "a session history is incomplete; retry after it becomes readable\n", .{ .status = .conflict });
            return;
        }
        const transcript = sessionExportEvents(serve, arena, row.id) catch |err| {
            if (err == error.ExportTooLarge) {
                try sendWhole(request, "a session exceeds its complete transcript export limit\n", .{ .status = .payload_too_large });
            } else {
                try sendWhole(request, "a session transcript could not be exported\n", .{ .status = .bad_gateway });
            }
            return;
        };
        total_events += transcript.event_count;
        const session_record = try std.fmt.allocPrint(arena, "{{\"metadata\":{f},\"events\":[{s}]}}", .{
            std.json.fmt(row, .{}), transcript.json,
        });
        const separator: usize = @intFromBool(sessions.items.len != 0);
        if (!accountExportWithinLimits(sessions.items.len + separator + session_record.len, total_events)) {
            try sendWhole(request, "the instance export exceeds 32 MiB or 200,000 session events\n", .{ .status = .payload_too_large });
            return;
        }
        if (separator != 0) try sessions.append(arena, ',');
        try sessions.appendSlice(arena, session_record);
    }
    const json = try instanceExportJson(
        arena,
        std.Io.Timestamp.now(serve.io, .real).toMilliseconds(),
        people_json,
        projects_json.items,
        providers_json,
        access_json,
        sessions.items,
    );
    if (json.len > max_account_export_bytes) {
        try sendWhole(request, "the instance export exceeds 32 MiB\n", .{ .status = .payload_too_large });
        return;
    }
    const headers = [_]std.http.Header{
        .{ .name = "content-type", .value = "application/json; charset=utf-8" },
        .{ .name = "content-disposition", .value = "attachment; filename=chock-instance-export.json" },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, json, .{ .extra_headers = &headers });
}

test "ACL resource IDs follow the resource's identifier format" {
    try testing.expect(validAclResourceId("session", "01JQ0000000000000000000000"));
    try testing.expect(!validAclResourceId("session", "not-a-session"));
    try testing.expect(validAclResourceId("project", "00000000-0000-4000-8000-000000000001"));
    try testing.expect(!validAclResourceId("project", "01JQ0000000000000000000000"));
}

test "session transcript exports are versioned JSON and stay inside complete-file limits" {
    const json = try sessionExportJson(testing.allocator, "01JQ\"quoted", "{\"id\":1}");
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"format\":\"chock-session-export-v1\",\"session\":\"01JQ\\\"quoted\",\"events\":[{\"id\":1}]}",
        json,
    );
    try testing.expect(sessionExportWithinLimits(max_session_export_bytes, max_session_export_events - 1));
    try testing.expect(!sessionExportWithinLimits(max_session_export_bytes + 1, 1));
    try testing.expect(!sessionExportWithinLimits(0, max_session_export_events));
}

test "account export is versioned and has aggregate byte and event limits" {
    const json = try accountExportJson(testing.allocator, 42, "{\"id\":\"project\"}", "{\"events\":[]}");
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"format\":\"chock-account-export-v1\",\"exported_ms\":42,\"projects\":[{\"id\":\"project\"}],\"sessions\":[{\"events\":[]}]}",
        json,
    );
    try testing.expect(accountExportWithinLimits(max_account_export_bytes, max_account_export_events - 1));
    try testing.expect(!accountExportWithinLimits(max_account_export_bytes + 1, 1));
    try testing.expect(!accountExportWithinLimits(1, max_account_export_events));
}

test "instance export omits project source locators" {
    const json = try instanceExportProjectJson(testing.allocator, .{
        .id = "123e4567-e89b-42d3-a456-426614174000",
        .name = "private project",
        .root = "/srv/chock/private project",
        .source_kind = "git",
        .source_locator = "https://user:secret@git.example/private.git",
        .status = "ready",
    });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"id\":\"123e4567-e89b-42d3-a456-426614174000\",\"name\":\"private project\",\"source_kind\":\"git\",\"status\":\"ready\"}",
        json,
    );
    try testing.expect(std.mem.indexOf(u8, json, "secret") == null);
    try testing.expect(std.mem.indexOf(u8, json, "/srv/chock") == null);
}

test "instance export is versioned and carries explicit sections without secret handles" {
    const json = try instanceExportJson(
        testing.allocator,
        42,
        "[{\"identity_id\":\"person-id\"}]",
        "{\"id\":\"project-id\"}",
        "[{\"id\":\"provider-id\",\"has_credential\":true}]",
        "{\"teams\":[],\"team_members\":[],\"invitations\":[],\"session_members\":[],\"acl_rules\":[]}",
        "{\"metadata\":{\"id\":\"session-id\"},\"events\":[]}",
    );
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"format\":\"chock-instance-export-v1\",\"exported_ms\":42,\"people\":[{\"identity_id\":\"person-id\"}],\"projects\":[{\"id\":\"project-id\"}],\"providers\":[{\"id\":\"provider-id\",\"has_credential\":true}],\"access\":{\"teams\":[],\"team_members\":[],\"invitations\":[],\"session_members\":[],\"acl_rules\":[]},\"sessions\":[{\"metadata\":{\"id\":\"session-id\"},\"events\":[]}]}",
        json,
    );
    try testing.expect(std.mem.indexOf(u8, json, "credential_ref") == null);
}

test "a polled event carries the daemon record identifier" {
    var room = std.heap.ArenaAllocator.init(testing.allocator);
    defer room.deinit();

    const payload =
        \\{"id":0,"session":"01JQ","time_ms":1,"event":{"session.end":{"reason":"finished","detail":""}}}
    ;
    const with_id = try eventPayloadWithId(room.allocator(), payload, 4096);
    const parsed = try event.fromJson(room.allocator(), with_id);
    try testing.expectEqual(@as(u64, 4096), parsed.value.id);
    try testing.expect(parsed.value.event == .session_end);
}

test "every file of the browser interface is in the bundle, still compressed" {
    // The page a browser loads first, and the two the page then asks for by
    // name. A rename on phantom's side fails here rather than at run time.
    for ([_][]const u8{ "index.html", "boot.js", "chock-web.wasm" }) |wanted| {
        const one = memberNamed(wanted) orelse return error.MemberMissing;
        try testing.expect(one.bytes.len != 0);
        // A gzip stream, so it goes to the browser untouched.
        try testing.expectEqual(@as(u8, 0x1f), one.bytes[0]);
        try testing.expectEqual(@as(u8, 0x8b), one.bytes[1]);
    }
    try testing.expectEqual(@as(?Member, null), memberNamed("nothing.here"));
}
