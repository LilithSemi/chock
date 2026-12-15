//! Signing in at the browser. The OIDC exchange, the local password, and the
//! cookie a signed-in browser carries afterwards.

const std = @import("std");
const oauth = @import("oauth-core");
const chock_proto = @import("chock-proto");
const control = chock_proto.control;
const daemon_state = @import("chock-daemon").state;

const serve_cmd = @import("../serve.zig");
const sendMember = @import("work.zig").sendMember;
const Access = serve_cmd.Access;
const auth_recheck_ms = serve_cmd.auth_recheck_ms;
const requiresBrowserSession = serve_cmd.requiresBrowserSession;
const Route = serve_cmd.Route;
const Serve = serve_cmd.Serve;
const cookieValue = serve_cmd.cookieValue;
const json_headers = serve_cmd.json_headers;
const sendWhole = serve_cmd.sendWhole;
const daemonPeopleRequest = @import("directory.zig").daemonPeopleRequest;

const testing = std.testing;

pub const LoginResult = struct {
    identity_id: [36]u8,
    token: [43]u8,
    expires_ms: i64,
};

pub const OidcAuthorization = struct { url: []const u8, state: []const u8 };

pub const OidcSetupInput = struct {
    provider: []const u8,
    issuer: []const u8,
    discovery_url: ?[]const u8 = null,
    client_id: []const u8,
    client_secret: ?[]const u8 = null,
    admin_subject: []const u8,
};

pub fn daemonOidcSetup(serve: *Serve, arena: std.mem.Allocator, input: OidcSetupInput) !void {
    const json = try std.json.Stringify.valueAlloc(arena, input, .{ .emit_null_optional_fields = false });
    const encoded = try arena.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(json.len));
    const configuration = std.base64.url_safe_no_pad.Encoder.encode(encoded, json);
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        accepted: bool = false,
        refused: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .ok => self.accepted = true,
                .failed => self.refused = true,
                .record => return error.UnexpectedOidcSetupRecord,
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &reader.interface,
        &writer.interface,
        .{ .auth_oidc_setup = .{ .configuration = configuration } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or !capture.accepted or capture.refused) return error.OidcSetupRefused;
}

pub fn daemonOidcBegin(serve: *Serve, arena: std.mem.Allocator, redirect_uri: []const u8, client: []const u8, token: []const u8) !OidcAuthorization {
    const payload = try std.json.Stringify.valueAlloc(arena, .{
        .redirect_uri = redirect_uri,
        .client = client,
        .token = token,
        .allow_http = serve.allow_http,
    }, .{});
    const encoded = try arena.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(payload.len));
    const body = std.base64.url_safe_no_pad.Encoder.encode(encoded, payload);
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        result: ?OidcAuthorization = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => |value| {
                    var fields = std.mem.splitScalar(u8, value, '\t');
                    const url = fields.next() orelse return error.MalformedOidcAuthorization;
                    const state = fields.next() orelse return error.MalformedOidcAuthorization;
                    if (fields.next() != null or url.len == 0 or state.len != oauth.pkce.state_len)
                        return error.MalformedOidcAuthorization;
                    self.result = .{ .url = url, .state = state };
                    return false;
                },
                .record => return false,
            }
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_oidc_begin = .{ .input = body } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.OidcBeginRefused;
    const result = capture.result orelse return error.OidcBeginResponseMissing;
    // The control reply is backed by `read_buffer`, which is local to this
    // function. Copy it before returning so the HTTP response never reads
    // slices from a dead stack frame.
    return .{
        .url = try arena.dupe(u8, result.url),
        .state = try arena.dupe(u8, result.state),
    };
}

/// Send an OIDC code to the daemon for exchange and verification. Neither the
/// client secret nor access/ID tokens ever enter the browser gateway.
pub fn daemonOidcExchange(
    serve: *Serve,
    arena: std.mem.Allocator,
    target: []const u8,
    cookie_state: []const u8,
) !LoginResult {
    const exchange = try std.json.Stringify.valueAlloc(arena, .{
        .target = target,
        .cookie_state = cookie_state,
    }, .{});
    const encoded = try arena.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(exchange.len));
    const body = std.base64.url_safe_no_pad.Encoder.encode(encoded, exchange);

    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        result: ?LoginResult = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => |value| {
                    self.result = try parseLoginResult(value);
                    return false;
                },
                .record => return false,
            }
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_oidc_exchange = .{ .exchange = body } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok() or capture.failed) return error.OidcExchangeRefused;
    return capture.result orelse error.LoginResponseMissing;
}

pub fn parseLoginResult(text: []const u8) error{MalformedLoginResult}!LoginResult {
    var fields = std.mem.splitScalar(u8, text, '\t');
    const identity_id = fields.next() orelse return error.MalformedLoginResult;
    _ = fields.next() orelse return error.MalformedLoginResult; // role is currently returned for the app shell
    const token = fields.next() orelse return error.MalformedLoginResult;
    const expires = fields.next() orelse return error.MalformedLoginResult;
    if (fields.next() != null or identity_id.len != 36 or token.len != 43) return error.MalformedLoginResult;
    for (identity_id, 0..) |byte, index| {
        if (index == 8 or index == 13 or index == 18 or index == 23) {
            if (byte != '-') return error.MalformedLoginResult;
        } else if (!std.ascii.isHex(byte)) return error.MalformedLoginResult;
    }
    for (token) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return error.MalformedLoginResult;
    }
    var result: LoginResult = undefined;
    @memcpy(&result.identity_id, identity_id);
    @memcpy(&result.token, token);
    result.expires_ms = std.fmt.parseInt(i64, expires, 10) catch return error.MalformedLoginResult;
    return result;
}

pub const LocalAuthInput = struct { username: []const u8, password: []const u8 };

pub fn daemonAuthStatus(serve: *Serve, arena: std.mem.Allocator) ![]const u8 {
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [4096]u8 = undefined;
    var reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [1024]u8 = undefined;
    var writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        text: ?[]const u8 = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => |value| {
                    self.text = value;
                    return false;
                },
                .record => return false,
            }
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(&reader.interface, &writer.interface, .{ .auth_status = {} }, &handshake, &capture, Capture.take);
    if (!handshake.ok() or capture.failed) return error.AuthStatusUnavailable;
    return try arena.dupe(u8, capture.text orelse return error.AuthStatusMissing);
}

pub const AuthMode = struct { oidc: bool, service: bool };

/// Only the daemon's own word "single-user" turns authentication off. Any other word it does not know is an error.
pub fn authModeOf(status: []const u8) ?AuthMode {
    if (std.mem.eql(u8, status, "single-user")) return .{ .oidc = false, .service = false };
    if (std.mem.eql(u8, status, "oidc")) return .{ .oidc = true, .service = true };
    inline for (.{ "local", "setup-required", "configured" }) |known| {
        if (std.mem.eql(u8, status, known)) return .{ .oidc = false, .service = true };
    }
    return null;
}

pub fn daemonLocalAuth(serve: *Serve, arena: std.mem.Allocator, input: LocalAuthInput, setup: bool) !LoginResult {
    const json = try std.json.Stringify.valueAlloc(arena, .{
        .username = input.username,
        .password = input.password,
    }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(json.len));
    const credentials = encoder.encode(encoded, json);
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [4096]u8 = undefined;
    var reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [2048]u8 = undefined;
    var writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        result: ?LoginResult = null,
        failed: bool = false,
        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => {
                    self.failed = true;
                    return false;
                },
                .ok => |value| {
                    self.result = try parseLoginResult(value);
                    return false;
                },
                .record => return false,
            }
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    const request: control.Request = if (setup)
        .{ .auth_local_setup = .{ .credentials = credentials } }
    else
        .{ .auth_local_login = .{ .credentials = credentials } };
    try control.exchange(&reader.interface, &writer.interface, request, &handshake, &capture, Capture.take);
    if (!handshake.ok() or capture.failed) return error.LocalLoginRefused;
    return capture.result orelse error.LocalLoginResponseMissing;
}

pub fn sendSetupPage(request: *std.http.Server.Request) !void {
    try sendMember(request, "index.html");
}

pub fn serveOidcSetup(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const mode = daemonAuthStatus(serve, arena) catch {
        try sendWhole(request, "authentication status unavailable\n", .{ .status = .bad_gateway });
        return;
    };
    if (!std.mem.eql(u8, mode, "setup-required")) {
        try sendWhole(request, "initial service setup has already been completed\n", .{ .status = .conflict });
        return;
    }
    if (serve.external_url == null or serve.callback_url == null) {
        try sendWhole(request, "configure CHOCK_EXTERNAL_URL before enabling OIDC\n", .{ .status = .service_unavailable });
        return;
    }
    var body_buffer: [8 * 1024]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "OIDC setup request could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(6 * 1024)) catch {
        try sendWhole(request, "OIDC setup request is too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(OidcSetupInput, arena, body, .{}) catch {
        try sendWhole(request, "OIDC setup details are malformed\n", .{ .status = .bad_request });
        return;
    };
    if (input.provider.len == 0 or input.provider.len > 32 or input.issuer.len == 0 or input.issuer.len > 2048 or
        input.client_id.len == 0 or input.client_id.len > 512 or input.admin_subject.len == 0 or input.admin_subject.len > 512 or
        (input.discovery_url != null and input.discovery_url.?.len > 2048) or
        (input.client_secret != null and input.client_secret.?.len > 4096))
    {
        try sendWhole(request, "OIDC setup details are invalid or too large\n", .{ .status = .bad_request });
        return;
    }
    daemonOidcSetup(serve, arena, input) catch {
        try sendWhole(request, "the daemon rejected OIDC discovery or configuration\n", .{ .status = .bad_gateway });
        return;
    };
    serve.oidc_enabled.store(true, .release);
    serve.service_auth.store(true, .release);
    try sendWhole(request, "OIDC configured; continue to sign in\n", .{ .status = .created });
}

pub fn serveAuthStatus(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    const status = daemonAuthStatus(serve, arena) catch {
        try sendWhole(request, "authentication status unavailable\n", .{ .status = .bad_gateway });
        return;
    };
    if (std.mem.eql(u8, status, "setup-required")) {
        try sendWhole(request, "{\"mode\":\"local\",\"setup\":true}", .{ .extra_headers = &json_headers });
    } else if (std.mem.eql(u8, status, "local")) {
        try sendWhole(request, "{\"mode\":\"local\",\"setup\":false}", .{ .extra_headers = &json_headers });
    } else if (std.mem.eql(u8, status, "oidc")) {
        try sendWhole(request, "{\"mode\":\"oidc\",\"setup\":false}", .{ .extra_headers = &json_headers });
    } else {
        try sendWhole(request, "{\"mode\":\"single-user\",\"setup\":false}", .{ .extra_headers = &json_headers });
    }
}

pub fn serveLocalAuth(
    serve: *Serve,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    setup: bool,
    phantom_auth_response: bool,
) !void {
    if (serve.oidc_enabled.load(.acquire)) {
        try sendWhole(request, "local sign-in is disabled when OIDC is configured\n", .{ .status = .forbidden });
        return;
    }
    var body_buffer: [4096]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "request body could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(2048)) catch {
        try sendWhole(request, "request body could not be read\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(LocalAuthInput, arena, body, .{}) catch {
        try sendWhole(request, "username and password are required\n", .{ .status = .bad_request });
        return;
    };
    const mode = daemonAuthStatus(serve, arena) catch {
        try sendWhole(request, "authentication status unavailable\n", .{ .status = .bad_gateway });
        return;
    };
    if ((setup and !std.mem.eql(u8, mode, "setup-required")) or (!setup and !std.mem.eql(u8, mode, "local"))) {
        try sendWhole(request, "local authentication is not available in the current service state\n", .{ .status = .conflict });
        return;
    }
    const login = daemonLocalAuth(serve, arena, input, setup) catch {
        try sendWhole(request, "sign-in or initial setup was refused\n", .{ .status = .unauthorized });
        return;
    };
    serve.service_auth.store(true, .release);
    const secure = if (serve.external_url != null and std.mem.startsWith(u8, serve.external_url.?, "https://")) "; Secure" else "";
    const cookie = try std.fmt.allocPrint(arena, "chock_session={s}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{s}", .{ &login.token, secure });
    if (phantom_auth_response) {
        try sendWhole(request, "{\"authenticated\":true}", .{ .extra_headers = &.{
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "set-cookie", .value = cookie },
            .{ .name = "cache-control", .value = "no-store" },
        } });
        return;
    }
    const headers = [_]std.http.Header{
        .{ .name = "location", .value = "/" },
        .{ .name = "set-cookie", .value = cookie },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, "", .{ .status = .see_other, .extra_headers = &headers });
}

pub const LocalPasswordInput = struct {
    current_password: []const u8,
    new_password: []const u8,
};

pub fn serveLocalPassword(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!authEnabled(serve)) {
        try sendWhole(request, "password changes require service authentication\n", .{ .status = .service_unavailable });
        return;
    }
    const token = cookieValue(request, "chock_session") orelse {
        try refuseUnauthenticated(serve, request, .local_password, false);
        return;
    };
    const mode = daemonAuthStatus(serve, arena) catch {
        try sendWhole(request, "authentication status unavailable\n", .{ .status = .bad_gateway });
        return;
    };
    if (!std.mem.eql(u8, mode, "local")) {
        try sendWhole(request, "password changes are only available for Chock-managed accounts\n", .{ .status = .conflict });
        return;
    }
    var body_buffer: [4096]u8 = undefined;
    const reader = request.readerExpectContinue(&body_buffer) catch {
        try sendWhole(request, "password change request could not be read\n", .{ .status = .bad_request });
        return;
    };
    const body = reader.allocRemaining(arena, .limited(2048)) catch {
        try sendWhole(request, "password change request is too large\n", .{ .status = .bad_request });
        return;
    };
    const input = std.json.parseFromSliceLeaky(LocalPasswordInput, arena, body, .{}) catch {
        try sendWhole(request, "current_password and new_password are required\n", .{ .status = .bad_request });
        return;
    };
    if (input.current_password.len == 0 or input.current_password.len > 1024 or
        input.new_password.len < 12 or input.new_password.len > 1024)
    {
        try sendWhole(request, "current password is required and new password must be 12–1024 characters\n", .{ .status = .bad_request });
        return;
    }
    const encoded_json = try std.json.Stringify.valueAlloc(arena, .{
        .current_password = input.current_password,
        .new_password = input.new_password,
    }, .{});
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(encoded_json.len));
    const payload = encoder.encode(encoded, encoded_json);
    _ = daemonPeopleRequest(serve, arena, token, "change-local-password", payload) catch |err| {
        if (err == error.InvalidCurrentPassword) {
            try sendWhole(request, "the current password is incorrect\n", .{ .status = .forbidden });
            return;
        }
        if (err == error.LocalAuthDisabled) {
            try sendWhole(request, "password changes are only available for Chock-managed accounts\n", .{ .status = .conflict });
            return;
        }
        try sendWhole(request, "the local password could not be changed\n", .{ .status = .bad_gateway });
        return;
    };
    try sendWhole(request, "{\"changed\":true}", .{ .extra_headers = &json_headers });
}

pub fn authEnabled(serve: *const Serve) bool {
    return serve.service_auth.load(.acquire);
}

/// True for one caller per interval while this gateway still believes the daemon is single-user.
pub fn authRecheckDue(serve: *Serve, now_ms: i64) bool {
    if (serve.service_auth.load(.acquire)) return false;
    const last = serve.auth_asked_ms.load(.acquire);
    if (now_ms >= last and now_ms - last < auth_recheck_ms) return false;
    return serve.auth_asked_ms.cmpxchgStrong(last, now_ms, .acq_rel, .acquire) == null;
}

/// The daemon can gain identities behind this gateway, so a gateway that serves open keeps asking. It only ever turns authentication on.
pub fn recheckAuth(serve: *Serve, arena: std.mem.Allocator) void {
    if (!authRecheckDue(serve, std.Io.Timestamp.now(serve.io, .real).toMilliseconds())) return;
    const status = daemonAuthStatus(serve, arena) catch return;
    const mode = authModeOf(status) orelse AuthMode{ .oidc = false, .service = true };
    if (!mode.service) return;
    serve.oidc_enabled.store(mode.oidc, .release);
    serve.service_auth.store(true, .release);
}

pub fn beginLogin(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request, client: []const u8) !void {
    if (!serve.oidc_enabled.load(.acquire)) {
        try sendWhole(request, "sign-in is not configured\n", .{ .status = .service_unavailable });
        return;
    }
    const callback_url = serve.callback_url.?;
    const authorization = daemonOidcBegin(serve, arena, callback_url, client, cookieValue(request, "chock_session") orelse "") catch {
        try sendWhole(request, "could not start sign-in\n", .{ .status = .bad_gateway });
        return;
    };
    const secure = if (std.mem.startsWith(u8, serve.external_url.?, "https://")) "; Secure" else "";
    const cookie = try std.fmt.allocPrint(arena, "chock_oidc_state={s}; Path=/auth/callback; HttpOnly; SameSite=Lax; Max-Age=300{s}", .{ authorization.state, secure });
    const headers = [_]std.http.Header{
        .{ .name = "location", .value = authorization.url },
        .{ .name = "set-cookie", .value = cookie },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, "", .{ .status = .found, .extra_headers = &headers });
}

pub fn finishLogin(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (!serve.oidc_enabled.load(.acquire)) {
        try sendWhole(request, "sign-in is not configured\n", .{ .status = .service_unavailable });
        return;
    }
    const state = cookieValue(request, "chock_oidc_state") orelse {
        try sendWhole(request, "sign-in state is missing\n", .{ .status = .bad_request });
        return;
    };
    const login = daemonOidcExchange(serve, arena, request.head.target, state) catch {
        try sendWhole(request, "the daemon refused the OIDC callback\n", .{ .status = .bad_gateway });
        return;
    };
    const secure = if (std.mem.startsWith(u8, serve.external_url.?, "https://")) "; Secure" else "";
    const session_cookie = try std.fmt.allocPrint(arena, "chock_session={s}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{s}", .{ &login.token, secure });
    const clear_cookie = try std.fmt.allocPrint(arena, "chock_oidc_state=; Path=/auth/callback; HttpOnly; SameSite=Lax; Max-Age=0{s}", .{secure});
    const headers = [_]std.http.Header{
        .{ .name = "location", .value = "/" },
        .{ .name = "set-cookie", .value = session_cookie },
        .{ .name = "set-cookie", .value = clear_cookie },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, "", .{ .status = .found, .extra_headers = &headers });
}

pub fn daemonAuthorize(
    serve: *Serve,
    token: []const u8,
    resource_kind: []const u8,
    resource_id: []const u8,
    capability: daemon_state.Capability,
) !Access {
    if (!validCookieToken(token)) return .unauthenticated;
    if (!safeProtocolField(resource_kind) or !safeProtocolField(resource_id)) return .deny;
    const stream = try serve.daemon.connect(serve.io);
    defer stream.close(serve.io);
    var read_buffer: [8 * 1024]u8 = undefined;
    var stream_reader = stream.reader(serve.io, &read_buffer);
    var write_buffer: [4 * 1024]u8 = undefined;
    var stream_writer = stream.writer(serve.io, &write_buffer);
    const Capture = struct {
        decision: enum { allow, deny, unauthenticated, invalid } = .invalid,

        fn take(self: *@This(), reply: control.Reply) anyerror!bool {
            switch (reply) {
                .failed => |text| self.decision = if (std.mem.eql(u8, text, "the login session is invalid or expired")) .unauthenticated else .invalid,
                .record => {},
                .ok => |text| {
                    if (std.mem.eql(u8, text, "allow")) self.decision = .allow else if (std.mem.eql(u8, text, "deny")) self.decision = .deny else return error.MalformedAuthorizationResponse;
                },
            }
            return false;
        }
    };
    var capture = Capture{};
    var handshake: control.Handshake = .{ .unreadable = "" };
    try control.exchange(
        &stream_reader.interface,
        &stream_writer.interface,
        .{ .auth_authorize = .{
            .token = token,
            .resource_kind = resource_kind,
            .resource_id = resource_id,
            .capability = @tagName(capability),
        } },
        &handshake,
        &capture,
        Capture.take,
    );
    if (!handshake.ok()) return .unavailable;
    return switch (capture.decision) {
        .allow => .allow,
        .deny => .deny,
        .unauthenticated => .unauthenticated,
        .invalid => .unavailable,
    };
}

pub fn safeProtocolField(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| if (byte == '\t' or byte == '\n' or byte == '\r') return false;
    return true;
}

pub fn validCookieToken(token: []const u8) bool {
    if (token.len != 43) return false;
    for (token) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    }
    return true;
}

pub fn logoutBrowserSession(serve: *Serve, token: []const u8) !bool {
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
        .{ .auth_logout = .{ .token = token } },
        &handshake,
        &capture,
        Capture.take,
    );
    return handshake.ok() and capture.good;
}

pub fn refuseUnauthenticated(
    serve: *Serve,
    request: *std.http.Server.Request,
    route: Route,
    had_cookie: bool,
) !void {
    const expire_cookie = "chock_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
    if (route == .page) {
        const headers = [_]std.http.Header{
            .{ .name = "location", .value = "/auth/login" },
            .{ .name = "cache-control", .value = "no-store" },
        };
        try sendWhole(request, "", .{ .status = .found, .extra_headers = &headers });
        return;
    }
    const headers = if (had_cookie) &[_]std.http.Header{
        .{ .name = "set-cookie", .value = expire_cookie },
        .{ .name = "cache-control", .value = "no-store" },
    } else &[_]std.http.Header{
        .{ .name = "cache-control", .value = "no-store" },
    };
    _ = serve;
    try sendWhole(request, "authentication required\n", .{ .status = .unauthorized, .extra_headers = headers });
}

pub fn finishLogout(serve: *Serve, arena: std.mem.Allocator, request: *std.http.Server.Request) !void {
    if (cookieValue(request, "chock_session")) |token| if (validCookieToken(token)) {
        _ = logoutBrowserSession(serve, token) catch false;
    };
    const secure = if (serve.external_url) |external|
        (if (std.mem.startsWith(u8, external, "https://")) "; Secure" else "")
    else
        "";
    const cleared = try std.fmt.allocPrint(arena, "chock_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{s}", .{secure});
    const headers = [_]std.http.Header{
        .{ .name = "location", .value = "/" },
        .{ .name = "set-cookie", .value = cleared },
        .{ .name = "cache-control", .value = "no-store" },
    };
    try sendWhole(request, "", .{ .status = .found, .extra_headers = &headers });
}

test "an unreadable or unrecognised daemon status leaves authentication on" {
    try std.testing.expect(!authModeOf("single-user").?.service);
    for ([_][]const u8{ "oidc", "local", "setup-required", "configured" }) |word| {
        try std.testing.expect(authModeOf(word).?.service);
    }
    try std.testing.expect(authModeOf("") == null);
    try std.testing.expect(authModeOf("Single-User") == null);
    try std.testing.expect(authModeOf("something-new") == null);
}

test "a gateway that serves open asks the daemon again, one caller per interval" {
    var serve: Serve = .{
        .gpa = undefined,
        .io = undefined,
        .daemon = undefined,
        .project = "",
        .owner_uid = 0,
    };
    try testing.expect(authRecheckDue(&serve, 10_000));
    try testing.expect(!authRecheckDue(&serve, 10_001));
    try testing.expect(!authRecheckDue(&serve, 10_000 + auth_recheck_ms - 1));
    try testing.expect(authRecheckDue(&serve, 10_000 + auth_recheck_ms));
    try testing.expect(authRecheckDue(&serve, 5_000));
    serve.service_auth.store(true, .release);
    try testing.expect(!authRecheckDue(&serve, 100_000));
}

test "local service authentication activates the same gateway authorization boundary as OIDC" {
    var serve: Serve = .{
        .gpa = undefined,
        .io = undefined,
        .daemon = undefined,
        .project = "",
        .owner_uid = 0,
    };
    try testing.expect(!authEnabled(&serve));
    serve.service_auth.store(true, .release);
    try testing.expect(authEnabled(&serve));
    try testing.expect(requiresBrowserSession(.projects, false));
}

test "browser session cookies cannot inject daemon protocol fields" {
    try testing.expect(validCookieToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    try testing.expect(!validCookieToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\tprojects"));
    try testing.expect(!validCookieToken("short"));
}

test "login handoff accepts only a complete UUID and opaque bearer response" {
    const token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const id = "123e4567-e89b-42d3-a456-426614174000";
    const result = try parseLoginResult(id ++ "\tmember\t" ++ token ++ "\t1800000000000");
    try testing.expectEqualStrings(id, &result.identity_id);
    try testing.expectEqualStrings(token, &result.token);
    try testing.expectEqual(@as(i64, 1_800_000_000_000), result.expires_ms);
    try testing.expectError(error.MalformedLoginResult, parseLoginResult("not-a-uuid\tmember\t" ++ token ++ "\t1"));
}

test "serve sends only callback target and cookie state to daemon using the control protocol" {
    const io = testing.io;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    const Fixture = struct {
        io: std.Io,
        server: *std.Io.net.Server,
        accepted: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var stream = self.server.accept(self.io) catch return;
            defer stream.close(self.io);
            var read_buffer: [8 * 1024]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            var write_buffer: [4 * 1024]u8 = undefined;
            var writer = stream.writer(self.io, &write_buffer);
            const greeting_line = (reader.interface.takeDelimiter('\n') catch null) orelse return;
            const greeting = control.Greeting.parse(.ask, std.mem.trimEnd(u8, greeting_line, "\r")) catch return;
            if (greeting.version != control.protocol_version) return;
            (control.Greeting{}).write(.answer, &writer.interface) catch return;
            writer.interface.flush() catch return;
            const request_line = (reader.interface.takeDelimiter('\n') catch null) orelse return;
            const request = control.Request.parse(std.mem.trimEnd(u8, request_line, "\r")) catch return;
            if (request != .auth_oidc_exchange) return;
            const exchange = request.auth_oidc_exchange.exchange;
            const decoder = std.base64.url_safe_no_pad.Decoder;
            const decoded_len = decoder.calcSizeForSlice(exchange) catch return;
            const decoded = testing.allocator.alloc(u8, decoded_len) catch return;
            defer testing.allocator.free(decoded);
            decoder.decode(decoded, exchange) catch return;
            if (std.mem.indexOf(u8, decoded, "\"target\":\"/auth/callback?code=one-time-code&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"") == null or
                std.mem.indexOf(u8, decoded, "\"cookie_state\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"") == null or
                std.mem.indexOf(u8, decoded, "verifier") != null or
                std.mem.indexOf(u8, decoded, "nonce") != null or
                std.mem.indexOf(u8, decoded, "client_secret") != null) return;
            self.accepted.store(true, .release);
            writer.interface.writeAll("ok 123e4567-e89b-42d3-a456-426614174000\tmember\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t1800000000000\n") catch return;
            writer.interface.flush() catch return;
        }
    };
    var fixture = Fixture{ .io = io, .server = &server };
    const thread = try std.Thread.spawn(.{}, Fixture.run, .{&fixture});

    var serve: Serve = .{
        .gpa = testing.allocator,
        .io = io,
        .daemon = .{ .ip = .{ .host = "127.0.0.1", .port = server.socket.address.getPort() } },
        .project = "/project",
        .owner_uid = std.posix.system.getuid(),
    };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const result = try daemonOidcExchange(
        &serve,
        arena.allocator(),
        "/auth/callback?code=one-time-code&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    thread.join();
    try testing.expect(fixture.accepted.load(.acquire));
    try testing.expectEqualStrings("123e4567-e89b-42d3-a456-426614174000", &result.identity_id);
    try testing.expectEqual(@as(i64, 1_800_000_000_000), result.expires_ms);
}
