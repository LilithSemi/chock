//! The network behind `chock_proto.ship.Http`: one request a call, over zurl.
//! One client for the whole session, because its pool is what keeps a line
//! from paying for a new handshake.

const std = @import("std");
const zurl = @import("zurl");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");
const chock_proto = @import("chock-proto");
const platform_api = @import("platform.zig");
const trust = @import("trust.zig");

/// Enough for every refusal the platform sends, which is a short JSON object.
pub const max_reply_bytes = 8 * 1024;

const max_target_bytes = 2048;

const max_authorization_bytes = 8192;

pub const Error = error{
    UrlIsNotHttps,
    UrlIsEmpty,
    UrlTooLong,
    SessionNameIsNotPlain,
    TokenTooLong,
};

/// Only https. An audit line carries the whole session, so plain http would
/// hand it to anyone on the way.
pub fn checkUrl(base: []const u8) Error!void {
    if (base.len == 0) return Error.UrlIsEmpty;
    if (!std.ascii.startsWithIgnoreCase(base, "https://")) return Error.UrlIsNotHttps;
    if (base.len > max_target_bytes / 2) return Error.UrlTooLong;
}

/// A name that needs no escaping in a path, which every session id Chock
/// makes already is.
pub fn checkSession(session: []const u8) Error!void {
    if (session.len == 0) return Error.SessionNameIsNotPlain;
    for (session) |byte| {
        if (!std.ascii.isAlphanumeric(byte)) return Error.SessionNameIsNotPlain;
    }
}

/// Why a URL was refused, for a caller that prints it.
pub fn reasonFor(err: Error) []const u8 {
    return switch (err) {
        Error.UrlIsEmpty => "names no address",
        Error.UrlIsNotHttps => "is not an https address, and an audit line must not travel in the clear",
        Error.UrlTooLong => "is longer than this build sends",
        Error.SessionNameIsNotPlain => "goes with a session name that is not letters and digits",
        Error.TokenTooLong => "goes with a token longer than this build sends",
    };
}

pub const Platform = struct {
    gpa: std.mem.Allocator,
    /// The platform root, https, with no trailing slash.
    base: []const u8,
    session: []const u8,
    /// The same roots every other Chock request verifies against.
    ca: trust.Own = .{},
    connect_timeout_s: u32 = 10,
    /// Gives up on a transfer that moves slower than this for that long.
    low_speed_time_s: u32 = 15,

    client: ?zurl.Client = null,
    /// The last reply. An `Answer.body` points in here, so it lives until the
    /// call after it.
    reply: [max_reply_bytes]u8 = undefined,

    pub fn transport(self: *Platform) chock_proto.ship.Transport {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn close(self: *Platform) void {
        if (self.client) |*one| one.deinit();
        self.client = null;
    }

    const vtable = chock_proto.ship.Transport.VTable{
        .postLine = postLineFn,
        .head = headFn,
        .putSeal = putSealFn,
    };

    fn clientNow(self: *Platform, io: std.Io) *zurl.Client {
        if (self.client == null) self.client = .init(self.gpa, io);
        return &self.client.?;
    }

    fn perform(
        self: *Platform,
        io: std.Io,
        method: std.http.Method,
        suffix: []const u8,
        token: []const u8,
        extra: []const std.http.Header,
        body: ?[]const u8,
        content_type: ?[]const u8,
    ) anyerror!chock_proto.ship.Transport.Answer {
        var target_buffer: [max_target_bytes]u8 = undefined;
        const target = std.fmt.bufPrint(&target_buffer, "{s}/api/v1/audit/sessions/{s}{s}", .{
            std.mem.trimEnd(u8, self.base, "/"),
            self.session,
            suffix,
        }) catch return Error.UrlTooLong;

        var bearer_buffer: [max_authorization_bytes]u8 = undefined;
        const bearer = std.fmt.bufPrint(&bearer_buffer, "Bearer {s}", .{token}) catch
            return Error.TokenTooLong;

        var headers: [4]std.http.Header = undefined;
        headers[0] = .{ .name = "authorization", .value = bearer };
        for (extra, 1..) |one, at| headers[at] = one;

        var memory: zurl.request_body.Memory = .{
            .bytes = body orelse "",
            .content_type = content_type,
        };

        const client = self.clientNow(io);
        const response = try client.perform(target, .{
            .method = method,
            .body = if (body != null) memory.source() else null,
            .headers = headers[0 .. 1 + extra.len],
            // A redirect to another origin would send the token there.
            .redirects = .unfollowed,
            .accept_encoding = false,
            .user_agent = "chock",
            .ca = self.ca,
            .connect_timeout = .{
                .duration = .{ .raw = .fromSeconds(self.connect_timeout_s), .clock = .awake },
            },
            .low_speed_limit = 1,
            .low_speed_time_s = self.low_speed_time_s,
        }, null);

        const held = heldIn(response.final_headers orelse "");
        const filled = readBody(client, response, &self.reply);
        return .{ .status = response.status, .held = held, .body = self.reply[0..filled] };
    }

    fn postLineFn(
        ptr: *anyopaque,
        io: std.Io,
        token: []const u8,
        offset: u64,
        line: []const u8,
    ) anyerror!chock_proto.ship.Transport.Answer {
        const self: *Platform = @ptrCast(@alignCast(ptr));

        var offset_buffer: [24]u8 = undefined;
        const offset_text = std.fmt.bufPrint(&offset_buffer, "{d}", .{offset}) catch unreachable;

        const body = try std.mem.concat(self.gpa, u8, &.{ line, "\n" });
        defer self.gpa.free(body);

        return self.perform(
            io,
            .POST,
            "/lines",
            token,
            &.{.{ .name = "chock-offset", .value = offset_text }},
            body,
            "application/x-ndjson",
        );
    }

    fn headFn(
        ptr: *anyopaque,
        io: std.Io,
        token: []const u8,
    ) anyerror!chock_proto.ship.Transport.Answer {
        const self: *Platform = @ptrCast(@alignCast(ptr));
        return self.perform(io, .HEAD, "", token, &.{}, null, null);
    }

    fn putSealFn(
        ptr: *anyopaque,
        io: std.Io,
        token: []const u8,
        sidecar: []const u8,
    ) anyerror!chock_proto.ship.Transport.Answer {
        const self: *Platform = @ptrCast(@alignCast(ptr));
        return self.perform(io, .PUT, "/seal", token, &.{}, sidecar, "application/json");
    }
};

/// The `chock-held` byte count, or null when the reply carried none.
fn heldIn(head: []const u8) ?u64 {
    const text = zurl.Response.headerIn(head, "chock-held") orelse return null;
    return std.fmt.parseInt(u64, std.mem.trim(u8, text, " \t"), 10) catch null;
}

/// Reads what fits and then reads the rest away. A body left unread costs the
/// connection it came on, which is a handshake for the line after it.
fn readBody(client: *zurl.Client, response: anytype, into: []u8) usize {
    var reader = response.body;
    const filled = reader.readSliceShort(into) catch {
        _ = client.resolveBodyError(null) catch {};
        return 0;
    };
    if (filled < into.len) return filled;

    var away: [4096]u8 = undefined;
    while (true) {
        const more = reader.readSliceShort(&away) catch break;
        if (more == 0) break;
    }
    return filled;
}

/// The bearer token of one platform login. A renewal goes through the store
/// lock in `platform.zig`, which is what keeps two processes from presenting
/// the same refresh token.
pub const LoginTokens = struct {
    gpa: std.mem.Allocator,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    transport: oauth.Transport,
    org: []const u8,

    held: ?platform_api.Access = null,

    pub fn source(self: *LoginTokens) chock_proto.ship.TokenSource {
        return .{ .ptr = self, .vtable = &token_vtable };
    }

    pub fn close(self: *LoginTokens) void {
        if (self.held) |*one| one.deinit();
        self.held = null;
    }

    const token_vtable = chock_proto.ship.TokenSource.VTable{
        .bearer = bearerFn,
        .renew = renewFn,
    };

    fn bearerFn(ptr: *anyopaque, io: std.Io) anyerror![]const u8 {
        const self: *LoginTokens = @ptrCast(@alignCast(ptr));
        if (self.held) |one| {
            // Held between lines, because reading the store takes its lock.
            if (nowSeconds(io) + chock_auth.platform.renewal_margin_s < one.expires_at) {
                return one.token;
            }
            self.close();
        }
        return self.take(io, .when_near_the_end);
    }

    fn renewFn(ptr: *anyopaque, io: std.Io) anyerror![]const u8 {
        const self: *LoginTokens = @ptrCast(@alignCast(ptr));
        self.close();
        return self.take(io, .now);
    }

    fn take(self: *LoginTokens, io: std.Io, when: platform_api.Renewal) anyerror![]const u8 {
        self.held = try platform_api.access(
            self.gpa,
            io,
            self.secrets,
            self.data_dir,
            self.transport,
            self.org,
            nowSeconds(io),
            when,
            null,
            null,
        );
        return self.held.?.token;
    }
};

fn nowSeconds(io: std.Io) i64 {
    return @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
}

/// The platform to ship to and the login to borrow a token from.
pub const Where = struct {
    url: []const u8,
    org: []const u8,
};

/// The login this machine holds on a named platform.
pub fn whereOnPlatform(index: *const chock_auth.platform.Logins, url: []const u8) ?Where {
    const entry = index.onPlatform(url) orelse return null;
    return .{ .url = entry.platform_url, .org = entry.org };
}

/// The login an org policy bundle's issuer names. A bundle says
/// `{platform}/orgs/{org}`, which is the string `org_bundle.zig` checked
/// against this machine's login when it installed the bundle. So the org in it
/// names the login, and the address comes from that login and not the bundle.
pub fn whereForIssuer(index: *const chock_auth.platform.Logins, issuer: []const u8) ?Where {
    const mark = "/orgs/";
    const cut = std.mem.lastIndexOf(u8, issuer, mark) orelse return null;
    const org = issuer[cut + mark.len ..];
    if (org.len == 0) return null;

    for (index.entries()) |entry| {
        if (std.mem.eql(u8, entry.org, org)) return .{ .url = entry.platform_url, .org = entry.org };
    }
    return null;
}

const testing = std.testing;

test "only an https address is taken, and only a plain session name" {
    try checkUrl("https://platform.example");
    try testing.expectError(Error.UrlIsNotHttps, checkUrl("http://platform.example"));
    try testing.expectError(Error.UrlIsNotHttps, checkUrl("file:///etc/passwd"));
    try testing.expectError(Error.UrlIsEmpty, checkUrl(""));

    try checkSession("01JQABC");
    try testing.expectError(Error.SessionNameIsNotPlain, checkSession("../../etc"));
    try testing.expectError(Error.SessionNameIsNotPlain, checkSession("01JQ/ABC"));
    try testing.expectError(Error.SessionNameIsNotPlain, checkSession(""));
}

test "an issuer names the login by its org, and an address that names none answers nothing" {
    const index: chock_auth.platform.Logins = .{ .file = .{ .logins = &.{
        .{
            .platform_url = "https://one.example",
            .org = "acme",
            .subject = "ross",
            .subject_kind = .person,
            .stored_ms = 1,
        },
        .{
            .platform_url = "https://two.example",
            .org = "other",
            .subject = "ross",
            .subject_kind = .person,
            .stored_ms = 2,
        },
    } } };

    const issued = whereForIssuer(&index, "https://one.example/orgs/acme").?;
    try testing.expectEqualStrings("https://one.example", issued.url);
    try testing.expectEqualStrings("acme", issued.org);

    // The address in the bundle is never trusted over the login's own.
    const moved = whereForIssuer(&index, "https://elsewhere.example/orgs/other").?;
    try testing.expectEqualStrings("https://two.example", moved.url);

    try testing.expectEqual(@as(?Where, null), whereForIssuer(&index, "https://one.example/orgs/"));
    try testing.expectEqual(@as(?Where, null), whereForIssuer(&index, "https://one.example"));
    try testing.expectEqual(@as(?Where, null), whereForIssuer(&index, "https://one.example/orgs/nobody"));

    const named = whereOnPlatform(&index, "https://two.example").?;
    try testing.expectEqualStrings("other", named.org);
    try testing.expectEqual(@as(?Where, null), whereOnPlatform(&index, "https://three.example"));
}
