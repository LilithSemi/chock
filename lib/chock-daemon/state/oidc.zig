//! The OIDC provider a service trusts, and the three calls a sign-in makes
//! against it. Nothing here reaches the database.

const std = @import("std");
const oauth = @import("oauth-core");

pub const Provider = enum {
    /// Standard OIDC discovery, with no provider quirk.
    generic,
    kanidm,
    authentik,
    authelia,
};

/// What one verified OIDC login does to the stored instance role.
pub const RoleDecision = enum {
    /// The configuration says nothing about roles, so the stored role stands.
    keep,
    admin,
    member,
};

pub const Oidc = struct {
    provider: Provider,
    issuer: []const u8,
    client_id: []const u8,
    /// Optional confidential-client credential. Kept server-side and never
    /// included in the authorization URL or persisted in Quarry.
    client_secret: ?[]const u8 = null,
    /// Authentik commonly publishes application-specific metadata at a path
    /// not derived from `issuer`. Null uses standard OIDC discovery for every
    /// provider, including Authentik installations configured that way.
    discovery_url: ?[]const u8 = null,
    /// The ID token claim that names the instance role, such as `chock_role`.
    /// Null keeps the configured subject as the only way to reach instance
    /// admin, and then no login lowers a role.
    admin_claim: ?[]const u8 = null,
    /// The claim values that give instance admin. A login whose claim holds
    /// none of them becomes a member.
    admin_values: []const []const u8 = &.{},
    /// How long a login session from this provider lives, in seconds. Null
    /// keeps the daemon default. A short age makes a removed member lose
    /// daemon access sooner, because the next login goes to the provider.
    session_max_age: ?u32 = null,

    pub fn validate(self: Oidc) error{InvalidOidcConfiguration}!void {
        if (self.issuer.len == 0 or self.client_id.len == 0)
            return error.InvalidOidcConfiguration;
        if (!isIssuerUrl(self.issuer)) return error.InvalidOidcConfiguration;
        if (self.discovery_url) |url| {
            if (!isHttpsUrl(url)) return error.InvalidOidcConfiguration;
        }
        if (self.admin_claim) |claim| {
            if (claim.len == 0 or claim.len > 128) return error.InvalidOidcConfiguration;
            if (std.mem.indexOfAny(u8, claim, " \t\r\n\x00") != null)
                return error.InvalidOidcConfiguration;
            // With no value to match, every person who signs in becomes a member.
            if (self.admin_values.len == 0) return error.InvalidOidcConfiguration;
        } else if (self.admin_values.len != 0) return error.InvalidOidcConfiguration;
        for (self.admin_values) |value| {
            if (value.len == 0 or value.len > 256) return error.InvalidOidcConfiguration;
        }
        if (self.session_max_age) |seconds| {
            if (seconds == 0) return error.InvalidOidcConfiguration;
        }
    }

    /// Decide the instance role from the values the configured claim holds.
    /// A claim this provider does not send gives no values, which is not a grant.
    pub fn roleForClaim(self: Oidc, values: []const []const u8) RoleDecision {
        if (self.admin_claim == null) return .keep;
        for (values) |value| {
            for (self.admin_values) |granted| {
                if (std.mem.eql(u8, value, granted)) return .admin;
            }
        }
        return .member;
    }

    /// Read the configured claim out of a verified ID token payload. The claim
    /// holds one string or an array of strings, and any other shape gives no
    /// values.
    pub fn claimValues(
        self: Oidc,
        arena: std.mem.Allocator,
        payload: []const u8,
    ) std.mem.Allocator.Error![]const []const u8 {
        const claim = self.admin_claim orelse return &.{};
        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, payload, .{}) catch return &.{};
        if (parsed != .object) return &.{};
        switch (parsed.object.get(claim) orelse return &.{}) {
            .string => |one| {
                const single = try arena.alloc([]const u8, 1);
                single[0] = one;
                return single;
            },
            .array => |items| {
                var values: std.ArrayList([]const u8) = .empty;
                for (items.items) |item| switch (item) {
                    .string => |one| try values.append(arena, one),
                    else => {},
                };
                return values.toOwnedSlice(arena);
            },
            else => return &.{},
        }
    }

    pub fn discover(
        self: Oidc,
        arena: std.mem.Allocator,
        transport: oauth.Transport,
    ) (oauth.oidc.DiscoverError || error{InvalidOidcConfiguration})!oauth.oidc.Metadata {
        try self.validate();
        if (self.discovery_url) |url|
            return oauth.oidc.discoverAt(arena, transport, url, self.issuer);
        return oauth.oidc.discover(arena, transport, self.issuer);
    }
};

fn isHttpsUrl(value: []const u8) bool {
    const uri = std.Uri.parse(value) catch return false;
    return std.mem.eql(u8, uri.scheme, "https") and uri.host != null and
        !uri.host.?.isEmpty() and uri.user == null and uri.password == null and
        uri.fragment == null and isValidUrlHost(uri.host.?);
}

fn isValidUrlHost(component: std.Uri.Component) bool {
    var buffer: [std.Io.net.HostName.max_len]u8 = undefined;
    const host = component.toRaw(&buffer) catch return false;
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        return switch (std.Io.net.Ip6Address.Unresolved.parse(host[1 .. host.len - 1])) {
            .success => |address| address.interface_name == null and !std.mem.allEqual(u8, &address.bytes, 0),
            else => false,
        };
    }
    if (std.Io.net.Ip4Address.parse(host, 0)) |address| {
        if (std.mem.allEqual(u8, &address.bytes, 0)) return false;
    } else |_| {}
    std.Io.net.HostName.validate(host) catch return false;
    return true;
}

fn isIssuerUrl(value: []const u8) bool {
    const uri = std.Uri.parse(value) catch return false;
    return uri.query == null and isHttpsUrl(value);
}

/// Validate a configured public web base URL before it becomes an OAuth
/// redirect target. A path prefix is allowed, but query/fragment/user-info are
/// not; cleartext HTTP is restricted to exact loopback hosts.
pub fn isSecureWebBaseUrl(value: []const u8) bool {
    return isWebBaseUrl(value, false);
}

/// Validate the browser-facing URL for `chock serve`. Cleartext HTTP is
/// normally loopback-only; an explicit operator opt-in may permit a valid
/// non-loopback HTTP host when TLS is terminated outside Chock.
pub fn isWebBaseUrl(value: []const u8, allow_http: bool) bool {
    const uri = std.Uri.parse(value) catch return false;
    if (uri.query != null or uri.fragment != null or uri.user != null or
        uri.password != null or uri.host == null or uri.host.?.isEmpty())
        return false;
    if (std.mem.eql(u8, uri.scheme, "https")) return isValidUrlHost(uri.host.?);
    if (allow_http and std.mem.eql(u8, uri.scheme, "http")) return isValidUrlHost(uri.host.?);
    return isLoopbackHttp(value);
}

fn isLoopbackHttp(value: []const u8) bool {
    const uri = std.Uri.parse(value) catch return false;
    if (!std.mem.eql(u8, uri.scheme, "http") or uri.user != null or
        uri.password != null or uri.host == null or uri.fragment != null)
        return false;
    return switch (uri.host.?) {
        .percent_encoded => |host| std.mem.eql(u8, host, "localhost") or
            std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "[::1]"),
        .raw => false,
    };
}

/// Start the reusable authorization-code flow shared by Kanidm, Authentik,
/// and Authelia. Public clients use PKCE; confidential deployments may also
/// present a server-side client secret at token exchange.
pub fn authorizationUrl(
    config: Oidc,
    arena: std.mem.Allocator,
    metadata: oauth.oidc.Metadata,
    attempt: *const oauth.Attempt,
    redirect_uri: []const u8,
) (oauth.UrlError || std.mem.Allocator.Error || error{InvalidOidcConfiguration})![]u8 {
    try config.validate();
    if (!std.mem.eql(u8, metadata.issuer, config.issuer) or redirect_uri.len == 0)
        return error.InvalidOidcConfiguration;
    if (metadata.code_challenge_methods_supported.len != 0 and
        !contains(metadata.code_challenge_methods_supported, "S256"))
        return error.InvalidOidcConfiguration;
    return oauth.authorizeUrl(arena, metadata.authorization_endpoint, .{ .id = config.client_id }, attempt, .{
        .redirect_uri = redirect_uri,
        .scope = "openid profile email",
        .send_nonce = true,
    });
}

/// Exchange an OAuth callback after `parseCallback` has checked the same
/// attempt's state. The returned token set remains owned by the caller.
pub fn exchangeCode(
    config: Oidc,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    metadata: oauth.oidc.Metadata,
    code: []const u8,
    attempt: *const oauth.Attempt,
    redirect_uri: []const u8,
) (oauth.TokenError || error{InvalidOidcConfiguration})!oauth.TokenSet {
    try config.validate();
    if (!std.mem.eql(u8, metadata.issuer, config.issuer) or redirect_uri.len == 0)
        return error.InvalidOidcConfiguration;
    const call: oauth.Call = .{
        .transport = transport,
        .endpoints = metadata.endpoints(),
        .client = .{
            .id = config.client_id,
            .auth = if (config.client_secret) |secret| .{ .secret_basic = secret } else .none,
        },
    };
    return oauth.exchangeCode(gpa, call, code, &attempt.verifier, redirect_uri);
}

/// Verify an ID token with this configured issuer, client audience, and the
/// nonce paired with the authorization attempt.
pub fn verifyIdToken(
    config: Oidc,
    arena: std.mem.Allocator,
    transport: oauth.Transport,
    metadata: oauth.oidc.Metadata,
    token: []const u8,
    attempt: *const oauth.Attempt,
    now_seconds: i64,
) (oauth.oidc.DiscoverError || oauth.oidc.VerifyError || error{InvalidOidcConfiguration})!oauth.oidc.Verified {
    try config.validate();
    if (!std.mem.eql(u8, metadata.issuer, config.issuer)) return error.InvalidOidcConfiguration;
    const jwks = try oauth.oidc.fetchJwks(arena, transport, metadata.jwks_uri);
    return oauth.oidc.verifyIdToken(arena, token, jwks, .{
        .issuer = config.issuer,
        .client_id = config.client_id,
        .nonce = &attempt.nonce,
        .now = now_seconds,
    });
}

fn contains(values: []const []const u8, wanted: []const u8) bool {
    for (values) |value| if (std.mem.eql(u8, value, wanted)) return true;
    return false;
}

test "OIDC issuer and discovery configuration requires safe HTTPS URLs" {
    try (Oidc{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock" }).validate();
    try std.testing.expectError(error.InvalidOidcConfiguration, (Oidc{
        .provider = .authentik,
        .issuer = "http://id.example",
        .client_id = "chock",
    }).validate());
    for ([_][]const u8{
        "http://localhost:9091",
        "http://[::1]:9091",
        "http://localhost.attacker.example",
        "http://127.0.0.1.attacker.example",
        "http://localhost@attacker.example",
        "https://user@id.example",
        "https://",
        "https://bad_host.example",
        "https://id..example",
        "https://id.example?tenant=one",
        "https://id.example#fragment",
    }) |issuer| {
        try std.testing.expectError(error.InvalidOidcConfiguration, (Oidc{
            .provider = .kanidm,
            .issuer = issuer,
            .client_id = "chock",
        }).validate());
    }
    try std.testing.expectError(error.InvalidOidcConfiguration, (Oidc{
        .provider = .authentik,
        .issuer = "https://id.example",
        .client_id = "chock",
        .discovery_url = "http://localhost:9091/.well-known/openid-configuration",
    }).validate());
}

test "an admin claim decides the role, and a claim with no value is refused" {
    const unmanaged: Oidc = .{ .provider = .authentik, .issuer = "https://id.example", .client_id = "chock" };
    try unmanaged.validate();
    try std.testing.expectEqual(RoleDecision.keep, unmanaged.roleForClaim(&.{"owner"}));

    const managed: Oidc = .{
        .provider = .authentik,
        .issuer = "https://id.example",
        .client_id = "chock",
        .admin_claim = "chock_role",
        .admin_values = &.{ "owner", "admin" },
        .session_max_age = 300,
    };
    try managed.validate();
    try std.testing.expectEqual(RoleDecision.admin, managed.roleForClaim(&.{ "member", "admin" }));
    try std.testing.expectEqual(RoleDecision.member, managed.roleForClaim(&.{"viewer"}));
    try std.testing.expectEqual(RoleDecision.member, managed.roleForClaim(&.{}));

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const one = try managed.claimValues(arena, "{\"chock_role\":\"owner\"}");
    try std.testing.expectEqual(@as(usize, 1), one.len);
    try std.testing.expectEqualStrings("owner", one[0]);
    const many = try managed.claimValues(arena, "{\"chock_role\":[\"viewer\",\"admin\"]}");
    try std.testing.expectEqual(@as(usize, 2), many.len);
    try std.testing.expectEqualStrings("admin", many[1]);
    try std.testing.expectEqual(RoleDecision.admin, managed.roleForClaim(many));
    // A number, a missing claim, and a payload that is not an object give nothing.
    try std.testing.expectEqual(@as(usize, 0), (try managed.claimValues(arena, "{\"chock_role\":7}")).len);
    try std.testing.expectEqual(@as(usize, 0), (try managed.claimValues(arena, "{\"sub\":\"a\"}")).len);
    try std.testing.expectEqual(@as(usize, 0), (try managed.claimValues(arena, "[]")).len);
    try std.testing.expectEqual(@as(usize, 0), (try unmanaged.claimValues(arena, "{\"chock_role\":\"owner\"}")).len);

    for ([_]Oidc{
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .admin_claim = "chock_role" },
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .admin_claim = "", .admin_values = &.{"owner"} },
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .admin_claim = "chock role", .admin_values = &.{"owner"} },
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .admin_claim = "chock_role", .admin_values = &.{""} },
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .admin_values = &.{"owner"} },
        .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .session_max_age = 0 },
    }) |config| {
        try std.testing.expectError(error.InvalidOidcConfiguration, config.validate());
    }
}

test "Authentik application discovery stays bound to the configured issuer" {
    const config: Oidc = .{
        .provider = .authentik,
        .issuer = "https://auth.example/application/o/chock/",
        .client_id = "chock-client",
        .discovery_url = "https://auth.example/application/o/chock/.well-known/openid-configuration",
    };
    const metadata_json =
        \\{"issuer":"https://auth.example/application/o/chock/","authorization_endpoint":"https://auth.example/application/o/authorize/",
        \\"token_endpoint":"https://auth.example/application/o/token/","jwks_uri":"https://auth.example/application/o/chock/jwks/",
        \\"code_challenge_methods_supported":["S256"]}
    ;
    const other_issuer_metadata =
        \\{"issuer":"https://auth.example/application/o/other/","authorization_endpoint":"https://auth.example/application/o/authorize/",
        \\"token_endpoint":"https://auth.example/application/o/token/","jwks_uri":"https://auth.example/application/o/chock/jwks/",
        \\"code_challenge_methods_supported":["S256"]}
    ;
    var fake = oauth.testing.FakeTransport.init(std.testing.allocator, &.{
        .{ .body = metadata_json },
        .{ .body = other_issuer_metadata },
    });
    defer fake.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const metadata = try config.discover(arena.allocator(), fake.transport());
    try std.testing.expectEqualStrings(config.issuer, metadata.issuer);
    try std.testing.expectEqualStrings(config.discovery_url.?, fake.sent.items[0].url);
    try std.testing.expectEqualStrings("S256", metadata.code_challenge_methods_supported[0]);
    try std.testing.expectError(error.IssuerMismatch, config.discover(arena.allocator(), fake.transport()));
}

test "external web base URLs are safe OAuth redirect targets" {
    try std.testing.expect(isSecureWebBaseUrl("https://chock.example"));
    try std.testing.expect(isSecureWebBaseUrl("https://chock.example/service/"));
    try std.testing.expect(isSecureWebBaseUrl("http://localhost:7374"));
    try std.testing.expect(isSecureWebBaseUrl("http://[::1]:7374"));
    for ([_][]const u8{
        "https://",
        "https://0.0.0.0:7474",
        "https://[::]:7474",
        "https://user@chock.example",
        "https://chock.example?redirect=http://evil.example",
        "https://chock.example/#fragment",
        "http://127.0.0.1.attacker.example",
        "http://chock.example",
        "http://localhost@attacker.example",
    }) |value| try std.testing.expect(!isSecureWebBaseUrl(value));
    try std.testing.expect(isWebBaseUrl("http://chock.example", true));
    try std.testing.expect(isWebBaseUrl("http://192.0.2.10:7374/chock", true));
    try std.testing.expect(!isWebBaseUrl("http://0.0.0.0:7374", true));
    try std.testing.expect(!isWebBaseUrl("http://[::]:7374", true));
    try std.testing.expect(!isWebBaseUrl("http://user@chock.example", true));
}

test "OIDC authorization URLs use PKCE, nonce, and provider metadata" {
    const config: Oidc = .{ .provider = .kanidm, .issuer = "https://id.example", .client_id = "chock", .client_secret = "s3cret" };
    const metadata: oauth.oidc.Metadata = .{
        .issuer = config.issuer,
        .authorization_endpoint = "https://id.example/authorize",
        .token_endpoint = "https://id.example/token",
        .jwks_uri = "https://id.example/jwks",
        .code_challenge_methods_supported = &.{"S256"},
    };
    var attempt = oauth.Attempt.init(std.testing.io);
    defer attempt.wipe();
    const url = try authorizationUrl(config, std.testing.allocator, metadata, &attempt, "https://chock.example/auth/callback");
    defer std.testing.allocator.free(url);
    try std.testing.expect(std.mem.indexOf(u8, url, "response_type=code") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "code_challenge_method=S256") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "&nonce=") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "scope=openid%20profile%20email") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "s3cret") == null);

    const wrong_issuer = metadata;
    var bad_attempt = oauth.Attempt.init(std.testing.io);
    defer bad_attempt.wipe();
    try std.testing.expectError(error.InvalidOidcConfiguration, authorizationUrl(config, std.testing.allocator, .{
        .issuer = "https://other.example",
        .authorization_endpoint = wrong_issuer.authorization_endpoint,
        .token_endpoint = wrong_issuer.token_endpoint,
        .jwks_uri = wrong_issuer.jwks_uri,
    }, &bad_attempt, "https://chock.example/auth/callback"));
}

test "OIDC exchange and ID-token verification route through oauth transport" {
    const config: Oidc = .{ .provider = .authelia, .issuer = "https://id.example", .client_id = "chock", .client_secret = "s3cret" };
    const metadata: oauth.oidc.Metadata = .{
        .issuer = config.issuer,
        .authorization_endpoint = "https://id.example/authorize",
        .token_endpoint = "https://id.example/token",
        .jwks_uri = "https://id.example/jwks",
    };
    var attempt = oauth.Attempt.init(std.testing.io);
    defer attempt.wipe();

    var exchange_transport = oauth.testing.FakeTransport.init(std.testing.allocator, &.{.{ .status = 500 }});
    defer exchange_transport.deinit();
    try std.testing.expectError(error.ServerRefused, exchangeCode(
        config,
        std.testing.allocator,
        exchange_transport.transport(),
        metadata,
        "authorization-code",
        &attempt,
        "https://chock.example/auth/callback",
    ));
    try std.testing.expectEqualStrings("https://id.example/token", exchange_transport.sent.items[0].url);
    try std.testing.expectEqualStrings("Basic Y2hvY2s6czNjcmV0", exchange_transport.sent.items[0].header("authorization").?);
    try std.testing.expect(std.mem.indexOf(u8, exchange_transport.sent.items[0].body.?, "s3cret") == null);

    var key_transport = oauth.testing.FakeTransport.init(std.testing.allocator, &.{.{ .body = "not-jwks" }});
    defer key_transport.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.MalformedToken, verifyIdToken(
        config,
        arena.allocator(),
        key_transport.transport(),
        metadata,
        "id-token",
        &attempt,
        1,
    ));
    try std.testing.expectEqualStrings("https://id.example/jwks", key_transport.sent.items[0].url);
}
