//! The Chock platform's own API: where its endpoints sit, who an access token
//! speaks for, what an enroll token buys a machine, and how a login renews.
//!
//! The flows live here because the binary owns the browser and the terminal.
//! `chock-auth.platform` owns the credential at rest and the lock a renewal
//! holds.

const std = @import("std");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");

const platform = chock_auth.platform;

pub const UrlError = error{ UrlNotSafe, OutOfMemory };

pub const Endpoints = struct {
    /// The platform url with no trailing slash.
    base: []const u8,
    device: []const u8,
    token: []const u8,
    enroll: []const u8,
    self: []const u8,
    revoke: []const u8,
    bundle: []const u8,
    bundle_keys: []const u8,
    signing_key: []const u8,

    pub fn call(
        self: Endpoints,
        transport: oauth.Transport,
        extra: []const oauth.Param,
        error_code: ?*oauth.ErrorCode,
    ) oauth.Call {
        return .{
            .transport = transport,
            .endpoints = .{ .token = self.token, .device_authorization = self.device },
            .client = .{ .id = platform.client_id },
            .extra = extra,
            .error_code = error_code,
        };
    }
};

/// Every endpoint sits at a fixed path under the url the person gave. The
/// platform publishes no discovery document, and the transport follows no
/// redirect, so a path that moved is a fault and never a hop.
///
/// The url is folded to the one form the platform names itself by, because the
/// platform puts that text inside the org policy it signs and the two are
/// compared byte for byte. A host name is case insensitive, and 443 is the
/// port https means, so both of those fold. A path is not the same place, so a
/// url carrying one is refused rather than rewritten.
pub fn endpointsFor(arena: std.mem.Allocator, platform_url: []const u8) UrlError!Endpoints {
    const trimmed = std.mem.trimEnd(u8, platform_url, "/");
    try oauth.checkUrl(trimmed);
    const uri = std.Uri.parse(trimmed) catch return error.UrlNotSafe;
    if (uri.query != null) return error.UrlNotSafe;

    if ((try uri.path.toRawMaybeAlloc(arena)).len != 0) return error.UrlNotSafe;

    const host = uri.host orelse return error.UrlNotSafe;
    const lowered = try std.ascii.allocLowerString(arena, try host.toRawMaybeAlloc(arena));
    const base = if (uri.port) |port| switch (port) {
        443 => try std.fmt.allocPrint(arena, "https://{s}", .{lowered}),
        else => try std.fmt.allocPrint(arena, "https://{s}:{d}", .{ lowered, port }),
    } else try std.fmt.allocPrint(arena, "https://{s}", .{lowered});

    const api = try std.mem.concat(arena, u8, &.{ base, platform.api_path });
    return .{
        .base = base,
        .device = try std.mem.concat(arena, u8, &.{ api, "/device" }),
        .token = try std.mem.concat(arena, u8, &.{ api, "/token" }),
        .enroll = try std.mem.concat(arena, u8, &.{ api, "/enroll" }),
        .self = try std.mem.concat(arena, u8, &.{ api, "/self" }),
        .revoke = try std.mem.concat(arena, u8, &.{ api, "/revoke" }),
        .bundle = try std.mem.concat(arena, u8, &.{ api, "/bundle" }),
        .bundle_keys = try std.mem.concat(arena, u8, &.{ api, "/bundle-keys" }),
        .signing_key = try std.mem.concat(arena, u8, &.{ api, "/signing-key" }),
    };
}

/// A machine name goes in the org's machine list and in no path, and this is
/// the set the platform accepts.
pub fn machineNameIsAcceptable(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        const ok = switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '.', '_', '-' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// The label on the approval page. The platform caps it at 64 printable bytes
/// and falls back to its own default, so a host name it would refuse is left
/// out rather than cut.
pub fn clientLabel(arena: std.mem.Allocator) std.mem.Allocator.Error![]const u8 {
    var buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const host = std.posix.gethostname(&buffer) catch return "Chock";
    if (!machineNameIsAcceptable(host)) return "Chock";
    return std.fmt.allocPrint(arena, "Chock on {s}", .{host});
}

pub const Self = struct {
    org: []const u8,
    subject: []const u8,
    kind: platform.Subject,
    credential: []const u8 = "",
};

pub const SelfError = oauth.SendError || error{ SelfRefused, MalformedResponse };

/// Asks the platform who an access token speaks for. The org names the stored
/// secret, so nothing is stored before this answers.
pub fn fetchSelf(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    access_token: []const u8,
) SelfError!Self {
    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{access_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }
    var response = try transport.send(gpa, .{
        .method = .GET,
        .url = endpoints.self,
        .headers = &.{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = authorization },
        },
    });
    defer response.deinit(gpa);
    if (!response.isSuccess()) return error.SelfRefused;

    // Every string is copied into the arena, because the body it was read from
    // is freed on the way out of this function.
    return std.json.parseFromSliceLeaky(Self, arena, response.body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.MalformedResponse,
    };
}

pub const EnrollError = oauth.TokenError || error{MachineNameNotAcceptable};

/// Spends an enroll token on a credential for this machine. The token is used
/// up either way, so a failure here needs a new one.
pub fn enroll(
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    enroll_token: []const u8,
    machine_name: []const u8,
    error_code: ?*oauth.ErrorCode,
) EnrollError!oauth.TokenSet {
    if (!machineNameIsAcceptable(machine_name)) return error.MachineNameNotAcceptable;

    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{enroll_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }
    const body = try oauth.url.formBody(gpa, &.{&.{.{ .name = "machine_name", .value = machine_name }}});
    defer gpa.free(body);

    const response = try transport.send(gpa, .{
        .method = .POST,
        .url = endpoints.enroll,
        .headers = &.{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = authorization },
        },
        .content_type = "application/x-www-form-urlencoded",
        .body = body,
    });
    return oauth.token.readTokenSet(gpa, response, error_code);
}

pub const RevokeError = oauth.SendError || error{RevokeRefused};

/// What the platform said about a revoke.
pub const Revoked = enum {
    /// The platform revoked the credential.
    done,
    /// The platform does not know the credential, so it is already gone.
    already_gone,
};

/// Revokes one login on the platform.
///
/// Both halves go in one request: the access token as a Bearer, and the
/// refresh token in the body. The platform takes either, and an access token
/// lasts about an hour, so a logout after an idle hour would be refused if it
/// sent the Bearer alone. An ephemeral login has no refresh token and sends
/// the Bearer by itself, which is all it has.
///
/// A credential the platform does not know gives `already_gone`, because the
/// end state the caller asked for is already true.
pub fn revoke(
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    access_token: []const u8,
    refresh_token: []const u8,
) RevokeError!Revoked {
    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{access_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }

    var body: []const u8 = "";
    if (refresh_token.len != 0) {
        body = try oauth.url.formBody(gpa, &.{&.{.{ .name = "token", .value = refresh_token }}});
    }
    defer if (body.len != 0) {
        std.crypto.secureZero(u8, @constCast(body));
        gpa.free(body);
    };

    var response = try transport.send(gpa, .{
        .method = .POST,
        .url = endpoints.revoke,
        .headers = &.{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = authorization },
        },
        .content_type = if (body.len != 0) "application/x-www-form-urlencoded" else null,
        .body = if (body.len != 0) body else null,
    });
    defer response.deinit(gpa);

    if (response.isSuccess()) return .done;
    if (response.status == 401) return .already_gone;
    return error.RevokeRefused;
}

/// A platform publishes a short list, and a longer one is a fault rather than
/// a list to search.
pub const max_keys: usize = 16;

pub const KeysError = oauth.SendError || error{ KeysRefused, MalformedResponse, TooManyKeys };

/// The keys the platform signs its org bundles with.
///
/// No token is sent, because the list is public and a signature is what makes
/// a bundle worth reading. A key id this machine has never seen is the reason
/// to ask again.
pub fn fetchKeys(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
) KeysError![]const platform.SigningKey {
    var response = try transport.send(gpa, .{
        .method = .GET,
        .url = endpoints.bundle_keys,
        .headers = &.{.{ .name = "Accept", .value = "application/json" }},
    });
    defer response.deinit(gpa);
    if (!response.isSuccess()) return error.KeysRefused;

    const KeyList = struct { keys: []const platform.SigningKey = &.{} };
    // Every string is copied into the arena, because the body it was read
    // from is freed on the way out of this function.
    const list = std.json.parseFromSliceLeaky(KeyList, arena, response.body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    if (list.keys.len > max_keys) return error.TooManyKeys;
    return list.keys;
}

pub const BundleError = oauth.SendError || error{ BundleRefused, LoginIsDead, NoSignature };

/// What the platform holds for an org.
pub const Fetched = union(enum) {
    /// The org has no policy, so nothing on this machine changes.
    none,
    signed: Signed,

    pub const Signed = struct {
        /// The bundle text, as the signature covers it.
        body: [:0]const u8,
        /// The `chock-signature` header, which names the key and carries the
        /// signature.
        signature: []const u8,
    };
};

/// Asks the platform for the org policy bundle of the login this token holds.
///
/// Nothing here reads the body. The caller checks the signature, the issuer
/// and the date first, because a body that arrived over https is still only
/// what some server said.
pub fn fetchBundle(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    access_token: []const u8,
) BundleError!Fetched {
    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{access_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }

    var response = try transport.send(gpa, .{
        .method = .GET,
        .url = endpoints.bundle,
        .headers = &.{
            .{ .name = "Accept", .value = "text/plain" },
            .{ .name = "Authorization", .value = authorization },
        },
    });
    defer response.deinit(gpa);

    if (response.status == 204) return .none;
    if (response.status == 401) return error.LoginIsDead;
    if (!response.isSuccess()) return error.BundleRefused;

    const signature = response.header("chock-signature") orelse return error.NoSignature;
    return .{ .signed = .{
        .body = try arena.dupeSentinel(u8, response.body, 0),
        .signature = try arena.dupe(u8, signature),
    } };
}

/// Who a login signs commits as. The platform owns both fields, so chock sends
/// them to git as given and builds neither.
pub const Signer = struct {
    name: []const u8,
    email: []const u8,
};

pub const RegisterError = oauth.SendError || error{
    /// This login already registered a different key, so a new key needs a
    /// new login. The platform's own words come back with it.
    KeyAlreadyRegistered,
    /// The credential died between the request and the insert.
    LoginIsDead,
    KeyRefused,
    MalformedResponse,
};

/// What a register answered, and the words to show for a refusal.
pub const Registered = struct {
    signer: ?Signer = null,
    /// The platform's `message` field, when it sent one. It names what a
    /// person has to do, which chock cannot work out on its own.
    message: []const u8 = "",
};

/// Registers the public half of a login's commit key.
///
/// The same key twice is not a fault: the platform answers 200 and the same
/// signer, so a login that runs again is quiet. A different key for the same
/// login is refused, and the key already stored stays the one to use.
pub fn registerCommitKey(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    access_token: []const u8,
    public_key: []const u8,
) RegisterError!Registered {
    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{access_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }

    const body = try oauth.url.formBody(gpa, &.{&.{.{ .name = "public_key", .value = public_key }}});
    defer gpa.free(body);

    var response = try transport.send(gpa, .{
        .method = .POST,
        .url = endpoints.signing_key,
        .headers = &.{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = authorization },
        },
        .content_type = "application/x-www-form-urlencoded",
        .body = body,
    });
    defer response.deinit(gpa);

    if (response.status == 401) return error.LoginIsDead;
    if (response.status == 409) {
        return .{ .message = messageIn(arena, response.body) };
    }
    if (!response.isSuccess()) return error.KeyRefused;

    return .{ .signer = try signerIn(arena, response.body) };
}

pub const SignerError = oauth.SendError || error{ LoginIsDead, SignerRefused, MalformedResponse };

/// Who the platform says this login signs as, or null when it registered no
/// key.
///
/// Asked at every session start, because a person's address changes once they
/// connect GitHub on the dashboard, and the platform is the only place that
/// knows which address a commit must carry.
pub fn fetchSigner(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    transport: oauth.Transport,
    endpoints: Endpoints,
    access_token: []const u8,
) SignerError!?Signer {
    const authorization = try std.fmt.allocPrint(gpa, "Bearer {s}", .{access_token});
    defer {
        std.crypto.secureZero(u8, authorization);
        gpa.free(authorization);
    }

    var response = try transport.send(gpa, .{
        .method = .GET,
        .url = endpoints.signing_key,
        .headers = &.{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = authorization },
        },
    });
    defer response.deinit(gpa);

    if (response.status == 404) return null;
    if (response.status == 401) return error.LoginIsDead;
    if (!response.isSuccess()) return error.SignerRefused;
    return try signerIn(arena, response.body);
}

fn signerIn(arena: std.mem.Allocator, body: []const u8) error{ OutOfMemory, MalformedResponse }!Signer {
    const read = std.json.parseFromSliceLeaky(Signer, arena, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    if (read.name.len == 0 or read.email.len == 0) return error.MalformedResponse;
    return read;
}

/// The `message` field of a refusal, or nothing when the body has none. A
/// refusal is still a refusal without it, so a missing field is not a fault.
fn messageIn(arena: std.mem.Allocator, body: []const u8) []const u8 {
    const Refusal = struct { message: []const u8 = "" };
    const read = std.json.parseFromSliceLeaky(Refusal, arena, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return "";
    return read.message;
}

/// A bearer token to send, and how long it has left.
pub const Access = struct {
    gpa: std.mem.Allocator,
    token: []u8,
    token_type: []u8,
    expires_at: i64,

    fn copy(gpa: std.mem.Allocator, credential: platform.Credential) std.mem.Allocator.Error!Access {
        const token = try gpa.dupe(u8, credential.access_token);
        errdefer {
            std.crypto.secureZero(u8, token);
            gpa.free(token);
        }
        return .{
            .gpa = gpa,
            .token = token,
            .token_type = try gpa.dupe(u8, credential.token_type),
            .expires_at = credential.expires_at,
        };
    }

    pub fn deinit(self: *Access) void {
        std.crypto.secureZero(u8, self.token);
        self.gpa.free(self.token);
        self.gpa.free(self.token_type);
        self.* = undefined;
    }
};

pub const AccessError = oauth.TokenError || platform.Error || error{ NoLogin, UrlNotSafe };

pub const Renewal = enum {
    /// Only when the stored token is near its end, which is the ordinary path.
    when_near_the_end,
    /// Whatever the stored token says, because the far end refused it.
    now,
};

/// The access token of one login, renewed first when it is near its end.
///
/// The lock is held from the read to the write, because the platform revokes
/// the login when a refresh token is presented after a newer one was used.
/// Another process may have renewed while this one waited, so the stored
/// credential is read inside the lock and nothing is sent when it is fresh
/// enough. The token this call started with is never presented again.
pub fn access(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    transport: oauth.Transport,
    org: []const u8,
    now_s: i64,
    when: Renewal,
    error_code: ?*oauth.ErrorCode,
    diag: ?*?chock_auth.store.Diagnostic,
) AccessError!Access {
    var renewal = try platform.lockRenewal(gpa, io, data_dir, org, diag);
    defer renewal.release(io);

    var loaded = try platform.load(gpa, io, secrets, org, diag) orelse return error.NoLogin;
    defer loaded.deinit();
    const held = loaded.value();
    if (when == .when_near_the_end and !held.needsRenewal(now_s)) return Access.copy(gpa, held);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), held.platform_url);

    var token_set = try oauth.refresh(gpa, endpoints.call(transport, &.{}, error_code), held.refresh_token);
    defer token_set.deinit();
    const fields = token_set.value();
    const next = held.renewed(.{
        .access_token = fields.access_token,
        .token_type = fields.token_type,
        .expires_at = now_s + (fields.expires_in orelse 3600),
        .refresh_token = fields.refresh_token,
    });

    // The new pair is stored before this call gives the token to anybody, so
    // the platform never sees the new token used while the store still holds
    // the old one.
    try platform.save(gpa, io, secrets, data_dir, next, diag);
    return Access.copy(gpa, next);
}

const testing = std.testing;

/// One secret, held in memory, so these tests need no keychain and no file.
const MemorySecrets = struct {
    name: []const u8 = "",
    value: []const u8 = "",

    fn secrets(self: *MemorySecrets) chock_auth.store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn deinit(self: *MemorySecrets, gpa: std.mem.Allocator) void {
        gpa.free(self.name);
        gpa.free(self.value);
        self.* = undefined;
    }

    fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *MemorySecrets = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, self.name, name)) return null;
        return try gpa.dupe(u8, self.value);
    }

    fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = io;
        _ = diag;
        const self: *MemorySecrets = @ptrCast(@alignCast(ptr));
        gpa.free(self.name);
        gpa.free(self.value);
        self.name = try gpa.dupe(u8, name);
        self.value = try gpa.dupe(u8, value);
    }
};

fn dirOf(buffer: []u8, dir: std.Io.Dir) ![]const u8 {
    const length = try dir.realPath(testing.io, buffer);
    return buffer[0..length];
}

fn aCredential() platform.Credential {
    return .{
        .platform_url = "https://platform.example",
        .org = "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e",
        .subject = "ross",
        .subject_kind = .person,
        .access_token = "chock_at_one",
        .refresh_token = "chock_rt_one",
        .token_type = "Bearer",
        .expires_at = 10_000,
    };
}

test "every endpoint sits under the api path of the url that was given" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example/");
    try testing.expectEqualStrings("https://platform.example", endpoints.base);
    try testing.expectEqualStrings("https://platform.example/api/v1/device", endpoints.device);
    try testing.expectEqualStrings("https://platform.example/api/v1/token", endpoints.token);
    try testing.expectEqualStrings("https://platform.example/api/v1/enroll", endpoints.enroll);
    try testing.expectEqualStrings("https://platform.example/api/v1/self", endpoints.self);
    try testing.expectEqualStrings("https://platform.example/api/v1/revoke", endpoints.revoke);
    try testing.expectEqualStrings("https://platform.example/api/v1/bundle", endpoints.bundle);
    try testing.expectEqualStrings("https://platform.example/api/v1/bundle-keys", endpoints.bundle_keys);
    try testing.expectEqualStrings("https://platform.example/api/v1/signing-key", endpoints.signing_key);
}

test "a url that is not plain https is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "http://platform.example"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "file:///etc/passwd"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://ross:pw@platform.example"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://platform.example/#there"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://platform.example/?org=other"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "platform.example"));
}

test "the device call names the client the platform wants, and carries the label" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body =
        \\{"device_code":"chock_dc_one","user_code":"ABCD-1234","verification_uri":"https://platform.example/device","expires_in":600,"interval":5}
        ,
    }});
    defer fake.deinit();

    const label = [_]oauth.Param{.{ .name = "client_name", .value = "Chock on test-box" }};
    const answer = try oauth.device.deviceAuthorize(
        arena.allocator(),
        endpoints.call(fake.transport(), &label, null),
        "",
    );
    try testing.expectEqualStrings("ABCD-1234", answer.user_code);
    try testing.expectEqualStrings("https://platform.example/api/v1/device", fake.sent.items[0].url);
    try testing.expectEqualStrings(
        "client_id=chock&client_name=Chock%20on%20test-box",
        fake.sent.items[0].body.?,
    );
}

test "fetchSelf sends the token as a bearer and reads who it speaks for" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body =
        \\{"org":"0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e","subject":"ross","kind":"person","credential":"Chock on test-box"}
        ,
    }});
    defer fake.deinit();

    const who = try fetchSelf(arena.allocator(), testing.allocator, fake.transport(), endpoints, "chock_at_one");
    try testing.expectEqualStrings("0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e", who.org);
    try testing.expectEqualStrings("ross", who.subject);
    try testing.expectEqual(platform.Subject.person, who.kind);
    try testing.expectEqualStrings("https://platform.example/api/v1/self", fake.sent.items[0].url);
    try testing.expectEqualStrings("Bearer chock_at_one", fake.sent.items[0].header("authorization").?);
    try testing.expectEqual(std.http.Method.GET, fake.sent.items[0].method);
}

test "fetchSelf reports a refusal rather than reading the body" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 401,
        .head = "WWW-Authenticate: Bearer\r\n",
        .body = "{\"error\":\"invalid_token\"}",
    }});
    defer fake.deinit();
    try testing.expectError(error.SelfRefused, fetchSelf(
        arena.allocator(),
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_at_one",
    ));
}

test "enroll spends the enroll token as a bearer and names the machine in the form" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body = "{\"access_token\":\"chock_at_two\",\"token_type\":\"Bearer\",\"expires_in\":3600}",
    }});
    defer fake.deinit();

    var token_set = try enroll(
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_et_one",
        "build-box",
        null,
    );
    defer token_set.deinit();
    try testing.expectEqualStrings("chock_at_two", token_set.value().access_token);
    // An ephemeral credential gets no refresh token, so there is nothing to renew.
    try testing.expectEqual(@as(?[]const u8, null), token_set.value().refresh_token);
    try testing.expectEqualStrings("https://platform.example/api/v1/enroll", fake.sent.items[0].url);
    try testing.expectEqualStrings("Bearer chock_et_one", fake.sent.items[0].header("authorization").?);
    try testing.expectEqualStrings("machine_name=build-box", fake.sent.items[0].body.?);
}

test "a machine name with a slash or a space is refused before the token is spent" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{}});
    defer fake.deinit();
    for ([_][]const u8{ "", "build box", "build/box", "../box" }) |name| {
        try testing.expectError(error.MachineNameNotAcceptable, enroll(
            testing.allocator,
            fake.transport(),
            endpoints,
            "chock_et_one",
            name,
            null,
        ));
    }
    try testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

test "an access token with time left is given back and nothing is sent" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake_secrets = MemorySecrets{};
    defer fake_secrets.deinit(testing.allocator);
    try platform.save(testing.allocator, testing.io, fake_secrets.secrets(), data_dir, aCredential(), null);

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{});
    defer fake.deinit();

    var held = try access(
        testing.allocator,
        testing.io,
        fake_secrets.secrets(),
        data_dir,
        fake.transport(),
        aCredential().org,
        5_000,
        .when_near_the_end,
        null,
        null,
    );
    defer held.deinit();
    try testing.expectEqualStrings("chock_at_one", held.token);
    try testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

test "a renewal asked for now goes out although the stored token has time left" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake_secrets = MemorySecrets{};
    defer fake_secrets.deinit(testing.allocator);
    try platform.save(testing.allocator, testing.io, fake_secrets.secrets(), data_dir, aCredential(), null);

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body =
        \\{"access_token":"chock_at_three","refresh_token":"chock_rt_three","token_type":"Bearer","expires_in":3600}
        ,
    }});
    defer fake.deinit();

    // The same time the test above proves sends nothing.
    var held = try access(
        testing.allocator,
        testing.io,
        fake_secrets.secrets(),
        data_dir,
        fake.transport(),
        aCredential().org,
        5_000,
        .now,
        null,
        null,
    );
    defer held.deinit();
    try testing.expectEqualStrings("chock_at_three", held.token);
    try testing.expectEqual(@as(usize, 1), fake.sent.items.len);
}
test "a renewal stores the new pair before it gives the token back" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake_secrets = MemorySecrets{};
    defer fake_secrets.deinit(testing.allocator);
    try platform.save(testing.allocator, testing.io, fake_secrets.secrets(), data_dir, aCredential(), null);

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body =
        \\{"access_token":"chock_at_two","refresh_token":"chock_rt_two","token_type":"Bearer","expires_in":3600}
        ,
    }});
    defer fake.deinit();

    var held = try access(
        testing.allocator,
        testing.io,
        fake_secrets.secrets(),
        data_dir,
        fake.transport(),
        aCredential().org,
        10_000,
        .when_near_the_end,
        null,
        null,
    );
    defer held.deinit();
    try testing.expectEqualStrings("chock_at_two", held.token);
    try testing.expectEqual(@as(i64, 13_600), held.expires_at);
    try testing.expectEqualStrings("https://platform.example/api/v1/token", fake.sent.items[0].url);
    try testing.expectEqualStrings(
        "grant_type=refresh_token&refresh_token=chock_rt_one&client_id=chock",
        fake.sent.items[0].body.?,
    );

    // The store holds the new pair, so nothing can present the old refresh
    // token again.
    var stored = (try platform.load(testing.allocator, testing.io, fake_secrets.secrets(), aCredential().org, null)).?;
    defer stored.deinit();
    try testing.expectEqualStrings("chock_at_two", stored.value().access_token);
    try testing.expectEqualStrings("chock_rt_two", stored.value().refresh_token);
    try testing.expectEqualStrings("ross", stored.value().subject);
}

test "a refusal leaves the stored pair as it was" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake_secrets = MemorySecrets{};
    defer fake_secrets.deinit(testing.allocator);
    try platform.save(testing.allocator, testing.io, fake_secrets.secrets(), data_dir, aCredential(), null);

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 400,
        .body = "{\"error\":\"invalid_grant\"}",
    }});
    defer fake.deinit();

    var code: oauth.ErrorCode = .other;
    try testing.expectError(error.TokenRefused, access(
        testing.allocator,
        testing.io,
        fake_secrets.secrets(),
        data_dir,
        fake.transport(),
        aCredential().org,
        10_000,
        .when_near_the_end,
        &code,
        null,
    ));
    try testing.expectEqual(oauth.ErrorCode.invalid_grant, code);

    var stored = (try platform.load(testing.allocator, testing.io, fake_secrets.secrets(), aCredential().org, null)).?;
    defer stored.deinit();
    try testing.expectEqualStrings("chock_rt_one", stored.value().refresh_token);
}

test "an org with no login reports that, and not an empty token" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake_secrets = MemorySecrets{};
    defer fake_secrets.deinit(testing.allocator);
    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{});
    defer fake.deinit();

    try testing.expectError(error.NoLogin, access(
        testing.allocator,
        testing.io,
        fake_secrets.secrets(),
        data_dir,
        fake.transport(),
        aCredential().org,
        10_000,
        .when_near_the_end,
        null,
        null,
    ));
}

test "revoke sends the bearer and the refresh token in one request" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 204 }});
    defer fake.deinit();

    const answer = try revoke(
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_at_one",
        "chock_rt_one",
    );
    try testing.expectEqual(Revoked.done, answer);
    try testing.expectEqualStrings("https://platform.example/api/v1/revoke", fake.sent.items[0].url);
    try testing.expectEqualStrings("Bearer chock_at_one", fake.sent.items[0].header("authorization").?);
    try testing.expectEqualStrings("token=chock_rt_one", fake.sent.items[0].body.?);
}

test "revoke of an ephemeral login sends the bearer with no body" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 204 }});
    defer fake.deinit();

    const answer = try revoke(testing.allocator, fake.transport(), endpoints, "chock_at_one", "");
    try testing.expectEqual(Revoked.done, answer);
    try testing.expectEqual(@as(?[]const u8, null), fake.sent.items[0].body);
}

test "a token the platform does not know is already gone, and another refusal is a fault" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var gone = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 401,
        .body = "{\"error\":\"invalid_token\"}",
    }});
    defer gone.deinit();
    try testing.expectEqual(
        Revoked.already_gone,
        try revoke(testing.allocator, gone.transport(), endpoints, "chock_at_one", "chock_rt_one"),
    );

    var broken = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 500 }});
    defer broken.deinit();
    try testing.expectError(error.RevokeRefused, revoke(
        testing.allocator,
        broken.transport(),
        endpoints,
        "chock_at_one",
        "chock_rt_one",
    ));
}

test "the key list is fetched with no token, and a long list is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body =
        \\{"keys":[{"id":"org-2026-01","public_key":"AAAA"},{"id":"org-2026-02","public_key":"BBBB"}]}
        ,
    }});
    defer fake.deinit();

    const keys = try fetchKeys(arena.allocator(), testing.allocator, fake.transport(), endpoints);
    try testing.expectEqual(@as(usize, 2), keys.len);
    try testing.expectEqualStrings("org-2026-01", keys[0].id);
    try testing.expectEqualStrings("BBBB", keys[1].public_key);
    try testing.expectEqualStrings("https://platform.example/api/v1/bundle-keys", fake.sent.items[0].url);
    try testing.expectEqual(@as(?[]const u8, null), fake.sent.items[0].header("authorization"));

    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(testing.allocator);
    try many.appendSlice(testing.allocator, "{\"keys\":[");
    for (0..max_keys + 1) |index| {
        if (index != 0) try many.append(testing.allocator, ',');
        try many.print(testing.allocator, "{{\"id\":\"k{d}\",\"public_key\":\"AAAA\"}}", .{index});
    }
    try many.appendSlice(testing.allocator, "]}");

    var long = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .body = many.items }});
    defer long.deinit();
    try testing.expectError(error.TooManyKeys, fetchKeys(
        arena.allocator(),
        testing.allocator,
        long.transport(),
        endpoints,
    ));
}

test "a key list the platform will not serve is a refusal, not an empty list" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 500, .body = "no" }});
    defer fake.deinit();
    try testing.expectError(error.KeysRefused, fetchKeys(
        arena.allocator(),
        testing.allocator,
        fake.transport(),
        endpoints,
    ));

    var junk = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .body = "not json" }});
    defer junk.deinit();
    try testing.expectError(error.MalformedResponse, fetchKeys(
        arena.allocator(),
        testing.allocator,
        junk.transport(),
        endpoints,
    ));
}

test "a bundle comes back with the signature header, and 204 means the org has no policy" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .head = "chock-signature: org-2026-01:AAAA\r\nContent-Type: text/plain\r\n",
        .body = ".{ .subject = \"ross\" }",
    }});
    defer fake.deinit();

    const answer = try fetchBundle(
        arena.allocator(),
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_at_one",
    );
    try testing.expectEqualStrings(".{ .subject = \"ross\" }", answer.signed.body);
    try testing.expectEqualStrings("org-2026-01:AAAA", answer.signed.signature);
    try testing.expectEqualStrings("https://platform.example/api/v1/bundle", fake.sent.items[0].url);
    try testing.expectEqualStrings("Bearer chock_at_one", fake.sent.items[0].header("authorization").?);

    var empty = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 204, .body = "" }});
    defer empty.deinit();
    const nothing = try fetchBundle(
        arena.allocator(),
        testing.allocator,
        empty.transport(),
        endpoints,
        "chock_at_one",
    );
    try testing.expectEqual(Fetched.none, nothing);
}

test "a bundle with no signature is refused, and a dead login says so" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var bare = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .body = ".{}" }});
    defer bare.deinit();
    try testing.expectError(error.NoSignature, fetchBundle(
        arena.allocator(),
        testing.allocator,
        bare.transport(),
        endpoints,
        "chock_at_one",
    ));

    var dead = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 401,
        .body = "{\"error\":\"invalid_token\"}",
    }});
    defer dead.deinit();
    try testing.expectError(error.LoginIsDead, fetchBundle(
        arena.allocator(),
        testing.allocator,
        dead.transport(),
        endpoints,
        "chock_at_one",
    ));

    var broken = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 503, .body = "" }});
    defer broken.deinit();
    try testing.expectError(error.BundleRefused, fetchBundle(
        arena.allocator(),
        testing.allocator,
        broken.transport(),
        endpoints,
        "chock_at_one",
    ));
}

test "the url folds to the form the platform names itself by" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    // A host name is case insensitive, and 443 is what https means, so every
    // one of these is the same platform and must sign the same issuer.
    for ([_][]const u8{
        "https://platform.example",
        "https://platform.example/",
        "https://platform.example//",
        "https://PLATFORM.Example",
        "https://platform.example:443",
        "https://PLATFORM.example:443/",
    }) |typed| {
        const endpoints = try endpointsFor(gpa, typed);
        try testing.expectEqualStrings("https://platform.example", endpoints.base);
        try testing.expectEqualStrings("https://platform.example/api/v1/bundle", endpoints.bundle);
    }

    // A port that is not the https default is part of the platform's own name.
    const other = try endpointsFor(gpa, "https://platform.example:8443");
    try testing.expectEqualStrings("https://platform.example:8443", other.base);
    try testing.expectEqualStrings("https://platform.example:8443/api/v1/self", other.self);
}

test "a url with a path is refused, because it is not the platform's own name" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://platform.example/chock"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://platform.example/chock/"));
    try testing.expectError(error.UrlNotSafe, endpointsFor(gpa, "https://platform.example/api/v1"));
}

test "a register sends the public key as a form and reads back who signs" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 201,
        .body =
        \\{"name":"Ross","email":"0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e@platform.example"}
        ,
    }});
    defer fake.deinit();

    const answer = try registerCommitKey(
        arena.allocator(),
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_at_one",
        "ssh-ed25519 AAAA+BBB/CCC=",
    );
    try testing.expectEqualStrings("Ross", answer.signer.?.name);
    try testing.expectEqualStrings(
        "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e@platform.example",
        answer.signer.?.email,
    );
    try testing.expectEqualStrings("https://platform.example/api/v1/signing-key", fake.sent.items[0].url);
    try testing.expectEqual(std.http.Method.POST, fake.sent.items[0].method);
    try testing.expectEqualStrings("Bearer chock_at_one", fake.sent.items[0].header("authorization").?);

    // The key is form encoded, so the base64 padding and slashes survive.
    try testing.expectEqualStrings(
        "public_key=ssh-ed25519%20AAAA%2BBBB%2FCCC%3D",
        fake.sent.items[0].body.?,
    );
}

test "the same key again is not a fault, and a different key is refused with the platform's words" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var again = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 200,
        .body = "{\"name\":\"Ross\",\"email\":\"ross@users.noreply.github.com\"}",
    }});
    defer again.deinit();
    const same = try registerCommitKey(
        arena.allocator(),
        testing.allocator,
        again.transport(),
        endpoints,
        "chock_at_one",
        "ssh-ed25519 AAAA",
    );
    try testing.expectEqualStrings("ross@users.noreply.github.com", same.signer.?.email);

    var conflict = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 409,
        .body =
        \\{"error":"conflict","message":"This login already has a different signing key. Log in again on this machine to sign commits."}
        ,
    }});
    defer conflict.deinit();
    const refused = try registerCommitKey(
        arena.allocator(),
        testing.allocator,
        conflict.transport(),
        endpoints,
        "chock_at_one",
        "ssh-ed25519 BBBB",
    );
    try testing.expectEqual(@as(?Signer, null), refused.signer);
    try testing.expectEqualStrings(
        "This login already has a different signing key. Log in again on this machine to sign commits.",
        refused.message,
    );

    // A refusal with no message of its own is still a refusal.
    var bare = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 409, .body = "{}" }});
    defer bare.deinit();
    const quiet = try registerCommitKey(
        arena.allocator(),
        testing.allocator,
        bare.transport(),
        endpoints,
        "chock_at_one",
        "ssh-ed25519 BBBB",
    );
    try testing.expectEqualStrings("", quiet.message);
}

test "a dead login and a refused register are told apart" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var dead = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 401,
        .body = "{\"error\":\"invalid_token\"}",
    }});
    defer dead.deinit();
    try testing.expectError(error.LoginIsDead, registerCommitKey(
        arena.allocator(),
        testing.allocator,
        dead.transport(),
        endpoints,
        "chock_at_one",
        "ssh-ed25519 AAAA",
    ));

    var bad = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .status = 400,
        .body = "{\"error\":\"invalid_request\"}",
    }});
    defer bad.deinit();
    try testing.expectError(error.KeyRefused, registerCommitKey(
        arena.allocator(),
        testing.allocator,
        bad.transport(),
        endpoints,
        "chock_at_one",
        "not a key",
    ));
}

test "the signer is read at session start, and no key registered reads as null" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{
        .body = "{\"name\":\"Ross\",\"email\":\"ross@users.noreply.github.com\"}",
    }});
    defer fake.deinit();
    const who = (try fetchSigner(
        arena.allocator(),
        testing.allocator,
        fake.transport(),
        endpoints,
        "chock_at_one",
    )).?;
    try testing.expectEqualStrings("Ross", who.name);
    try testing.expectEqualStrings("ross@users.noreply.github.com", who.email);
    try testing.expectEqual(std.http.Method.GET, fake.sent.items[0].method);

    var none = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .status = 404, .body = "{}" }});
    defer none.deinit();
    try testing.expectEqual(@as(?Signer, null), try fetchSigner(
        arena.allocator(),
        testing.allocator,
        none.transport(),
        endpoints,
        "chock_at_one",
    ));
}

test "a signer with an empty name or address is malformed, not a signer" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const endpoints = try endpointsFor(arena.allocator(), "https://platform.example");

    for ([_][]const u8{
        "{\"name\":\"\",\"email\":\"ross@example.org\"}",
        "{\"name\":\"Ross\",\"email\":\"\"}",
        "{\"name\":\"Ross\"}",
        "not json",
    }) |body| {
        var fake = oauth.testing.FakeTransport.init(testing.allocator, &.{.{ .body = body }});
        defer fake.deinit();
        try testing.expectError(error.MalformedResponse, fetchSigner(
            arena.allocator(),
            testing.allocator,
            fake.transport(),
            endpoints,
            "chock_at_one",
        ));
    }
}
