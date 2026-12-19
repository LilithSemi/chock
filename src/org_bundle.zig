//! The org policy bundle a platform login brings: fetched at the start of a
//! session, checked, and installed beside the login index.
//!
//! Nothing here can widen what a session may do. A fetch that fails leaves the
//! copy already installed binding, because dropping a bundle is the one change
//! that could only widen, and a bundle nobody could check is not installed at
//! all.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_policy = @import("chock-policy");
const oauth = @import("oauth-core");

const platform_api = @import("platform.zig");
const trust = @import("trust.zig");
const tty = @import("tty.zig");

const org = chock_policy.org;
const platform = chock_auth.platform;

const install_lock_name = "org-policy.lock";

/// What a refresh did. Every value but `installed` leaves the files alone.
pub const Outcome = enum {
    /// This machine holds no platform login, so no organization serves it a
    /// policy. The ordinary answer for everybody who uses no platform.
    no_login,
    /// Several platform logins, and one installation holds one org policy.
    many_logins,
    /// The organization has no policy yet.
    none,
    /// The platform served the copy that is already installed.
    already_current,
    installed,
    /// Something went wrong, and the warning said what. The files are as
    /// they were.
    failed,
};

const Error = platform_api.AccessError ||
    platform_api.BundleError ||
    platform_api.KeysError ||
    org.LoadError ||
    org.SignatureError ||
    platform_api.SignerError ||
    error{ UnknownKeyId, WrongIssuer, BundleIsOlder, BundleNotInstallable, CommitKeyNotValid };

/// Fetches the org policy bundle of the platform login this machine holds,
/// checks it, and installs it.
///
/// The trust store comes from the environment, the same as a login, so a
/// platform behind a private certificate authority is reached the same way.
pub fn refresh(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
) void {
    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);
    _ = refreshWith(arena, gpa, io, zurl_transport.transport(), secrets, data_dir);
}

/// `refresh` against a transport the caller owns.
pub fn refreshWith(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
) Outcome {
    return attempt(arena, gpa, io, transport, secrets, data_dir) catch |err| {
        warnAbout(err, isInstalled(gpa, io, data_dir));
        return .failed;
    };
}

fn attempt(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
) Error!Outcome {
    var logins = try platform.read(gpa, io, data_dir, null);
    defer logins.deinit();

    if (logins.entries().len == 0) return .no_login;
    if (logins.entries().len > 1) {
        tty.print(
            .warn,
            "chock: this machine holds {d} platform logins, and an installation holds one org " ++
                "policy, so none was fetched. Log out of the organizations this machine does " ++
                "not take its policy from.\n",
            .{logins.entries().len},
        );
        return .many_logins;
    }
    const login = logins.entries()[0];
    const endpoints = try platform_api.endpointsFor(arena, login.platform_url);

    const now_s = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    var token = try platform_api.access(
        gpa,
        io,
        secrets,
        data_dir,
        transport,
        login.org,
        now_s,
        .when_near_the_end,
        null,
        null,
    );
    defer token.deinit();

    const fetched = try platform_api.fetchBundle(arena, gpa, transport, endpoints, token.token);
    const signed = switch (fetched) {
        .none => return .none,
        .signed => |one| one,
    };

    // A bundle larger than `org.load` reads would stop every later session, so
    // it is refused here rather than installed.
    if (signed.body.len > org.max_file_bytes) return error.BundleTooLarge;

    const signature = try org.parseSignature(signed.signature);
    const key = try keyFor(arena, gpa, io, transport, endpoints, data_dir, signature.key_id);
    try org.verifySignature(signature, key.public_key, signed.body);

    // The signature held, so these bytes are the organization's own. They are
    // read only now, and still not installed until they say who issued them.
    const bundle = try org.parse(gpa, signed.body, null);
    defer org.destroy(gpa, bundle);

    const issuer = try std.fmt.allocPrint(arena, "{s}/orgs/{s}", .{ endpoints.base, login.org });
    if (!std.mem.eql(u8, bundle.issuer, issuer)) return error.WrongIssuer;

    // The read, the compare and the write are under one lock. Two sessions
    // starting together both fetch, and without it the older of the two can
    // win the rename and leave a rolled back policy binding.
    try chock_auth.store.ensureDir(io, data_dir, null);
    var held = try chock_auth.store.takeStoreLock(gpa, io, data_dir, install_lock_name, null);
    defer held.release(io);

    const installed_ms = installedIssuedMs(gpa, io, data_dir);
    if (bundle.issued_ms < installed_ms) return error.BundleIsOlder;
    if (bundle.issued_ms == installed_ms) return .already_current;

    const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
    if (org.refusalForInstall(bundle, now_ms) != null) return error.BundleNotInstallable;

    try install(gpa, io, data_dir, signed);
    tty.print(
        .plain,
        "chock: installed the org policy of {s}, issued by {s}.\n",
        .{ login.org, bundle.issuer },
    );
    return .installed;
}

/// The key the platform published under `key_id`.
///
/// A platform rotates its keys, so an id this machine has never seen is the
/// reason to read the published list again. It is read once for each session,
/// so a bundle naming a key nobody publishes costs one request and no loop.
fn keyFor(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    endpoints: platform_api.Endpoints,
    data_dir: []const u8,
    key_id: []const u8,
) Error!platform.SigningKey {
    {
        var known = try platform.readKeys(gpa, io, data_dir, null);
        defer known.deinit();
        if (known.find(endpoints.base, key_id)) |found| return .{
            .id = try arena.dupe(u8, found.id),
            .public_key = try arena.dupe(u8, found.public_key),
        };
    }

    const published = try platform_api.fetchKeys(arena, gpa, transport, endpoints);
    try platform.recordKeys(gpa, io, data_dir, endpoints.base, published, null);
    for (published) |key| {
        if (std.mem.eql(u8, key.id, key_id)) return key;
    }
    return error.UnknownKeyId;
}

/// Writes the signature first and the bundle second. The bundle is the file
/// that binds a session, so a stop between the two leaves the copy that was
/// binding already, and the next session fetches and writes both again.
fn install(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    signed: platform_api.Fetched.Signed,
) Error!void {
    const signature_path = try std.fs.path.join(gpa, &.{ data_dir, org.signature_file_name });
    defer gpa.free(signature_path);
    try chock_auth.store.writePrivateFile(gpa, io, signature_path, signed.signature, null);

    const path = try std.fs.path.join(gpa, &.{ data_dir, org.file_name });
    defer gpa.free(path);
    try chock_auth.store.writePrivateFile(gpa, io, path, signed.body, null);
}

/// When the installed copy says it was issued, or zero when there is none.
///
/// A copy that cannot be read answers zero as well, so a bundle that passed
/// every check replaces a file that no session could use anyway.
fn installedIssuedMs(gpa: std.mem.Allocator, io: std.Io, data_dir: []const u8) i64 {
    const path = std.fs.path.join(gpa, &.{ data_dir, org.file_name }) catch return 0;
    defer gpa.free(path);
    const bundle = org.load(gpa, io, path, null) catch return 0;
    defer org.destroy(gpa, bundle);
    return bundle.issued_ms;
}

fn isInstalled(gpa: std.mem.Allocator, io: std.Io, data_dir: []const u8) bool {
    const path = std.fs.path.join(gpa, &.{ data_dir, org.file_name }) catch return false;
    defer gpa.free(path);
    return std.Io.Dir.cwd().access(io, path, .{}) != error.FileNotFound;
}

fn warnAbout(err: Error, installed: bool) void {
    const why: []const u8 = switch (err) {
        error.SignatureNotValid => "the org policy the platform served is not signed by the key it names",
        error.MalformedSignature,
        error.NoSignature,
        => "the org policy the platform served carries no signature this build can read",
        error.MalformedKey => "the signing key this machine holds for that platform is not a key",
        error.UnknownKeyId => "the org policy names a signing key the platform does not publish",
        error.WrongIssuer => "the org policy the platform served names another organization as its issuer",
        error.BundleIsOlder => "the org policy the platform served is older than the one installed here",
        error.BundleNotInstallable => "the org policy the platform served had already expired when it arrived",
        error.BundleTooLarge => "the org policy the platform served is larger than Chock reads",
        error.LoginIsDead => "the platform login this machine holds is no longer valid",
        error.NoLogin, error.CredentialNotValid => "the platform login this machine holds could not be read",
        else => "the org policy could not be fetched from the platform",
    };

    tty.print(.warn, "chock: {s} ({t}).\n", .{ why, err });
    if (installed) {
        tty.print(
            .warn,
            "  The copy installed here keeps binding this session, because dropping it could " ++
                "only widen what the session may do.\n",
            .{},
        );
    } else {
        tty.print(.warn, "  This session runs under no org policy.\n", .{});
    }
}

/// What a session signs its commits with, and who it signs as.
pub const Signing = struct {
    material: chock_broker.git_write.Signing,
    /// The name and address every commit of this session carries, which is
    /// the identity the signature verifies against.
    identity: chock_policy.identity.Identity,
};

/// Resolves what this session signs its commits with.
///
/// Null is the ordinary answer, and never a failure: no platform login, no org
/// policy bound, or no key registered all mean a session that commits
/// unsigned. Every one of those says so once and lets the session run, because
/// a signature is something a commit gains and nothing a session needs.
pub fn signing(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    bound: bool,
) ?Signing {
    if (!bound) return null;

    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);
    return signingWith(arena, gpa, io, zurl_transport.transport(), secrets, data_dir);
}

/// `signing` against a transport the caller owns.
pub fn signingWith(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
) ?Signing {
    return resolveSigning(arena, gpa, io, transport, secrets, data_dir) catch |err| {
        tty.print(
            .warn,
            "chock: this session's commits are not signed, because the platform would not say " ++
                "who to sign as ({t}).\n",
            .{err},
        );
        return null;
    };
}

fn resolveSigning(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
) Error!?Signing {
    var logins = try platform.read(gpa, io, data_dir, null);
    defer logins.deinit();
    if (logins.entries().len != 1) return null;
    const login = logins.entries()[0];

    var held = try platform.loadCommitKey(gpa, io, secrets, login.org, null) orelse {
        tty.print(
            .warn,
            "chock: this session's commits are not signed, because this machine holds no commit " ++
                "signing key for {s}. Log in again there to make one.\n",
            .{login.platform_url},
        );
        return null;
    };
    defer held.deinit();

    const pair = try keyPairOf(held.value().secret_key);

    const endpoints = try platform_api.endpointsFor(arena, login.platform_url);
    var token = try platform_api.access(gpa, io, secrets, data_dir, transport, login.org, nowS(io), .when_near_the_end, null, null);
    defer token.deinit();

    // The platform owns the name and the address, and they change when a
    // person connects GitHub, so they are read every session and never built
    // here.
    const who = try platform_api.fetchSigner(arena, gpa, transport, endpoints, token.token) orelse {
        tty.print(
            .warn,
            "chock: this session's commits are not signed, because {s} holds no signing key for " ++
                "this login. Log in again there to register one.\n",
            .{login.platform_url},
        );
        return null;
    };

    const name = try arena.dupe(u8, who.name);
    const email = try arena.dupe(u8, who.email);
    return .{
        .material = .{ .pair = pair, .name = name, .email = email },
        .identity = .{ .name = name, .email = email },
    };
}

/// Rebuilds the key pair from the stored secret bytes.
fn keyPairOf(secret_base64: []const u8) Error!std.crypto.sign.Ed25519.KeyPair {
    const Ed = std.crypto.sign.Ed25519;
    var bytes: [Ed.SecretKey.encoded_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &bytes);

    const decoder = std.base64.standard.Decoder;
    const size = decoder.calcSizeForSlice(secret_base64) catch return error.CommitKeyNotValid;
    if (size != bytes.len) return error.CommitKeyNotValid;
    decoder.decode(&bytes, secret_base64) catch return error.CommitKeyNotValid;

    const secret = Ed.SecretKey.fromBytes(bytes) catch return error.CommitKeyNotValid;
    return Ed.KeyPair.fromSecretKey(secret) catch return error.CommitKeyNotValid;
}

fn nowS(io: std.Io) i64 {
    return @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
}
const testing = std.testing;

const Ed25519 = std.crypto.sign.Ed25519;

const an_org = "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e";
const a_platform = "https://platform.example";

/// A few secrets held in memory, so these tests need no keychain and no file.
/// A login and its commit key are two names, so one slot would have the second
/// write erase the first.
const MemorySecrets = struct {
    entries: std.ArrayList(Entry) = .empty,

    const Entry = struct { name: []const u8, value: []const u8 };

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
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.name, name)) return try gpa.dupe(u8, entry.value);
        }
        return null;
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
        for (self.entries.items) |*entry| {
            if (!std.mem.eql(u8, entry.name, name)) continue;
            gpa.free(entry.value);
            entry.value = try gpa.dupe(u8, value);
            return;
        }
        try self.entries.append(gpa, .{
            .name = try gpa.dupe(u8, name),
            .value = try gpa.dupe(u8, value),
        });
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn secrets(self: *MemorySecrets) chock_auth.store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn deinit(self: *MemorySecrets, gpa: std.mem.Allocator) void {
        for (self.entries.items) |entry| {
            gpa.free(entry.name);
            gpa.free(entry.value);
        }
        self.entries.deinit(gpa);
        self.* = .{};
    }
};

fn dirOf(buffer: []u8, dir: std.Io.Dir) ![]const u8 {
    const length = try dir.realPath(testing.io, buffer);
    return buffer[0..length];
}

/// A login far from its end, so no renewal is sent during a test.
fn aLogin(gpa: std.mem.Allocator, io: std.Io, secrets: chock_auth.store.Secrets, data_dir: []const u8) !void {
    const now_s = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    try platform.save(gpa, io, secrets, data_dir, .{
        .platform_url = a_platform,
        .org = an_org,
        .subject = "ross",
        .subject_kind = .person,
        .access_token = "chock_at_one",
        .refresh_token = "chock_rt_one",
        .token_type = "Bearer",
        .expires_at = now_s + 3600,
    }, null);
}

fn base64Of(gpa: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    const encoder = std.base64.standard.Encoder;
    const out = try gpa.alloc(u8, encoder.calcSize(bytes.len));
    return encoder.encode(out, bytes);
}

/// The head a signed reply carries, with a signature over this exact body.
fn signedHead(
    gpa: std.mem.Allocator,
    pair: Ed25519.KeyPair,
    key_id: []const u8,
    body: []const u8,
) ![]const u8 {
    const signed = try std.mem.concat(gpa, u8, &.{ org.signature_preamble, body });
    defer gpa.free(signed);
    const sig = try pair.sign(signed, null);
    const encoded = try base64Of(gpa, &sig.toBytes());
    defer gpa.free(encoded);
    return std.fmt.allocPrint(gpa, "chock-signature: {s}:{s}\r\n", .{ key_id, encoded });
}

fn bundleBody(gpa: std.mem.Allocator, issuer: []const u8, issued_ms: i64) ![]const u8 {
    return std.fmt.allocPrint(
        gpa,
        ".{{ .subject = \"ross\", .issuer = \"{s}\", .issued_ms = {d}, .expires_ms = {d} }}",
        .{ issuer, issued_ms, issued_ms + 7 * std.time.ms_per_day },
    );
}

fn nowMs(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toMilliseconds();
}

fn anIssuer(gpa: std.mem.Allocator) ![]const u8 {
    return std.fmt.allocPrint(gpa, "{s}/orgs/{s}", .{ a_platform, an_org });
}

fn installedText(gpa: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) ![]u8 {
    const path = try std.fs.path.join(gpa, &.{ data_dir, name });
    defer gpa.free(path);
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(org.max_file_bytes));
}

test "a signed bundle is installed with its signature beside it" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(9));
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try platform.recordKeys(gpa, io, data_dir, a_platform, &.{
        .{ .id = "org-2026-01", .public_key = key },
    }, null);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const body = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(body);
    const head = try signedHead(gpa, pair, "org-2026-01", body);
    defer gpa.free(head);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = body }});
    defer fake.deinit();

    try testing.expectEqual(Outcome.installed, refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir));

    const written = try installedText(gpa, io, data_dir, org.file_name);
    defer gpa.free(written);
    try testing.expectEqualStrings(body, written);

    const signature = try installedText(gpa, io, data_dir, org.signature_file_name);
    defer gpa.free(signature);
    try testing.expect(std.mem.startsWith(u8, signature, "org-2026-01:"));
}

test "a bundle signed by another key is not installed, and the installed copy is left alone" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    // The key the platform publishes, and the key that actually signed.
    const published = try Ed25519.KeyPair.generateDeterministic(@splat(1));
    const signer = try Ed25519.KeyPair.generateDeterministic(@splat(2));
    const key = try base64Of(gpa, &published.public_key.toBytes());
    defer gpa.free(key);
    try platform.recordKeys(gpa, io, data_dir, a_platform, &.{
        .{ .id = "org-2026-01", .public_key = key },
    }, null);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const kept = try bundleBody(gpa, issuer, nowMs(io) - 1_000);
    defer gpa.free(kept);
    try install(gpa, io, data_dir, .{ .body = try arena.dupeSentinel(u8, kept, 0), .signature = "org-2026-01:old" });

    const body = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(body);
    const head = try signedHead(gpa, signer, "org-2026-01", body);
    defer gpa.free(head);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = body }});
    defer fake.deinit();
    _ = refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir);

    try testing.expect(std.mem.indexOf(u8, said.err(), "not signed by the key it names") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "keeps binding this session") != null);

    const written = try installedText(gpa, io, data_dir, org.file_name);
    defer gpa.free(written);
    try testing.expectEqualStrings(kept, written);
}

test "a bundle issued for another organization is refused" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(3));
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try platform.recordKeys(gpa, io, data_dir, a_platform, &.{
        .{ .id = "org-2026-01", .public_key = key },
    }, null);

    // Signed by the right key, and issued by an organization this machine
    // never logged in to.
    const body = try bundleBody(gpa, a_platform ++ "/orgs/11111111-2222-3333-4444-555555555555", nowMs(io));
    defer gpa.free(body);
    const head = try signedHead(gpa, pair, "org-2026-01", body);
    defer gpa.free(head);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = body }});
    defer fake.deinit();
    _ = refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir);

    try testing.expect(std.mem.indexOf(u8, said.err(), "names another organization") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "no org policy") != null);
    try testing.expectError(error.FileNotFound, installedText(gpa, io, data_dir, org.file_name));
}

test "an older bundle does not take the place of the one installed" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(4));
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try platform.recordKeys(gpa, io, data_dir, a_platform, &.{
        .{ .id = "org-2026-01", .public_key = key },
    }, null);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const current = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(current);
    try install(gpa, io, data_dir, .{ .body = try arena.dupeSentinel(u8, current, 0), .signature = "org-2026-01:now" });

    const older = try bundleBody(gpa, issuer, nowMs(io) - 1_000);
    defer gpa.free(older);
    const head = try signedHead(gpa, pair, "org-2026-01", older);
    defer gpa.free(head);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = older }});
    defer fake.deinit();
    _ = refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir);

    try testing.expect(std.mem.indexOf(u8, said.err(), "older than the one installed") != null);

    const written = try installedText(gpa, io, data_dir, org.file_name);
    defer gpa.free(written);
    try testing.expectEqualStrings(current, written);
}

test "the very same bundle is read as current and written again for nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(5));
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try platform.recordKeys(gpa, io, data_dir, a_platform, &.{
        .{ .id = "org-2026-01", .public_key = key },
    }, null);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const body = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(body);
    try install(gpa, io, data_dir, .{ .body = try arena.dupeSentinel(u8, body, 0), .signature = "org-2026-01:same" });

    const head = try signedHead(gpa, pair, "org-2026-01", body);
    defer gpa.free(head);
    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = body }});
    defer fake.deinit();

    try testing.expectEqual(
        Outcome.already_current,
        refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir),
    );
    try testing.expectEqualStrings("", said.err());
}

test "a key id this machine never saw is fetched once, and a bundle naming no key is refused" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(6));
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const body = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(body);
    const head = try signedHead(gpa, pair, "org-2026-02", body);
    defer gpa.free(head);

    const list = try std.fmt.allocPrint(
        gpa,
        "{{\"keys\":[{{\"id\":\"org-2026-02\",\"public_key\":\"{s}\"}}]}}",
        .{key},
    );
    defer gpa.free(list);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{
        .{ .head = head, .body = body },
        .{ .body = list },
    });
    defer fake.deinit();

    try testing.expectEqual(Outcome.installed, refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir));
    try testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try testing.expectEqualStrings(a_platform ++ "/api/v1/bundle-keys", fake.sent.items[1].url);

    // The list was stored, so the next session asks for the bundle alone.
    var again = oauth.testing.FakeTransport.init(gpa, &.{.{ .head = head, .body = body }});
    defer again.deinit();
    _ = refreshWith(arena, gpa, io, again.transport(), secrets, data_dir);
    try testing.expectEqual(@as(usize, 1), again.sent.items.len);

    // A key nobody publishes is refused after that one read of the list.
    const unknown = try signedHead(gpa, pair, "org-2026-09", body);
    defer gpa.free(unknown);
    var missing = oauth.testing.FakeTransport.init(gpa, &.{
        .{ .head = unknown, .body = body },
        .{ .body = list },
    });
    defer missing.deinit();
    _ = refreshWith(arena, gpa, io, missing.transport(), secrets, data_dir);
    try testing.expect(std.mem.indexOf(u8, said.err(), "does not publish") != null);
}

test "an organization with no policy changes nothing, and no login fetches nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();

    var quiet = oauth.testing.FakeTransport.init(gpa, &.{});
    defer quiet.deinit();
    try testing.expectEqual(
        Outcome.no_login,
        refreshWith(arena, gpa, io, quiet.transport(), secrets, data_dir),
    );
    try testing.expectEqual(@as(usize, 0), quiet.sent.items.len);
    try testing.expectEqualStrings("", said.err());

    try aLogin(gpa, io, secrets, data_dir);
    var empty = oauth.testing.FakeTransport.init(gpa, &.{.{ .status = 204, .body = "" }});
    defer empty.deinit();
    try testing.expectEqual(
        Outcome.none,
        refreshWith(arena, gpa, io, empty.transport(), secrets, data_dir),
    );
    try testing.expectError(error.FileNotFound, installedText(gpa, io, data_dir, org.file_name));
    try testing.expectEqualStrings("", said.err());
}

test "a dead login says so, and a session with nothing installed runs unbound" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    var dead = oauth.testing.FakeTransport.init(gpa, &.{.{
        .status = 401,
        .body = "{\"error\":\"invalid_token\"}",
    }});
    defer dead.deinit();
    _ = refreshWith(arena, gpa, io, dead.transport(), secrets, data_dir);

    try testing.expect(std.mem.indexOf(u8, said.err(), "no longer valid") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "under no org policy") != null);
}

test "two platform logins fetch nothing, because one installation holds one org policy" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();

    try platform.record(gpa, io, data_dir, .{
        .platform_url = a_platform,
        .org = an_org,
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 1,
    }, null);
    try platform.record(gpa, io, data_dir, .{
        .platform_url = "https://other.example",
        .org = "11111111-2222-3333-4444-555555555555",
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 2,
    }, null);

    var quiet = oauth.testing.FakeTransport.init(gpa, &.{});
    defer quiet.deinit();
    try testing.expectEqual(
        Outcome.many_logins,
        refreshWith(arena, gpa, io, quiet.transport(), secrets, data_dir),
    );
    try testing.expectEqual(@as(usize, 0), quiet.sent.items.len);
    try testing.expect(std.mem.indexOf(u8, said.err(), "2 platform logins") != null);
}

test "a platform with no signing key configured answers 503, and the session keeps what it has" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const kept = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(kept);
    try install(gpa, io, data_dir, .{ .body = try arena.dupeSentinel(u8, kept, 0), .signature = "org-2026-01:x" });

    var unconfigured = oauth.testing.FakeTransport.init(gpa, &.{.{ .status = 503, .body = "" }});
    defer unconfigured.deinit();
    try testing.expectEqual(
        Outcome.failed,
        refreshWith(arena, gpa, io, unconfigured.transport(), secrets, data_dir),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "keeps binding this session") != null);

    const written = try installedText(gpa, io, data_dir, org.file_name);
    defer gpa.free(written);
    try testing.expectEqualStrings(kept, written);
}

test "an empty published key list refuses a bundle rather than trusting it" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(8));
    const issuer = try anIssuer(gpa);
    defer gpa.free(issuer);
    const body = try bundleBody(gpa, issuer, nowMs(io));
    defer gpa.free(body);
    const head = try signedHead(gpa, pair, "org-2026-01", body);
    defer gpa.free(head);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{
        .{ .head = head, .body = body },
        .{ .body = "{\"keys\":[]}" },
    });
    defer fake.deinit();

    try testing.expectEqual(Outcome.failed, refreshWith(arena, gpa, io, fake.transport(), secrets, data_dir));
    try testing.expect(std.mem.indexOf(u8, said.err(), "does not publish") != null);
    try testing.expectError(error.FileNotFound, installedText(gpa, io, data_dir, org.file_name));
}

/// A login, an org policy bound, and a key, which is the one state that signs.
fn aSigningSetUp(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    arena: std.mem.Allocator,
) !std.crypto.sign.Ed25519.KeyPair {
    try aLogin(gpa, io, secrets, data_dir);
    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(21));

    const line = try chock_broker.sshsig.publicKeyLine(gpa, pair.public_key);
    defer gpa.free(line);
    var secret: [Ed25519.SecretKey.encoded_length]u8 = pair.secret_key.toBytes();
    const encoder = std.base64.standard.Encoder;
    const encoded = try arena.alloc(u8, encoder.calcSize(secret.len));
    _ = encoder.encode(encoded, &secret);

    try platform.saveCommitKey(gpa, io, secrets, an_org, .{
        .secret_key = encoded,
        .public_key = line,
    }, null);
    return pair;
}

const a_signer = "{\"name\":\"Ross\",\"email\":\"0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e@platform.example\"}";

test "a bound policy, a key and a signer give the material a commit is signed with" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    const pair = try aSigningSetUp(gpa, io, secrets, data_dir, arena);

    var fake = oauth.testing.FakeTransport.init(gpa, &.{.{ .body = a_signer }});
    defer fake.deinit();

    const resolved = signingWith(arena, gpa, io, fake.transport(), secrets, data_dir).?;
    try testing.expectEqualStrings("Ross", resolved.material.name);
    try testing.expectEqualStrings(
        "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e@platform.example",
        resolved.material.email,
    );
    // The identity a commit carries is the same pair, so the signer and the
    // committer cannot drift apart.
    try testing.expectEqualStrings(resolved.material.name, resolved.identity.name);
    try testing.expectEqualStrings(resolved.material.email, resolved.identity.email);

    // The key that came back is the stored one, which is what the platform
    // registered.
    try testing.expectEqualSlices(
        u8,
        &pair.public_key.toBytes(),
        &resolved.material.pair.public_key.toBytes(),
    );
    try testing.expectEqualStrings("", said.err());
}

test "an unbound policy signs nothing and asks the platform nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    _ = try aSigningSetUp(gpa, io, secrets, data_dir, arena);

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try testing.expectEqual(
        @as(?Signing, null),
        signing(arena, gpa, io, &env, secrets, data_dir, false),
    );
    try testing.expectEqualStrings("", said.err());
}

test "no key on this machine says so once and lets the session run" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);

    var quiet = oauth.testing.FakeTransport.init(gpa, &.{});
    defer quiet.deinit();
    try testing.expectEqual(
        @as(?Signing, null),
        signingWith(arena, gpa, io, quiet.transport(), secrets, data_dir),
    );
    try testing.expectEqual(@as(usize, 0), quiet.sent.items.len);
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no commit signing key") != null);
}

test "a platform with no key registered for this login says so once" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    _ = try aSigningSetUp(gpa, io, secrets, data_dir, arena);

    var none = oauth.testing.FakeTransport.init(gpa, &.{.{ .status = 404, .body = "{}" }});
    defer none.deinit();
    try testing.expectEqual(
        @as(?Signing, null),
        signingWith(arena, gpa, io, none.transport(), secrets, data_dir),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no signing key for this login") != null);
}

test "a platform that will not answer says so once and signs nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    _ = try aSigningSetUp(gpa, io, secrets, data_dir, arena);

    var broken = oauth.testing.FakeTransport.init(gpa, &.{.{ .status = 503, .body = "" }});
    defer broken.deinit();
    try testing.expectEqual(
        @as(?Signing, null),
        signingWith(arena, gpa, io, broken.transport(), secrets, data_dir),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "would not say who to sign as") != null);
}

test "a stored key that is not a key is reported and signs nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var memory: MemorySecrets = .{};
    defer memory.deinit(gpa);
    const secrets = memory.secrets();
    try aLogin(gpa, io, secrets, data_dir);
    try platform.saveCommitKey(gpa, io, secrets, an_org, .{
        .secret_key = "AAAA",
        .public_key = "ssh-ed25519 AAAA",
    }, null);

    var quiet = oauth.testing.FakeTransport.init(gpa, &.{});
    defer quiet.deinit();
    try testing.expectEqual(
        @as(?Signing, null),
        signingWith(arena, gpa, io, quiet.transport(), secrets, data_dir),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "CommitKeyNotValid") != null);
}
