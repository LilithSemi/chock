//! The credential a Chock platform login leaves at rest, the index of logins,
//! and the lock a renewal holds.
//!
//! The flows run in the binary, the same split `mcp_oauth` follows. This file
//! holds no HTTP and no OAuth: it is the shape on disk and the order of writes.

const std = @import("std");
const lock = @import("lock.zig");
const store = @import("store.zig");

pub const name_prefix = store.reserved_prefix ++ "platform:";

/// The platform refuses every other client id.
pub const client_id = "chock";

/// Where the API sits under the platform url the person gave.
pub const api_path = "/api/v1";

pub const index_file_name = "platforms.zon";

pub const index_lock_name = "platforms.lock";

pub const max_index_bytes: usize = 256 * 1024;

/// A renewal holds its lock across one token call, so the wait outlasts the
/// call. The index lock keeps its own short wait, because nothing holds it
/// across the network.
pub const renewal_wait_ns: u64 = 30 * std.time.ns_per_s;

/// Renew this long before the access token expires, so a request that starts
/// inside the window still arrives with a token the platform accepts.
pub const renewal_margin_s: i64 = 60;

/// Who the credential speaks for. The platform says which in its `/self`
/// answer, and an ephemeral login gets no refresh token.
pub const Subject = enum { person, machine, ephemeral };

/// An org uuid names the secret and a lock file, so its shape is checked
/// before either is built.
pub fn orgIsAcceptable(org: []const u8) bool {
    if (org.len != 36) return false;
    for (org, 0..) |c, at| {
        const want_dash = at == 8 or at == 13 or at == 18 or at == 23;
        if (want_dash) {
            if (c != '-') return false;
        } else if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub const NameError = error{ OutOfMemory, OrgNotAcceptable };

pub fn keyName(gpa: std.mem.Allocator, org: []const u8) NameError![]u8 {
    if (!orgIsAcceptable(org)) return error.OrgNotAcceptable;
    return std.mem.concat(gpa, u8, &.{ name_prefix, org });
}

pub const Error = store.Error || error{ OrgNotAcceptable, CredentialNotValid };

/// What `forget` can report. A store that cannot delete is one of them.
pub const ForgetError = Error || error{StoreCannotRemove};

pub const Credential = struct {
    kind: []const u8 = kind_value,
    version: u32 = 1,
    platform_url: []const u8,
    org: []const u8,
    subject: []const u8,
    subject_kind: Subject,
    access_token: []const u8,
    /// Empty for an ephemeral login, which the platform gives no refresh token.
    refresh_token: []const u8 = "",
    token_type: []const u8,
    expires_at: i64,

    pub const kind_value = "platform_login";

    pub fn serialize(self: Credential, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return std.json.Stringify.valueAlloc(allocator, self, .{});
    }

    /// The stored credential with a renewed token set written into it. Who the
    /// credential speaks for cannot change in a renewal.
    pub fn renewed(self: Credential, token: Renewed) Credential {
        return .{
            .platform_url = self.platform_url,
            .org = self.org,
            .subject = self.subject,
            .subject_kind = self.subject_kind,
            .access_token = token.access_token,
            .refresh_token = token.refresh_token orelse self.refresh_token,
            .token_type = token.token_type,
            .expires_at = token.expires_at,
        };
    }

    /// True when the access token is gone or goes within the margin. A login
    /// with no refresh token can only be made again, so it never renews.
    pub fn needsRenewal(self: Credential, now_s: i64) bool {
        if (self.refresh_token.len == 0) return false;
        return now_s + renewal_margin_s >= self.expires_at;
    }
};

/// What a token response gives. A field the platform left out keeps the value
/// the credential already holds.
pub const Renewed = struct {
    access_token: []const u8,
    token_type: []const u8,
    expires_at: i64,
    refresh_token: ?[]const u8 = null,
};

/// A credential read back from the store. `deinit` wipes the bytes it came in.
pub const Loaded = struct {
    gpa: std.mem.Allocator,
    bytes: []u8,
    parsed: std.json.Parsed(Credential),

    pub fn value(self: Loaded) Credential {
        return self.parsed.value;
    }

    pub fn deinit(self: *Loaded) void {
        // A token with a JSON escape in it was copied into the parse arena,
        // which frees without wiping, so those copies are wiped by hand.
        self.wipeCopies();
        self.parsed.deinit();
        std.crypto.secureZero(u8, self.bytes);
        self.gpa.free(self.bytes);
        self.* = undefined;
    }

    fn wipeCopies(self: Loaded) void {
        const held = self.parsed.value;
        for ([_][]const u8{ held.access_token, held.refresh_token }) |text| {
            const start = @intFromPtr(text.ptr);
            const base = @intFromPtr(self.bytes.ptr);
            if (start < base or start >= base + self.bytes.len) {
                std.crypto.secureZero(u8, @constCast(text));
            }
        }
    }
};

pub fn load(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) Error!?Loaded {
    const key = try keyName(gpa, org);
    defer gpa.free(key);

    const bytes = try secrets.get(gpa, io, key, diag) orelse return null;
    errdefer {
        std.crypto.secureZero(u8, bytes);
        gpa.free(bytes);
    }
    const parsed = std.json.parseFromSlice(Credential, gpa, bytes, .{
        .ignore_unknown_fields = false,
        .allocate = .alloc_if_needed,
    }) catch return error.CredentialNotValid;
    errdefer parsed.deinit();
    if (!std.mem.eql(u8, parsed.value.kind, Credential.kind_value)) return error.CredentialNotValid;
    if (!std.mem.eql(u8, parsed.value.org, org)) return error.CredentialNotValid;

    return .{ .gpa = gpa, .bytes = bytes, .parsed = parsed };
}

/// Writes the credential, then the index entry. A value with no entry reads
/// back as nobody being logged in, and an entry with no value is the corrupt
/// case `load` reports, so the value goes first.
pub fn save(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    data_dir: []const u8,
    credential: Credential,
    diag: ?*?store.Diagnostic,
) Error!void {
    const key = try keyName(gpa, credential.org);
    defer gpa.free(key);

    const text = try credential.serialize(gpa);
    defer {
        std.crypto.secureZero(u8, text);
        gpa.free(text);
    }

    try store.ensureDir(io, data_dir, diag);
    try secrets.put(gpa, io, key, text, diag);
    try record(gpa, io, data_dir, .{
        .platform_url = credential.platform_url,
        .org = credential.org,
        .subject = credential.subject,
        .subject_kind = credential.subject_kind,
        .stored_ms = std.Io.Timestamp.now(io, .real).toMilliseconds(),
    }, diag);
}

/// Drops the index entry, then the stored credential. The reverse of `save`,
/// and in the reverse order: an entry with no value is the corrupt case
/// `load` reports, so the entry goes first and a stop in between reads back
/// as nobody being logged in.
///
/// A store that cannot delete still loses its entry, and the error says the
/// value is still there, because the caller has already revoked it.
pub fn forget(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    data_dir: []const u8,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) ForgetError!void {
    const key = try keyName(gpa, org);
    defer gpa.free(key);

    try forgetEntry(gpa, io, data_dir, org, diag);
    try secrets.remove(gpa, io, key, diag);
}

/// Takes the index entry for this org out of the index, under the index lock.
fn forgetEntry(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) Error!void {
    var held = try store.takeStoreLock(gpa, io, data_dir, index_lock_name, diag);
    defer held.release(io);

    var logins = try read(gpa, io, data_dir, diag);
    defer logins.deinit();

    var list: std.ArrayList(IndexEntry) = .empty;
    defer list.deinit(gpa);
    for (logins.entries()) |existing| {
        if (std.mem.eql(u8, existing.org, org)) continue;
        try list.append(gpa, existing);
    }
    if (list.items.len == logins.entries().len) return;

    const text = try store.serializeZon(gpa, IndexFile{ .logins = list.items });
    defer gpa.free(text);

    const path = try std.fs.path.join(gpa, &.{ data_dir, index_file_name });
    defer gpa.free(path);
    try store.writePrivateFile(gpa, io, path, text, diag);
}

pub const IndexEntry = struct {
    platform_url: []const u8,
    org: []const u8,
    subject: []const u8,
    subject_kind: Subject,
    stored_ms: i64,
};

const IndexFile = struct {
    version: u32 = 1,
    logins: []const IndexEntry = &.{},
};

/// The logins a person holds. One login covers one org, and two logins on one
/// platform are two entries.
pub const Logins = struct {
    file: IndexFile,
    /// Set only when `file` was parsed rather than defaulted; backs its slices.
    arena: ?std.heap.ArenaAllocator = null,

    pub fn deinit(self: *Logins) void {
        if (self.arena) |*a| a.deinit();
        self.* = undefined;
    }

    pub fn entries(self: *const Logins) []const IndexEntry {
        return self.file.logins;
    }

    pub fn find(self: *const Logins, platform_url: []const u8, org: []const u8) ?IndexEntry {
        for (self.file.logins) |entry| {
            if (std.mem.eql(u8, entry.platform_url, platform_url) and
                std.mem.eql(u8, entry.org, org)) return entry;
        }
        return null;
    }

    /// The first login on this platform. A person with two orgs there must say
    /// which org, and this answers the one that was stored first.
    pub fn onPlatform(self: *const Logins, platform_url: []const u8) ?IndexEntry {
        for (self.file.logins) |entry| {
            if (std.mem.eql(u8, entry.platform_url, platform_url)) return entry;
        }
        return null;
    }
};

pub fn read(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    diag: ?*?store.Diagnostic,
) Error!Logins {
    const path = try std.fs.path.join(gpa, &.{ data_dir, index_file_name });
    defer gpa.free(path);

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        gpa,
        .limited(max_index_bytes),
        .of(u8),
        0,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound, error.NotDir => return .{ .file = .{} },
        else => {
            if (store.wantsDiagnostic(diag)) {
                _ = store.note(diag, .{ .index_unreadable = .{
                    .path = try gpa.dupe(u8, path),
                    .err = err,
                } });
            }
            return error.StoreUnreadable;
        },
    };
    defer gpa.free(source);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    var arena_owned = true;
    errdefer if (arena_owned) arena.deinit();

    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const file = std.zon.parse.fromSlice(IndexFile, .{
        .gpa = gpa,
        .arena = arena.allocator(),
        .source = source,
        .diagnostics = &diagnostics,
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => {
            if (store.wantsDiagnostic(diag)) {
                const path_copy = try gpa.dupe(u8, path);
                if (store.note(diag, .{ .index_not_valid = .{
                    .path = path_copy,
                    .zon = .{ .arena = arena, .diag = diagnostics },
                } })) {
                    arena_owned = false;
                } else {
                    gpa.free(path_copy);
                }
            }
            return error.StoreCorrupt;
        },
    };
    return .{ .file = file, .arena = arena };
}

/// Puts one entry in the index, replacing the entry for the same platform and
/// org. The lock spans the read and the write, so two logins at once cannot
/// each write back a file missing the other.
pub fn record(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    entry: IndexEntry,
    diag: ?*?store.Diagnostic,
) Error!void {
    var held = try store.takeStoreLock(gpa, io, data_dir, index_lock_name, diag);
    defer held.release(io);

    var logins = try read(gpa, io, data_dir, diag);
    defer logins.deinit();

    var list: std.ArrayList(IndexEntry) = .empty;
    defer list.deinit(gpa);
    for (logins.entries()) |existing| {
        if (std.mem.eql(u8, existing.platform_url, entry.platform_url) and
            std.mem.eql(u8, existing.org, entry.org)) continue;
        try list.append(gpa, existing);
    }
    try list.append(gpa, entry);

    const text = try store.serializeZon(gpa, IndexFile{ .logins = list.items });
    defer gpa.free(text);

    const path = try std.fs.path.join(gpa, &.{ data_dir, index_file_name });
    defer gpa.free(path);
    try store.writePrivateFile(gpa, io, path, text, diag);
}

/// The lock a renewal holds, from reading the stored credential to writing the
/// new one. The platform revokes a login when a refresh token is presented
/// after a newer one was used, so a renewal must be the only one for this
/// login: take this, read the credential again, and send nothing if what is
/// stored is already fresh. A caller that loses the race finds a new token and
/// must never present the one it started with.
pub fn lockRenewal(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) Error!lock.Held {
    if (!orgIsAcceptable(org)) return error.OrgNotAcceptable;
    const name = try std.fmt.allocPrint(gpa, "platform-{s}.lock", .{org});
    defer gpa.free(name);

    try store.ensureDir(io, data_dir, diag);
    switch (lock.take(io, data_dir, name, .{ .wait_ns = renewal_wait_ns })) {
        .held => |held| return held,
        .busy => |seconds| {
            _ = store.note(diag, .{ .store_is_busy = .{ .file = index_lock_name, .seconds = seconds } });
            return error.StoreUnwritable;
        },
        .unusable => |err| {
            if (store.wantsDiagnostic(diag)) {
                const path = try std.fs.path.join(gpa, &.{ data_dir, name });
                if (!store.note(diag, .{ .store_lock_unusable = .{ .path = path, .err = err } })) gpa.free(path);
            }
            return error.StoreUnwritable;
        },
    }
}

/// The name the signing key of one login is stored under. It sits beside the
/// credential and under the same reserved prefix, so nothing a project
/// declares can name it.
pub fn commitKeyName(gpa: std.mem.Allocator, org: []const u8) NameError![]u8 {
    if (!orgIsAcceptable(org)) return error.OrgNotAcceptable;
    return std.mem.concat(gpa, u8, &.{ name_prefix, org, ":signing" });
}

/// The key one login signs its commits with.
///
/// Both halves are kept, because the public half is what the platform
/// registered and what goes in a signature envelope, and keeping it costs
/// nothing next to deriving it on every read.
pub const CommitKey = struct {
    /// Standard base64 of the 64 secret bytes, the way `std.crypto` holds
    /// them, which carry the seed and the public half.
    secret_key: []const u8,
    /// The `ssh-ed25519 <base64>` line, as the platform holds it.
    public_key: []const u8,

    pub fn serialize(self: CommitKey, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return std.json.Stringify.valueAlloc(allocator, self, .{});
    }
};

/// A commit key held in memory, with the secret wiped on the way out.
pub const HeldCommitKey = struct {
    gpa: std.mem.Allocator,
    bytes: []u8,
    parsed: std.json.Parsed(CommitKey),

    pub fn value(self: HeldCommitKey) CommitKey {
        return self.parsed.value;
    }

    pub fn deinit(self: *HeldCommitKey) void {
        std.crypto.secureZero(u8, self.bytes);
        self.gpa.free(self.bytes);
        self.parsed.deinit();
        self.* = undefined;
    }
};

/// Reads the commit key of one login, or null when the login has none.
pub fn loadCommitKey(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) Error!?HeldCommitKey {
    const name = try commitKeyName(gpa, org);
    defer gpa.free(name);

    const bytes = try secrets.get(gpa, io, name, diag) orelse return null;
    errdefer {
        std.crypto.secureZero(u8, bytes);
        gpa.free(bytes);
    }
    const parsed = std.json.parseFromSlice(CommitKey, gpa, bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_if_needed,
    }) catch return error.CredentialNotValid;
    return .{ .gpa = gpa, .bytes = bytes, .parsed = parsed };
}

/// Stores the signing key of one login, in place of any key already there.
pub fn saveCommitKey(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    org: []const u8,
    key: CommitKey,
    diag: ?*?store.Diagnostic,
) Error!void {
    const name = try commitKeyName(gpa, org);
    defer gpa.free(name);

    const text = try key.serialize(gpa);
    defer {
        std.crypto.secureZero(u8, text);
        gpa.free(text);
    }
    try secrets.put(gpa, io, name, text, diag);
}

/// Deletes the signing key of one login. A login with no key is not a fault,
/// so a logout that runs twice ends the same way.
pub fn forgetCommitKey(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: store.Secrets,
    org: []const u8,
    diag: ?*?store.Diagnostic,
) ForgetError!void {
    const name = try commitKeyName(gpa, org);
    defer gpa.free(name);
    try secrets.remove(gpa, io, name, diag);
}

pub const keys_file_name = "platform-keys.zon";

pub const keys_lock_name = "platform-keys.lock";

pub const max_keys_bytes: usize = 64 * 1024;

/// A key the platform publishes for the bundles it signs. It is public, so it
/// sits in a file beside the index and never in the secret store.
pub const SigningKey = struct {
    id: []const u8,
    /// Standard base64 of the 32 Ed25519 bytes, the way the platform serves
    /// it and the way a signature check reads it.
    public_key: []const u8,
};

const KeysEntry = struct {
    platform_url: []const u8,
    keys: []const SigningKey = &.{},
};

const KeysFile = struct {
    version: u32 = 1,
    platforms: []const KeysEntry = &.{},
};

/// The signing keys this machine knows, for every platform it logged in to.
pub const Keys = struct {
    file: KeysFile,
    /// Set only when `file` was parsed rather than defaulted; backs its slices.
    arena: ?std.heap.ArenaAllocator = null,

    pub fn deinit(self: *Keys) void {
        if (self.arena) |*a| a.deinit();
        self.* = undefined;
    }

    pub fn forPlatform(self: *const Keys, platform_url: []const u8) []const SigningKey {
        for (self.file.platforms) |entry| {
            if (std.mem.eql(u8, entry.platform_url, platform_url)) return entry.keys;
        }
        return &.{};
    }

    pub fn find(self: *const Keys, platform_url: []const u8, id: []const u8) ?SigningKey {
        for (self.forPlatform(platform_url)) |key| {
            if (std.mem.eql(u8, key.id, id)) return key;
        }
        return null;
    }
};

pub fn readKeys(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    diag: ?*?store.Diagnostic,
) Error!Keys {
    const path = try std.fs.path.join(gpa, &.{ data_dir, keys_file_name });
    defer gpa.free(path);

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        gpa,
        .limited(max_keys_bytes),
        .of(u8),
        0,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound, error.NotDir => return .{ .file = .{} },
        else => {
            if (store.wantsDiagnostic(diag)) {
                _ = store.note(diag, .{ .index_unreadable = .{
                    .path = try gpa.dupe(u8, path),
                    .err = err,
                } });
            }
            return error.StoreUnreadable;
        },
    };
    defer gpa.free(source);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    var arena_owned = true;
    errdefer if (arena_owned) arena.deinit();

    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const file = std.zon.parse.fromSlice(KeysFile, .{
        .gpa = gpa,
        .arena = arena.allocator(),
        .source = source,
        .diagnostics = &diagnostics,
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => {
            if (store.wantsDiagnostic(diag)) {
                const path_copy = try gpa.dupe(u8, path);
                if (store.note(diag, .{ .index_not_valid = .{
                    .path = path_copy,
                    .zon = .{ .arena = arena, .diag = diagnostics },
                } })) {
                    arena_owned = false;
                } else {
                    gpa.free(path_copy);
                }
            }
            return error.StoreCorrupt;
        },
    };
    return .{ .file = file, .arena = arena };
}

/// Puts the key list for one platform in the file, in place of the list that
/// was there. The platform owns the list, so a key it no longer publishes is
/// dropped here too.
pub fn recordKeys(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    platform_url: []const u8,
    keys: []const SigningKey,
    diag: ?*?store.Diagnostic,
) Error!void {
    var held = try store.takeStoreLock(gpa, io, data_dir, keys_lock_name, diag);
    defer held.release(io);

    var known = try readKeys(gpa, io, data_dir, diag);
    defer known.deinit();

    var list: std.ArrayList(KeysEntry) = .empty;
    defer list.deinit(gpa);
    for (known.file.platforms) |existing| {
        if (std.mem.eql(u8, existing.platform_url, platform_url)) continue;
        try list.append(gpa, existing);
    }
    if (keys.len != 0) try list.append(gpa, .{ .platform_url = platform_url, .keys = keys });

    const text = try store.serializeZon(gpa, KeysFile{ .platforms = list.items });
    defer gpa.free(text);

    const path = try std.fs.path.join(gpa, &.{ data_dir, keys_file_name });
    defer gpa.free(path);
    try store.ensureDir(io, data_dir, diag);
    try store.writePrivateFile(gpa, io, path, text, diag);
}

const testing = std.testing;

const FakeSecrets = @import("test_secrets.zig").FakeSecrets;

fn aCredential() Credential {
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

fn dirOf(buffer: []u8, dir: std.Io.Dir) ![]const u8 {
    const length = try dir.realPath(testing.io, buffer);
    return buffer[0..length];
}

test "a saved login reads back, under a name built from the org" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    try save(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential(), null);
    try testing.expectEqualStrings(name_prefix ++ "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e", fake.last_name);

    var held = (try load(testing.allocator, testing.io, fake.secrets(), aCredential().org, null)).?;
    defer held.deinit();
    try testing.expectEqualStrings("chock_at_one", held.value().access_token);
    try testing.expectEqualStrings("chock_rt_one", held.value().refresh_token);
    try testing.expectEqual(Subject.person, held.value().subject_kind);
}

test "a login that was never saved reads back as null" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    try testing.expectEqual(
        @as(?Loaded, null),
        try load(testing.allocator, testing.io, fake.secrets(), aCredential().org, null),
    );
}

test "an org that is not a uuid is refused before a name is built" {
    try testing.expect(!orgIsAcceptable(""));
    try testing.expect(!orgIsAcceptable("work"));
    try testing.expect(!orgIsAcceptable("0b7c1f2e3a4d4b5c8d9e0f1a2b3c4d5e"));
    try testing.expect(!orgIsAcceptable("../../../etc/passwd0000000000000000000"));
    try testing.expect(orgIsAcceptable("0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e"));
    try testing.expectError(error.OrgNotAcceptable, keyName(testing.allocator, "work"));
}

test "an ordinary bearer secret stored under the same name is not read as a login" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    const key = try keyName(testing.allocator, aCredential().org);
    defer testing.allocator.free(key);

    try fake.secrets().put(testing.allocator, testing.io, key, "chock_at_bare", null);
    try testing.expectError(
        error.CredentialNotValid,
        load(testing.allocator, testing.io, fake.secrets(), aCredential().org, null),
    );
}

test "a login stored for one org is not read back for another" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    const other = "11111111-2222-3333-4444-555555555555";
    const key = try keyName(testing.allocator, other);
    defer testing.allocator.free(key);

    const text = try aCredential().serialize(testing.allocator);
    defer testing.allocator.free(text);
    try fake.secrets().put(testing.allocator, testing.io, key, text, null);
    try testing.expectError(
        error.CredentialNotValid,
        load(testing.allocator, testing.io, fake.secrets(), other, null),
    );
}

test "the index holds one entry for each org, and a second login on one platform is its own entry" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    const first = aCredential();
    var second = aCredential();
    second.org = "11111111-2222-3333-4444-555555555555";
    second.subject = "ross-two";

    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    try save(testing.allocator, testing.io, fake.secrets(), data_dir, first, null);
    try save(testing.allocator, testing.io, fake.secrets(), data_dir, second, null);
    // The same org again replaces its entry rather than adding one.
    try save(testing.allocator, testing.io, fake.secrets(), data_dir, first, null);

    var logins = try read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(@as(usize, 2), logins.entries().len);
    try testing.expectEqualStrings("ross", logins.find(first.platform_url, first.org).?.subject);
    try testing.expectEqualStrings("ross-two", logins.find(second.platform_url, second.org).?.subject);
    try testing.expect(logins.onPlatform("https://platform.example") != null);
    try testing.expect(logins.onPlatform("https://other.example") == null);
}

test "an index that was never written reads back empty" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var logins = try read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(@as(usize, 0), logins.entries().len);
}

test "a renewal keeps who the credential speaks for, and what the platform did not send" {
    const stored = aCredential();
    const quiet = stored.renewed(.{
        .access_token = "chock_at_two",
        .token_type = "Bearer",
        .expires_at = 20_000,
    });
    try testing.expectEqualStrings("chock_rt_one", quiet.refresh_token);
    try testing.expectEqualStrings("ross", quiet.subject);
    try testing.expectEqual(Subject.person, quiet.subject_kind);
    try testing.expectEqualStrings(Credential.kind_value, quiet.kind);

    const paired = stored.renewed(.{
        .access_token = "chock_at_two",
        .token_type = "Bearer",
        .expires_at = 20_000,
        .refresh_token = "chock_rt_two",
    });
    try testing.expectEqualStrings("chock_rt_two", paired.refresh_token);
}

test "renewal starts a margin before the token expires, and never for an ephemeral login" {
    const held = aCredential();
    try testing.expect(!held.needsRenewal(10_000 - renewal_margin_s - 1));
    try testing.expect(held.needsRenewal(10_000 - renewal_margin_s));
    try testing.expect(held.needsRenewal(10_001));

    var ephemeral = aCredential();
    ephemeral.subject_kind = .ephemeral;
    ephemeral.refresh_token = "";
    try testing.expect(!ephemeral.needsRenewal(10_001));
}

test "a second renewal of one login waits, and a renewal of another org does not" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    const org = aCredential().org;
    var first = try lockRenewal(testing.allocator, testing.io, data_dir, org, null);

    var other = try lockRenewal(
        testing.allocator,
        testing.io,
        data_dir,
        "11111111-2222-3333-4444-555555555555",
        null,
    );
    other.release(testing.io);

    var busy: ?store.Diagnostic = null;
    defer if (busy) |*d| d.deinit(testing.allocator);
    const path = try std.fs.path.join(testing.allocator, &.{ data_dir, "platform-0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e.lock" });
    defer testing.allocator.free(path);
    var file = try std.Io.Dir.cwd().openFile(testing.io, path, .{ .mode = .read_write });
    defer file.close(testing.io);
    try testing.expect(!try file.tryLock(testing.io, .exclusive));

    first.release(testing.io);
    try testing.expect(try file.tryLock(testing.io, .exclusive));
    file.unlock(testing.io);
}

test "name_prefix is reserved, so no provider instance can be stored over it" {
    try testing.expect(store.nameIsReserved(name_prefix));
}

test "forget drops the entry and the value, and says nothing when there is no login" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    try save(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential(), null);
    try forget(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential().org, null);

    try testing.expectEqual(
        @as(?Loaded, null),
        try load(testing.allocator, testing.io, fake.secrets(), aCredential().org, null),
    );
    var logins = try read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(@as(usize, 0), logins.entries().len);

    // Twice over is the same end state, so a logout that was interrupted can
    // be run again.
    try forget(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential().org, null);
}

test "forget leaves another org's login alone" {
    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    const other_org = "11111111-2222-4333-8444-555555555555";
    var second = aCredential();
    second.org = other_org;
    second.subject = "other";

    try save(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential(), null);
    try save(testing.allocator, testing.io, fake.secrets(), data_dir, second, null);
    try forget(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential().org, null);

    var kept = (try load(testing.allocator, testing.io, fake.secrets(), other_org, null)).?;
    defer kept.deinit();
    try testing.expectEqualStrings("other", kept.value().subject);

    var logins = try read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(@as(usize, 1), logins.entries().len);
    try testing.expectEqualStrings(other_org, logins.entries()[0].org);
}

test "a store that cannot delete still loses the index entry" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var fake = FakeSecrets{};
    defer fake.deinit(testing.allocator);
    try save(testing.allocator, testing.io, fake.secrets(), data_dir, aCredential(), null);

    // A store with no remove in its vtable, which is what SecretSpec is.
    var no_delete = NoDeleteSecrets{ .backing = &fake };
    try testing.expectError(
        error.StoreCannotRemove,
        forget(testing.allocator, testing.io, no_delete.secrets(), data_dir, aCredential().org, null),
    );

    var logins = try read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(@as(usize, 0), logins.entries().len);
}

/// A store that reads and writes but cannot delete, the way SecretSpec is.
const NoDeleteSecrets = struct {
    backing: *FakeSecrets,

    fn secrets(self: *NoDeleteSecrets) store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?store.Diagnostic,
    ) store.Error!?[]u8 {
        const self: *NoDeleteSecrets = @ptrCast(@alignCast(ptr));
        return self.backing.secrets().get(gpa, io, name, diag);
    }

    fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?store.Diagnostic,
    ) store.Error!void {
        const self: *NoDeleteSecrets = @ptrCast(@alignCast(ptr));
        return self.backing.secrets().put(gpa, io, name, value, diag);
    }
};

test "the signing keys of two platforms are kept apart, and a key is found by its id" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    try recordKeys(gpa, testing.io, data_dir, "https://platform.example", &.{
        .{ .id = "org-2026-01", .public_key = "AAAA" },
        .{ .id = "org-2026-02", .public_key = "BBBB" },
    }, null);
    try recordKeys(gpa, testing.io, data_dir, "https://other.example", &.{
        .{ .id = "org-2026-01", .public_key = "CCCC" },
    }, null);

    var keys = try readKeys(gpa, testing.io, data_dir, null);
    defer keys.deinit();
    try testing.expectEqual(@as(usize, 2), keys.forPlatform("https://platform.example").len);
    try testing.expectEqualStrings("BBBB", keys.find("https://platform.example", "org-2026-02").?.public_key);
    try testing.expectEqualStrings("CCCC", keys.find("https://other.example", "org-2026-01").?.public_key);
    try testing.expectEqual(@as(?SigningKey, null), keys.find("https://platform.example", "org-2026-03"));
    try testing.expectEqual(@as(usize, 0), keys.forPlatform("https://nobody.example").len);
}

test "a fresh list replaces the one before it, so a key the platform dropped is dropped here" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    try recordKeys(gpa, testing.io, data_dir, "https://platform.example", &.{
        .{ .id = "old", .public_key = "AAAA" },
    }, null);
    try recordKeys(gpa, testing.io, data_dir, "https://platform.example", &.{
        .{ .id = "new", .public_key = "BBBB" },
    }, null);

    var keys = try readKeys(gpa, testing.io, data_dir, null);
    defer keys.deinit();
    try testing.expectEqual(@as(usize, 1), keys.forPlatform("https://platform.example").len);
    try testing.expectEqual(@as(?SigningKey, null), keys.find("https://platform.example", "old"));
}

test "nothing recorded reads back as no keys at all" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var keys = try readKeys(gpa, testing.io, data_dir, null);
    defer keys.deinit();
    try testing.expectEqual(@as(usize, 0), keys.file.platforms.len);
    try testing.expectEqual(@as(usize, 0), keys.forPlatform("https://platform.example").len);
}

test "a signing key is stored beside its login, under the reserved prefix" {
    const gpa = testing.allocator;
    var fake = FakeSecrets{};
    defer fake.deinit(gpa);

    const org = "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e";
    const name = try commitKeyName(gpa, org);
    defer gpa.free(name);
    try testing.expectEqualStrings(name_prefix ++ "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e:signing", name);
    try testing.expect(store.nameIsReserved(name));

    // The credential and the signing key of one login are two names, so
    // neither read can return the other.
    const credential = try keyName(gpa, org);
    defer gpa.free(credential);
    try testing.expect(!std.mem.eql(u8, name, credential));

    try testing.expectEqual(
        @as(?HeldCommitKey, null),
        try loadCommitKey(gpa, testing.io, fake.secrets(), org, null),
    );

    try saveCommitKey(gpa, testing.io, fake.secrets(), org, .{
        .secret_key = "AAAA",
        .public_key = "ssh-ed25519 BBBB",
    }, null);

    var held = (try loadCommitKey(gpa, testing.io, fake.secrets(), org, null)).?;
    defer held.deinit();
    try testing.expectEqualStrings("AAAA", held.value().secret_key);
    try testing.expectEqualStrings("ssh-ed25519 BBBB", held.value().public_key);
}

test "a signing key is replaced, and dropped, without touching the credential" {
    const gpa = testing.allocator;
    var fake = FakeSecrets{};
    defer fake.deinit(gpa);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    const org = aCredential().org;
    try save(gpa, testing.io, fake.secrets(), data_dir, aCredential(), null);
    try saveCommitKey(gpa, testing.io, fake.secrets(), org, .{
        .secret_key = "first",
        .public_key = "ssh-ed25519 one",
    }, null);
    try saveCommitKey(gpa, testing.io, fake.secrets(), org, .{
        .secret_key = "second",
        .public_key = "ssh-ed25519 two",
    }, null);

    {
        var held = (try loadCommitKey(gpa, testing.io, fake.secrets(), org, null)).?;
        defer held.deinit();
        try testing.expectEqualStrings("second", held.value().secret_key);
    }

    try forgetCommitKey(gpa, testing.io, fake.secrets(), org, null);
    try testing.expectEqual(
        @as(?HeldCommitKey, null),
        try loadCommitKey(gpa, testing.io, fake.secrets(), org, null),
    );

    // The login itself is untouched by any of that.
    var login = (try load(gpa, testing.io, fake.secrets(), org, null)).?;
    defer login.deinit();
    try testing.expectEqualStrings("chock_at_one", login.value().access_token);
}

test "a signing key an org name could not own is refused before any store call" {
    const gpa = testing.allocator;
    try testing.expectError(error.OrgNotAcceptable, commitKeyName(gpa, "not-a-uuid"));
    try testing.expectError(error.OrgNotAcceptable, commitKeyName(gpa, ""));
}
