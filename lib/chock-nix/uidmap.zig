//! Whether this host can give a build its own uids. Without them nix runs as
//! one non-root uid, because nix refuses to build as root.

const std = @import("std");

const proc = @import("proc.zig");

const linux = std.os.linux;

const testing = std.testing;

/// The smallest range worth mapping. Below this the build user set has nothing
/// to draw on and the answer is the same as no range at all.
pub const min_range: u32 = 2;

pub const Range = struct { base: u32, count: u32 };

pub const Choice = union(enum) {
    /// The host has a subordinate uid range. The session starts a private daemon.
    daemon: Range,
    /// No daemon. Nix runs as one non-root uid and builders share it.
    single,
};

pub fn parseSubuid(text: []const u8, user: []const u8) ?Range {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next() orelse continue;
        if (!std.mem.eql(u8, name, user)) continue;
        const base_text = fields.next() orelse continue;
        const count_text = fields.next() orelse continue;
        const base = std.fmt.parseInt(u32, base_text, 10) catch continue;
        const count = std.fmt.parseInt(u32, count_text, 10) catch continue;
        if (count < min_range) continue;
        return .{ .base = base, .count = count };
    }
    return null;
}

/// What lets a helper change ids. A file carries one of these as a capability,
/// or it is setuid root instead.
pub const Capability = enum(u5) {
    setgid = 6,
    setuid = 7,
};

/// Whether a file capability really grants `want`. The effective flag has to be
/// on, because `newuidmap` does not raise a permitted capability itself.
pub fn capabilityHas(xattr: []const u8, want: Capability) bool {
    if (xattr.len < 8) return false;
    const magic = std.mem.readInt(u32, xattr[0..4], .little);
    if (magic & cap_effective == 0) return false;
    const permitted = std.mem.readInt(u32, xattr[4..8], .little);
    return permitted & (@as(u32, 1) << @backingInt(want)) != 0;
}

/// Whether a helper this process found can really map a range. A copy with
/// neither the bit nor the capability maps nothing, and a host can have both
/// kinds on its PATH at once.
pub fn helperIsPrivileged(mode: u32, owner: u32, xattr: []const u8, want: Capability) bool {
    if (owner == 0 and mode & setuid_bit != 0) return true;
    return capabilityHas(xattr, want);
}

const cap_effective: u32 = 1;
const setuid_bit: u32 = 0o4000;

/// The decision itself, with both of its inputs given. `choose` is the half
/// that reads them off the host.
pub fn chooseFrom(subuid: []const u8, user: []const u8, has_helper: bool) Choice {
    if (!has_helper) return .single;
    const range = parseSubuid(subuid, user) orelse return .single;
    return .{ .daemon = range };
}

/// Reads `/etc/subuid` and looks for a privileged `newuidmap` and `newgidmap`
/// on the host PATH. A range with no helper to apply it is not a range this
/// process can use, so anything missing gives `.single`.
pub fn choose(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    user: []const u8,
) std.mem.Allocator.Error!Choice {
    // Both, because a uid map without a gid map leaves the build half mapped.
    const helpers = try privilegedHelper(arena, io, env, "newuidmap", .setuid) and
        try privilegedHelper(arena, io, env, "newgidmap", .setgid);

    const subuid = std.Io.Dir.cwd().readFileAlloc(io, "/etc/subuid", arena, .limited(64 * 1024)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .single,
    };
    return chooseFrom(subuid, user, helpers);
}

fn privilegedHelper(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
    want: Capability,
) std.mem.Allocator.Error!bool {
    const path = proc.resolve(arena, io, env, name) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    const path_z = try arena.dupeSentinel(u8, path, 0);

    var stat: linux.Statx = undefined;
    const stat_rc = linux.statx(linux.AT.FDCWD, path_z.ptr, 0, .{ .MODE = true, .UID = true }, &stat);
    if (linux.errno(stat_rc) != .SUCCESS) return false;

    // An absent capability is the common answer, not a fault: a file either
    // carries one or it does not.
    var held: [64]u8 = undefined;
    const cap_rc = linux.getxattr(path_z.ptr, "security.capability", &held, held.len);
    const carried: []const u8 = if (linux.errno(cap_rc) == .SUCCESS) held[0..cap_rc] else "";

    return helperIsPrivileged(stat.mode, stat.uid, carried, want);
}

test "a range for this user is read, and another user's is not" {
    const text =
        \\alice:100000:65536
        \\ross:165536:65536
        \\
    ;
    const mine = parseSubuid(text, "ross").?;
    try testing.expectEqual(@as(u32, 165536), mine.base);
    try testing.expectEqual(@as(u32, 65536), mine.count);
    try testing.expectEqual(@as(?Range, null), parseSubuid(text, "bob"));
}

test "a malformed line is skipped and never read as a range" {
    try testing.expectEqual(@as(?Range, null), parseSubuid("ross:notanumber:65536\n", "ross"));
    try testing.expectEqual(@as(?Range, null), parseSubuid("ross:100000\n", "ross"));
    try testing.expectEqual(@as(?Range, null), parseSubuid("\n\n", "ross"));
}

test "a range too small for a build user set is not taken" {
    // One uid is the namespace's own root. A build user set needs more than
    // that, so a range of one is the same as no range.
    try testing.expectEqual(@as(?Range, null), parseSubuid("ross:100000:1\n", "ross"));
}

test "a range with no helper to apply it is not a range" {
    const text = "ross:100000:65536\n";
    try testing.expectEqual(Choice.single, chooseFrom(text, "ross", false));
    try testing.expectEqual(@as(u32, 100000), chooseFrom(text, "ross", true).daemon.base);
}

test "no range for this user means one uid, helper or not" {
    try testing.expectEqual(Choice.single, chooseFrom("alice:100000:65536\n", "ross", true));
    try testing.expectEqual(Choice.single, chooseFrom("", "ross", true));
}

test "a capability wrapper counts, and a plain copy of the same program does not" {
    // What `getfattr` prints for a NixOS newuidmap wrapper: revision 2 with the
    // effective flag, and CAP_SETUID with CAP_SETPCAP permitted. That host
    // carries no setuid bit at all, so the bit alone is not the question.
    const wrapper = [_]u8{ 0x01, 0x00, 0x00, 0x02, 0x80, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try testing.expect(helperIsPrivileged(0o555, 0, &wrapper, .setuid));

    // The copy in the shadow package, which sits on the same PATH and can map
    // nothing.
    try testing.expect(!helperIsPrivileged(0o555, 0, "", .setuid));

    // The traditional answer on another distribution.
    try testing.expect(helperIsPrivileged(0o4555, 0, "", .setuid));
    try testing.expect(!helperIsPrivileged(0o4555, 1000, "", .setuid));

    // That wrapper holds CAP_SETUID and CAP_SETPCAP, so newgidmap's capability
    // is not in it.
    try testing.expect(!helperIsPrivileged(0o555, 0, &wrapper, .setgid));
}

test "a permitted capability with no effective flag grants nothing" {
    const permitted_only = [_]u8{ 0x00, 0x00, 0x00, 0x02, 0x80, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try testing.expect(!capabilityHas(&permitted_only, .setuid));
    try testing.expect(!capabilityHas("", .setuid));
    try testing.expect(!capabilityHas(&[_]u8{ 0x01, 0x00, 0x00 }, .setuid));
}

test {
    // `choose` has no caller in this module, and a Zig function body is only
    // checked where it is referenced, so without this it never compiles.
    testing.refAllDecls(@This());
}
