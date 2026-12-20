//! A flake's inputs are fetched on the host, once, before anything evaluates.

const std = @import("std");

const fetch = @import("fetch.zig");
const provision = @import("provision.zig");

pub const Error = provision.Error;

pub const max_lock_bytes: usize = 4 << 20;

pub const max_nodes: usize = 1024;

pub const Unreadable = struct {
    input: []const u8,
    reference: []const u8,
    why: Why,

    pub const Why = enum {
        not_a_node,
        type_unknown,
        no_url,
        scheme_unknown,
        no_host,
        port_not_a_port,
    };
};

pub const Wants = union(enum) {
    hosts: []const fetch.Fetch,
    unreadable: Unreadable,
    not_a_lock: []const u8,
};

pub fn wantsOf(allocator: std.mem.Allocator, lock_bytes: []const u8) std.mem.Allocator.Error!Wants {
    if (lock_bytes.len > max_lock_bytes) return .{ .not_a_lock = "the lock file is too long to read" };

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, lock_bytes, .{}) catch
        return .{ .not_a_lock = "the lock file is not JSON" };
    defer parsed.deinit();

    if (parsed.value != .object) return .{ .not_a_lock = "the lock file is not an object" };
    const nodes_value = parsed.value.object.get("nodes") orelse
        return .{ .not_a_lock = "the lock file names no nodes" };
    if (nodes_value != .object) return .{ .not_a_lock = "the lock file names no nodes" };
    const nodes = nodes_value.object;
    if (nodes.count() > max_nodes) return .{ .not_a_lock = "the lock file holds more nodes than this reads" };

    const root_name = if (parsed.value.object.get("root")) |one|
        (if (one == .string) one.string else "root")
    else
        "root";

    var found: std.ArrayList(fetch.Fetch) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);

    var each = nodes.iterator();
    while (each.next()) |entry| {
        const name = entry.key_ptr.*;
        if (std.mem.eql(u8, name, root_name)) continue;

        const targets = switch (try targetsOf(allocator, name, entry.value_ptr.*)) {
            .targets => |list| list,
            .nothing => continue,
            .unreadable => |one| return .{ .unreadable = one },
        };
        for (targets) |one| {
            const key = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ one.host, one.port });
            if ((try seen.getOrPut(allocator, key)).found_existing) continue;
            try found.append(allocator, one);
        }
    }

    return .{ .hosts = try found.toOwnedSlice(allocator) };
}

const Targets = union(enum) {
    targets: []const fetch.Fetch,
    nothing,
    unreadable: Unreadable,
};

fn targetsOf(
    allocator: std.mem.Allocator,
    name: []const u8,
    node: std.json.Value,
) std.mem.Allocator.Error!Targets {
    if (node != .object) return .{ .unreadable = .{ .input = name, .reference = "", .why = .not_a_node } };
    const locked = node.object.get("locked") orelse
        return .{ .unreadable = .{ .input = name, .reference = "", .why = .not_a_node } };
    if (locked != .object) return .{ .unreadable = .{ .input = name, .reference = "", .why = .not_a_node } };

    const kind = stringOf(locked.object, "type") orelse
        return .{ .unreadable = .{ .input = name, .reference = "", .why = .not_a_node } };

    if (std.mem.eql(u8, kind, "path")) return .nothing;

    var forge_buffer: [2][]const u8 = undefined;
    if (forgeHosts(kind, stringOf(locked.object, "host"), &forge_buffer)) |hosts| {
        const list = try allocator.alloc(fetch.Fetch, hosts.len);
        for (hosts, list) |host, *slot| slot.* = .{
            .subject = try allocator.dupe(u8, name),
            .url = try std.fmt.allocPrint(allocator, "https://{s}", .{host}),
            .host = try allocator.dupe(u8, host),
            .port = 443,
        };
        return .{ .targets = list };
    }

    if (!fetchesByUrl(kind)) return .{
        .unreadable = .{ .input = name, .reference = try allocator.dupe(u8, kind), .why = .type_unknown },
    };

    const url = stringOf(locked.object, "url") orelse return .{
        .unreadable = .{ .input = name, .reference = try allocator.dupe(u8, kind), .why = .no_url },
    };
    const target = fetch.targetOf(url) catch |err| return .{ .unreadable = .{
        .input = name,
        .reference = try allocator.dupe(u8, url),
        .why = switch (err) {
            error.UrlSchemeUnknown => .scheme_unknown,
            error.UrlHasNoHost => .no_host,
            error.UrlPortNotAPort => .port_not_a_port,
        },
    } };

    const one = try allocator.alloc(fetch.Fetch, 1);
    one[0] = .{
        .subject = try allocator.dupe(u8, name),
        .url = try allocator.dupe(u8, url),
        .host = try allocator.dupe(u8, target.host),
        .port = target.port,
    };
    return .{ .targets = one };
}

fn forgeHosts(
    kind: []const u8,
    host: ?[]const u8,
    buffer: *[2][]const u8,
) ?[]const []const u8 {
    const github = std.mem.eql(u8, kind, "github");
    const gitlab = std.mem.eql(u8, kind, "gitlab");
    const sourcehut = std.mem.eql(u8, kind, "sourcehut");
    if (!github and !gitlab and !sourcehut) return null;
    if (host) |named| {
        if (named.len != 0) {
            buffer[0] = named;
            return buffer[0..1];
        }
    }
    if (github) {
        buffer[0] = "api.github.com";
        buffer[1] = "codeload.github.com";
        return buffer[0..2];
    }
    buffer[0] = if (gitlab) "gitlab.com" else "git.sr.ht";
    return buffer[0..1];
}

fn fetchesByUrl(kind: []const u8) bool {
    for ([_][]const u8{ "tarball", "file", "git", "mercurial" }) |one| {
        if (std.mem.eql(u8, kind, one)) return true;
    }
    return false;
}

fn stringOf(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = object.get(name) orelse return null;
    if (value != .string) return null;
    return value.string;
}

pub const Answer = union(enum) {
    fetched: []const []const u8,
    refused: []const u8,
};

pub fn fetchAll(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: provision.Runner,
    gate: fetch.Gate,
    reference: []const u8,
    lock_bytes: []const u8,
) Error!Answer {
    if (try pathOutside(allocator, io, reference, lock_bytes)) |input| return .{ .refused = try std.fmt.allocPrint(
        allocator,
        "the flake inputs were not fetched: the lock file pins {s} to a path outside the workspace.",
        .{input},
    ) };
    switch (try wantsOf(allocator, lock_bytes)) {
        .hosts => |list| switch (try gate.permitAll(allocator, list)) {
            .permitted => {},
            .refused => |why| return .{ .refused = why },
        },
        .unreadable => |one| return .{ .refused = try unreadableRefusal(allocator, one) },
        .not_a_lock => |said| return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched, because {s}",
            .{said},
        ) },
    }
    return archive(allocator, io, runner, reference);
}

/// The name of the first `path` input whose directory is not inside `root`, if any.
fn pathOutside(
    allocator: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    lock_bytes: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    if (lock_bytes.len > max_lock_bytes) return null;
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, lock_bytes, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const nodes = parsed.value.object.get("nodes") orelse return null;
    if (nodes != .object) return null;

    var each = nodes.object.iterator();
    while (each.next()) |entry| {
        if (entry.value_ptr.* != .object) continue;
        const locked = entry.value_ptr.object.get("locked") orelse continue;
        if (locked != .object) continue;
        const kind = stringOf(locked.object, "type") orelse continue;
        if (!std.mem.eql(u8, kind, "path")) continue;

        const named = stringOf(locked.object, "path") orelse return try allocator.dupe(u8, entry.key_ptr.*);
        const full = if (std.fs.path.isAbsolute(named))
            named
        else
            try std.fs.path.join(allocator, &.{ root, named });
        if (!resolvesWithin(io, root, full)) return try allocator.dupe(u8, entry.key_ptr.*);
    }
    return null;
}

/// True when `candidate` and `root` both resolve, symbolic links followed, and the first is `root` or below it.
pub fn resolvesWithin(io: std.Io, root: []const u8, candidate: []const u8) bool {
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var candidate_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const cwd = std.Io.Dir.cwd();
    const root_len = cwd.realPathFile(io, root, &root_buffer) catch return false;
    const candidate_len = cwd.realPathFile(io, candidate, &candidate_buffer) catch return false;
    const real_root = root_buffer[0..root_len];
    const real = candidate_buffer[0..candidate_len];
    if (!std.mem.startsWith(u8, real, real_root)) return false;
    const rest = real[real_root.len..];
    return rest.len == 0 or rest[0] == '/' or std.mem.eql(u8, real_root, "/");
}

/// A copy of `base` with only what nix needs to run. The operator's explicit
/// Chock proxy, when configured, is added by the caller.
pub fn fetchEnv(
    allocator: std.mem.Allocator,
    base: *const std.process.Environ.Map,
) std.mem.Allocator.Error!std.process.Environ.Map {
    var copy = std.process.Environ.Map.init(allocator);
    errdefer copy.deinit();
    for ([_][]const u8{ "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TZ", "NIX_REMOTE", "NIX_STATE_DIR", "NIX_STORE_DIR", "NIX_DAEMON_SOCKET_PATH", "NIX_SSL_CERT_FILE", "SSL_CERT_FILE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME" }) |name| {
        if (base.get(name)) |value| try copy.put(name, value);
    }
    return copy;
}

/// Pass the selected Chock proxy to Nix and to fixed-output builders that
/// declare the conventional proxy variables in impureEnvVars.
pub fn setProxy(env: *std.process.Environ.Map, url: []const u8) std.mem.Allocator.Error!void {
    for ([_][]const u8{
        "http_proxy", "https_proxy", "ftp_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY",
    }) |name| try env.put(name, url);
    _ = env.swapRemove("no_proxy");
    _ = env.swapRemove("NO_PROXY");
}

pub fn archive(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: provision.Runner,
    reference: []const u8,
) Error!Answer {
    const archived = try runner.run(allocator, io, &.{
        "flake",
        "archive",
        "--json",
        // The gate read the lock file, so nix may fetch only what the lock names.
        // This flag also stops a write. --no-write-lock-file would switch the refusal off.
        "--no-update-lock-file",
        "--",
        reference,
    });
    if (!archived.succeeded()) return .{ .refused = try std.fmt.allocPrint(
        allocator,
        "the flake inputs were not fetched. Nix said: {s}",
        .{provision.lastLine(archived.stderr)},
    ) };

    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        archived.stdout,
        .{},
    ) catch return .{ .refused = "the flake inputs were fetched and what Nix wrote about them " ++
        "could not be read, so none of them can be used" };
    defer parsed.deinit();

    var paths: std.ArrayList([]const u8) = .empty;
    try collectPaths(allocator, parsed.value, &paths);
    const owned = try paths.toOwnedSlice(allocator);
    std.mem.sort([]const u8, owned, {}, lessThanPath);
    return .{ .fetched = owned };
}

fn lessThanPath(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn collectPaths(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    into: *std.ArrayList([]const u8),
) std.mem.Allocator.Error!void {
    if (value != .object) return;
    if (value.object.get("path")) |one| {
        if (one == .string) try into.append(allocator, try allocator.dupe(u8, one.string));
    }
    const inputs = value.object.get("inputs") orelse return;
    if (inputs != .object) return;
    var each = inputs.object.iterator();
    while (each.next()) |entry| try collectPaths(allocator, entry.value_ptr.*, into);
}

pub fn unreadableRefusal(
    allocator: std.mem.Allocator,
    one: Unreadable,
) std.mem.Allocator.Error![]u8 {
    return switch (one.why) {
        .not_a_node => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: the lock file entry for {s} is not an input this " ++
                "reads.",
            .{one.input},
        ),
        .type_unknown => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: the lock file pins {s} as a {s} input, which " ++
                "names no host, so no rule can cover it. Pin it to a forge, a tarball or a git " ++
                "URL.",
            .{ one.input, one.reference },
        ),
        .no_url => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: the lock file pins {s} as a {s} input with no " ++
                "url, so no rule can cover it.",
            .{ one.input, one.reference },
        ),
        .scheme_unknown => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: {s} is pinned to {s}, and that is not a scheme " ++
                "this reads. Only http and https can be named as a host and a port.",
            .{ one.input, one.reference },
        ),
        .no_host => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: {s} is pinned to {s}, which names no host this " ++
                "can put to a rule.",
            .{ one.input, one.reference },
        ),
        .port_not_a_port => std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched: {s} is pinned to {s}, whose port is not a port.",
            .{ one.input, one.reference },
        ),
    };
}

fn endsSentence(text: []const u8) bool {
    if (text.len == 0) return true;
    return switch (text[text.len - 1]) {
        '.', '!', '?' => true,
        else => false,
    };
}

fn endSentence(
    allocator: std.mem.Allocator,
    text: *std.ArrayList(u8),
    said: []const u8,
) std.mem.Allocator.Error!void {
    try text.appendSlice(allocator, said);
    if (!endsSentence(said)) try text.append(allocator, '.');
}

pub fn missingRefusal(
    allocator: std.mem.Allocator,
    installable: []const u8,
    why: []const u8,
    wanted: []const fetch.Fetch,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);

    try text.print(
        allocator,
        "{s} was not built: evaluating it needs a flake input this session does not have. ",
        .{installable},
    );
    try endSentence(allocator, &text, why);
    if (wanted.len != 0) {
        try text.appendSlice(allocator, " The inputs it would have fetched are");
        for (wanted, 0..) |one, index| {
            if (index != 0) try text.append(allocator, ',');
            try text.print(allocator, " {s} from {s}", .{ one.subject, one.host });
        }
        try text.append(allocator, '.');
    }
    try text.appendSlice(allocator, " Nothing was fetched and nothing connected. Build an " ++
        "attribute whose inputs are already in the store, or do the work without a build.");
    return text.toOwnedSlice(allocator);
}

const testing = std.testing;

const one_github_input =
    \\{
    \\  "nodes": {
    \\    "nixpkgs": {
    \\      "locked": {
    \\        "narHash": "sha256-A", "owner": "NixOS", "repo": "nixpkgs",
    \\        "rev": "deadbeef", "type": "github"
    \\      }
    \\    },
    \\    "treefmt": {
    \\      "locked": {
    \\        "narHash": "sha256-B", "owner": "numtide", "repo": "treefmt-nix",
    \\        "rev": "feedface", "type": "github"
    \\      }
    \\    },
    \\    "root": { "inputs": { "nixpkgs": "nixpkgs", "treefmt": "treefmt" } }
    \\  },
    \\  "root": "root",
    \\  "version": 7
    \\}
;

test "two inputs from one forge are two hosts and never two questions each" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const wants = try wantsOf(arena, one_github_input);
    try testing.expect(wants == .hosts);
    try testing.expectEqual(@as(usize, 2), wants.hosts.len);
    for (wants.hosts) |one| {
        try testing.expect(std.mem.endsWith(u8, one.host, ".github.com"));
        try testing.expectEqual(@as(u16, 443), one.port);
    }
}

test "a node that names its own host names that one and no default" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const wants = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"github","host":"git.example.com",
        \\ "owner":"a","repo":"b","narHash":"sha256-A"}},
        \\ "root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    );
    try testing.expect(wants == .hosts);
    try testing.expectEqual(@as(usize, 1), wants.hosts.len);
    try testing.expectEqualStrings("git.example.com", wants.hosts[0].host);
}

test "a url input names the host of its url, with the transport in front stripped" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const wants = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"git",
        \\ "url":"git+https://git.example.com/a/b.git","narHash":"sha256-A"}},
        \\ "tar":{"locked":{"type":"tarball","url":"https://files.example.com/x.tar.gz",
        \\ "narHash":"sha256-B"}},
        \\ "root":{"inputs":{"dep":"dep","tar":"tar"}}},"root":"root","version":7}
    );
    try testing.expect(wants == .hosts);
    try testing.expectEqual(@as(usize, 2), wants.hosts.len);
}

test "a path input fetches nothing, so nobody is asked about it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const wants = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"path","path":"/nix/store/x-source",
        \\ "narHash":"sha256-A"}},"root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    );
    try testing.expect(wants == .hosts);
    try testing.expectEqual(@as(usize, 0), wants.hosts.len);
}

test "a path input outside the workspace is named, one inside is not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "root/in");
    try tmp.dir.createDirPath(testing.io, "other");
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(testing.io, &buffer)];
    const root = try std.fs.path.join(arena, &.{ base, "root" });
    const other = try std.fs.path.join(arena, &.{ base, "other" });

    const inside = try std.fmt.allocPrint(arena,
        \\{{"nodes":{{"dep":{{"locked":{{"type":"path","path":"in"}}}}}},"root":"root"}}
    , .{});
    try testing.expect((try pathOutside(arena, testing.io, root, inside)) == null);

    const absolute = try std.fmt.allocPrint(arena,
        \\{{"nodes":{{"dep":{{"locked":{{"type":"path","path":"{s}"}}}}}},"root":"root"}}
    , .{other});
    try testing.expectEqualStrings("dep", (try pathOutside(arena, testing.io, root, absolute)).?);

    const climbs = try std.fmt.allocPrint(arena,
        \\{{"nodes":{{"dep":{{"locked":{{"type":"path","path":"../other"}}}}}},"root":"root"}}
    , .{});
    try testing.expectEqualStrings("dep", (try pathOutside(arena, testing.io, root, climbs)).?);
}

test "the fetch environment drops credentials and keeps what nix needs" {
    var base = std.process.Environ.Map.init(testing.allocator);
    defer base.deinit();
    try base.put("PATH", "/bin");
    try base.put("HOME", "/home/x");
    try base.put("SSH_AUTH_SOCK", "/run/agent");
    try base.put("GITHUB_TOKEN", "secret");
    try base.put("NIX_CONFIG", "access-tokens = github.com=secret");

    var copy = try fetchEnv(testing.allocator, &base);
    defer copy.deinit();
    try testing.expectEqualStrings("/bin", copy.get("PATH").?);
    try testing.expect(copy.get("HOME") != null);
    try testing.expect(copy.get("SSH_AUTH_SOCK") == null);
    try testing.expect(copy.get("GITHUB_TOKEN") == null);
    try testing.expect(copy.get("NIX_CONFIG") == null);
}

test "an explicit proxy replaces Nix subprocess proxy settings" {
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();
    try env.put("http_proxy", "http://old.example:8080");
    try env.put("NO_PROXY", "*");
    const endpoint = "socks5h://127.0.0.1:1080";
    try setProxy(&env, endpoint);
    try testing.expectEqualStrings(endpoint, env.get("http_proxy").?);
    try testing.expectEqualStrings(endpoint, env.get("ALL_PROXY").?);
    try testing.expect(env.get("NO_PROXY") == null);
}

test "a node nothing can name is a refusal that names the input" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const indirect = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"indirect","id":"nixpkgs"}},
        \\ "root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    );
    try testing.expect(indirect == .unreadable);
    try testing.expectEqual(Unreadable.Why.type_unknown, indirect.unreadable.why);

    const said = try unreadableRefusal(arena, indirect.unreadable);
    try testing.expect(std.mem.indexOf(u8, said, "dep") != null);

    const ssh = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"git","url":"ssh://git@example.com/a.git"}},
        \\ "root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    );
    try testing.expect(ssh == .hosts);
    try testing.expectEqualStrings("example.com", ssh.hosts[0].host);
    try testing.expectEqual(@as(u16, 22), ssh.hosts[0].port);

    const unknown = try wantsOf(arena,
        \\{"nodes":{"dep":{"locked":{"type":"git","url":"s3://example.com/a.git"}},
        \\ "root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    );
    try testing.expect(unknown == .unreadable);
    try testing.expectEqual(Unreadable.Why.scheme_unknown, unknown.unreadable.why);
}

test "bytes that are not a lock answer one sentence and never a host" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expect(try wantsOf(arena, "not json at all") == .not_a_lock);
    try testing.expect(try wantsOf(arena, "{}") == .not_a_lock);
    try testing.expect(try wantsOf(arena, "[]") == .not_a_lock);
}

const FakeRunner = struct {
    gpa: std.mem.Allocator,
    code: u8 = 0,
    stdout: []const u8 = "",
    stderr: []const u8 = "",
    calls: usize = 0,
    seen: std.ArrayList([]const []const u8) = .empty,

    fn deinit(self: *FakeRunner) void {
        for (self.seen.items) |args| {
            for (args) |one| self.gpa.free(one);
            self.gpa.free(args);
        }
        self.seen.deinit(self.gpa);
    }

    fn runner(self: *FakeRunner) provision.Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = provision.Runner.VTable{ .run = runFn };

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        _: std.Io,
        call: provision.Invocation,
    ) provision.Error!@import("proc.zig").Output {
        const self: *FakeRunner = @ptrCast(@alignCast(ptr));
        const args = call.args;
        const copy = try self.gpa.alloc([]const u8, args.len);
        errdefer self.gpa.free(copy);
        for (args, copy) |one, *slot| slot.* = try self.gpa.dupe(u8, one);
        try self.seen.append(self.gpa, copy);
        self.calls += 1;
        return .{
            .term = .{ .exited = self.code },
            .stdout = try allocator.dupe(u8, self.stdout),
            .stderr = try allocator.dupe(u8, self.stderr),
        };
    }
};

const AnsweringGate = struct {
    gpa: std.mem.Allocator,
    permitted: bool = true,
    asked: std.ArrayList([]const u8) = .empty,

    fn deinit(self: *AnsweringGate) void {
        for (self.asked.items) |one| self.gpa.free(one);
        self.asked.deinit(self.gpa);
    }

    fn gate(self: *AnsweringGate) fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: fetch.Gate.VTable = .{
        .permit_all = permitAllFn,
        .permit_opaque = permitNothing,
        .rule_for = settlesNothing,
        .permit_site = permitNoSite,
    };

    fn permitNothing(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: []const []const u8,
    ) std.mem.Allocator.Error!fetch.Verdict {
        return .{ .refused = "a flake input is fetched by host and never without one" };
    }

    fn settlesNothing(_: *anyopaque, _: fetch.Fetch) fetch.RuleAnswer {
        return .unsettled;
    }

    fn permitNoSite(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: fetch.MirrorSite,
        _: fetch.Fetch,
    ) std.mem.Allocator.Error!fetch.Verdict {
        return .{ .refused = "a flake input names no mirror site" };
    }

    fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const fetch.Fetch,
    ) std.mem.Allocator.Error!fetch.Verdict {
        const self: *AnsweringGate = @ptrCast(@alignCast(ptr));
        for (wanted) |one| try self.asked.append(self.gpa, try self.gpa.dupe(u8, one.host));
        if (self.permitted) return .permitted;
        const one = wanted[0];
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} would be fetched from {s}, and this project allows no connection to it",
            .{ one.subject, one.host },
        ) };
    }
};

const archived_json =
    \\{"inputs":{"nixpkgs":{"inputs":{},"path":"/nix/store/bbbb-source"},
    \\ "treefmt":{"inputs":{"nixpkgs":{"inputs":{},"path":"/nix/store/cccc-source"}},
    \\ "path":"/nix/store/dddd-source"}},"path":"/nix/store/aaaa-source"}
;

test "every host of the lock is asked about once, and then the inputs are fetched" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = AnsweringGate{ .gpa = gpa };
    defer gate.deinit();
    var fake = FakeRunner{ .gpa = gpa, .stdout = archived_json };
    defer fake.deinit();

    const answer = try fetchAll(arena, testing.io, fake.runner(), gate.gate(), "/work", one_github_input);
    try testing.expect(answer == .fetched);

    try testing.expectEqual(@as(usize, 4), answer.fetched.len);
    try testing.expectEqualStrings("/nix/store/aaaa-source", answer.fetched[0]);
    try testing.expectEqualStrings("/nix/store/dddd-source", answer.fetched[3]);

    try testing.expectEqual(@as(usize, 2), gate.asked.items.len);
    try testing.expectEqualStrings("flake", fake.seen.items[0][0]);
    try testing.expectEqualStrings("archive", fake.seen.items[0][1]);
    try testing.expectEqualStrings("--no-update-lock-file", fake.seen.items[0][3]);
    try testing.expectEqualStrings("/work", fake.seen.items[0][5]);
}

test "a host nobody allowed refuses the fetch, and nix is never run" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = AnsweringGate{ .gpa = gpa, .permitted = false };
    defer gate.deinit();
    var fake = FakeRunner{ .gpa = gpa, .stdout = archived_json };
    defer fake.deinit();

    const answer = try fetchAll(arena, testing.io, fake.runner(), gate.gate(), "/work", one_github_input);
    try testing.expect(answer == .refused);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "github.com") != null);

    try testing.expectEqual(@as(usize, 2), gate.asked.items.len);
    try testing.expectEqual(@as(usize, 0), fake.calls);
}

test "a nix that would not archive answers one sentence and no path" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = AnsweringGate{ .gpa = gpa };
    defer gate.deinit();
    var fake = FakeRunner{
        .gpa = gpa,
        .code = 1,
        .stderr = "error: cannot connect to socket at '/nix/var/nix/daemon-socket'",
    };
    defer fake.deinit();

    const answer = try fetchAll(arena, testing.io, fake.runner(), gate.gate(), "/work", one_github_input);
    try testing.expect(answer == .refused);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "daemon-socket") != null);
}

test "the sentence a later build reads names the input and the host, and reads as prose" {
    const gpa = testing.allocator;
    const wanted = [_]fetch.Fetch{
        .{ .subject = "nixpkgs", .url = "https://api.github.com", .host = "api.github.com", .port = 443 },
    };

    const said = try missingRefusal(
        gpa,
        "/work#packages.default",
        "the answer was no for nix.net.eval.com.github.api.443",
        &wanted,
    );
    defer gpa.free(said);

    try testing.expect(std.mem.indexOf(u8, said, "/work#packages.default") != null);
    try testing.expect(std.mem.indexOf(u8, said, "nixpkgs") != null);
    try testing.expect(std.mem.indexOf(u8, said, "api.github.com.443 The") == null);
    try testing.expect(std.mem.indexOf(u8, said, "api.github.api.443. The") != null or
        std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443. The") != null);

    const already = try missingRefusal(gpa, "/work#a", "no rule allows it.", &.{});
    defer gpa.free(already);
    try testing.expect(std.mem.indexOf(u8, already, "allows it.. ") == null);
    try testing.expect(std.mem.indexOf(u8, already, "allows it. Nothing was fetched") != null);

    try testing.expect(std.mem.indexOf(u8, said, "ask the user") == null);
}
