//! A flake's inputs are fetched on the host, once, before anything evaluates.

const std = @import("std");
const flake_lock = @import("nix").flake_lock;

const fetch = @import("fetch.zig");
const eval = @import("eval.zig");
const dev_env = @import("dev_env.zig");
const store = @import("store.zig");
const derivation = @import("store").derivation;

pub const Error = std.mem.Allocator.Error;

pub const max_lock_bytes = flake_lock.max_lock_bytes;
pub const max_nodes = flake_lock.max_nodes;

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
    var lock = flake_lock.parse(allocator, lock_bytes) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return .{ .not_a_lock = lockProblem(err) };
    };
    defer lock.deinit();
    return switch (try wantsFromLock(allocator, lock)) {
        .hosts => |list| .{ .hosts = list },
        .unreadable => |one| .{ .unreadable = one },
    };
}

fn lockProblem(err: flake_lock.Error) []const u8 {
    return switch (err) {
        error.LockTooLarge => "the lock file is too long to read",
        error.TooManyNodes => "the lock file holds more nodes than this reads",
        error.InvalidJson => "the lock file is not JSON",
        error.UnsupportedVersion => "the lock file uses an unsupported version",
        else => "the lock file has an invalid structure",
    };
}

const LockWants = union(enum) {
    hosts: []const fetch.Fetch,
    unreadable: Unreadable,
};

fn wantsFromLock(allocator: std.mem.Allocator, lock: flake_lock.Lock) std.mem.Allocator.Error!LockWants {
    var found: std.ArrayList(fetch.Fetch) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);

    var each = lock.nodes.iterator();
    while (each.next()) |entry| {
        const name = entry.key_ptr.*;
        if (std.mem.eql(u8, name, lock.root)) continue;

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
    env: *const std.process.Environ.Map,
    gate: fetch.Gate,
    workspace: []const u8,
    lock_bytes: []const u8,
) Error!Answer {
    var lock = flake_lock.parse(allocator, lock_bytes) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched, because {s}",
            .{lockProblem(err)},
        ) };
    };
    defer lock.deinit();
    const reference = if (std.mem.startsWith(u8, workspace, "path:")) workspace["path:".len..] else workspace;
    if (try pathOutside(allocator, io, reference, lock)) |input| return .{ .refused = try std.fmt.allocPrint(
        allocator,
        "the flake inputs were not fetched: the lock file pins {s} to a path outside the workspace.",
        .{input},
    ) };
    switch (try wantsFromLock(allocator, lock)) {
        .hosts => |list| switch (try gate.permitAll(allocator, list)) {
            .permitted => {},
            .refused => |why| return .{ .refused = why },
        },
        .unreadable => |one| return .{ .refused = try unreadableRefusal(allocator, one) },
    }
    return archive(allocator, io, env, reference, lock) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "the flake inputs were not fetched by Fix ({t})",
            .{err},
        ) },
    };
}

/// The name of the first `path` input whose directory is not inside `root`, if any.
fn pathOutside(
    allocator: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    lock: flake_lock.Lock,
) std.mem.Allocator.Error!?[]const u8 {
    var each = lock.nodes.iterator();
    while (each.next()) |entry| {
        if (entry.value_ptr.* != .object) continue;
        const locked = entry.value_ptr.object.get("locked") orelse continue;
        if (locked != .object) continue;
        const kind = stringOf(locked.object, "type") orelse continue;
        if (!std.mem.eql(u8, kind, "path")) continue;

        const named = stringOf(locked.object, "path") orelse return entry.key_ptr.*;
        const full = if (std.fs.path.isAbsolute(named))
            named
        else
            try std.fs.path.join(allocator, &.{ root, named });
        if (!resolvesWithin(io, root, full)) return entry.key_ptr.*;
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

fn archive(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace: []const u8,
    lock: flake_lock.Lock,
) !Answer {
    var scratch_state = std.heap.ArenaAllocator.init(allocator);
    defer scratch_state.deinit();
    const scratch = scratch_state.allocator();

    if ((try lock.validate(scratch)).len != 0) return error.InvalidLockGraph;
    const nodes = try reachableInputs(scratch, lock);
    if (nodes.len == 0) return .{ .fetched = &.{} };

    const prefix = env.get("NIX_STORE_DIR") orelse store.default_prefix;
    var client = try store.connectHost(scratch, io, env, prefix, null);
    defer client.deinit();
    var session = try eval.Session.init(std.heap.page_allocator, .{
        // Only generated fetchTree calls over the approved lock run here.
        // Project source is evaluated by the separate offline evaluator.
        .pure = false,
        .roots = &.{workspace},
        .io = io,
        .network = true,
        .flakes = true,
        .store_writes = true,
        .store_dir = prefix,
        .daemon_socket = try dev_env.daemonSocketOf(scratch, env),
        .ssl_cert_file = env.get("NIX_SSL_CERT_FILE") orelse env.get("SSL_CERT_FILE"),
        .environment = env,
        .fetch_environment = env,
    });
    defer session.deinit();

    var held: std.StringHashMapUnmanaged(void) = .empty;
    for (nodes) |name| {
        const locked = try lock.node(name).?.locked();
        const path = try fetchLocked(scratch, io, &session, &client, prefix, workspace, locked);
        try held.put(scratch, path, {});
    }

    const paths = try allocator.alloc([]const u8, held.count());
    var copied: usize = 0;
    errdefer {
        for (paths[0..copied]) |path| allocator.free(path);
        allocator.free(paths);
    }
    var keys = held.keyIterator();
    while (keys.next()) |path| : (copied += 1) paths[copied] = try allocator.dupe(u8, path.*);
    std.mem.sort([]const u8, paths, {}, lessThanPath);
    return .{ .fetched = paths };
}

fn reachableInputs(arena: std.mem.Allocator, lock: flake_lock.Lock) ![]const []const u8 {
    var seen: std.StringArrayHashMapUnmanaged(void) = .empty;
    try seen.put(arena, lock.root, {});
    var index: usize = 0;
    while (index < seen.count()) : (index += 1) {
        const owner = seen.keys()[index];
        const inputs = (try lock.node(owner).?.inputs()) orelse continue;
        for (inputs.keys()) |input| {
            const resolved = try lock.resolveInput(owner, input);
            try seen.put(arena, resolved.name, {});
        }
    }
    return seen.keys()[1..];
}

fn fetchLocked(
    scratch: std.mem.Allocator,
    io: std.Io,
    session: *eval.Session,
    client: *@import("nix").daemon.Client,
    prefix: []const u8,
    workspace: []const u8,
    locked: flake_lock.Locked,
) ![]const u8 {
    var attrs = try locked.attributes.clone(scratch);
    // Legacy metadata supplies pins, never the routing fields approved above.
    for ([_][]const u8{ "narHash", "rev", "revCount", "lastModified" }) |key| {
        if (locked.get(key)) |value| try attrs.put(scratch, key, value);
    }

    if (locked.kind == .path) {
        const path = locked.string("path") orelse return error.MissingInputPath;
        const absolute = if (std.fs.path.isAbsolute(path)) path else try std.fs.path.join(scratch, &.{ workspace, path });
        const resolved = try std.Io.Dir.cwd().realPathFileAlloc(io, absolute, scratch);
        if (!resolvesWithin(io, workspace, resolved)) return error.InputOutsideWorkspace;
        try attrs.put(scratch, "path", .{ .string = resolved });
    }
    if (locked.kind == .git and !attrs.contains("shallow"))
        try attrs.put(scratch, "shallow", .{ .bool = false });

    const pin = locked.string("narHash");
    if (locked.kind != .path and pin == null) return error.UnlockedFlakeInput;
    const expected = if (pin) |hash| try derivation.hashToBase16(scratch, "sha256", hash) else null;
    if (expected) |hash| {
        if (locked.kind != .file and locked.kind != .mercurial) {
            const name = if (locked.kind == .path) "source" else locked.string("name") orelse "source";
            const path = try derivation.sourcePath(scratch, prefix, name, hash);
            const valid = try client.queryValidPaths(scratch, &.{path}, null);
            if (valid.len != 0) return path;
        }
    }

    const json = try std.json.Stringify.valueAlloc(scratch, std.json.Value{ .object = attrs }, .{});
    var expression: std.ArrayList(u8) = .empty;
    try expression.appendSlice(scratch, "builtins.fetchTree (builtins.fromJSON \"");
    try dev_env.appendNixEscaped(scratch, &expression, json);
    try expression.appendSlice(scratch, "\")");
    const tree = try session.engine.evaluate(expression.items);
    const path = (try session.engine.stringAttr(tree, "outPath")) orelse return error.UnexpectedFetchResult;
    _ = try @import("nix").store.Path.parse(prefix, path);
    if (expected) |hash| {
        if (locked.kind != .file and locked.kind != .mercurial) {
            const fetched = (try session.engine.stringAttr(tree, "narHash")) orelse return error.MissingFetchedHash;
            const actual = try derivation.hashToBase16(scratch, "sha256", fetched);
            if (!std.mem.eql(u8, hash, actual)) return error.FlakeNarHashMismatch;
        }
    }
    // Fetching records a source recipe. Force it into the selected store
    // before returning a path that the offline evaluator has to be able to mount.
    try session.engine.store.realization.ensureClosure(path);
    if (expected) |hash| {
        var info = try client.queryPathInfo(scratch, path, null);
        defer info.deinit(scratch);
        const actual = try derivation.hashToBase16(scratch, "sha256", info.nar_hash);
        if (!std.mem.eql(u8, hash, actual)) return error.FlakeNarHashMismatch;
    }
    return path;
}

fn lessThanPath(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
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
    var inside_lock = try flake_lock.parse(arena, inside);
    defer inside_lock.deinit();
    try testing.expect((try pathOutside(arena, testing.io, root, inside_lock)) == null);

    const absolute = try std.fmt.allocPrint(arena,
        \\{{"nodes":{{"dep":{{"locked":{{"type":"path","path":"{s}"}}}}}},"root":"root"}}
    , .{other});
    var absolute_lock = try flake_lock.parse(arena, absolute);
    defer absolute_lock.deinit();
    try testing.expectEqualStrings("dep", (try pathOutside(arena, testing.io, root, absolute_lock)).?);

    const climbs = try std.fmt.allocPrint(arena,
        \\{{"nodes":{{"dep":{{"locked":{{"type":"path","path":"../other"}}}}}},"root":"root"}}
    , .{});
    var climbs_lock = try flake_lock.parse(arena, climbs);
    defer climbs_lock.deinit();
    try testing.expectEqualStrings("dep", (try pathOutside(arena, testing.io, root, climbs_lock)).?);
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

test "prefetch follows the locked graph and ignores unreachable sources" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var lock = try flake_lock.parse(arena,
        \\{"nodes":{"root":{"inputs":{"a":"dep","alias":["a"]}},"dep":{},"unused":{}},"root":"root","version":7}
    );
    defer lock.deinit();
    const nodes = try reachableInputs(arena, lock);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expectEqualStrings("dep", nodes[0]);
}

test "a host nobody allowed refuses the fetch before opening the daemon socket" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var gate = AnsweringGate{ .gpa = testing.allocator, .permitted = false };
    defer gate.deinit();
    var env: std.process.Environ.Map = .init(arena);
    defer env.deinit();
    try env.put("NIX_DAEMON_SOCKET_PATH", "/missing/chock-test-socket");

    const answer = try fetchAll(arena, testing.io, &env, gate.gate(), "/work", one_github_input);
    try testing.expect(answer == .refused);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "github.com") != null);
    try testing.expectEqual(@as(usize, 2), gate.asked.items.len);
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
