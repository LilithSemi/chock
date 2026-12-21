//! The store paths a dev shell needs, and the garbage collector root that
//! keeps them alive.

const std = @import("std");
const nix_daemon = @import("nix").daemon;
const store = @import("nix").store;

const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;
const proc = @import("proc.zig");

pub const Error = proc.Error || error{
    QueryFailed,
    UnsupportedStoreRemote,
};

/// Wait for the worker's filesystem socket within the startup budget.
pub fn waitForDaemonSocket(
    io: std.Io,
    dir: std.Io.Dir,
    path: []const u8,
    done: ?*const std.atomic.Value(bool),
) !void {
    const clock = std.Io.Clock.awake;
    const deadline = std.Io.Clock.Timestamp.now(io, clock).addDuration(.{ .raw = .fromSeconds(5), .clock = clock });
    while (true) {
        if (done) |exited| if (exited.load(.acquire)) return error.NixDaemonDidNotStart;
        if (dir.statFile(io, path, .{ .follow_symlinks = false })) |stat| {
            if (stat.kind == .unix_domain_socket) return;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
        if (std.Io.Clock.Timestamp.now(io, clock).compare(.gte, deadline)) return error.NixDaemonDidNotStart;
        try std.Io.sleep(io, .fromMilliseconds(20), clock);
    }
}

pub const default_prefix = store.default_prefix;

pub fn prefixIn(records: []const []const u8) []const u8 {
    for (records) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (!std.mem.eql(u8, record[0..equals], "NIX_STORE")) continue;
        const value = record[equals + 1 ..];
        if (value.len == 0) continue;
        return value;
    }
    return default_prefix;
}

pub fn pathsIn(allocator: std.mem.Allocator, io: std.Io, records: []const []const u8) Error![][]u8 {
    return store.pathsIn(allocator, io, prefixIn(records), records) catch |err| switch (err) {
        error.InvalidStorePath => allocator.alloc([]u8, 0),
        error.OutOfMemory => error.OutOfMemory,
        else => unreachable,
    };
}

fn lessThanPath(_: void, a: []u8, b: []u8) bool {
    return std.mem.lessThan(u8, a, b);
}

const max_closure_paths = 65536;

/// Query the session store through its explicitly supplied daemon socket.
pub fn daemonClosure(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: []const u8,
    roots: []const []const u8,
) ![][]u8 {
    var client = try nix_daemon.Client.connect(allocator, io, .daemon, .{ .default_socket = socket }, null);
    defer client.deinit();
    return store.queryRequisites(allocator, client.backend(), default_prefix, roots, max_closure_paths, null);
}

/// Read already realized outputs whose paths are present in the recipe.
/// A deferred output needs the daemon's realization mapping instead.
pub fn daemonOutputs(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: []const u8,
    drv_path: []const u8,
) ![][]u8 {
    var client = try nix_daemon.Client.connect(allocator, io, .daemon, .{ .default_socket = socket }, null);
    defer client.deinit();
    var recipe = try client.readDerivation(allocator, drv_path, .{}, null);
    defer recipe.deinit();

    var paths: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer paths.deinit(allocator);
    for (recipe.outputs) |output| {
        const path = output.path orelse return error.UnresolvedOutput;
        try paths.put(allocator, path, {});
    }
    const valid = try client.queryValidPaths(allocator, paths.keys(), null);
    errdefer store.freePaths(allocator, valid);
    if (valid.len != paths.count()) return error.UnresolvedOutput;
    std.mem.sort([]u8, valid, {}, lessThanPath);
    return valid;
}

pub const Realization = struct {
    outputs: []const []const u8,
    requisites: []const []const u8,
};

pub fn realize(
    arena: std.mem.Allocator,
    io: std.Io,
    socket: []const u8,
    drv_path: []const u8,
    output_names: []const []const u8,
    log: *std.Io.Writer,
    diag: *?nix_daemon.Diagnostic,
) !Realization {
    var client = try nix_daemon.Client.connect(arena, io, .daemon, .{ .default_socket = socket }, diag);
    defer client.deinit();
    const selection: nix_daemon.OutputSelection = if (output_names.len == 0) .all else .{ .named = output_names };
    var realized = try client.realizeDerivationOutputsWithEvents(arena, drv_path, selection, .{ .log_writer = log }, diag);
    defer realized.deinit(arena);
    const paths = try sortedOutputs(arena, &realized);
    const needed = try store.queryRequisites(arena, client.backend(), default_prefix, paths, max_closure_paths, diag);
    const requisites = try arena.alloc([]const u8, needed.len);
    for (needed, requisites) |path, *entry| entry.* = path;
    return .{ .outputs = paths, .requisites = requisites };
}

pub fn realizeHostOutputs(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    drv_path: []const u8,
    output_names: []const []const u8,
) ![]const []const u8 {
    var client = try connectHost(allocator, io, env, env.get("NIX_STORE_DIR") orelse default_prefix, null);
    defer client.deinit();
    var realized = try client.realizeDerivationOutputs(allocator, drv_path, .{ .named = output_names }, null);
    defer realized.deinit(allocator);
    return sortedOutputs(allocator, &realized);
}

fn sortedOutputs(allocator: std.mem.Allocator, realized: *const nix_daemon.DerivationOutputs) ![][]const u8 {
    const paths = try allocator.alloc([]const u8, realized.entries.count());
    errdefer allocator.free(paths);
    var entries = realized.entries.valueIterator();
    var used: usize = 0;
    errdefer for (paths[0..used]) |path| allocator.free(path);
    for (paths) |*path| {
        path.* = try allocator.dupe(u8, entries.next().?.*);
        used += 1;
    }
    std.mem.sort([]const u8, paths, {}, struct {
        fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
            return std.mem.lessThan(u8, lhs, rhs);
        }
    }.lessThan);
    return paths;
}

pub fn validatePaths(paths: []const []const u8) error{InvalidStorePath}!void {
    for (paths) |path| _ = try store.Path.parse(default_prefix, path);
}

pub const DaemonDiagnostic = nix_daemon.Diagnostic;

/// Connect to the host store explicitly over a Unix socket. An unspecified
/// selector uses the daemon socket named by the environment or Nix's default.
pub fn connectHost(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    prefix: []const u8,
    diag: ?*?nix_daemon.Diagnostic,
) !nix_daemon.Client {
    const remote = try hostRemote(env);
    const configured_socket = env.get("NIX_DAEMON_SOCKET_PATH") orelse "";
    const socket = if (configured_socket.len == 0) nix_daemon.default_socket_path else configured_socket;
    return nix_daemon.Client.connect(allocator, io, remote, .{
        .default_socket = socket,
        .store_prefix = prefix,
    }, diag);
}

fn hostRemote(env: *const std.process.Environ.Map) error{UnsupportedStoreRemote}!store.Remote {
    const configured = store.Remote.parse(env.get("NIX_REMOTE") orelse "") catch return error.UnsupportedStoreRemote;
    return switch (configured) {
        .auto, .daemon => .daemon,
        .unix => configured,
        .local, .other => return error.UnsupportedStoreRemote,
    };
}

pub fn requireUnixDaemon(env: *const std.process.Environ.Map) error{UnsupportedStoreRemote}!void {
    _ = try hostRemote(env);
}

pub fn closureOf(
    allocator: std.mem.Allocator,
    io: std.Io,
    host_env: *const std.process.Environ.Map,
    prefix: []const u8,
    roots: []const []const u8,
    diag: ?diagnostic.Sink,
) Error![][]u8 {
    if (roots.len == 0) return allocator.alloc([]u8, 0);

    var fault: ?nix_daemon.Diagnostic = null;
    defer if (fault) |*value| value.deinit(allocator);
    var client = connectHost(allocator, io, host_env, prefix, &fault) catch |err|
        return queryRefusal(diag, fault, err);
    defer client.deinit();

    var held: std.ArrayList([]u8) = .empty;
    defer {
        for (held.items) |path| allocator.free(path);
        held.deinit(allocator);
    }
    var index: usize = 0;
    while (index < roots.len) {
        const count = @min(roots.len - index, nix_daemon.max_batch_paths);
        const batch = client.queryValidPaths(allocator, roots[index..][0..count], &fault) catch |err|
            return queryRefusal(diag, fault, err);
        defer allocator.free(batch);
        held.appendSlice(allocator, batch) catch |err| {
            for (batch) |path| allocator.free(path);
            return err;
        };
        index += count;
    }
    if (held.items.len == 0) return queryRefusal(diag, null, error.PathNotFound);
    if (held.items.len < roots.len)
        try diagnostic.noteDropped(diag, roots.len - held.items.len, "the daemon did not find those store paths");

    return store.queryRequisites(allocator, client.backend(), prefix, held.items, max_closure_paths, &fault) catch |err|
        return queryRefusal(diag, fault, err);
}

fn queryRefusal(diag: ?diagnostic.Sink, fault: ?nix_daemon.Diagnostic, err: anyerror) Error {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    diagnostic.noteRefusal(diag, .nix_path_info, if (fault) |value| value.message else @errorName(err)) catch
        return error.OutOfMemory;
    return if (err == error.UnsupportedStoreRemote) error.UnsupportedStoreRemote else error.QueryFailed;
}

pub fn strictHostClosure(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    roots: []const []const u8,
) ![][]u8 {
    const prefix = env.get("NIX_STORE_DIR") orelse default_prefix;
    var client = try connectHost(allocator, io, env, prefix, null);
    defer client.deinit();
    return store.queryRequisites(allocator, client.backend(), prefix, roots, max_closure_paths, null);
}

/// Read the registration metadata for host paths without exporting their
/// contents. The session mounts the contents read-only.
pub fn hostRegistration(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    paths: []const []const u8,
) ![]const u8 {
    if (paths.len == 0) return "";
    var client = try connectHost(arena, io, env, default_prefix, null);
    defer client.deinit();

    var records: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < paths.len) {
        const count = @min(paths.len - index, nix_daemon.max_batch_paths);
        const batch = paths[index..][0..count];
        var metadata = try client.queryPathInfos(arena, batch, null);
        defer metadata.deinit(arena);
        for (batch) |path| {
            const info = metadata.get(path) orelse return error.PathNotFound;
            var digest: [32]u8 = undefined;
            if (info.nar_hash.len != digest.len * 2) return error.InvalidRegistrationHash;
            _ = std.fmt.hexToBytes(&digest, info.nar_hash) catch return error.InvalidRegistrationHash;
            if (info.deriver) |deriver| _ = try store.Path.parse(default_prefix, deriver);
            for (info.references) |reference| _ = try store.Path.parse(default_prefix, reference);
            const hex = std.fmt.bytesToHex(digest, .lower);
            try records.print(arena, "{s}\n{s}\n{d}\n{s}\n{d}\n", .{
                path, &hex, info.nar_size, info.deriver orelse "", info.references.len,
            });
            for (info.references) |reference| try records.print(arena, "{s}\n", .{reference});
            if (records.items.len > 10 * 1024 * 1024) return error.OutputTooLong;
        }
        index += count;
    }
    return records.items;
}

pub fn parsePathList(allocator: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error![][]u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);

    var paths: std.ArrayList([]u8) = .empty;
    errdefer {
        for (paths.items) |item| allocator.free(item);
        paths.deinit(allocator);
    }

    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) continue;
        if (seen.contains(line)) continue;

        const copy = try allocator.dupe(u8, line);
        const entry = try seen.getOrPut(allocator, copy);
        if (entry.found_existing) {
            allocator.free(copy);
            continue;
        }
        entry.key_ptr.* = copy;
        try paths.append(allocator, copy);
    }

    const result = try paths.toOwnedSlice(allocator);
    std.mem.sort([]u8, result, {}, lessThanPath);
    return result;
}

pub fn addRoots(
    allocator: std.mem.Allocator,
    io: std.Io,
    host_env: *const std.process.Environ.Map,
    link_prefix: []const u8,
    paths: []const []const u8,
    diag: ?*?Diagnostic,
) Error!void {
    if (paths.len == 0) return;
    const sink = diagnostic.sinkOf(allocator, diag);
    const prefix = host_env.get("NIX_STORE_DIR") orelse default_prefix;
    var fault: ?nix_daemon.Diagnostic = null;
    defer if (fault) |*value| value.deinit(allocator);
    var client = connectHost(allocator, io, host_env, prefix, &fault) catch |err|
        return rootRefusal(sink, fault, err);
    defer client.deinit();

    const parent_path = std.fs.path.dirname(link_prefix) orelse ".";
    const parent = std.Io.Dir.cwd().openDir(io, parent_path, .{}) catch |err| return rootRefusal(sink, null, err);
    defer parent.close(io);
    const basename = std.fs.path.basename(link_prefix);

    for (paths) |path| {
        const parsed = store.Path.parse(prefix, path) catch |err| return rootRefusal(sink, null, err);
        const name = try std.fmt.allocPrint(allocator, "{s}-{s}", .{ basename, parsed.hash });
        defer allocator.free(name);
        client.addGcRoot(allocator, path, parent, name, &fault) catch |err| {
            if (err == error.PathAlreadyExists) {
                var buffer: [std.fs.max_path_bytes]u8 = undefined;
                const len = parent.readLink(io, name, &buffer) catch return rootRefusal(sink, fault, err);
                if (std.mem.eql(u8, buffer[0..len], path)) continue;
            }
            return rootRefusal(sink, fault, err);
        };
    }
}

fn rootRefusal(diag: ?diagnostic.Sink, fault: ?nix_daemon.Diagnostic, err: anyerror) Error {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    diagnostic.noteRefusal(diag, .nix_store_add_root, if (fault) |value| value.message else @errorName(err)) catch
        return error.OutOfMemory;
    return if (err == error.UnsupportedStoreRemote) error.UnsupportedStoreRemote else error.QueryFailed;
}

test "a store path in a PATH entry is found, and cut at its own package" {
    const allocator = std.testing.allocator;
    const records = [_][]const u8{
        "PATH=/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0/bin:" ++
            "/nix/store/q3pvpkn0qmin7x572p3z32hxz9yny73i-git-2.55.0/bin",
    };

    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 2), paths.len);
    try std.testing.expectEqualStrings("/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0", paths[0]);
    try std.testing.expectEqualStrings("/nix/store/q3pvpkn0qmin7x572p3z32hxz9yny73i-git-2.55.0", paths[1]);
}

test "the same package named twice is one mount" {
    const allocator = std.testing.allocator;
    const records = [_][]const u8{
        "PATH=/nix/store/dqxknsb71lsgzfzcdmn6x7fzssqbdyyx-coreutils-9.11/bin",
        "CC=/nix/store/dqxknsb71lsgzfzcdmn6x7fzssqbdyyx-coreutils-9.11/bin/cc",
    };

    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 1), paths.len);
}

test "a value that only mentions the store is not a store path" {
    const allocator = std.testing.allocator;
    const records = [_][]const u8{
        "NIX_STORE=/nix/store",
        "A=/nix/store/",
        "B=/nix/store/short-name",
        "C=/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-not-base32",
    };

    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 0), paths.len);
}

test "a store path inside a compiler flag ends where the flag does" {
    const allocator = std.testing.allocator;
    const records = [_][]const u8{
        "NIX_LDFLAGS=-rpath /nix/store/9k3l8v5p5zh9ai9hjjm45izbkhvlwfdd-glibc-2.42-67/lib " ++
            "-L/nix/store/wqqb6mbnrnm380adc0ry5hdm449xix4f-gcc-15.3.0/lib",
    };

    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 2), paths.len);
    try std.testing.expectEqualStrings("/nix/store/9k3l8v5p5zh9ai9hjjm45izbkhvlwfdd-glibc-2.42-67", paths[0]);
    try std.testing.expectEqualStrings("/nix/store/wqqb6mbnrnm380adc0ry5hdm449xix4f-gcc-15.3.0", paths[1]);
}

const TestStore = struct {
    allocator: std.mem.Allocator,
    tmp: std.testing.TmpDir,
    path: []u8,

    fn init(allocator: std.mem.Allocator, names: []const []const u8) !TestStore {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();

        for (names) |name| try tmp.dir.createDir(std.testing.io, name, .default_dir);

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(std.testing.io, &buffer);
        return .{ .allocator = allocator, .tmp = tmp, .path = try allocator.dupe(u8, buffer[0..len]) };
    }

    fn deinit(self: *TestStore) void {
        self.allocator.free(self.path);
        self.tmp.cleanup();
        self.* = undefined;
    }
};

test "a store path a compiler flag maps to another one ends at the flag's own separator" {
    const allocator = std.testing.allocator;

    // nixpkgs writes this flag for every dependency with an include directory whenever the compiler is not GCC, which covers every Mac and every clang project on Linux. Read with = as a name character, the path ends -libiconv-115.100.1-dev=, nix path-info refuses the whole closure, and the session silently takes the host toolchain.
    const name = "7783lm2vxch7v4v5pmlifkp91qdqdq6d-libiconv-115.100.1-dev";
    var store_dir = try TestStore.init(allocator, &.{name});
    defer store_dir.deinit();

    const flag = try std.fmt.allocPrint(
        allocator,
        "NIX_CFLAGS_COMPILE= -isystem {s}/{s}/include " ++
            "-fmacro-prefix-map={s}/{s}={s}/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-libiconv-115.100.1-dev",
        .{ store_dir.path, name, store_dir.path, name, store_dir.path },
    );
    defer allocator.free(flag);

    const prefix_record = try std.fmt.allocPrint(allocator, "NIX_STORE={s}", .{store_dir.path});
    defer allocator.free(prefix_record);

    const records = [_][]const u8{ prefix_record, flag };
    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    const expected = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ store_dir.path, name });
    defer allocator.free(expected);

    try std.testing.expectEqual(@as(usize, 1), paths.len);
    try std.testing.expectEqualStrings(expected, paths[0]);
}

test "a store name that really holds an equals sign keeps it" {
    const allocator = std.testing.allocator;

    // Nix's own rule for a store name allows =, and a name taken from a URL with a query can carry one, so the ambiguity above is not settled by cutting at the last =.
    const name = "9k3l8v5p5zh9ai9hjjm45izbkhvlwfdd-source.tar.gz?raw=true";
    var store_dir = try TestStore.init(allocator, &.{name});
    defer store_dir.deinit();

    const prefix_record = try std.fmt.allocPrint(allocator, "NIX_STORE={s}", .{store_dir.path});
    defer allocator.free(prefix_record);
    const record = try std.fmt.allocPrint(allocator, "SOURCE={s}/{s}", .{ store_dir.path, name });
    defer allocator.free(record);

    const records = [_][]const u8{ prefix_record, record };
    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    const expected = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ store_dir.path, name });
    defer allocator.free(expected);

    try std.testing.expectEqual(@as(usize, 1), paths.len);
    try std.testing.expectEqualStrings(expected, paths[0]);
}

test "a run with an equals sign the store holds nothing for names nothing" {
    const allocator = std.testing.allocator;

    var store_dir = try TestStore.init(allocator, &.{});
    defer store_dir.deinit();

    const prefix_record = try std.fmt.allocPrint(allocator, "NIX_STORE={s}", .{store_dir.path});
    defer allocator.free(prefix_record);
    const record = try std.fmt.allocPrint(
        allocator,
        "GONE={s}/9k3l8v5p5zh9ai9hjjm45izbkhvlwfdd-gone-1.0=suffix",
        .{store_dir.path},
    );
    defer allocator.free(record);

    const records = [_][]const u8{ prefix_record, record };
    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 0), paths.len);
}

test "host queries reject non-daemon stores before opening a socket" {
    const allocator = std.testing.allocator;
    var env: std.process.Environ.Map = .init(allocator);
    defer env.deinit();
    for ([_][]const u8{ "local", "ssh-ng://builder" }) |remote| {
        try env.put("NIX_REMOTE", remote);
        try std.testing.expectError(error.UnsupportedStoreRemote, connectHost(allocator, std.testing.io, &env, default_prefix, null));
    }
}

test "a path list from nix is sorted, deduplicated, and free of blank lines" {
    const allocator = std.testing.allocator;
    const text =
        \\/nix/store/q3pvpkn0qmin7x572p3z32hxz9yny73i-git-2.55.0
        \\
        \\/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0
        \\/nix/store/q3pvpkn0qmin7x572p3z32hxz9yny73i-git-2.55.0
        \\
    ;

    const paths = try parsePathList(allocator, text);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 2), paths.len);
    try std.testing.expectEqualStrings("/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0", paths[0]);
    try std.testing.expectEqualStrings("/nix/store/q3pvpkn0qmin7x572p3z32hxz9yny73i-git-2.55.0", paths[1]);
}

test "a store somewhere other than /nix/store is read from the dev shell itself" {
    const allocator = std.testing.allocator;
    const records = [_][]const u8{
        "NIX_STORE=/data/nix/store",
        "PATH=/data/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0/bin",
    };

    const paths = try pathsIn(allocator, std.testing.io, &records);
    defer {
        for (paths) |path| allocator.free(path);
        allocator.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 1), paths.len);
    try std.testing.expectEqualStrings(
        "/data/nix/store/91iv42f62ba2k52ry9pr25ygyf2h44b3-zig-0.16.0",
        paths[0],
    );
}
