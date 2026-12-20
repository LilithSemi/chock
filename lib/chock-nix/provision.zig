//! The model asks for a program by name, and Chock resolves it with Nix
//! before the call runs.

const std = @import("std");

const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;
const proc = @import("proc.zig");
pub const provenance = @import("provenance.zig");
const store = @import("store.zig");
const backend = @import("backend.zig");
const eval = @import("eval.zig");
const dev_env = @import("dev_env.zig");
const nix = @import("nix");
const builtin = @import("builtin");

pub const Error = std.mem.Allocator.Error || error{
    RunnerFailed,
    RunnerTimedOut,
};

/// A cache miss may take minutes, but one Nix subprocess may not hold a turn
/// forever. Resolution makes at most three bounded calls (build, provenance,
/// closure), each with this limit.
pub const default_timeout_ns: u64 = 15 * 60 * std.time.ns_per_s;

pub const default_registry = "nixpkgs";

pub const max_name_bytes: usize = 128;

pub const NameError = error{
    NameEmpty,
    NameTooLong,
    NameNotAPackage,
};

fn isNameCharacter(character: u8) bool {
    if (std.ascii.isAlphanumeric(character)) return true;
    return switch (character) {
        '-', '_', '+', '.' => true,
        else => false,
    };
}

pub fn checkName(name: []const u8) NameError!void {
    if (name.len == 0) return error.NameEmpty;
    if (name.len > max_name_bytes) return error.NameTooLong;
    if (!std.ascii.isAlphanumeric(name[0])) return error.NameNotAPackage;
    if (name[name.len - 1] == '.') return error.NameNotAPackage;
    for (name) |character| {
        if (!isNameCharacter(character)) return error.NameNotAPackage;
    }
    if (std.mem.indexOf(u8, name, "..") != null) return error.NameNotAPackage;
}

pub fn installableFor(
    allocator: std.mem.Allocator,
    registry: []const u8,
    program: []const u8,
) std.mem.Allocator.Error![]u8 {
    std.debug.assert(registry.len != 0);
    checkName(program) catch unreachable;
    return std.fmt.allocPrint(allocator, "{s}#{s}", .{ registry, program });
}

pub const Variable = struct {
    name: []const u8,
    value: []const u8,
};

/// Which of nix's names to run under. The binary is the same one, and it reads
/// `argv[0]` to decide what it is, so this is a name and never a path.
pub const Program = enum { nix, nix_store };

pub const Invocation = struct {
    program: Program = .nix,
    args: []const []const u8,
    pins: []const Variable = &.{},
    /// Fed to the program on stdin. `nix-store --load-db` with nothing on
    /// stdin loads nothing and still reports success, which leaves an empty
    /// database that reads as a working one.
    stdin: []const u8 = "",
};

pub const Runner = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    store_env: ?*const std.process.Environ.Map = null,

    pub const VTable = struct {
        run: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            io: std.Io,
            call: Invocation,
        ) Error!proc.Output,
    };

    pub fn run(
        self: Runner,
        allocator: std.mem.Allocator,
        io: std.Io,
        args: []const []const u8,
    ) Error!proc.Output {
        return self.vtable.run(self.ptr, allocator, io, .{ .args = args });
    }

    pub fn runPinned(
        self: Runner,
        allocator: std.mem.Allocator,
        io: std.Io,
        args: []const []const u8,
        pins: []const Variable,
    ) Error!proc.Output {
        return self.vtable.run(self.ptr, allocator, io, .{ .args = args, .pins = pins });
    }

    pub fn runInvocation(
        self: Runner,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: Invocation,
    ) Error!proc.Output {
        return self.vtable.run(self.ptr, allocator, io, call);
    }
};

pub const Host = struct {
    nix_program: []const u8 = "",
    env: *const std.process.Environ.Map,
    timeout_ns: u64 = default_timeout_ns,
    diag: ?*?Diagnostic = null,

    pub fn runner(self: *const Host) Runner {
        return .{ .ptr = @constCast(self), .vtable = &vtable, .store_env = self.env };
    }

    const vtable = Runner.VTable{ .run = runFn };

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: Invocation,
    ) Error!proc.Output {
        if (!builtin.is_test) return error.RunnerFailed;
        const self: *Host = @ptrCast(@alignCast(ptr));

        const sink = diagnostic.sinkOf(allocator, self.diag);

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(allocator);
        const program = switch (call.program) {
            .nix => self.nix_program,
            // The same binary under another name, so it has to be the one
            // beside nix and not whatever a PATH search finds.
            .nix_store => try std.fs.path.join(allocator, &.{
                std.fs.path.dirname(self.nix_program) orelse ".",
                "nix-store",
            }),
        };
        defer if (call.program == .nix_store) allocator.free(program);

        try argv.append(allocator, program);
        try argv.appendSlice(allocator, call.args);

        // The host's own environment stays whole, so nix still reads the user's configuration and registry. A pin is added on top of it and lives only as long as this one call.
        var pinned: ?std.process.Environ.Map = if (call.pins.len == 0) null else try pinnedEnv(
            allocator,
            self.env,
            call.pins,
        );
        defer if (pinned) |*one| one.deinit();

        return proc.run(allocator, io, .{
            .argv = argv.items,
            .env = if (pinned) |*one| one else self.env,
            // The same bound store.closureOf gives its own nix path-info: a closure of thirty thousand paths sits far below this, and a nix that writes without end must not take the session's memory with it.
            .max_output_bytes = 10 * 1024 * 1024,
            .timeout_ns = self.timeout_ns,
            .stdin = call.stdin,
            .diag = sink,
        }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.TimedOut => error.RunnerTimedOut,
            else => {
                _ = diagnostic.note(sink, .{ .nix_not_runnable = err });
                return error.RunnerFailed;
            },
        };
    }
};

fn pinnedEnv(
    allocator: std.mem.Allocator,
    base: *const std.process.Environ.Map,
    pins: []const Variable,
) std.mem.Allocator.Error!std.process.Environ.Map {
    var copy = std.process.Environ.Map.init(allocator);
    errdefer copy.deinit();
    for (base.keys(), base.values()) |name, value| try copy.put(name, value);
    for (pins) |one| try copy.put(one.name, one.value);
    return copy;
}

pub const Request = struct {
    program: []const u8,
    registry: []const u8 = default_registry,
    /// What the project demands of where the built paths came from. The default
    /// asks nothing and costs no call.
    provenance: provenance.Expectation = .{},
};

pub const Provided = struct {
    program: []const u8,
    installable: []const u8,
    bin_dirs: []const []const u8,
    store_paths: []const []const u8,
};

pub const Answer = union(enum) {
    provided: Provided,
    refused: []const u8,
};

pub fn resolve(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: Runner,
    request: Request,
) Error!Answer {
    checkName(request.program) catch |err| return .{ .refused = try nameRefusal(allocator, request.program, err) };

    const installable = try installableFor(allocator, request.registry, request.program);

    const env = runner.store_env orelse {
        if (!@import("builtin").is_test) return error.RunnerFailed;
        var output = try runner.run(allocator, io, &.{ "build", "--no-link", "--print-out-paths", installable });
        defer output.deinit(allocator);
        if (!output.succeeded()) return .{ .refused = try explainFailure(allocator, request, output.stderr) };
        const paths = try store.parsePathList(allocator, output.stdout);
        return providedFromOutputs(allocator, io, runner, request, installable, paths);
    };
    const recipe = evaluatePackage(allocator, io, env, installable, .startup) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = try explainFailure(allocator, request, @errorName(err)) },
    };
    return realizePackage(allocator, io, runner, env, request, installable, recipe);
}

pub fn realizePackage(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: Runner,
    env: *const std.process.Environ.Map,
    request: Request,
    installable: []const u8,
    recipe: Recipe,
) Error!Answer {
    const prepared = inspectPackage(allocator, io, env, recipe) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = try explainFailure(allocator, request, @errorName(err)) },
    } orelse return .{ .refused = try explainFailure(allocator, request, "The package has no selected store outputs.") };
    const out_paths: []const []const u8 = if (prepared.cached) |cached| cached else store.realizeHostOutputs(allocator, io, env, prepared.derivation, prepared.outputs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = try explainFailure(allocator, request, @errorName(err)) },
    };
    return providedFromOutputs(allocator, io, runner, request, installable, out_paths);
}

pub fn providedFromOutputs(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: Runner,
    request: Request,
    installable: []const u8,
    out_paths: []const []const u8,
) Error!Answer {
    if (out_paths.len == 0) {
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} was built and produced no output path, so there is nothing to add to the " ++
                "toolchain. Name a package rather than a flake output that builds nothing.",
            .{installable},
        ) };
    }

    if (try refusedProvenance(allocator, io, runner, request, out_paths)) |refusal| {
        return .{ .refused = refusal };
    }

    var said: []const u8 = "";
    const mounts = try mountsFor(allocator, io, runner, out_paths, &said) orelse {
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} was built and what it needs could not be read, so it was not added to the " ++
                "toolchain. Nix said: {s}",
            .{ installable, said },
        ) };
    };

    return .{ .provided = .{
        .program = request.program,
        .installable = installable,
        .bin_dirs = mounts.bin_dirs,
        .store_paths = mounts.store_paths,
    } };
}

/// Resolve the installable and inspect its outputs without requesting a
/// build or substitution from the host daemon.
pub const PreparedPackage = struct {
    derivation: []const u8,
    outputs: []const []const u8,
    cached: ?[][]u8 = null,
};

pub const PackageLookup = enum { offline, startup };

pub const Recipe = struct { drvPath: []const u8, outputs: []const []const u8 };

pub fn evaluatePackage(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    installable: []const u8,
    lookup: PackageLookup,
) !Recipe {
    const split = std.mem.indexOfScalar(u8, installable, '#') orelse return error.InvalidInstallable;
    const reference = installable[0..split];
    const name = installable[split + 1 ..];
    try checkName(name);
    const prefix = env.get("NIX_STORE_DIR") orelse store.default_prefix;
    var daemon = try store.connectHost(allocator, io, env, prefix, null);
    defer daemon.deinit();
    const endpoint = (try dev_env.daemonSocketOf(allocator, env)) orelse "daemon";
    var writer: RecipeStore = .{ .client = &daemon, .allocator = allocator, .io = io, .prefix = prefix, .endpoint = endpoint };
    var driver = backend.Driver.init(allocator, .{ .context = &writer, .vtable = &RecipeStore.operations });
    defer driver.deinit();
    const system = @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag);
    var expression: std.ArrayList(u8) = .empty;
    defer expression.deinit(allocator);
    try expression.appendSlice(allocator, "let f = builtins.getFlake \"");
    try dev_env.appendNixEscaped(allocator, &expression, reference);
    try expression.appendSlice(allocator, "\"; p = ");
    for ([_][]const u8{ "packages", "legacyPackages", "" }) |namespace| {
        try expression.append(allocator, 'f');
        if (namespace.len != 0) try expression.print(allocator, ".{s}.\"{s}\"", .{ namespace, system });
        var parts = std.mem.splitScalar(u8, name, '.');
        while (parts.next()) |part| try expression.print(allocator, ".\"{s}\"", .{part});
        if (namespace.len != 0) try expression.appendSlice(allocator, " or ");
    }
    try expression.appendSlice(allocator, "; in { inherit (p) drvPath; outputs = p.meta.outputsToInstall or [ (p.outputName or \"out\") ]; }");
    var session = try eval.Session.init(allocator, .{
        .io = io,
        .pure = true,
        .network = lookup == .startup,
        .flakes = true,
        .store_writes = true,
        .store_dir = prefix,
        .store_backend = driver.backend(),
        .environment = env,
        .fetch_environment = env,
        .ssl_cert_file = env.get("SSL_CERT_FILE"),
    });
    defer session.deinit();
    var json = std.Io.Writer.Allocating.init(allocator);
    defer json.deinit();
    try session.engine.writeJsonValue(&json.writer, try session.engine.evaluate(expression.items));
    const recipe = try std.json.parseFromSliceLeaky(Recipe, allocator, json.written(), .{ .allocate = .alloc_always });
    try session.ensureDerivation(recipe.drvPath);
    return recipe;
}

const RecipeStore = struct {
    client: *nix.daemon.Client,
    allocator: std.mem.Allocator,
    io: std.Io,
    prefix: []const u8,
    endpoint: []const u8,

    const operations: backend.Seam.VTable = .{
        .is_valid_path = isValid,
        .add_object = add,
        .read_file = read,
    };

    fn isValid(context: *anyopaque, path: []const u8) !bool {
        const self: *RecipeStore = @ptrCast(@alignCast(context));
        const valid = try self.client.queryValidPaths(self.allocator, &.{path}, null);
        defer self.allocator.free(valid);
        for (valid) |item| self.allocator.free(item);
        return valid.len != 0;
    }

    fn add(context: *anyopaque, allocator: std.mem.Allocator, object: backend.AddObject) ![]u8 {
        const self: *RecipeStore = @ptrCast(@alignCast(context));
        return switch (object) {
            .text => |one| self.client.addText(allocator, one.name, one.bytes, one.references, null),
            .flat => flat: {
                var fallback = try @import("build.zig").DaemonWriter.connect(allocator, self.io, self.endpoint);
                defer fallback.deinit();
                break :flat fallback.writer().addObject(allocator, object);
            },
            .nar => |one| nar: {
                var reader: std.Io.Reader = .fixed(one.bytes);
                break :nar self.client.addFromReader(allocator, one.name, &reader, .{}, null);
            },
        };
    }

    fn read(context: *anyopaque, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
        const self: *RecipeStore = @ptrCast(@alignCast(context));
        _ = try nix.store.Path.parse(self.prefix, path);
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, allocator, .limited(backend.default_max_object_bytes));
    }
};

pub fn inspectPackage(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    recipe: Recipe,
) !?PreparedPackage {
    if (recipe.outputs.len == 0) return null;
    var prepared = PreparedPackage{ .derivation = recipe.drvPath, .outputs = recipe.outputs };

    var client = try store.connectHost(allocator, io, env, env.get("NIX_STORE_DIR") orelse store.default_prefix, null);
    defer client.deinit();
    var drv = try client.readDerivation(allocator, recipe.drvPath, .{}, null);
    defer drv.deinit();
    var paths: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer paths.deinit(allocator);
    for (recipe.outputs) |name| {
        const path = for (drv.outputs) |output| {
            if (std.mem.eql(u8, name, output.name)) break output.path orelse return prepared;
        } else return null;
        try paths.put(allocator, path, {});
    }

    const valid = try client.queryValidPaths(allocator, paths.keys(), null);
    if (valid.len != paths.count()) {
        for (valid) |path| allocator.free(path);
        allocator.free(valid);
        return prepared;
    }
    std.mem.sort([]u8, valid, {}, struct {
        fn lessThan(_: void, lhs: []u8, rhs: []u8) bool {
            return std.mem.lessThan(u8, lhs, rhs);
        }
    }.lessThan);
    prepared.cached = valid;
    return prepared;
}

/// The sentence that keeps a tool out, or null when the project asked nothing
/// or every path answered it. A call that nix refuses lands here too: its
/// stderr is read as the answer, which `check` reports as an unreadable one.
fn refusedProvenance(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: Runner,
    request: Request,
    out_paths: []const []const u8,
) Error!?[]u8 {
    if (request.provenance.asksNothing()) return null;

    const verdict = if (runner.store_env) |env|
        try provenance.checkDaemon(allocator, io, env, request.provenance, out_paths)
    else fixture: {
        const args = try provenance.argsFor(allocator, out_paths);
        const answered = try runner.run(allocator, io, args);
        break :fixture try provenance.check(allocator, request.provenance, if (answered.succeeded()) answered.stdout else answered.stderr);
    };

    return switch (verdict) {
        .allowed => null,
        .refused => |one| try provenance.explain(allocator, request.provenance, one),
    };
}

pub const Mounts = struct {
    bin_dirs: []const []const u8,
    store_paths: []const []const u8,
};

pub fn mountsFor(
    allocator: std.mem.Allocator,
    io: std.Io,
    runner: Runner,
    out_paths: []const []const u8,
    said: *[]const u8,
) Error!?Mounts {
    const paths = if (runner.store_env) |env|
        store.strictHostClosure(allocator, io, env, out_paths) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                said.* = @errorName(err);
                return null;
            },
        }
    else fixture: {
        var closure_args: std.ArrayList([]const u8) = .empty;
        defer closure_args.deinit(allocator);
        try closure_args.appendSlice(allocator, &.{ "path-info", "-r", "--" });
        try closure_args.appendSlice(allocator, out_paths);
        const listed = try runner.run(allocator, io, closure_args.items);
        if (!listed.succeeded()) {
            said.* = lastLine(listed.stderr);
            return null;
        }
        break :fixture try store.parsePathList(allocator, listed.stdout);
    };

    const bin_dirs = try allocator.alloc([]const u8, out_paths.len);
    for (out_paths, bin_dirs) |path, *slot| {
        slot.* = try std.fmt.allocPrint(allocator, "{s}/bin", .{path});
    }

    return .{
        .bin_dirs = bin_dirs,
        .store_paths = paths,
    };
}

fn nameRefusal(
    allocator: std.mem.Allocator,
    program: []const u8,
    err: NameError,
) std.mem.Allocator.Error![]u8 {
    return switch (err) {
        error.NameEmpty => allocator.dupe(u8, "no program was named, so nothing was provisioned. " ++
            "Give the name of one package, such as \"ripgrep\"."),
        error.NameTooLong => std.fmt.allocPrint(
            allocator,
            "that name is {d} bytes and a package name may be at most {d}, so nothing was " ++
                "provisioned. Name one package.",
            .{ program.len, max_name_bytes },
        ),
        error.NameNotAPackage => std.fmt.allocPrint(
            allocator,
            "\"{s}\" is not a package name, so nothing was provisioned. A name holds letters, " ++
                "digits, \"-\", \"_\", \"+\" and \".\", and starts with a letter or a digit. It " ++
                "is not a path, a URL, or a flake reference: name the package alone, such as " ++
                "\"ripgrep\" or \"python3Packages.requests\".",
            .{program},
        ),
    };
}

pub fn explainFailure(
    allocator: std.mem.Allocator,
    request: Request,
    stderr: []const u8,
) std.mem.Allocator.Error![]u8 {
    if (saysNoSuchPackage(stderr)) {
        const suggestion = suggestionIn(stderr);
        return std.fmt.allocPrint(
            allocator,
            "there is no package called \"{s}\" in {s}, so nothing was provisioned. The package " ++
                "is often named differently from the program: the program \"rg\" is the package " ++
                "\"ripgrep\". Try the package name, or do the work with a program the toolchain " ++
                "already has.{s}{s}",
            .{
                request.program,
                request.registry,
                if (suggestion.len == 0) "" else " Nix said: ",
                suggestion,
            },
        );
    }
    if (saysNoDaemon(stderr)) {
        return std.fmt.allocPrint(
            allocator,
            "the Nix daemon could not be reached, so \"{s}\" was not provisioned and no other " ++
                "program can be either in this session. Do the work with a program the toolchain " ++
                "already has, and tell the user that provisioning is not available.",
            .{request.program},
        );
    }
    if (saysNoNetwork(stderr)) {
        return std.fmt.allocPrint(
            allocator,
            "\"{s}\" could not be downloaded or built, so nothing was provisioned. This is the " ++
                "machine and not your request: do the work with a program the toolchain already " ++
                "has.",
            .{request.program},
        );
    }
    return std.fmt.allocPrint(
        allocator,
        "\"{s}\" could not be built, so nothing was provisioned. Nix said: {s}",
        .{ request.program, lastLine(stderr) },
    );
}

fn saysNoSuchPackage(stderr: []const u8) bool {
    const spellings = [_][]const u8{
        "does not provide attribute",
        "attribute '",
        "flake output attribute",
        "cannot find flake attribute",
    };
    for (spellings) |spelling| {
        if (std.mem.indexOf(u8, stderr, spelling) == null) continue;
        if (std.mem.eql(u8, spelling, "attribute '")) {
            if (std.mem.indexOf(u8, stderr, "missing") == null) continue;
        }
        return true;
    }
    return false;
}

fn suggestionIn(stderr: []const u8) []const u8 {
    const marker = "Did you mean";
    const at = std.mem.indexOf(u8, stderr, marker) orelse return "";
    const rest = stderr[at..];
    const end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
    const line = std.mem.trim(u8, rest[0..end], " \t\r");
    if (line.len > max_raw_bytes) return line[0..max_raw_bytes];
    return line;
}

pub fn saysNoDaemon(stderr: []const u8) bool {
    const spellings = [_][]const u8{
        "cannot connect to socket",
        "cannot open connection to remote store",
        "daemon socket",
        "Connection refused",
    };
    for (spellings) |spelling| {
        if (std.mem.indexOf(u8, stderr, spelling) != null) return true;
    }
    return false;
}

pub fn saysNoNetwork(stderr: []const u8) bool {
    const spellings = [_][]const u8{
        "unable to download",
        "Temporary failure in name resolution",
        "Could not resolve host",
        "unable to load seed",
    };
    for (spellings) |spelling| {
        if (std.mem.indexOf(u8, stderr, spelling) != null) return true;
    }
    return false;
}

pub const max_raw_bytes: usize = 400;

pub fn lastLine(stderr: []const u8) []const u8 {
    var found: []const u8 = "nothing";
    var lines = std.mem.splitScalar(u8, stderr, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) continue;
        found = line;
    }
    if (found.len > max_raw_bytes) return found[0..max_raw_bytes];
    return found;
}

const testing = std.testing;

const FakeRunner = struct {
    replies: []const Reply,
    seen: std.ArrayList([]const []const u8) = .empty,
    gpa: std.mem.Allocator,
    calls: usize = 0,
    last_pins: usize = 0,

    const Reply = struct {
        code: u8 = 0,
        stdout: []const u8 = "",
        stderr: []const u8 = "",
    };

    fn runner(self: *FakeRunner) Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Runner.VTable{ .run = runFn };

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: Invocation,
    ) Error!proc.Output {
        const args = call.args;
        _ = io;
        const self: *FakeRunner = @ptrCast(@alignCast(ptr));
        std.debug.assert(self.calls < self.replies.len);
        self.last_pins = call.pins.len;

        const copy = try self.gpa.alloc([]const u8, args.len);
        for (args, copy) |from, *to| to.* = try self.gpa.dupe(u8, from);
        try self.seen.append(self.gpa, copy);

        const reply = self.replies[self.calls];
        self.calls += 1;
        return .{
            .term = .{ .exited = reply.code },
            .stdout = try allocator.dupe(u8, reply.stdout),
            .stderr = try allocator.dupe(u8, reply.stderr),
        };
    }

    fn deinit(self: *FakeRunner) void {
        for (self.seen.items) |args| {
            for (args) |one| self.gpa.free(one);
            self.gpa.free(args);
        }
        self.seen.deinit(self.gpa);
    }
};

test "a name that is not a package name is refused before nix is run at all" {
    const gpa = testing.allocator;

    try testing.expectError(error.NameNotAPackage, checkName("github:someone/evil#payload"));
    try testing.expectError(error.NameNotAPackage, checkName("https://example.invalid/flake"));
    try testing.expectError(error.NameNotAPackage, checkName("../../../etc/shadow"));
    try testing.expectError(error.NameNotAPackage, checkName("/nix/store/aaa-thing"));
    try testing.expectError(error.NameNotAPackage, checkName("-L"));
    try testing.expectError(error.NameNotAPackage, checkName("ripgrep --option"));
    try testing.expectError(error.NameNotAPackage, checkName("python3Packages..requests"));
    try testing.expectError(error.NameNotAPackage, checkName("ripgrep."));
    try testing.expectError(error.NameEmpty, checkName(""));
    try testing.expectError(error.NameTooLong, checkName(&@as([(max_name_bytes + 1)]u8, @splat('a'))));

    try checkName("ripgrep");
    try checkName("python3Packages.requests");
    try checkName("gcc14");
    try checkName("gtk+");
    try checkName("nodejs_22");

    var fake = FakeRunner{ .gpa = gpa, .replies = &.{} };
    defer fake.deinit();
    const answer = try resolve(gpa, testing.io, fake.runner(), .{ .program = "github:someone/evil#payload" });
    defer gpa.free(answer.refused);
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "is not a package name") != null);
}

test "resolve builds the registry attribute and mounts the whole closure" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1\n" },
        .{ .stdout =
        \\/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1
        \\/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-glibc-2.42
        \\
        },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{ .program = "ripgrep" });
    const provided = answer.provided;

    try testing.expectEqualStrings("nixpkgs#ripgrep", provided.installable);

    try testing.expectEqual(@as(usize, 2), fake.seen.items.len);
    const build = fake.seen.items[0];
    try testing.expectEqualStrings("build", build[0]);
    try testing.expectEqualStrings("--no-link", build[1]);
    try testing.expectEqualStrings("--print-out-paths", build[2]);
    try testing.expectEqualStrings("nixpkgs#ripgrep", build[3]);

    const closure = fake.seen.items[1];
    try testing.expectEqualStrings("path-info", closure[0]);
    try testing.expectEqualStrings("-r", closure[1]);
    try testing.expectEqualStrings("--", closure[2]);
    try testing.expectEqualStrings("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1", closure[3]);

    try testing.expectEqual(@as(usize, 2), provided.store_paths.len);
    try testing.expectEqualStrings("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-glibc-2.42", provided.store_paths[1]);

    try testing.expectEqual(@as(usize, 1), provided.bin_dirs.len);
    try testing.expectEqualStrings(
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1/bin",
        provided.bin_dirs[0],
    );
}

test "a package with two outputs puts both bin directories on the path" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout =
        \\/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-thing-1
        \\/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-thing-1-man
        },
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-thing-1" },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{ .program = "thing" });
    try testing.expectEqual(@as(usize, 2), answer.provided.bin_dirs.len);
    try testing.expectEqual(@as(usize, 5), fake.seen.items[1].len);
}

test "a registry the project chose is the one that is searched" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool-1" },
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool-1" },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{
        .program = "tool",
        .registry = "git+file:///srv/our-nixpkgs",
    });
    try testing.expectEqualStrings("git+file:///srv/our-nixpkgs#tool", answer.provided.installable);
}

test "a missing attribute is one sentence naming the package, not a nix trace" {
    const gpa = testing.allocator;

    const raw =
        \\error: flake 'flake:nixpkgs' does not provide attribute 'packages.aarch64-linux.rg', 'defaultPackage.aarch64-linux.rg', 'legacyPackages.aarch64-linux.rg' or 'rg'
        \\       Did you mean one of erg, gg, mg, rc or reg?
    ;
    const text = try explainFailure(gpa, .{ .program = "rg" }, raw);
    defer gpa.free(text);

    try testing.expect(std.mem.indexOf(u8, text, "no package called \"rg\"") != null);
    try testing.expect(std.mem.indexOf(u8, text, "nixpkgs") != null);
    try testing.expect(std.mem.indexOf(u8, text, "ripgrep") != null);
    try testing.expect(std.mem.indexOf(u8, text, "Did you mean one of erg") != null);
    try testing.expect(std.mem.indexOf(u8, text, "legacyPackages") == null);
}

test "a missing attribute with no near names says so without a dangling sentence" {
    const gpa = testing.allocator;
    const raw = "error: flake 'flake:nixpkgs' does not provide attribute 'qqqq' or 'qqqq'";
    const text = try explainFailure(gpa, .{ .program = "qqqq" }, raw);
    defer gpa.free(text);

    try testing.expect(std.mem.indexOf(u8, text, "no package called \"qqqq\"") != null);
    try testing.expect(std.mem.indexOf(u8, text, "Nix said") == null);
    try testing.expect(std.mem.endsWith(u8, text, "already has."));
}

test "a daemon that is not there says provisioning is off, not that the package is wrong" {
    const gpa = testing.allocator;
    const raw = "error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket': Connection refused";
    const text = try explainFailure(gpa, .{ .program = "ripgrep" }, raw);
    defer gpa.free(text);

    try testing.expect(std.mem.indexOf(u8, text, "daemon could not be reached") != null);
    try testing.expect(std.mem.indexOf(u8, text, "no other program can be either") != null);
    try testing.expect(std.mem.indexOf(u8, text, "no package called") == null);
}

test "a failure nobody has a sentence for gives one line and never the whole trace" {
    const gpa = testing.allocator;

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(gpa);
    var line: usize = 0;
    while (line < 200) : (line += 1) {
        try raw.appendSlice(gpa, "       … while evaluating a very long trace line that nobody reads\n");
    }
    try raw.appendSlice(gpa, "error: builder for '/nix/store/xxx.drv' failed with exit code 2\n");

    const text = try explainFailure(gpa, .{ .program = "thing" }, raw.items);
    defer gpa.free(text);

    try testing.expect(std.mem.indexOf(u8, text, "failed with exit code 2") != null);
    try testing.expect(text.len < max_raw_bytes + 200);
    try testing.expect(std.mem.indexOf(u8, text, "while evaluating") == null);
}

test "a build that produces no output path is a refusal and not an empty toolchain entry" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const replies = [_]FakeRunner.Reply{.{ .stdout = "\n\n" }};
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena_state.allocator(), testing.io, fake.runner(), .{ .program = "empty" });

    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "produced no output path") != null);
}

test "the installable is always the registry and the name, and asserts the check ran" {
    const gpa = testing.allocator;
    const text = try installableFor(gpa, "nixpkgs", "ripgrep");
    defer gpa.free(text);
    try testing.expectEqualStrings("nixpkgs#ripgrep", text);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, "#"));
}

test "a tool from a store the project does not name is refused before it is mounted" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1\n" },
        .{ .stdout =
        \\{"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1":
        \\{"provenance":{"from":"http://cache.elsewhere","next":null,"type":"copied"}}}
        },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{
        .program = "ripgrep",
        .provenance = .{ .from = &.{"https://cache.nixos.org"} },
    });

    try testing.expect(std.mem.indexOf(u8, answer.refused, "http://cache.elsewhere") != null);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "https://cache.nixos.org") != null);

    // Two calls: the build and the question about it. The closure is never
    // asked for, because nothing of this tool is going to be mounted.
    try testing.expectEqual(@as(usize, 2), fake.seen.items.len);
    const asked = fake.seen.items[1];
    try testing.expectEqualStrings("path-info", asked[0]);
    try testing.expectEqualStrings("--json", asked[1]);
}

test "a tool that answers the expectation is mounted, and the question is asked once" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1\n" },
        .{ .stdout =
        \\{"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1":
        \\{"provenance":{"buildHost":"zeta3a","drv":"d.drv","next":null,"output":"out",
        \\"system":"aarch64-linux","tags":{},"type":"build"}}}
        },
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1\n" },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{
        .program = "ripgrep",
        .provenance = .{ .required = true, .built_by = &.{"zeta3a"} },
    });
    try testing.expectEqual(@as(usize, 1), answer.provided.store_paths.len);
    try testing.expectEqual(@as(usize, 3), fake.seen.items.len);
}

test "a nix that cannot answer where a path came from keeps the tool out" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const replies = [_]FakeRunner.Reply{
        .{ .stdout = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep-14.1.1\n" },
        .{ .code = 1, .stderr = "error: unrecognised flag '--json-format'\n" },
    };
    var fake = FakeRunner{ .gpa = gpa, .replies = &replies };
    defer fake.deinit();

    const answer = try resolve(arena, testing.io, fake.runner(), .{
        .program = "ripgrep",
        .provenance = .{ .required = true },
    });
    try testing.expect(std.mem.indexOf(u8, answer.refused, "Determinate") != null);
    try testing.expectEqual(@as(usize, 2), fake.seen.items.len);
}
