//! Reads the environment a project's Nix dev shell states.
//!
//! The evaluation happens in this process, through fix. The build that follows
//! it does not: the environment is what `$stdenv/setup` and the shellHook leave
//! behind. The store daemon realizes the derivation Fix wrote to the store.

const std = @import("std");
const inputs = @import("inputs.zig");
const derivation = @import("store").derivation;

const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;
const eval = @import("eval.zig");
const proc = @import("proc.zig");
const store = @import("store.zig");
const nix_daemon = @import("nix").daemon;

pub const Error = proc.Error || error{
    EvalFailed,
    DevEnvFailed,
    UnsupportedStoreRemote,
};

const base_keys = [_][]const u8{
    "HOME",
    "USER",
    "LOGNAME",
    "TERM",
};

const max_env_bytes: usize = 1024 * 1024;

const interpreter_names = [_][]const u8{ "BASH", "CONFIG_SHELL", "SHELL", "builder" };

/// Whether a dev shell name carries the flake it comes from, as
/// `nixpkgs#zig_0_17` does. A bare name is an attribute of the project's own
/// flake.
pub fn namesItsOwnFlake(shell_name: []const u8) bool {
    return std.mem.indexOfScalar(u8, shell_name, '#') != null;
}

/// What `nix print-dev-env` is given. A name of its own flake is used as it is,
/// so a project with no flake.nix can still name a toolchain.
pub fn installableFor(
    allocator: std.mem.Allocator,
    flake_dir: []const u8,
    shell_name: ?[]const u8,
) std.mem.Allocator.Error![]u8 {
    const name = shell_name orelse return allocator.dupe(u8, flake_dir);
    if (namesItsOwnFlake(name)) return allocator.dupe(u8, name);
    return std.fmt.allocPrint(allocator, "{s}#{s}", .{ flake_dir, name });
}

/// The output sets a dev shell name is looked for in, in order. The same order
/// `nix develop` uses, so a name resolves to the same output.
const shell_namespaces = [_][]const u8{ "devShells", "packages", "legacyPackages" };

/// The expression that selects a dev shell from a flake. The system is written
/// in as a literal rather than read from `builtins.currentSystem`, so the
/// expression says the same thing whatever the evaluation's own purity is.
pub fn installableExpression(
    allocator: std.mem.Allocator,
    flake_dir: []const u8,
    shell_name: ?[]const u8,
    system: []const u8,
) std.mem.Allocator.Error![]u8 {
    var reference = flake_dir;
    var attr_path: []const u8 = "default";
    if (shell_name) |name| {
        if (std.mem.indexOfScalar(u8, name, '#')) |hash| {
            reference = name[0..hash];
            attr_path = name[hash + 1 ..];
            if (attr_path.len == 0) attr_path = "default";
        } else {
            attr_path = name;
        }
    }

    var suffix: std.ArrayList(u8) = .empty;
    defer suffix.deinit(allocator);
    var parts = std.mem.splitScalar(u8, attr_path, '.');
    while (parts.next()) |part| {
        if (part.len == 0) continue;
        try suffix.appendSlice(allocator, ".\"");
        try appendNixEscaped(allocator, &suffix, part);
        try suffix.append(allocator, '"');
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "(let f = builtins.getFlake \"");
    try appendNixEscaped(allocator, &out, reference);
    try out.appendSlice(allocator, "\"; s = \"");
    try appendNixEscaped(allocator, &out, system);
    try out.appendSlice(allocator, "\"; in ");
    for (shell_namespaces) |namespace| {
        try out.appendSlice(allocator, "f.");
        try out.appendSlice(allocator, namespace);
        try out.appendSlice(allocator, ".${s}");
        try out.appendSlice(allocator, suffix.items);
        try out.appendSlice(allocator, " or ");
    }
    try out.append(allocator, 'f');
    try out.appendSlice(allocator, suffix.items);
    try out.append(allocator, ')');
    return out.toOwnedSlice(allocator);
}

pub fn appendNixEscaped(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    text: []const u8,
) std.mem.Allocator.Error!void {
    for (text) |byte| {
        // A bare `$` is only special before `{`, and escaping every one of them
        // is still the same string.
        switch (byte) {
            '"', '\\', '$' => try out.append(allocator, '\\'),
            else => {},
        }
        try out.append(allocator, byte);
    }
}

/// Runs in the get-env build and dumps the environment the dev shell states.
/// The build log goes to stdout and the dump to `$out`, so the two never mix.
///
/// The dropped names belong to the build and not to the dev shell. `read`
/// subtracts a bare shell from this, but it cannot subtract a name only the
/// build has, so a kept `TMPDIR` would point every tool call at `/build`.
/// `NIX_STORE` stays, because it is how `store.prefixIn` finds the store.
/// `shellHook` goes, because this build already ran it.
const get_env_script =
    \\set +eu 2>/dev/null || true
    \\export IN_NIX_SHELL="${IN_NIX_SHELL:-impure}"
    \\if [ -n "${stdenv:-}" ] && [ -e "$stdenv/setup" ]; then
    \\  source "$stdenv/setup" || true
    \\  eval "${shellHook:-}" || true
    \\fi
    \\export -p | while IFS= read -r __chock_line; do
    \\  case "$__chock_line" in
    \\    "declare -x HOME="*|"declare -x PWD="*|"declare -x OLDPWD"*|"declare -x SHLVL="*|"declare -x _="*) continue ;;
    \\    "declare -x PPID="*|"declare -x BASHPID="*|"declare -x IFS="*|"declare -x HOSTNAME="*) continue ;;
    \\    "declare -x SHELLOPTS="*|"declare -x BASHOPTS="*) continue ;;
    \\    "declare -x NIX_BUILD_TOP="*|"declare -x NIX_BUILD_CORES="*|"declare -x NIX_LOG_FD="*) continue ;;
    \\    "declare -x NIX_ENFORCE_PURITY="*|"declare -x TMP="*|"declare -x TMPDIR="*) continue ;;
    \\    "declare -x TEMP="*|"declare -x TEMPDIR="*|"declare -x TERM="*|"declare -x TZ="*) continue ;;
    \\    "declare -x UID="*|"declare -x SHELL="*|"declare -x out="*|"declare -x outputs="*) continue ;;
    \\    "declare -x shellHook="*) continue ;;
    \\  esac
    \\  printf '%s\n' "$__chock_line"
    \\done > "$out"
;

/// A copy of the dev shell's recipe whose builder dumps the environment instead
/// of building anything. Every other output is dropped, because those name
/// paths nothing has built.
fn getEnvDrv(allocator: std.mem.Allocator, record: *const derivation.DebugRecord) Error!derivation.Drv {
    var env: std.ArrayList(derivation.EnvVar) = .empty;
    errdefer env.deinit(allocator);

    var has_out = false;
    var has_outputs = false;
    for (record.env) |variable| {
        if (namesOutput(record.outputs, variable.name) and !std.mem.eql(u8, variable.name, "out")) continue;
        if (std.mem.eql(u8, variable.name, "out")) {
            try env.append(allocator, .{ .name = try allocator.dupe(u8, "out"), .value = try allocator.dupe(u8, "") });
            has_out = true;
        } else if (std.mem.eql(u8, variable.name, "outputs")) {
            try env.append(allocator, .{ .name = try allocator.dupe(u8, "outputs"), .value = try allocator.dupe(u8, "out") });
            has_outputs = true;
        } else {
            try env.append(allocator, .{
                .name = try allocator.dupe(u8, variable.name),
                .value = try allocator.dupe(u8, variable.value),
            });
        }
    }
    if (!has_out) try env.append(allocator, .{ .name = try allocator.dupe(u8, "out"), .value = try allocator.dupe(u8, "") });
    if (!has_outputs) try env.append(allocator, .{ .name = try allocator.dupe(u8, "outputs"), .value = try allocator.dupe(u8, "out") });

    const outputs = try allocator.alloc(derivation.DrvOutput, 1);
    outputs[0] = .{ .name = try allocator.dupe(u8, "out"), .path = "", .hash_algo = "", .hash = "" };

    const input_drvs = try allocator.alloc(derivation.DrvInput, record.input_drvs.len);
    for (record.input_drvs, input_drvs) |source, *slot| {
        const names = try allocator.alloc([]const u8, source.outputs.len);
        for (source.outputs, names) |name, *name_slot| name_slot.* = try allocator.dupe(u8, name);
        slot.* = .{ .path = try allocator.dupe(u8, source.path), .outputs = names };
    }

    const input_srcs = try allocator.alloc([]const u8, record.input_srcs.len);
    for (record.input_srcs, input_srcs) |source, *slot| slot.* = try allocator.dupe(u8, source);

    const args = try allocator.alloc([]const u8, 2);
    args[0] = try allocator.dupe(u8, "-c");
    args[1] = try allocator.dupe(u8, get_env_script);

    return .{
        .name = try allocator.dupe(u8, record.name),
        .outputs = outputs,
        .input_drvs = input_drvs,
        .input_srcs = input_srcs,
        .system = try allocator.dupe(u8, record.system),
        .builder = try allocator.dupe(u8, record.builder),
        .args = args,
        .env = try env.toOwnedSlice(allocator),
    };
}

fn namesOutput(outputs: []const derivation.DrvOutput, name: []const u8) bool {
    for (outputs) |output| {
        if (std.mem.eql(u8, output.name, name)) return true;
    }
    return false;
}

/// What the dev environment is read from, and what it is built with.
pub const EvalOptions = struct {
    project_root: []const u8,
    shell_name: ?[]const u8 = null,
    host_env: *const std.process.Environ.Map,
    proxy: ?[]const u8 = null,
    diag: ?diagnostic.Sink = null,
};

/// The dev environment, as the bash script `read` sources. The evaluation runs
/// in this process. A refusal names what refused, and never falls back to a
/// `nix` evaluation.
pub fn evaluate(allocator: std.mem.Allocator, io: std.Io, options: EvalOptions) Error![]u8 {
    var daemon_fault: ?nix_daemon.Diagnostic = null;
    defer if (daemon_fault) |*fault| fault.deinit(allocator);
    var daemon = store.connectHost(
        allocator,
        io,
        options.host_env,
        options.host_env.get("NIX_STORE_DIR") orelse store.default_prefix,
        &daemon_fault,
    ) catch |err| return buildRefusal(options.diag, daemon_fault, err);
    defer daemon.deinit();

    const daemon_socket = try daemonSocketOf(allocator, options.host_env);
    defer if (daemon_socket) |uri| allocator.free(uri);

    var fetch_env: ?std.process.Environ.Map = if (options.proxy != null) try options.host_env.clone(allocator) else null;
    defer if (fetch_env) |*env| env.deinit();
    if (fetch_env) |*env| try inputs.setProxy(env, options.proxy.?);

    var session = eval.Session.init(allocator, .{
        // A flake input is a tarball in fix's own cache, and a pure evaluation
        // may not read a path outside its roots, so this one is impure.
        .pure = false,
        .roots = &.{options.project_root},
        .io = io,
        // A flake input is fetched here, in this process, by fix's own
        // transports. `nix print-dev-env` fetched the same inputs in a process
        // of its own, so this is the same reach by another program.
        .network = true,
        .flakes = true,
        .store_writes = true,
        .derivation_debug = true,
        .store_dir = options.host_env.get("NIX_STORE_DIR"),
        .daemon_socket = daemon_socket,
        .ssl_cert_file = options.host_env.get("SSL_CERT_FILE"),
        .environment = options.host_env,
        .fetch_environment = if (fetch_env) |*env| env else null,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(options.diag, .dev_env_evaluation, "the evaluator could not be started", err),
    };
    defer session.deinit();

    // The system double comes from the evaluator, which is the same one the
    // expression below has to agree with.
    const source = try installableExpression(
        allocator,
        options.project_root,
        options.shell_name,
        session.engine.systemName(),
    );
    defer allocator.free(source);

    const value = session.engine.evaluate(source) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuseWithTrace(allocator, options.diag, &session, source, err),
    };

    const paths = (session.engine.derivationBuildPaths(value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuseWithTrace(allocator, options.diag, &session, source, err),
    }) orelse return refuse(
        options.diag,
        .dev_env_evaluation,
        "the dev shell is not a derivation, so it states no environment",
        null,
    );

    const record = recordFor(session.engine.derivationDebugRecords(), paths.drv_path) orelse
        return refuse(options.diag, .dev_env_evaluation, "the dev shell's build recipe could not be recovered", null);

    for (record.env) |variable| {
        if (std.mem.eql(u8, variable.name, "__json")) return refuse(
            options.diag,
            .dev_env_evaluation,
            "this dev shell sets __structuredAttrs, which chock cannot read yet",
            null,
        );
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();

    var drv = try getEnvDrv(scratch, record);
    const computed = drv.computePaths(scratch, session.engine.storeResolver()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(options.diag, .dev_env_evaluation, "the get-env derivation could not be computed", err),
    };
    const out_path = try scratch.dupe(u8, drv.outputs[0].path);

    // The get-env derivation names the dev shell's own input derivations, so
    // those have to be in the store before this one can be written beside them.
    session.engine.ensureDerivationClosure(record.drv_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuseStore(options.diag, &session, "the dev shell's derivations could not be written to the store", err),
    };
    session.engine.instantiateDrv(computed.drv_path, computed.drv_aterm, computed.drv_text_references) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuseStore(options.diag, &session, "the get-env derivation could not be written to the store", err),
    };

    daemon.realizeDerivation(allocator, computed.drv_path, .{ .named = &.{"out"} }, &daemon_fault) catch |err|
        return buildRefusal(options.diag, daemon_fault, err);

    const dump = session.engine.readStorePathFile(io, allocator, out_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(options.diag, .dev_env_build, "the built dev environment could not be read", err),
    };
    return dump;
}

fn buildRefusal(diag: ?diagnostic.Sink, fault: ?nix_daemon.Diagnostic, err: anyerror) Error {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    diagnostic.noteRefusal(diag, .dev_env_build, if (fault) |value| value.message else @errorName(err)) catch
        return error.OutOfMemory;
    return if (err == error.UnsupportedStoreRemote) error.UnsupportedStoreRemote else error.DevEnvFailed;
}

/// The store URI for the daemon this machine names, or null to leave the
/// evaluator's own default. fix takes a URI rather than a path, so a bare
/// socket path is tagged here.
pub fn daemonSocketOf(
    allocator: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
) std.mem.Allocator.Error!?[]u8 {
    if (host_env.get("NIX_REMOTE")) |remote| {
        if (std.mem.startsWith(u8, remote, "unix:///")) return try allocator.dupe(u8, remote);
    }
    const socket = host_env.get("NIX_DAEMON_SOCKET_PATH") orelse return null;
    if (socket.len == 0) return null;
    if (!std.fs.path.isAbsolute(socket)) return try allocator.dupe(u8, socket);
    return try std.fmt.allocPrint(allocator, "unix://{s}", .{socket});
}

test "a socket path becomes a store uri, and a uri is left as it is" {
    const allocator = std.testing.allocator;

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try std.testing.expectEqual(@as(?[]u8, null), try daemonSocketOf(allocator, &env));

    try env.put("NIX_DAEMON_SOCKET_PATH", "");
    try std.testing.expectEqual(@as(?[]u8, null), try daemonSocketOf(allocator, &env));

    try env.put("NIX_DAEMON_SOCKET_PATH", "/nix/var/nix/daemon-socket/socket");
    const tagged = (try daemonSocketOf(allocator, &env)).?;
    defer allocator.free(tagged);
    try std.testing.expectEqualStrings("unix:///nix/var/nix/daemon-socket/socket", tagged);

    try env.put("NIX_DAEMON_SOCKET_PATH", "ssh-ng://builder");
    const kept = (try daemonSocketOf(allocator, &env)).?;
    defer allocator.free(kept);
    try std.testing.expectEqualStrings("ssh-ng://builder", kept);
}

fn recordFor(records: []const derivation.DebugRecord, drv_path: []const u8) ?*const derivation.DebugRecord {
    for (records) |*record| {
        if (std.mem.eql(u8, record.drv_path, drv_path)) return record;
    }
    return null;
}

fn refuse(
    diag: ?diagnostic.Sink,
    what: diagnostic.Diagnostic.What,
    said: []const u8,
    err: ?anyerror,
) Error {
    if (err) |cause| {
        var buffer: [512]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, "{s} ({s})", .{ said, @errorName(cause) }) catch said;
        diagnostic.noteRefusal(diag, what, text) catch {};
    } else {
        diagnostic.noteRefusal(diag, what, said) catch {};
    }
    return error.EvalFailed;
}

/// A refusal carrying the evaluator's own trace, which names the line of the
/// flake that would not evaluate.
fn refuseWithTrace(
    allocator: std.mem.Allocator,
    diag: ?diagnostic.Sink,
    session: *eval.Session,
    source: []const u8,
    err: anyerror,
) Error {
    var text: std.Io.Writer.Allocating = .init(allocator);
    defer text.deinit();
    text.writer.print("{s}\n", .{@errorName(err)}) catch
        return refuse(diag, .dev_env_evaluation, "the dev shell would not evaluate", err);
    session.writeDiagnostics(&text.writer, source) catch {};
    return refuse(diag, .dev_env_evaluation, text.writer.buffered(), null);
}

fn refuseStore(
    diag: ?diagnostic.Sink,
    session: *eval.Session,
    said: []const u8,
    err: anyerror,
) Error {
    if (session.engine.lastStoreError()) |store_said| {
        var buffer: [diagnostic.max_shown_bytes]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, "{s}: {s}", .{ said, store_said }) catch said;
        diagnostic.noteRefusal(diag, .dev_env_evaluation, text) catch {};
        return error.EvalFailed;
    }
    return refuse(diag, .dev_env_evaluation, said, err);
}

pub fn bashFor(
    allocator: std.mem.Allocator,
    io: std.Io,
    script: []const u8,
    host_env: *const std.process.Environ.Map,
) Error![]u8 {
    if (bashIn(script)) |named| {
        if (isProgram(io, named)) return allocator.dupe(u8, named);
    }
    return proc.resolve(allocator, io, host_env, "bash");
}

fn bashIn(script: []const u8) ?[]const u8 {
    for (interpreter_names) |name| {
        const value = quotedValue(script, name) orelse continue;
        if (std.fs.path.isAbsolute(value)) return value;
    }
    return null;
}

const declare_prefix = "declare -x ";

/// The value a dev environment script gives one name. The build writes
/// `declare -x NAME="value"`, which is what `export -p` writes, and a hand
/// written script states a bare `NAME='value'`.
fn quotedValue(script: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, script, '\n');
    while (lines.next()) |line| {
        const assignment = if (std.mem.startsWith(u8, line, declare_prefix))
            line[declare_prefix.len..]
        else
            line;
        if (!std.mem.startsWith(u8, assignment, name)) continue;
        if (unquoted(assignment[name.len..])) |value| return value;
    }
    return null;
}

/// What sits inside one whole quoted run after the `=`. Null for anything else,
/// so an unset default such as `BASH=${BASH:-}` names no program.
fn unquoted(rest: []const u8) ?[]const u8 {
    if (rest.len < 3 or rest[0] != '=') return null;
    const quote = rest[1];
    if (quote != '\'' and quote != '"') return null;
    if (rest[rest.len - 1] != quote) return null;
    const value = rest[2 .. rest.len - 1];
    if (std.mem.indexOfScalar(u8, value, quote) != null) return null;
    return value;
}

fn isProgram(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind != .directory;
}

pub const Params = struct {
    bash_program: []const u8,
    env_program: []const u8,
    script_path: []const u8,
    cwd: []const u8,
    host_env: *const std.process.Environ.Map,
    staging_dir: ?[]const u8 = null,
    diag: ?diagnostic.Sink = null,
};

pub fn read(allocator: std.mem.Allocator, io: std.Io, params: Params) Error![][]u8 {
    var base_env = std.process.Environ.Map.init(allocator);
    defer base_env.deinit();
    for (base_keys) |key| {
        if (params.host_env.get(key)) |value| try base_env.put(key, value);
    }
    if (params.staging_dir) |dir| try base_env.put("TMPDIR", dir);

    const sourcing_script =
        \\source "$1" || exit 3
        \\eval "$shellHook"
        \\unset shellHook
        \\exec "$2" -0
    ;
    const bare_script =
        \\exec "$2" -0
    ;

    const sourced = try dumpEnvironment(allocator, io, params, &base_env, sourcing_script);
    defer allocator.free(sourced);
    const bare = try dumpEnvironment(allocator, io, params, &base_env, bare_script);
    defer allocator.free(bare);

    return subtract(allocator, bare, sourced);
}

fn dumpEnvironment(
    allocator: std.mem.Allocator,
    io: std.Io,
    params: Params,
    base_env: *const std.process.Environ.Map,
    script: []const u8,
) Error![]u8 {
    var output = try proc.run(allocator, io, .{
        .argv = &.{
            params.bash_program,
            "--noprofile",
            "--norc",
            "-c",
            script,
            "chock-dev-shell",
            params.script_path,
            params.env_program,
        },
        .env = base_env,
        .cwd = params.cwd,
        .max_output_bytes = max_env_bytes,
        .diag = params.diag,
    });
    errdefer output.deinit(allocator);

    if (!output.succeeded()) {
        try diagnostic.noteRefusal(params.diag, .dev_env_shell, output.stderr);
        return error.DevEnvFailed;
    }

    allocator.free(output.stderr);
    return output.stdout;
}

fn subtract(allocator: std.mem.Allocator, bare: []const u8, sourced: []const u8) Error![][]u8 {
    var base: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer base.deinit(allocator);

    var bare_records = std.mem.splitScalar(u8, bare, 0);
    while (bare_records.next()) |record| {
        const split = splitRecord(record) orelse continue;
        try base.put(allocator, split.key, split.value);
    }

    var kept: std.ArrayList([]u8) = .empty;
    errdefer {
        for (kept.items) |item| allocator.free(item);
        kept.deinit(allocator);
    }

    var sourced_records = std.mem.splitScalar(u8, sourced, 0);
    while (sourced_records.next()) |record| {
        const split = splitRecord(record) orelse continue;
        if (base.get(split.key)) |had| {
            if (std.mem.eql(u8, had, split.value)) continue;
        }
        try kept.append(allocator, try allocator.dupe(u8, record));
    }

    const result = try kept.toOwnedSlice(allocator);
    std.mem.sort([]u8, result, {}, lessThanRecord);
    return result;
}

const Record = struct { key: []const u8, value: []const u8 };

fn splitRecord(record: []const u8) ?Record {
    const equals = std.mem.indexOfScalar(u8, record, '=') orelse return null;
    if (equals == 0) return null;
    return .{ .key = record[0..equals], .value = record[equals + 1 ..] };
}

fn lessThanRecord(_: void, a: []u8, b: []u8) bool {
    return std.mem.lessThan(u8, a, b);
}

const TestShell = struct {
    allocator: std.mem.Allocator,
    tmp: std.testing.TmpDir,
    dir_path: []u8,
    bash: []u8,
    env_program: []u8,
    host_env: std.process.Environ.Map,

    fn init(allocator: std.mem.Allocator) !TestShell {
        var host_env = try std.testing.environ.createMap(allocator);
        errdefer host_env.deinit();

        const bash = try proc.resolve(allocator, std.testing.io, &host_env, "bash");
        errdefer allocator.free(bash);
        const env_program = try proc.resolve(allocator, std.testing.io, &host_env, "env");
        errdefer allocator.free(env_program);

        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(std.testing.io, &buffer);
        const dir_path = try allocator.dupe(u8, buffer[0..len]);

        return .{
            .allocator = allocator,
            .tmp = tmp,
            .dir_path = dir_path,
            .bash = bash,
            .env_program = env_program,
            .host_env = host_env,
        };
    }

    fn deinit(self: *TestShell) void {
        self.allocator.free(self.dir_path);
        self.allocator.free(self.bash);
        self.allocator.free(self.env_program);
        self.host_env.deinit();
        self.tmp.cleanup();
        self.* = undefined;
    }

    fn readScript(self: *TestShell, text: []const u8) Error![][]u8 {
        var file = self.tmp.dir.createFile(std.testing.io, "dev-env.sh", .{}) catch return error.Unexpected;
        file.writeStreamingAll(std.testing.io, text) catch return error.Unexpected;
        file.close(std.testing.io);

        const script_path = std.fmt.allocPrint(
            self.allocator,
            "{s}/dev-env.sh",
            .{self.dir_path},
        ) catch return error.OutOfMemory;
        defer self.allocator.free(script_path);

        const bash = try bashFor(self.allocator, std.testing.io, text, &self.host_env);
        defer self.allocator.free(bash);

        return read(self.allocator, std.testing.io, .{
            .bash_program = bash,
            .env_program = self.env_program,
            .script_path = script_path,
            .cwd = self.dir_path,
            .host_env = &self.host_env,
        });
    }
};

fn freeRecords(allocator: std.mem.Allocator, records: [][]u8) void {
    for (records) |record| allocator.free(record);
    allocator.free(records);
}

fn valueOf(records: [][]u8, key: []const u8) ?[]const u8 {
    for (records) |record| {
        const split = splitRecord(record) orelse continue;
        if (std.mem.eql(u8, split.key, key)) return split.value;
    }
    return null;
}

test "a variable the dev environment exports is part of the answer" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const records = try shell.readScript("export CHOCK_TEST_TOOL=/nix/store/aaa-tool\n");
    defer freeRecords(allocator, records);

    try std.testing.expectEqualStrings("/nix/store/aaa-tool", valueOf(records, "CHOCK_TEST_TOOL").?);
}

test "shellHook runs, and what it exports is part of the answer" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const records = try shell.readScript(
        \\export CHOCK_TEST_DECLARED=declared
        \\shellHook='export CHOCK_TEST_HOOKED=hooked'
        \\
    );
    defer freeRecords(allocator, records);

    try std.testing.expectEqualStrings("declared", valueOf(records, "CHOCK_TEST_DECLARED").?);
    try std.testing.expectEqualStrings("hooked", valueOf(records, "CHOCK_TEST_HOOKED").?);
}

test "the hook's own text is not carried into the answer" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const records = try shell.readScript(
        \\export shellHook='export CHOCK_TEST_HOOKED=hooked'
        \\
    );
    defer freeRecords(allocator, records);

    try std.testing.expectEqual(@as(?[]const u8, null), valueOf(records, "shellHook"));
    try std.testing.expectEqualStrings("hooked", valueOf(records, "CHOCK_TEST_HOOKED").?);
}

test "nothing the shell and the base already had reaches the answer" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const records = try shell.readScript("export CHOCK_TEST_ONLY=one\n");
    defer freeRecords(allocator, records);

    try std.testing.expectEqual(@as(?[]const u8, null), valueOf(records, "HOME"));
    try std.testing.expectEqual(@as(?[]const u8, null), valueOf(records, "PWD"));
    try std.testing.expectEqual(@as(?[]const u8, null), valueOf(records, "SHLVL"));
    try std.testing.expectEqual(@as(?[]const u8, null), valueOf(records, "_"));
    try std.testing.expectEqual(@as(usize, 1), records.len);
}

test "a variable the dev environment changes is part of the answer even when the base has it" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const records = try shell.readScript("export HOME=/nix/store/aaa-fake-home\n");
    defer freeRecords(allocator, records);

    try std.testing.expectEqualStrings("/nix/store/aaa-fake-home", valueOf(records, "HOME").?);
}

test "a dev environment that cannot be sourced is a failure, not an empty answer" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    try std.testing.expectError(error.DevEnvFailed, shell.readScript("this is ( not shell\n"));
}

test "the script's own bash is the one that reads it" {
    const allocator = std.testing.allocator;
    var shell = TestShell.init(allocator) catch |err| switch (err) {
        error.ProgramNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer shell.deinit();

    const wrapper_path = try std.fmt.allocPrint(allocator, "{s}/nix-bash", .{shell.dir_path});
    defer allocator.free(wrapper_path);
    const mark_path = try std.fmt.allocPrint(allocator, "{s}/ran", .{shell.dir_path});
    defer allocator.free(mark_path);
    {
        var file = try shell.tmp.dir.createFile(std.testing.io, "nix-bash", .{
            .permissions = .fromMode(0o755),
        });
        defer file.close(std.testing.io);
        const text = try std.fmt.allocPrint(
            allocator,
            "#!/bin/sh\necho ran >> {s}\nexec {s} \"$@\"\n",
            .{ mark_path, shell.bash },
        );
        defer allocator.free(text);
        try file.writeStreamingAll(std.testing.io, text);
    }

    const script = try std.fmt.allocPrint(
        allocator,
        "BASH='{s}'\nexport CHOCK_TEST_ONLY=one\n",
        .{wrapper_path},
    );
    defer allocator.free(script);

    const records = try shell.readScript(script);
    defer freeRecords(allocator, records);
    try std.testing.expectEqualStrings("one", valueOf(records, "CHOCK_TEST_ONLY").?);

    const marks = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, mark_path, allocator, .limited(64));
    defer allocator.free(marks);
    try std.testing.expectEqualStrings("ran\nran\n", marks);
}

test "a bash the script names but the store no longer holds falls back to the host's" {
    const allocator = std.testing.allocator;

    var host_env = try std.testing.environ.createMap(allocator);
    defer host_env.deinit();
    const host_bash = proc.resolve(allocator, std.testing.io, &host_env, "bash") catch
        return error.SkipZigTest;
    defer allocator.free(host_bash);

    const chosen = try bashFor(
        allocator,
        std.testing.io,
        "BASH='/nix/store/00000000000000000000000000000000-bash-5.3/bin/bash'\n",
        &host_env,
    );
    defer allocator.free(chosen);
    try std.testing.expectEqualStrings(host_bash, chosen);
}

test "the interpreter is read from the first name the script really states" {
    const in_order =
        \\BASH=${BASH:-}
        \\CONFIG_SHELL='/nix/store/aaaa-bash-5.3/bin/bash'
        \\export CONFIG_SHELL
        \\SHELL='/nix/store/bbbb-bash-5.3/bin/bash'
        \\export SHELL
        \\
    ;
    try std.testing.expectEqualStrings("/nix/store/aaaa-bash-5.3/bin/bash", bashIn(in_order).?);

    const with_bash = "BASH='/nix/store/cccc-bash-5.3/bin/bash'\n" ++ in_order;
    try std.testing.expectEqualStrings("/nix/store/cccc-bash-5.3/bin/bash", bashIn(with_bash).?);

    try std.testing.expectEqual(@as(?[]const u8, null), bashIn("BASH='bash'\n"));
    try std.testing.expectEqual(@as(?[]const u8, null), bashIn("export PATH=/usr/bin\n"));
}

test "the interpreter is read from the form the get-env build writes" {
    const dumped =
        \\declare -x CONFIG_SHELL="/nix/store/aaaa-bash-5.3/bin/bash"
        \\declare -x IN_NIX_SHELL="impure"
        \\
    ;
    try std.testing.expectEqualStrings("/nix/store/aaaa-bash-5.3/bin/bash", bashIn(dumped).?);

    const with_bash = "declare -x BASH=\"/nix/store/cccc-bash-5.3/bin/bash\"\n" ++ dumped;
    try std.testing.expectEqualStrings("/nix/store/cccc-bash-5.3/bin/bash", bashIn(with_bash).?);
}

test "a value that is not one whole quoted run names no program" {
    try std.testing.expectEqual(@as(?[]const u8, null), unquoted("=${BASH:-}"));
    try std.testing.expectEqual(@as(?[]const u8, null), unquoted("=/bin/bash"));
    try std.testing.expectEqual(@as(?[]const u8, null), unquoted("=\"a\"b\""));
    try std.testing.expectEqual(@as(?[]const u8, null), unquoted("=\"unclosed"));
    try std.testing.expectEqualStrings("a b", unquoted("=\"a b\"").?);
    try std.testing.expectEqualStrings("a b", unquoted("='a b'").?);
}

test "a record with no name and a record with no value are read the way env means them" {
    try std.testing.expectEqual(@as(?Record, null), splitRecord("no-equals-here"));
    try std.testing.expectEqual(@as(?Record, null), splitRecord("=orphan-value"));
    const empty = splitRecord("EMPTY=").?;
    try std.testing.expectEqualStrings("EMPTY", empty.key);
    try std.testing.expectEqualStrings("", empty.value);
}

test "the lowered expression looks for a dev shell in the order nix develop does" {
    const allocator = std.testing.allocator;

    const text = try installableExpression(allocator, "/work/project", null, "aarch64-linux");
    defer allocator.free(text);
    try std.testing.expectEqualStrings(
        "(let f = builtins.getFlake \"/work/project\"; s = \"aarch64-linux\"; in " ++
            "f.devShells.${s}.\"default\" or f.packages.${s}.\"default\" or " ++
            "f.legacyPackages.${s}.\"default\" or f.\"default\")",
        text,
    );
}

test "a dot in a dev shell name selects one attribute after another" {
    const allocator = std.testing.allocator;

    const text = try installableExpression(allocator, "/work/project", "ci.linux", "x86_64-linux");
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "f.devShells.${s}.\"ci\".\"linux\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "s = \"x86_64-linux\"") != null);
}

test "a dev shell name that holds its own flake names that flake in the expression" {
    const allocator = std.testing.allocator;

    const text = try installableExpression(allocator, "/work/project", "nixpkgs#zig_0_17", "aarch64-linux");
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "builtins.getFlake \"nixpkgs\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, ".\"zig_0_17\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "project") == null);
}

test "a quote or a dollar in a name cannot end the string it sits in" {
    const allocator = std.testing.allocator;

    const text = try installableExpression(allocator, "/work/a\"b", "x${y}", "aarch64-linux");
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"/work/a\\\"b\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"x\\${y}\"") != null);
}

test "an empty attribute name is dropped rather than selected as nothing" {
    const allocator = std.testing.allocator;

    const text = try installableExpression(allocator, "/work/project", "a..b", "aarch64-linux");
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "f.devShells.${s}.\"a\".\"b\"") != null);
}

test "a dev shell name that holds its own flake is taken as it is" {
    const allocator = std.testing.allocator;

    const own = try installableFor(allocator, "/home/me/project", "nixpkgs#zig_0_17");
    defer allocator.free(own);
    try std.testing.expectEqualStrings("nixpkgs#zig_0_17", own);

    const attribute = try installableFor(allocator, "/home/me/project", "ci");
    defer allocator.free(attribute);
    try std.testing.expectEqualStrings("/home/me/project#ci", attribute);

    const unnamed = try installableFor(allocator, "/home/me/project", null);
    defer allocator.free(unnamed);
    try std.testing.expectEqualStrings("/home/me/project", unnamed);

    try std.testing.expect(namesItsOwnFlake("github:NixOS/nixpkgs#zig"));
    try std.testing.expect(!namesItsOwnFlake("default"));
}
