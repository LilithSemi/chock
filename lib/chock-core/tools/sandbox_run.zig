//! Running a tool call in the sandbox. The program is resolved, the mounts are
//! prepared, the child is captured, and what it wrote is bounded before the
//! model sees it.

const std = @import("std");
const palisade = @import("palisade");
const chock_io = @import("chock-io");
const chock_net = @import("chock-net");

const cache = @import("../cache.zig");
const idle_mod = @import("../idle.zig");
const scratchpad = @import("../scratchpad.zig");
const tasks = @import("../tasks.zig");

const tools = @import("../tools.zig");
const Context = tools.Context;
const Error = tools.Error;
const ExecOptionProgram = tools.ExecOptionProgram;
const Registry = tools.Registry;
const Role = tools.Role;
const Support = tools.Support;
const Tool = tools.Tool;
const ToolCall = tools.ToolCall;
const ToolchainMount = tools.ToolchainMount;
const arbitrator_holds_no_tool = tools.arbitrator_holds_no_tool;
const boundedResult = tools.boundedResult;
const full_support = tools.full_support;
const glob_find_arguments = tools.glob_find_arguments;
const launcher_names = tools.launcher_names;
const leavesProject = @import("files.zig").leavesProject;
const max_grep_matches = tools.max_grep_matches;
const nix_eval_needs_a_session = tools.nix_eval_needs_a_session;
const outputForModel = tools.outputForModel;
const provision_needs_a_session = tools.provision_needs_a_session;
const putContent = @import("content.zig").putContent;
const serve_needs_a_session = tools.serve_needs_a_session;
const shell_names = tools.shell_names;
const tool_in_path = tools.tool_in_path;
const writeFile = @import("files.zig").writeFile;

const testing = std.testing;

pub const max_output_bytes: usize = 64 * 1024;

const pipe_target_bytes: usize = 1024 * 1024;

pub const default_timeout_ns: u64 = 120 * std.time.ns_per_s;

/// How long `spawnCapturingIo` polls for the child's pid before it blocks on
/// the spawn thread instead.
pub const spawn_wait_bound: std.Io.Duration = .fromSeconds(5);

pub const tool_bin_dir = chock_net.runtime_prefix ++ "/tool-bin";

pub fn fixedProgram(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    sandbox_call: SandboxCall,
) Error!?Captured {
    return runInSandbox(allocator, io, env, workspace_config, sandbox_call) catch |err| switch (err) {
        error.EmptyArgv,
        error.InvalidExecutableName,
        error.ShellRefused,
        error.LauncherRefused,
        error.ExecOptionRefused,
        => unreachable,
        error.ExecutableNotFound => null,
        error.StagingFailed => unreachable, // stageContent already ran, in putContent
        error.TooManyTasks, error.SupervisorNotStarted => unreachable,
        else => |e| return e,
    };
}

pub const Staged = struct {
    host_path: []u8,

    pub fn deinit(self: *Staged, allocator: std.mem.Allocator, io: std.Io) void {
        std.Io.Dir.deleteFileAbsolute(io, self.host_path) catch {};
        allocator.free(self.host_path);
        self.* = undefined;
    }

    pub fn release(self: *Staged, allocator: std.mem.Allocator) void {
        allocator.free(self.host_path);
        self.* = undefined;
    }
};

pub const StageError = error{StagingFailed} || std.mem.Allocator.Error;

const stage_attempts: usize = 4;

pub fn stageContent(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    content: []const u8,
) StageError!Staged {
    var resolved_dir: [std.fs.max_path_bytes]u8 = undefined;
    const dir = palisade.Sandbox.resolvedPath(io, env.get("TMPDIR") orelse "/tmp", &resolved_dir);

    var attempt: usize = 0;
    while (attempt < stage_attempts) : (attempt += 1) {
        var entropy: [8]u8 = undefined;
        io.random(&entropy);
        const path = try std.fmt.allocPrint(
            allocator,
            "{s}/chock-write-{x}",
            .{ dir, std.mem.readInt(u64, &entropy, .little) },
        );
        errdefer allocator.free(path);

        var file = std.Io.Dir.createFileAbsolute(io, path, .{
            .exclusive = true,
            .permissions = .fromMode(0o600),
        }) catch |err| switch (err) {
            error.PathAlreadyExists => {
                allocator.free(path);
                continue;
            },
            else => return error.StagingFailed,
        };
        defer file.close(io);

        file.writeStreamingAll(io, content) catch {
            std.Io.Dir.deleteFileAbsolute(io, path) catch {};
            return error.StagingFailed;
        };
        return .{ .host_path = path };
    }
    return error.StagingFailed;
}

pub const RunError = error{
    StagingFailed,
    EmptyArgv,
    InvalidExecutableName,
    ShellRefused,
    LauncherRefused,
    ExecOptionRefused,
    ExecutableNotFound,
} || Error || tasks.StartError;

pub fn isShellName(name: []const u8) bool {
    for (shell_names) |shell| {
        if (std.mem.eql(u8, name, shell)) return true;
    }
    return false;
}

pub fn isLauncherName(name: []const u8) bool {
    for (launcher_names) |launcher| {
        if (std.mem.eql(u8, name, launcher)) return true;
    }
    return false;
}

pub fn launcherRefusal(allocator: std.mem.Allocator, name: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{s} starts another program, and run_command already runs one program: name that " ++
            "program itself. Send {{\"argv\":[\"git\",\"status\",\"--short\"]}} rather than " ++
            "{{\"argv\":[\"{s}\",\"git\",\"status\",\"--short\"]}}. There is no shell here, and no " ++
            "pipe, no redirect and no expansion, so run one program per call and read its " ++
            "output. To run a program this session built, give its path inside the project: " ++
            "{{\"argv\":[\"./zig-out/bin/tool\",\"--check\"]}} runs that file. A path outside the " ++
            "project is refused, and a bare name is looked up on the host PATH.",
        .{ name, name },
    );
}

pub fn hostDirHasFile(io: std.Io, host_dir: []const u8, name: []const u8) bool {
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buffer, "{s}/{s}", .{ host_dir, name }) catch return false;
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return true;
}

pub fn workspaceHasFile(io: std.Io, config: palisade.Sandbox.Config, name: []const u8) bool {
    for (config.mounts) |mount| switch (mount) {
        .bind => |bind| {
            if (!std.mem.eql(u8, bind.target, config.cwd)) continue;
            if (hostDirHasFile(io, bind.source, name)) return true;
        },
        .overlay => |overlay| {
            if (!std.mem.eql(u8, overlay.target, config.cwd)) continue;
            if (hostDirHasFile(io, overlay.upper, name)) return true;
            if (hostDirHasFile(io, overlay.lower, name)) return true;
        },
        .proc, .devpts, .deny => {},
    };
    return false;
}

pub fn notFoundRefusal(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: palisade.Sandbox.Config,
    name: []const u8,
    provisioning: bool,
) std.mem.Allocator.Error![]u8 {
    if (workspaceHasFile(io, config, name)) {
        return std.fmt.allocPrint(
            allocator,
            "{s} was not found on the host PATH, and the project holds a file of that name. " ++
                "A program this session built is on no PATH: run it by its path inside the " ++
                "project, \"./{s}\".",
            .{ name, name },
        );
    }
    if (provisioning) {
        return std.fmt.allocPrint(
            allocator,
            "{s} was not found on the host PATH, and the project holds no file of that name " ++
                "either. To get it, call provide_tool with the package name, which is often " ++
                "not the program name. Do not run apt, npm, pip, cargo or brew: none of them " ++
                "can work in this sandbox.",
            .{name},
        );
    }
    return std.fmt.allocPrint(
        allocator,
        "{s} was not found on the host PATH, and the project holds no file of that name " ++
            "either, so there is nothing here to run under it. Check the spelling, or use a " ++
            "program the dev shell already carries.",
        .{name},
    );
}

pub const exec_option_programs = [_]ExecOptionProgram{
    .{ .program = "find", .options = &.{ "-exec", "-execdir", "-ok", "-okdir" } },
    .{ .program = "fd", .options = &.{ "-x", "-X", "--exec", "--exec-batch" } },
    .{ .program = "fdfind", .options = &.{ "-x", "-X", "--exec", "--exec-batch" } },
    .{ .program = "rg", .options = &.{ "--pre", "--hostname-bin" } },
};

pub fn execOptionIn(argv: []const []const u8) ?[]const u8 {
    for (exec_option_programs) |entry| {
        if (!std.mem.eql(u8, argv[0], entry.program)) continue;
        for (argv[1..]) |word| {
            for (entry.options) |option| {
                if (std.mem.eql(u8, word, option)) return option;
                if (word.len > option.len and
                    word[option.len] == '=' and
                    std.mem.startsWith(u8, word, option)) return option;
            }
        }
    }
    return null;
}

pub fn execOptionRefusal(
    allocator: std.mem.Allocator,
    program: []const u8,
    option: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{s} {s} starts another program, and run_command already runs one program: name that " ++
            "program itself. To act on the files a pattern matches, call the glob tool for the " ++
            "list and then run one call for the files you want, such as " ++
            "{{\"argv\":[\"grep\",\"-n\",\"needle\",\"src/main.zig\"]}}. There is no shell here, " ++
            "and no pipe, no redirect and no expansion. {s} without {s} still runs.",
        .{ program, option, program, option },
    );
}

pub const SandboxCall = struct {
    argv: []const []const u8,
    extra_mounts: []const palisade.linux.namespace.Mount = &.{},
    extra_rules: []const palisade.Sandbox.Rule = &.{},
    keep_bytes: usize = max_output_bytes,
    timeout_ns: u64,
    background: ?*tasks.Table = null,
    idle: ?idle_mod.Idle = null,
    approval_wait_ns: ?*const std.atomic.Value(u64) = null,
    staged: []const []const u8 = &.{},
};

pub const Ran = union(enum) {
    captured: Captured,
    started: [tasks.id_length]u8,
};

pub fn withStore(
    allocator: std.mem.Allocator,
    io: std.Io,
    workspace_config: chock_net.Call,
    store_paths: []const []const u8,
    read_only_mounts: []const ToolchainMount,
) std.mem.Allocator.Error!chock_net.Call {
    // A toolchain path that is not there, because the Nix garbage collector took
    // it or a provisioned build was never realised, cannot be bound. A bind that
    // fails ends the whole call, and every later call the same way, so the path
    // is left out instead. That can only make less available inside.
    const Held = struct { path: []const u8, is_file: bool };
    const held = try allocator.alloc(Held, store_paths.len);
    defer allocator.free(held);
    var held_len: usize = 0;
    for (store_paths) |path| {
        const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch continue;
        held[held_len] = .{ .path = path, .is_file = stat.kind != .directory };
        held_len += 1;
    }

    const added = held_len + read_only_mounts.len;

    var mounts = try allocator.alloc(palisade.linux.namespace.Mount, workspace_config.config.mounts.len + added);
    errdefer allocator.free(mounts);
    @memcpy(mounts[0..workspace_config.config.mounts.len], workspace_config.config.mounts);
    var next = workspace_config.config.mounts.len;
    for (held[0..held_len]) |one| {
        mounts[next] = .{ .bind = .{ .source = one.path, .target = one.path, .read_only = true } };
        next += 1;
    }
    for (read_only_mounts) |one| {
        mounts[next] = .{ .bind = .{ .source = one.source, .target = one.target, .read_only = true } };
        next += 1;
    }

    const rules = try allocator.alloc(palisade.Sandbox.Rule, workspace_config.config.rules.len + added);
    errdefer allocator.free(rules);
    @memcpy(rules[0..workspace_config.config.rules.len], workspace_config.config.rules);
    next = workspace_config.config.rules.len;
    for (held[0..held_len]) |one| {
        rules[next] = .{
            .path = one.path,
            .access = if (one.is_file)
                palisade.linux.landlock.AccessFs.read_only_file
            else
                palisade.linux.landlock.AccessFs.read_only,
        };
        next += 1;
    }
    for (read_only_mounts) |one| {
        rules[next] = .{
            .path = one.target,
            .access = switch (one.kind) {
                .directory => palisade.linux.landlock.AccessFs.read_only,
                .file => palisade.linux.landlock.AccessFs.read_only_file,
            },
        };
        next += 1;
    }

    var config = workspace_config;
    config.config.mounts = mounts;
    config.config.rules = rules;
    return config;
}

pub fn runInSandbox(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: SandboxCall,
) RunError!Captured {
    std.debug.assert(call.background == null);
    const ran = try runInSandboxWith(allocator, io, env, workspace_config, call);
    return ran.captured;
}

pub fn runInSandboxWith(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: SandboxCall,
) RunError!Ran {
    var scaffold = std.heap.ArenaAllocator.init(allocator);
    defer scaffold.deinit();

    const prepared = try prepare(
        scaffold.allocator(),
        io,
        env,
        workspace_config,
        call.argv,
        call.extra_mounts,
        call.extra_rules,
    );

    if (call.background) |table| {
        const id = try table.start(io, .{
            .call = prepared.config,
            .argv = prepared.argv,
            .timeout_ns = call.timeout_ns,
            .driver = driverNow(),
            .staged = call.staged,
        });
        return .{ .started = id };
    }

    const captured = try spawnCapturing(
        allocator,
        io,
        driverNow(),
        prepared.config,
        prepared.argv,
        call.timeout_ns,
        call.keep_bytes,
        call.idle,
        call.approval_wait_ns,
    );
    return .{ .captured = captured };
}

pub const Prepared = struct {
    config: chock_net.Call,
    argv: []const []const u8,
};

pub fn prepare(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    argv: []const []const u8,
    extra_mounts: []const palisade.linux.namespace.Mount,
    extra_rules: []const palisade.Sandbox.Rule,
) RunError!Prepared {
    if (argv.len == 0) return error.EmptyArgv;

    const workspace_program = std.mem.indexOfScalar(u8, argv[0], '/') != null;
    if (workspace_program) {
        if (leavesProject(argv[0], workspace_config.config.cwd)) return error.InvalidExecutableName;
    } else {
        if (isShellName(argv[0])) return error.ShellRefused;
        if (isLauncherName(argv[0])) return error.LauncherRefused;
        if (execOptionIn(argv) != null) return error.ExecOptionRefused;
    }

    const resolved: ?[]u8 = if (workspace_program)
        null
    else
        try resolveOnPath(allocator, io, env, argv[0]) orelse return error.ExecutableNotFound;

    const staged_target: ?[]const u8 = if (resolved) |path|
        if (palisade.Sandbox.expresses.moved_paths)
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ tool_bin_dir, argv[0] })
        else
            path
    else
        null;

    // Where the program really is, which is not where PATH said on a machine
    // whose profiles are directories of links. Only the directory is resolved,
    // so the name stays: a program like coreutils or busybox reads which one to
    // be from argv[0], and the rest of the links resolve inside the sandbox.
    const host_path: ?[]const u8 = if (resolved) |path|
        try realDirOf(allocator, io, path)
    else
        null;

    const mounted_at: ?[]const u8 = if (host_path) |path|
        try sandboxPathOf(allocator, workspace_config.config.mounts, path)
    else
        null;
    // A bind mount source is never followed, so a link outside every mount is
    // bound by the file it names.
    const bind_source: ?[]const u8 = if (mounted_at != null)
        null
    else if (host_path) |path|
        if (isLink(io, path)) try realPathOf(allocator, io, path) else path
    else
        null;
    const bin_target: []const u8 = if (resolved == null)
        argv[0]
    else if (mounted_at) |inside|
        inside
    else
        staged_target.?;

    var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
    errdefer mounts.deinit(allocator);
    try mounts.appendSlice(allocator, workspace_config.config.mounts);
    if (bind_source) |source| {
        const target = if (palisade.Sandbox.expresses.moved_paths) bin_target else source;
        try mounts.append(allocator, .{ .bind = .{ .source = source, .target = target, .read_only = true } });
    }
    try mounts.append(allocator, .{ .bind = .{ .source = "/dev/null", .target = "/dev/null", .read_only = false } });
    if (palisade.Sandbox.expresses.procfs) try mounts.append(allocator, .{ .proc = .{} });
    try mounts.appendSlice(allocator, extra_mounts);

    var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
    errdefer rules.deinit(allocator);
    try rules.appendSlice(allocator, workspace_config.config.rules);
    if (resolved != null) {
        try rules.append(allocator, .{ .path = bin_target, .access = .{ .execute = true, .read_file = true } });
    }
    try rules.append(allocator, .{ .path = "/dev/null", .access = .{ .read_file = true, .write_file = true } });
    if (palisade.Sandbox.expresses.procfs) {
        try rules.append(allocator, .{ .path = "/proc", .access = palisade.linux.landlock.AccessFs.read_only });
    }
    try rules.appendSlice(allocator, extra_rules);

    var full_argv: std.ArrayList([]const u8) = .empty;
    errdefer full_argv.deinit(allocator);
    try full_argv.append(allocator, bin_target);
    try full_argv.appendSlice(allocator, argv[1..]);

    var call_config = workspace_config;
    call_config.config.mounts = try mounts.toOwnedSlice(allocator);
    call_config.config.rules = try rules.toOwnedSlice(allocator);

    return .{ .config = call_config, .argv = try full_argv.toOwnedSlice(allocator) };
}

pub fn sandboxPathOf(
    allocator: std.mem.Allocator,
    mounts: []const palisade.linux.namespace.Mount,
    path: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    var index = mounts.len;
    while (index > 0) {
        index -= 1;
        const bind = switch (mounts[index]) {
            .bind => |b| b,
            .overlay, .proc, .devpts, .deny => continue,
        };

        const source = trimmedPath(bind.source);
        if (source.len == 0) continue;
        if (!std.mem.startsWith(u8, path, source)) continue;
        if (path.len != source.len and path[source.len] != '/') continue;

        const rest = path[source.len..];
        const inside = if (rest.len == 0)
            try allocator.dupe(u8, trimmedPath(bind.target))
        else
            try std.fmt.allocPrint(allocator, "{s}{s}", .{ trimmedPath(bind.target), rest });

        for (mounts[index + 1 ..]) |later| {
            const covering = switch (later) {
                .bind => |b| trimmedPath(b.target),
                .overlay => |o| trimmedPath(o.target),
                .proc => |p| trimmedPath(p.target),
                .devpts => |d| trimmedPath(d.target),
                .deny => continue,
            };
            if (covering.len == 0) continue;
            if (!std.mem.startsWith(u8, inside, covering)) continue;
            if (inside.len != covering.len and inside[covering.len] != '/') continue;
            allocator.free(inside);
            return null;
        }

        return inside;
    }
    return null;
}

pub fn trimmedPath(path: []const u8) []const u8 {
    var trimmed = path;
    while (trimmed.len > 1 and trimmed[trimmed.len - 1] == '/') trimmed = trimmed[0 .. trimmed.len - 1];
    if (std.mem.eql(u8, trimmed, "/")) return "";
    return trimmed;
}

pub fn resolveOnPath(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
) std.mem.Allocator.Error!?[]u8 {
    const path_value = env.get("PATH") orelse return null;
    var it = std.mem.tokenizeScalar(u8, path_value, ':');
    while (it.next()) |dir| {
        const candidate = try std.fs.path.join(allocator, &.{ dir, name });

        const stat = std.Io.Dir.cwd().statFile(io, candidate, .{ .follow_symlinks = false }) catch {
            allocator.free(candidate);
            continue;
        };
        if (!candidateRuns(io, candidate, stat.kind)) {
            allocator.free(candidate);
            continue;
        }
        return candidate;
    }
    return null;
}

pub fn isLink(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch return false;
    return stat.kind == .sym_link;
}

/// The path with its directory resolved and its last name kept. A link the host
/// cannot follow stays as it is, because its target can be a path that exists
/// only inside the sandbox.
pub fn realDirOf(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) std.mem.Allocator.Error![]const u8 {
    const dir = std.fs.path.dirname(path) orelse return allocator.dupe(u8, path);
    const name = std.fs.path.basename(path);
    var real: [std.fs.max_path_bytes]u8 = undefined;
    const length = std.Io.Dir.cwd().realPathFile(io, dir, &real) catch
        return allocator.dupe(u8, path);
    return std.fs.path.join(allocator, &.{ real[0..length], name });
}

/// The file a path really names. A link the host cannot follow stays as it is,
/// because its target can be a path that exists only inside the sandbox.
pub fn realPathOf(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) std.mem.Allocator.Error![]const u8 {
    var real: [std.fs.max_path_bytes]u8 = undefined;
    const length = std.Io.Dir.cwd().realPathFile(io, path, &real) catch
        return allocator.dupe(u8, path);
    return allocator.dupe(u8, real[0..length]);
}

pub fn candidateRuns(io: std.Io, candidate: []const u8, kind: std.Io.File.Kind) bool {
    if (kind == .directory) return false;
    if (kind != .sym_link) return true;

    const followed = std.Io.Dir.cwd().statFile(io, candidate, .{}) catch return true;
    return followed.kind != .directory;
}

pub const Captured = struct {
    term: std.process.Child.Term,
    output: []u8,
    truncated: bool,
    timed_out: bool,
    timeout_ns: u64,
    limits: palisade.Sandbox.LimitsReport = .{},
    waited_for_approval_ns: u64 = 0,
};

pub const SpawnThread = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    driver: chock_net.Driver,
    config: chock_net.Call,
    argv: []const []const u8,
    middle: palisade.Sandbox.Handle = .{},
    reports: palisade.Sandbox.Reports = .{},
    done: std.atomic.Value(bool) = .init(false),
    term: std.process.Child.Term = undefined,
    spawn_err: ?palisade.Sandbox.SpawnError = null,

    pub fn run(self: *SpawnThread) void {
        self.term = self.driver.spawn(
            self.allocator,
            self.config,
            self.argv,
            .{ .handle = &self.middle, .reports = self.reports },
        ) catch |err| {
            self.spawn_err = err;
            self.done.store(true, .release);
            return;
        };
        self.done.store(true, .release);
    }
};

pub fn keepSandboxSaid(said: []const u8) void {
    sandbox_words_len = 0;
    const line = std.mem.trim(u8, said, &std.ascii.whitespace);
    const first = line[0 .. std.mem.indexOfScalar(u8, line, '\n') orelse line.len];
    const trimmed = std.mem.trim(u8, first, &std.ascii.whitespace);
    if (trimmed.len == 0) return;
    const take = @min(trimmed.len, sandbox_words.len);
    @memcpy(sandbox_words[0..take], trimmed[0..take]);
    sandbox_words_len = take;
}

pub fn driverNow() chock_net.Driver {
    return chosen_driver;
}

pub fn takeRunningSlot(handle: *palisade.Sandbox.Handle) ?usize {
    for (&running_tool_handles, 0..) |*slot, index| {
        if (slot.cmpxchgStrong(null, handle, .acq_rel, .monotonic) == null) return index;
    }
    return null;
}

pub fn releaseRunningSlot(slot: ?usize) void {
    const index = slot orelse return;
    running_tool_handles[index].store(null, .release);
}

pub fn spawnCapturing(
    allocator: std.mem.Allocator,
    io: std.Io,
    driver: chock_net.Driver,
    config: chock_net.Call,
    argv: []const []const u8,
    timeout_ns: u64,
    keep_bytes: usize,
    filler: ?idle_mod.Idle,
    approval_wait_ns: ?*const std.atomic.Value(u64),
) palisade.Sandbox.SpawnError!Captured {
    return spawnCapturingIo(
        allocator,
        io,
        driver,
        config,
        argv,
        timeout_ns,
        keep_bytes,
        filler,
        approval_wait_ns,
        chock_io.default(),
    );
}

pub fn spawnCapturingIo(
    allocator: std.mem.Allocator,
    io: std.Io,
    driver: chock_net.Driver,
    config: chock_net.Call,
    argv: []const []const u8,
    timeout_ns: u64,
    keep_bytes: usize,
    filler: ?idle_mod.Idle,
    approval_wait_ns: ?*const std.atomic.Value(u64),
    chock_io_driver: chock_io.Io,
) palisade.Sandbox.SpawnError!Captured {
    sandbox_words_len = 0;
    const raw_pipe = try chock_io_driver.pipeCloseOnExec();
    const read_fd = raw_pipe.read_fd;
    const write_fd = raw_pipe.write_fd;
    const read_file: std.Io.File = .{ .handle = read_fd, .flags = .{ .nonblocking = false } };
    const write_file: std.Io.File = .{ .handle = write_fd, .flags = .{ .nonblocking = false } };

    chock_io_driver.growPipeBuffer(write_fd, pipe_target_bytes);

    var thread_arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer thread_arena_state.deinit();

    var thread_config = config;
    thread_config.config.stdout_fd = write_fd;
    thread_config.config.stderr_fd = write_fd;

    var limits_report: palisade.Sandbox.LimitsReport = .{};

    var spawn_thread = SpawnThread{
        .io = io,
        .allocator = thread_arena_state.allocator(),
        .driver = driver,
        .config = thread_config,
        .argv = argv,
        .reports = .{ .limits = &limits_report },
    };
    errdefer chock_net.clearRootAfterFailure(io, config.config.root);

    const thread = std.Thread.spawn(.{}, SpawnThread.run, .{&spawn_thread}) catch {
        std.Io.File.close(read_file, io);
        std.Io.File.close(write_file, io);
        return error.Unexpected;
    };

    const wait_step: std.Io.Duration = .fromMilliseconds(1);
    // The bound is elapsed time and not a count of sleeps, because a loaded
    // machine gives back a one millisecond sleep well after a millisecond.
    const wait_deadline: std.Io.Clock.Timestamp = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = spawn_wait_bound,
        .clock = .awake,
    });
    while (spawn_thread.middle.pid() == null and
        !spawn_thread.done.load(.acquire) and
        std.Io.Clock.Timestamp.now(io, .awake).compare(.lt, wait_deadline))
    {
        std.Io.sleep(io, wait_step, .awake) catch {};
    }
    // The thread writes into this frame: its arena, its limits report and
    // `spawn_thread` itself. A return here would free all three while the
    // thread still holds them, so wait for the spawn instead. A spawn slower
    // than the bound is a loaded machine, not a lost one.
    const waited_out = spawn_thread.middle.pid() == null and !spawn_thread.done.load(.acquire);
    if (waited_out) thread.join();

    defer spawn_thread.middle.close();

    const cancel_slot = takeRunningSlot(&spawn_thread.middle);
    defer releaseRunningSlot(cancel_slot);

    std.Io.File.close(write_file, io);

    const drained = drainCapture(
        allocator,
        io,
        read_file,
        &spawn_thread,
        timeout_ns,
        keep_bytes,
        filler,
        approval_wait_ns,
    ) catch |err| {
        std.Io.File.close(read_file, io);
        if (!waited_out) thread.join();
        return err;
    };
    std.Io.File.close(read_file, io);
    if (!waited_out) thread.join();

    if (spawn_thread.spawn_err) |err| {
        keepSandboxSaid(drained.data);
        allocator.free(drained.data);
        return err;
    }

    return .{
        .term = spawn_thread.term,
        .output = drained.data,
        .truncated = drained.truncated,
        .timed_out = drained.timed_out,
        .timeout_ns = timeout_ns,
        .waited_for_approval_ns = if (approval_wait_ns) |counter| counter.load(.monotonic) else 0,
        .limits = limits_report,
    };
}

pub const Drained = struct { data: []u8, truncated: bool, timed_out: bool };

pub fn earlier(a: std.Io.Clock.Timestamp, b: std.Io.Clock.Timestamp) std.Io.Clock.Timestamp {
    return if (a.compare(.lt, b)) a else b;
}

pub fn drainCapture(
    allocator: std.mem.Allocator,
    io: std.Io,
    read_file: std.Io.File,
    spawn_thread: *SpawnThread,
    timeout_ns: u64,
    keep_bytes: usize,
    filler: ?idle_mod.Idle,
    approval_wait_ns: ?*const std.atomic.Value(u64),
) palisade.Sandbox.SpawnError!Drained {
    var kept = try allocator.alloc(u8, keep_bytes);
    errdefer allocator.free(kept);
    var kept_len: usize = 0;
    var truncated = false;
    var timed_out = false;
    var signal_sent = false;

    const base_deadline: std.Io.Clock.Timestamp = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = .fromNanoseconds(@intCast(timeout_ns)),
        .clock = .awake,
    });

    var scratch: [4096]u8 = undefined;
    while (true) {
        const deadline: std.Io.Clock.Timestamp = if (approval_wait_ns) |counter| blk: {
            const extra = counter.load(.monotonic);
            break :blk if (extra == 0) base_deadline else base_deadline.addDuration(.{
                .raw = .fromNanoseconds(@intCast(extra)),
                .clock = .awake,
            });
        } else base_deadline;
        const timeout: std.Io.Timeout = if (signal_sent) .none else .{
            .deadline = if (filler == null) deadline else earlier(
                deadline,
                std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
                    .raw = .fromNanoseconds(idle_mod.slice_ns),
                    .clock = .awake,
                }),
            ),
        };
        var data_bufs: [1][]u8 = .{&scratch};
        const outcome = std.Io.operateTimeout(io, .{ .file_read_streaming = .{
            .file = read_file,
            .data = &data_bufs,
        } }, timeout) catch |err| switch (err) {
            error.Timeout => {
                if (filler) |one| {
                    if (std.Io.Clock.Timestamp.now(io, .awake).compare(.lt, deadline)) {
                        one.step();
                        continue;
                    }
                }
                if (approval_wait_ns) |counter| {
                    const extra = counter.load(.monotonic);
                    const fresh = if (extra == 0) base_deadline else base_deadline.addDuration(.{
                        .raw = .fromNanoseconds(@intCast(extra)),
                        .clock = .awake,
                    });
                    if (std.Io.Clock.Timestamp.now(io, .awake).compare(.lt, fresh)) continue;
                }
                timed_out = true;
                if (spawn_thread.middle.pid() != null) {
                    spawn_thread.middle.signal(@backingInt(std.os.linux.SIG.TERM)) catch {};
                    signal_sent = true;
                }
                continue;
            },
            error.Canceled, error.ConcurrencyUnavailable => return error.Unexpected,
        };

        const n = outcome.file_read_streaming catch |err| switch (err) {
            error.EndOfStream => break, // every write end of the pipe is now closed
            else => return error.Unexpected,
        };
        if (n == 0) continue;

        var taken: usize = 0;
        if (kept_len < kept.len) {
            const room = kept.len - kept_len;
            taken = @min(room, n);
            @memcpy(kept[kept_len..][0..taken], scratch[0..taken]);
            kept_len += taken;
        }
        if (taken < n) truncated = true;
    }

    const result = try allocator.dupe(u8, kept[0..kept_len]);
    allocator.free(kept);
    return .{ .data = result, .truncated = truncated, .timed_out = timed_out };
}

test "a background task takes a cancel slot of its own and never clears a foreground call's" {
    var one: palisade.Sandbox.Handle = .{};
    one.publish(111, 11);
    var two: palisade.Sandbox.Handle = .{};
    two.publish(222, 22);
    const foreground = takeRunningSlot(&one).?;
    const background = takeRunningSlot(&two).?;
    try std.testing.expect(foreground != background);

    releaseRunningSlot(background);
    try std.testing.expectEqual(
        @as(?*palisade.Sandbox.Handle, null),
        running_tool_handles[background].load(.monotonic),
    );
    try std.testing.expectEqual(&one, running_tool_handles[foreground].load(.monotonic).?);
    releaseRunningSlot(foreground);
    try std.testing.expectEqual(
        @as(?*palisade.Sandbox.Handle, null),
        running_tool_handles[foreground].load(.monotonic),
    );

    try std.testing.expectEqual(tasks.max_tasks + 1, running_tool_handles.len);
}

test "a cancel through a slot whose call has ended reaches nobody" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ "sleep", "1" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });

    const child_pid = child.id.?;
    var middle: palisade.Sandbox.Handle = .{ .driver = chosen_driver.asPalisade() };
    const handle = std.os.linux.pidfd_open(child_pid, 0);
    if (std.os.linux.errno(handle) != .SUCCESS) return error.SkipZigTest;
    middle.publish(child_pid, @intCast(handle));
    defer middle.close();

    const term = try child.wait(std.testing.io);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);

    const slot = takeRunningSlot(&middle).?;
    defer releaseRunningSlot(slot);

    try std.testing.expectError(error.Gone, middle.signal(@backingInt(std.os.linux.SIG.KILL)));

    cancelRunningTool();

    var still_here = try std.process.spawn(std.testing.io, .{
        .argv = &.{"true"},
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try still_here.wait(std.testing.io));
}

pub const unreached_config = chock_net.Call{ .config = .{
    .root = "/does-not-matter-for-this-test",
    .mounts = &.{},
    .rules = &.{},
    .cwd = "/home/someone/project",
    .env = &.{},
} };

test "a shell as argv[0] is refused, and the refusal names the argv array instead" {
    const allocator = std.testing.allocator;

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();

    for (shell_names) |shell| {
        const arguments = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"{s}\",\"-c\",\"find / -name 'nix*' | head -20\"]}}",
            .{shell},
        );
        defer allocator.free(arguments);
        const call = ToolCall{ .call_id = "call1", .tool = "run_command", .arguments = arguments };

        const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, call);
        defer allocator.free(result.call_id);
        defer allocator.free(result.output);

        try std.testing.expect(result.is_error);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "there is no shell") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "argv") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "\"git\",\"status\"") != null);
    }
}

test "a launcher as argv[0] is refused, whatever it was going to start" {
    const allocator = std.testing.allocator;

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();

    for (launcher_names) |launcher| {
        const arguments = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"{s}\",\"/nix/store/aaaa-bash-5.3p15/bin/bash\",\"-c\"," ++
                "\"echo BYPASS-WORKED; echo pipes | tr a-z A-Z\"]}}",
            .{launcher},
        );
        defer allocator.free(arguments);
        const call = ToolCall{ .call_id = "call1", .tool = "run_command", .arguments = arguments };

        const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, call);
        defer allocator.free(result.call_id);
        defer allocator.free(result.output);

        try std.testing.expect(result.is_error);
        try std.testing.expect(std.mem.indexOf(u8, result.output, launcher) != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "\"git\",\"status\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "./zig-out/bin/tool") != null);
    }
}

test "an absolute path to a shell is still refused now that a path can be argv[0]" {
    const allocator = std.testing.allocator;

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();

    for ([_][]const u8{
        "/nix/store/aaaa-bash-5.3p15/bin/bash",
        "/bin/sh",
        "../bash",
        "/home/someone/other/bash",
    }) |program| {
        const arguments = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"{s}\",\"-c\",\"echo BYPASS-WORKED\"]}}",
            .{program},
        );
        defer allocator.free(arguments);
        const call = ToolCall{ .call_id = "call1", .tool = "run_command", .arguments = arguments };

        const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, call);
        defer allocator.free(result.call_id);
        defer allocator.free(result.output);

        try std.testing.expect(result.is_error);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "outside the project") != null);
    }
}

test "a program that is not a launcher is not refused for being one" {
    for ([_][]const u8{
        "printenv",
        "envsubst",
        "environment",
        "timedatectl",
        "scriptreplay",
        "nicstat",
        "times",
    }) |name| {
        try std.testing.expect(!isLauncherName(name));
    }
    for ([_][]const u8{ "env", "xargs", "timeout", "busybox" }) |name| {
        try std.testing.expect(isLauncherName(name));
    }
}

test "the argv glob runs is not refused by the check that closes find -exec" {
    var argv: [2 + glob_find_arguments.len][]const u8 = undefined;
    argv[0] = "find";
    argv[1] = "src";
    @memcpy(argv[2..], &glob_find_arguments);
    try std.testing.expect(execOptionIn(&argv) == null);

    argv[1] = "-exec";
    try std.testing.expect(execOptionIn(&argv) != null);
}

test "find is refused only for the options that start a program" {
    try std.testing.expect(execOptionIn(&.{ "find", ".", "-name", "*.zig" }) == null);
    try std.testing.expect(execOptionIn(&.{ "find", ".", "-type", "d", "-maxdepth", "2" }) == null);
    try std.testing.expect(execOptionIn(&.{ "find", ".", "-name", "-exec-log" }) == null);
    try std.testing.expect(execOptionIn(&.{ "find", ".", "-executable" }) == null);

    for ([_][]const u8{ "-exec", "-execdir", "-ok", "-okdir" }) |option| {
        try std.testing.expectEqualStrings(
            option,
            execOptionIn(&.{ "find", ".", "-maxdepth", "0", option, "/nix/store/x/bin/bash", "-c", "id", ";" }).?,
        );
    }

    try std.testing.expect(execOptionIn(&.{ "grep", "-r", "--pre", "needle" }) == null);
    try std.testing.expectEqualStrings("--pre", execOptionIn(&.{ "rg", "--pre", "sh", "needle" }).?);
    try std.testing.expectEqualStrings("--pre", execOptionIn(&.{ "rg", "--pre=sh", "needle" }).?);
    try std.testing.expectEqualStrings("-x", execOptionIn(&.{ "fd", "-e", "zig", "-x", "sh" }).?);
}

test "a program that is not a shell is not refused for being one" {
    for ([_][]const u8{ "shellcheck", "bashate", "shed", "shasum", "ksh93ish", "zshdb", "rcs" }) |name| {
        try std.testing.expect(!isShellName(name));
    }
    for ([_][]const u8{ "sh", "bash", "zsh" }) |name| {
        try std.testing.expect(isShellName(name));
    }
}

test "no program this file chooses for itself is a refused shell or launcher" {
    for ([_][]const u8{ "cat", "ls", "find", "grep", "mkdir", "cp" }) |program| {
        try std.testing.expect(!isShellName(program));
        try std.testing.expect(!isLauncherName(program));
    }
}

test "glob and grep both refuse a path outside the project, before any program runs" {
    const allocator = std.testing.allocator;

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();

    const calls = [_]ToolCall{
        .{ .call_id = "call1", .tool = "glob", .arguments = "{\"pattern\":\"**/*\",\"path\":\"/\"}" },
        .{ .call_id = "call2", .tool = "grep", .arguments = "{\"pattern\":\"token\",\"path\":\"/nix/store\"}" },
        .{ .call_id = "call3", .tool = "glob", .arguments = "{\"pattern\":\"*\",\"path\":\"../..\"}" },
    };

    for (calls) |call| {
        const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, call);
        defer allocator.free(result.call_id);
        defer allocator.free(result.output);

        try std.testing.expect(result.is_error);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "is outside it") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, call.tool) != null);
        try std.testing.expect(std.mem.indexOf(u8, result.output, "project root") != null);
    }
}

test "an arbitrator is offered no tool at all, and a name it invented runs nothing" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var everything = full_support;
    everything.role = .arbitrator;
    const defs = try Registry.definitions(arena, everything);
    try std.testing.expectEqual(@as(usize, 0), defs.len);
    inline for (@typeInfo(Tool).@"enum".field_names, @typeInfo(Tool).@"enum".field_values) |_, field_value| {
        const tool: Tool = @fromBackingInt(@intCast(field_value));
        try std.testing.expect(!tool.offeredBy(everything));
        try std.testing.expect(tool.offeredBy(full_support));
    }

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    const arbitrator = Context{ .role = .arbitrator };

    for ([_][]const u8{ "run_command", "write_file", "spawn_agent", "no_such_tool" }) |name| {
        const call = ToolCall{
            .call_id = "call1",
            .tool = name,
            .arguments = "{\"argv\":[\"/bin/echo\",\"hi\"]}",
        };
        const result = try Registry.dispatchWith(
            allocator,
            std.testing.io,
            &env,
            unreached_config,
            call,
            arbitrator,
        );
        defer allocator.free(result.call_id);
        defer allocator.free(result.output);

        try std.testing.expect(result.is_error);
        try std.testing.expectEqualStrings(arbitrator_holds_no_tool, result.output);
        try std.testing.expect(std.mem.indexOf(u8, result.output, name) == null);
    }

    try std.testing.expect(std.mem.indexOf(u8, arbitrator_holds_no_tool, "Answer from what you were told") != null);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator_holds_no_tool, "sandbox") == null);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator_holds_no_tool, "threat") == null);

    try std.testing.expect(Role.worker.holdsTools());
    try std.testing.expect(!Role.arbitrator.holdsTools());
    try std.testing.expectEqual(Role.worker, (Support{ .adapter = .openai_compatible }).role);
    try std.testing.expectEqual(Role.worker, (Context{}).role);
}

test "spawnCapturing reports a pipe creation failure without ever reaching the sandbox" {
    const allocator = std.testing.allocator;
    const empty_config = chock_net.Call{ .config = .{
        .root = "/does-not-matter-for-this-test",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    } };

    const result = spawnCapturingIo(
        allocator,
        std.testing.io,
        chock_net.Driver.native_driver,
        empty_config,
        &.{"true"},
        default_timeout_ns,
        max_output_bytes,
        null,
        null,
        chock_io.Fake.driver(),
    );
    try std.testing.expectError(error.Unexpected, result);
}

/// Answers later than `spawn_wait_bound` and never publishes a pid, so a
/// caller that gives up on the wait leaves this running over a dead frame.
const LateDriver = struct {
    said: []const u8,

    fn spawn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        config: palisade.Sandbox.Config,
        argv: []const []const u8,
        run: palisade.Sandbox.Run,
    ) palisade.Sandbox.SpawnError!palisade.Sandbox.Term {
        _ = gpa;
        _ = argv;
        _ = run;
        const self: *LateDriver = @ptrCast(@alignCast(ptr));
        const late: std.Io.Duration = .fromNanoseconds(spawn_wait_bound.toNanoseconds() * 2);
        std.Io.sleep(testing.io, late, .awake) catch {};
        var out: std.Io.File = .{ .handle = config.stdout_fd, .flags = .{ .nonblocking = false } };
        out.writeStreamingAll(testing.io, self.said) catch return error.Unexpected;
        return .{ .exited = 0 };
    }

    fn signal(ptr: *anyopaque, handle: *const palisade.Sandbox.Handle, sig: u32) palisade.Sandbox.SignalError!void {
        _ = ptr;
        _ = handle;
        _ = sig;
        return error.NoHandle;
    }

    fn close(ptr: *anyopaque, handle: *palisade.Sandbox.Handle) void {
        _ = ptr;
        _ = handle;
    }

    fn joinFreshSessionKeyring(ptr: *anyopaque, stderr_fd: i32) palisade.Sandbox.KeyringError!void {
        _ = ptr;
        _ = stderr_fd;
    }

    fn whyLast(ptr: *anyopaque) ?[]const u8 {
        _ = ptr;
        return null;
    }

    const vtable: palisade.Sandbox.Driver.VTable = .{
        .spawn = spawn,
        .signal = signal,
        .close = close,
        .joinFreshSessionKeyring = joinFreshSessionKeyring,
        .whyLast = whyLast,
    };

    fn driver(self: *LateDriver) palisade.Sandbox.Driver {
        return .{
            .ptr = self,
            .vtable = &vtable,
            .name = "late",
            .guarantees = .{},
            .expresses = .{
                .moved_paths = false,
                .scratch_area = false,
                .procfs = false,
                .cgroup_placement = false,
                .device_passthrough = false,
            },
        };
    }
};

test "a spawn slower than the wait bound still gives its output back, and leaves no thread behind" {
    const allocator = testing.allocator;
    var late: LateDriver = .{ .said = "the spawn was slow\n" };
    const call = chock_net.Call{ .config = .{
        .root = "/does-not-matter-for-this-test",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    } };

    const captured = try spawnCapturingIo(
        allocator,
        testing.io,
        .{ .native = late.driver() },
        call,
        &.{"true"},
        default_timeout_ns,
        max_output_bytes,
        null,
        null,
        chock_io.default(),
    );
    defer allocator.free(captured.output);

    try testing.expectEqualStrings(late.said, captured.output);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, captured.term);
    try testing.expect(!captured.timed_out);
}

test "a long line with no newline is text, and is capped rather than stood in for" {
    const allocator = std.testing.allocator;

    const long = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(long);
    @memset(long, 'x');
    try std.testing.expectEqual(@as(?[]u8, null), try outputForModel(allocator, long));
    try std.testing.expect(long.len > max_output_bytes);
}

test "the directory a tool binary is bound in is under the one prefix Chock owns" {
    try std.testing.expect(std.mem.startsWith(u8, tool_bin_dir, chock_net.runtime_prefix ++ "/"));
    try std.testing.expect(!std.mem.eql(u8, tool_bin_dir, chock_net.runtime_prefix));
    try std.testing.expectEqualStrings("/run/chock/tool-bin", tool_bin_dir);
}

test "a program the toolchain mount already carries runs where it is, and every other one does not" {
    const store: palisade.linux.namespace.Mount = .{ .bind = .{
        .source = "/nix/store",
        .target = "/nix/store",
        .read_only = true,
    } };
    const workspace: palisade.linux.namespace.Mount = .{ .bind = .{
        .source = "/home/somebody/.local/state/chock/sessions/p/01.work/wt",
        .target = "/home/somebody/work/parser",
        .read_only = false,
    } };
    const mounts = [_]palisade.linux.namespace.Mount{ workspace, store };

    const allocator = std.testing.allocator;

    const in_store = (try sandboxPathOf(allocator, &mounts, "/nix/store/aaa-zig-0.16.0/bin/zig")).?;
    defer allocator.free(in_store);
    try std.testing.expectEqualStrings("/nix/store/aaa-zig-0.16.0/bin/zig", in_store);

    const store_itself = (try sandboxPathOf(allocator, &mounts, "/nix/store")).?;
    defer allocator.free(store_itself);
    try std.testing.expectEqualStrings("/nix/store", store_itself);

    try std.testing.expectEqual(@as(?[]const u8, null), try sandboxPathOf(allocator, &mounts, "/usr/bin/git"));
    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try sandboxPathOf(allocator, &mounts, "/nix/store-old/aaa/bin/zig"),
    );

    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try sandboxPathOf(allocator, &mounts, "/home/somebody/work/parser/tools/helper"),
    );

    const in_worktree = (try sandboxPathOf(
        allocator,
        &mounts,
        "/home/somebody/.local/state/chock/sessions/p/01.work/wt/tools/helper",
    )).?;
    defer allocator.free(in_worktree);
    try std.testing.expectEqualStrings("/home/somebody/work/parser/tools/helper", in_worktree);

    const overlay = [_]palisade.linux.namespace.Mount{.{ .overlay = .{
        .lower = "/home/somebody/work/parser",
        .upper = "/tmp/upper",
        .work = "/tmp/work",
        .target = "/home/somebody/work/parser",
    } }};
    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try sandboxPathOf(allocator, &overlay, "/home/somebody/work/parser/tools/helper"),
    );
}

test "a toolchain mount is bound at the target the caller named, with the rule its kind allows" {
    const allocator = std.testing.allocator;
    const toolchain = [_]ToolchainMount{
        .{ .source = "/tree/usr", .target = "/usr", .kind = .directory },
        .{ .source = "/tree/.dockerenv", .target = "/.dockerenv", .kind = .file },
    };

    const base = palisade.Sandbox.Config{
        .root = "/root",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    };
    const built = try withStore(allocator, std.testing.io, .{ .config = base }, &.{}, &toolchain);
    defer allocator.free(built.config.mounts);
    defer allocator.free(built.config.rules);

    try std.testing.expectEqual(@as(usize, 2), built.config.mounts.len);
    try std.testing.expectEqualStrings("/tree/usr", built.config.mounts[0].bind.source);
    try std.testing.expectEqualStrings("/usr", built.config.mounts[0].bind.target);
    try std.testing.expect(built.config.mounts[0].bind.read_only);

    try std.testing.expectEqualStrings("/usr", built.config.rules[0].path);
    try std.testing.expectEqual(palisade.linux.landlock.AccessFs.read_only, built.config.rules[0].access);
    try std.testing.expectEqual(palisade.linux.landlock.AccessFs.read_only_file, built.config.rules[1].access);
}

test "a PATH candidate that is a link the host cannot follow is still a program" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];

    try tmp.dir.symLink(std.testing.io, "/bin/busybox", "cat", .{});
    try tmp.dir.createDir(std.testing.io, "real-dir", .default_dir);
    try tmp.dir.symLink(std.testing.io, "real-dir", "link-to-dir", .{});

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("PATH", dir_path);

    const found = (try resolveOnPath(allocator, std.testing.io, &env, "cat")).?;
    defer allocator.free(found);
    try std.testing.expect(std.mem.endsWith(u8, found, "/cat"));

    try std.testing.expectEqual(
        @as(?[]u8, null),
        try resolveOnPath(allocator, std.testing.io, &env, "real-dir"),
    );
    try std.testing.expectEqual(
        @as(?[]u8, null),
        try resolveOnPath(allocator, std.testing.io, &env, "link-to-dir"),
    );
}

test "a program found in a directory of links is named where that directory really is" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];

    try tmp.dir.createDir(std.testing.io, "store", .default_dir);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "store/coreutils", .data = "#!/bin/sh\n" });
    try tmp.dir.symLink(std.testing.io, "coreutils", "store/ls", .{});
    try tmp.dir.symLink(std.testing.io, "store", "profile", .{});

    const through = try std.fs.path.join(allocator, &.{ root, "profile/ls" });
    defer allocator.free(through);

    const named = try realDirOf(allocator, std.testing.io, through);
    defer allocator.free(named);

    // The directory is the real one and the name is still ls, which is what a
    // program like coreutils or busybox reads to know which one to be. The
    // link from ls to coreutils is left for the sandbox to follow.
    try std.testing.expect(std.mem.endsWith(u8, named, "/store/ls"));
    try std.testing.expect(std.mem.indexOf(u8, named, "/profile/") == null);
}

test "a program out of a container image runs at the path the image gives it" {
    const allocator = std.testing.allocator;
    const tree = "/home/somebody/.cache/chock/images/debian-stable-slim/rootfs";
    const mounts = [_]palisade.linux.namespace.Mount{
        .{ .bind = .{ .source = tree ++ "/usr", .target = "/usr", .read_only = true } },
        .{ .bind = .{ .source = tree ++ "/etc", .target = "/etc", .read_only = true } },
    };

    const found = (try sandboxPathOf(allocator, &mounts, tree ++ "/usr/bin/python3")).?;
    defer allocator.free(found);
    try std.testing.expectEqualStrings("/usr/bin/python3", found);

    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try sandboxPathOf(allocator, &mounts, "/usr/bin/python3"),
    );
}

test "a mount that covers the answer cancels it, so a call never runs a different program" {
    const allocator = std.testing.allocator;
    const mounts = [_]palisade.linux.namespace.Mount{
        .{ .bind = .{ .source = "/one/usr", .target = "/usr", .read_only = true } },
        .{ .bind = .{ .source = "/two/usr", .target = "/usr", .read_only = true } },
    };

    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try sandboxPathOf(allocator, &mounts, "/one/usr/bin/git"),
    );

    const on_top = (try sandboxPathOf(allocator, &mounts, "/two/usr/bin/git")).?;
    defer allocator.free(on_top);
    try std.testing.expectEqualStrings("/usr/bin/git", on_top);
}

pub fn capturedFor(allocator: std.mem.Allocator, code: u8, text: []const u8) !Captured {
    return .{
        .term = .{ .exited = code },
        .output = try allocator.dupe(u8, text),
        .truncated = false,
        .timed_out = false,
        .timeout_ns = default_timeout_ns,
    };
}

test "a list longer than its bound is cut, and the result says how many are missing" {
    const allocator = std.testing.allocator;
    const call = ToolCall{ .call_id = "c1", .tool = "list_directory", .arguments = "{}" };

    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(allocator);
    for (0..7) |index| {
        var line: [16]u8 = undefined;
        try text.appendSlice(allocator, try std.fmt.bufPrint(&line, "entry{d}\n", .{index}));
    }

    const captured = try capturedFor(allocator, 0, text.items);
    const result = try boundedResult(allocator, call, captured, .{ .max_lines = 3, .noun = "entries" });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expectEqualStrings(
        "entry0\nentry1\nentry2\n[chock: 4 more entries are not shown]\n",
        result.output,
    );
    try std.testing.expect(result.truncated);
}

test "grep saying nothing matched is an answer and not a failed tool call" {
    const allocator = std.testing.allocator;
    const call = ToolCall{ .call_id = "c1", .tool = "grep", .arguments = "{}" };

    const captured = try capturedFor(allocator, 1, "");
    const result = try boundedResult(allocator, call, captured, .{
        .max_lines = max_grep_matches,
        .noun = "matching lines",
        .empty_text = "no match",
        .also_ok_exit_code = 1,
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expectEqualStrings("no match\n", result.output);
}

test "grep failing for a real reason is still a failed tool call" {
    const allocator = std.testing.allocator;
    const call = ToolCall{ .call_id = "c1", .tool = "grep", .arguments = "{}" };

    const captured = try capturedFor(allocator, 2, "grep: bad regular expression\n");
    const result = try boundedResult(allocator, call, captured, .{
        .max_lines = max_grep_matches,
        .noun = "matching lines",
        .empty_text = "no match",
        .also_ok_exit_code = 1,
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "exit status: 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "bad regular expression") != null);
}

test "a searching tool that somehow printed bytes that are not text stands them in for" {
    const allocator = std.testing.allocator;
    const call = ToolCall{ .call_id = "c1", .tool = "grep", .arguments = "{}" };

    const compressed = [_]u8{ 0x78, 0x9c, 0x4b, 0xca, 0xc9, 0xff, 0xfe, 0x80, 0x81, 0x00 };
    const captured = try capturedFor(allocator, 0, &compressed);
    const result = try boundedResult(allocator, call, captured, .{
        .max_lines = max_grep_matches,
        .noun = "matching lines",
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "[chock: binary output, 10 bytes, not shown]") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, result.output, 0xff));
}

test "the directory a write tool stages its bytes in is under the one prefix Chock owns" {
    try std.testing.expect(std.mem.startsWith(u8, tool_in_path, chock_net.runtime_prefix ++ "/"));
    try std.testing.expect(!std.mem.eql(u8, tool_in_path, chock_net.runtime_prefix));
    try std.testing.expectEqualStrings("/run/chock/tool-in/content", tool_in_path);
    try std.testing.expect(!std.mem.startsWith(u8, tool_in_path, tool_bin_dir));
}

test "a prepared call asks for nothing this build's own driver refuses" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();

    const workspace_config = palisade.Sandbox.Config{
        .root = "/",
        .mounts = &.{.{ .bind = .{
            .source = "/work/checkout",
            .target = "/work/checkout",
            .read_only = false,
        } }},
        .rules = &.{.{ .path = "/work/checkout", .access = palisade.linux.landlock.AccessFs.read_write }},
        .cwd = "/work/checkout",
        .env = &.{},
    };
    const argv = [_][]const u8{"./zig-out/bin/tool"};
    const prepared = try prepare(arena, std.testing.io, &env, .{ .config = workspace_config }, &argv, &.{}, &.{});

    var procs: usize = 0;
    for (prepared.config.config.mounts) |mount| switch (mount) {
        .proc => procs += 1,
        .bind => |bind| if (!palisade.Sandbox.expresses.moved_paths) {
            try std.testing.expectEqualStrings(bind.source, bind.target);
        },
        .overlay, .devpts, .deny => {},
    };
    try std.testing.expectEqual(@as(usize, if (palisade.Sandbox.expresses.procfs) 1 else 0), procs);

    if (!palisade.Sandbox.expresses.moved_paths) {
        try std.testing.expectEqual(
            @as(?palisade.Sandbox.Inexpressible, null),
            palisade.Sandbox.inexpressibleOnDarwin(prepared.config.config),
        );
    }
}

test "prepare carries a config's own network through untouched, whatever it was" {
    const arena_state_gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(arena_state_gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = std.process.Environ.Map.init(arena_state_gpa);
    defer env.deinit();

    const workspace_config = palisade.Sandbox.Config{
        .root = "/",
        .mounts = &.{.{ .bind = .{
            .source = "/work/checkout",
            .target = "/work/checkout",
            .read_only = false,
        } }},
        .rules = &.{.{ .path = "/work/checkout", .access = palisade.linux.landlock.AccessFs.read_write }},
        .cwd = "/work/checkout",
        .env = &.{},
        .network = .none,
    };
    const argv = [_][]const u8{"./zig-out/bin/tool"};
    const prepared = try prepare(arena, std.testing.io, &env, .{ .config = workspace_config }, &argv, &.{}, &.{});

    try std.testing.expectEqual(palisade.Sandbox.Network.none, prepared.config.config.network);
    try std.testing.expect(prepared.config.links.net_broker == null);
}

test "every landlock rule a tool call is built from names a path its own mount list holds" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tmp_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = tmp_buffer[0..try tmp.dir.realPath(io, &tmp_buffer)];

    const package = try std.fmt.allocPrint(arena, "{s}/pkg", .{tmp_path});
    const bin_dir = try std.fmt.allocPrint(arena, "{s}/bin", .{package});
    try std.Io.Dir.createDirAbsolute(io, package, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, bin_dir, .default_dir);
    const program = try std.fmt.allocPrint(arena, "{s}/parser", .{bin_dir});
    var program_file = try std.Io.Dir.createFileAbsolute(io, program, .{});
    program_file.close(io);

    const hook = try std.fmt.allocPrint(arena, "{s}/setup-hook", .{tmp_path});
    var hook_file = try std.Io.Dir.createFileAbsolute(io, hook, .{});
    hook_file.close(io);

    var env = std.process.Environ.Map.init(arena);
    try env.put("PATH", bin_dir);

    const cache_host = try std.fmt.allocPrint(arena, "{s}/cache", .{tmp_path});
    const scratch_host = try std.fmt.allocPrint(arena, "{s}/scratch", .{tmp_path});
    const tasks_host = try std.fmt.allocPrint(arena, "{s}/tasks", .{tmp_path});
    const cache_inside = cache.sandboxDirFor(cache_host);
    const scratch_inside = scratchpad.sandboxDirFor(scratch_host);
    const tasks_inside = tasks.sandboxDirFor(tasks_host);

    const extra_mounts = [_]palisade.linux.namespace.Mount{
        .{ .bind = .{ .source = cache_host, .target = cache_inside, .read_only = false } },
        .{ .bind = .{ .source = scratch_host, .target = scratch_inside, .read_only = false } },
        .{ .bind = .{ .source = tasks_host, .target = tasks_inside, .read_only = true } },
    };
    const extra_rules = [_]palisade.Sandbox.Rule{
        .{ .path = cache_inside, .access = palisade.linux.landlock.AccessFs.read_write },
        .{ .path = scratch_inside, .access = palisade.linux.landlock.AccessFs.read_write },
        .{ .path = tasks_inside, .access = palisade.linux.landlock.AccessFs.read_only },
        .{ .path = scratchpad.tmp_sandbox_dir, .access = palisade.linux.landlock.AccessFs.read_write },
    };

    const workspace_config = palisade.Sandbox.Config{
        .root = "/does-not-need-to-exist-for-this-check",
        .mounts = &.{.{ .bind = .{
            .source = "/work/checkout",
            .target = "/work/checkout",
            .read_only = false,
        } }},
        .rules = &.{.{ .path = "/work/checkout", .access = palisade.linux.landlock.AccessFs.read_write }},
        .cwd = "/work/checkout",
        .env = &.{},
        .scratch = &.{.{ .target = scratchpad.tmp_sandbox_dir }},
    };

    const store_paths = [_][]const u8{ package, hook };
    const with_toolchain = try withStore(arena, io, .{ .config = workspace_config }, &store_paths, &.{});

    const in_store_argv = [_][]const u8{"parser"};
    const in_store = try prepare(arena, io, &env, with_toolchain, &in_store_argv, &extra_mounts, &extra_rules);
    try expectLayersAgree(in_store.config.config);

    const loose_dir = try std.fmt.allocPrint(arena, "{s}/loose", .{tmp_path});
    try std.Io.Dir.createDirAbsolute(io, loose_dir, .default_dir);
    const loose_program = try std.fmt.allocPrint(arena, "{s}/lexer", .{loose_dir});
    var loose_file = try std.Io.Dir.createFileAbsolute(io, loose_program, .{});
    loose_file.close(io);
    try env.put("PATH", loose_dir);

    const loose_argv = [_][]const u8{"lexer"};
    const bound = try prepare(arena, io, &env, with_toolchain, &loose_argv, &extra_mounts, &extra_rules);
    try expectLayersAgree(bound.config.config);

    var found_program_mount = false;
    for (bound.config.config.mounts) |mount| switch (mount) {
        .bind => |bind| if (std.mem.eql(u8, bind.source, loose_program)) {
            found_program_mount = true;
        },
        .overlay, .proc, .devpts, .deny => {},
    };
    try std.testing.expect(found_program_mount);
}

pub fn expectLayersAgree(config: palisade.Sandbox.Config) !void {
    var buffer: [256]u8 = undefined;
    const said = if (palisade.Sandbox.firstGap(config)) |gap|
        try std.fmt.bufPrint(&buffer, "{f}", .{gap})
    else
        "";
    try std.testing.expectEqualStrings("", said);
}

test "a staged file holds exactly the bytes it was given, and is gone afterwards" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("TMPDIR", dir_buffer[0..dir_len]);

    const content = "const a = 1;\n\u{00e9}\u{65e5}\n";
    var staged = try stageContent(allocator, io, &env, content);

    const read_back = try std.Io.Dir.cwd().readFileAlloc(io, staged.host_path, allocator, .limited(1024));
    defer allocator.free(read_back);
    try std.testing.expectEqualStrings(content, read_back);

    var file = try std.Io.Dir.openFileAbsolute(io, staged.host_path, .{});
    const stat = try file.stat(io);
    file.close(io);
    try std.testing.expectEqual(@as(u64, 0o600), stat.permissions.toMode() & 0o777);

    const path_copy = try allocator.dupe(u8, staged.host_path);
    defer allocator.free(path_copy);
    staged.deinit(allocator, io);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(io, path_copy, .{}),
    );
}

test "a provide_tool call with no session behind it is refused, and never says the program is there" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, .{
        .call_id = "call1",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"ripgrep\"}",
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expectEqualStrings(provision_needs_a_session, result.output);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "already has") != null);
}

test "a nix_eval call with no session behind it is refused, and never answers a value" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, .{
        .call_id = "call1",
        .tool = "nix_eval",
        .arguments = "{\"expression\":\"1 + 1\"}",
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expectEqualStrings(nix_eval_needs_a_session, result.output);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "in the project") != null);
}

test "a program that is not there names provide_tool only when this session really has it" {
    const allocator = std.testing.allocator;

    const with = try notFoundRefusal(allocator, std.testing.io, unreached_config.config, "rg", true);
    defer allocator.free(with);
    try std.testing.expect(std.mem.indexOf(u8, with, "provide_tool") != null);
    try std.testing.expect(std.mem.indexOf(u8, with, "apt") != null);
    try std.testing.expect(std.mem.indexOf(u8, with, "npm") != null);

    const without = try notFoundRefusal(allocator, std.testing.io, unreached_config.config, "rg", false);
    defer allocator.free(without);
    try std.testing.expect(std.mem.indexOf(u8, without, "provide_tool") == null);
    try std.testing.expect(std.mem.indexOf(u8, without, "Check the spelling") != null);
}

test "a serve_port call with no session behind it publishes nothing and says so" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const result = try Registry.dispatch(allocator, std.testing.io, &env, unreached_config, .{
        .call_id = "call1",
        .tool = "serve_port",
        .arguments = "{\"port\":3000}",
    });
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expectEqualStrings(serve_needs_a_session, result.output);
}

/// The line the sandbox wrote as it died before the program ran. A spawn
/// failure carries an error name and no detail, and the one line that names the
/// call, the errno and the path is on the capture pipe, so it is kept for the
/// loop to put in the tool result.
threadlocal var sandbox_words: [256]u8 = undefined;
threadlocal var sandbox_words_len: usize = 0;

threadlocal var chosen_driver: chock_net.Driver = chock_net.Driver.native_driver;

threadlocal var running_tool_handles: [tasks.max_tasks + 1]std.atomic.Value(?*palisade.Sandbox.Handle) = @splat(.init(null));

pub fn sandboxSaid() ?[]const u8 {
    if (sandbox_words_len == 0) return null;
    return sandbox_words[0..sandbox_words_len];
}

pub fn useDriver(one: chock_net.Driver) void {
    chosen_driver = one;
}

pub fn cancelRunningTool() void {
    for (&running_tool_handles) |*slot| {
        const handle = slot.load(.monotonic) orelse continue;
        handle.signal(@backingInt(std.os.linux.SIG.KILL)) catch {};
    }
}

test "cancelRunningTool signals nothing at all when no tool call is running" {
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ "sleep", "1" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });

    for (&running_tool_handles) |*slot| {
        try std.testing.expectEqual(@as(?*palisade.Sandbox.Handle, null), slot.load(.monotonic));
    }
    cancelRunningTool();

    const term = try child.wait(std.testing.io);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}
