//! `chock doctor`: ask, before a session starts, whether this machine can contain one.
//! It runs with no session, no workspace, and no provider call.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_container = @import("chock-container");
const chock_core = @import("chock-core");
const chock_io = @import("chock-io");
const chock_nix = @import("chock-nix");
const pcsc = @import("pcsc");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");
const chock_net = @import("chock-net");

const session_paths = @import("session.zig");
const run = @import("run.zig");
const Exit = @import("exit.zig").Exit;
pub const version_line = @import("main.zig").version_line;
const tty = @import("tty.zig");
const doctor_rows = @import("doctor/rows.zig");
const printReport = doctor_rows.printReport;
const reportJson = doctor_rows.reportJson;
const rowsFor = doctor_rows.rowsFor;
const directory_help = @import("directory_help.zig");
const ui = @import("ui.zig");

const linux = std.os.linux;

const usage_text =
    \\Usage: chock doctor [options]
    \\
    \\Says whether a session can start on this machine, one layer at a time,
    \\and what to do about a row that is not on.
    \\
    \\Exits 0 when a first run can work here, and 2 when it cannot. A machine
    \\that works with a layer missing still exits 0 and says which layer, so a
    \\script gets one answer and a person gets the whole report.
    \\
    \\A row that is on is a glyph, a name and OK. A row that is not on also says
    \\what is lost and what to do about it. With --verbose every row that is on
    \\says what it gives as well, and the report says what redaction is not.
    \\
    \\Options:
    \\  --project <dir>   The project. Defaults to the current directory.
    \\  --format <kind>   human (default) or json.
    \\
++ tty.options_text;

const Format = enum {
    human,
    json,
};

const Options = struct {
    project: ?[]const u8 = null,
    format: Format = .human,
};

pub const Probe = union(enum) {
    ok,
    absent: []const u8,
    refused: []const u8,

    pub fn state(self: Probe) ui.Layer.State {
        return switch (self) {
            .ok => .on,
            .absent => .unsupported,
            .refused => .unavailable,
        };
    }

    pub fn why(self: Probe) []const u8 {
        return switch (self) {
            .ok => "",
            .absent, .refused => |text| text,
        };
    }
};

pub const CgroupSupport = @FieldType(palisade.Sandbox.LimitsReport, "cgroup");

pub const CgroupVantage = palisade.linux.cgroup.Vantage;

pub const DevShellState = union(enum) {
    no_flake,
    read: bool,
    failed: []const u8,
    directory_missing: directory_help.Kind,
    storage_unavailable: []const u8,
    no_nix,
};

pub const ContainerState = union(enum) {
    not_installed,
    unreachable_runtime: []const u8,
    ready: Ready,

    pub const Ready = struct {
        kind: chock_container.Runtime.Kind,
        program: []const u8,
        trust: chock_container.Runtime.Trust,
    };
};

pub const ToolchainState = union(enum) {
    dev_shell,
    image: []const u8,
    image_unusable: []const u8,
    host: usize,
    none,
};

pub const ResolverFiles = union(enum) {
    not_read,
    made_inside,
    owned,
    from_image: []const u8,
};

pub const SinkProbe = struct {
    kind: chock_policy.org.RequiredSink.Kind,
    path: []const u8,
    reached: Probe,
};

pub const CredentialState = union(enum) {
    found: []const u8,
    not_needed,
    missing: []const u8,
    directory_missing: directory_help.Kind,
    unconfigured: []const u8,
    invalid_config: []const u8,
    probe_failed: []const u8,
    unreadable: []const u8,
};

pub const CacheState = union(enum) {
    ok,
    directory_missing: directory_help.Kind,
    refused: []const u8,
};

pub const SessionStorageState = union(enum) {
    ready: []const u8,
    directory_missing: directory_help.Kind,
    refused: []const u8,
};

pub const LayerFamily = enum {
    none,
    namespaces,
    seatbelt,

    pub fn forDriver(given: palisade.Sandbox.Guarantees) LayerFamily {
        if (given.count() == 0) return .none;
        return if (given.contains(.bind_mounts)) .namespaces else .seatbelt;
    }
};

pub const Measured = struct {
    driver: palisade.Sandbox.Guarantees = palisade.Sandbox.guarantees,
    family: LayerFamily = LayerFamily.forDriver(palisade.Sandbox.guarantees),

    seatbelt: Probe = .{ .absent = layer_not_measured },
    rlimits: Probe = .{ .absent = layer_not_measured },
    tool_call_refused: ?[]const u8 = null,

    user_namespace: Probe = .{ .absent = driver_gives_nothing },
    mount_namespace: Probe = .{ .absent = driver_gives_nothing },
    pid_namespace: Probe = .{ .absent = driver_gives_nothing },
    ipc_namespace: Probe = .{ .absent = driver_gives_nothing },
    network_namespace: Probe = .{ .absent = driver_gives_nothing },
    router_network: Probe = .{ .absent = layer_not_measured },
    router_filter: Probe = .{ .absent = layer_not_measured },
    resolver_files: ResolverFiles = .not_read,
    landlock: Probe = .{ .absent = driver_gives_nothing },
    landlock_abi: ?i32 = null,
    seccomp: Probe = .{ .absent = driver_gives_nothing },
    write_execute: chock_policy.hardening.WriteExecute = .strict,
    cgroup: ?CgroupSupport = null,
    cgroup_vantage: ?CgroupVantage = null,
    overlayfs: Probe = .{ .absent = driver_gives_nothing },
    pidfd: Probe = .{ .absent = driver_gives_nothing },
    tmpfs: Probe = .{ .absent = driver_gives_nothing },

    device_passthrough: bool = palisade.Sandbox.expresses.device_passthrough,

    git_program: ?[]const u8 = null,
    git_probe_failure: ?[]const u8 = null,
    nix_program: ?[]const u8 = null,
    nix_probe_failure: ?[]const u8 = null,
    /// Which uids a nix build of a session gets. A range needs both a line in
    /// /etc/subuid and a privileged helper to apply it, so one uid is what a
    /// build gets anywhere else.
    nix_uids: chock_nix.uidmap.Choice = .single,
    /// The sandbox a tool call gets. On macos this is what says whether a build
    /// has a linux kernel to make its own sandbox in.
    nix_driver: chock_policy.sandbox.Driver = .native,
    dev_shell: DevShellState = .no_flake,
    container: ContainerState = .not_installed,
    toolchain: ToolchainState = .none,
    credential: CredentialState = .{ .unconfigured = "the configuration was not read" },
    session_storage: ?SessionStorageState = null,
    cache: CacheState = .{ .refused = "the toolchain cache was not read" },
    free_bytes: ?u64 = null,

    card_seal: Probe = .{ .absent = "the PC/SC transport was not read" },
    card_readers: ?usize = null,

    required_sinks: []const SinkProbe = &.{},
    org_ceilings: []const []const u8 = &.{},
    org_policy_failure: ?[]const u8 = null,
    project_policy_failure: ?[]const u8 = null,
};

pub const driver_gives_nothing =
    "this build's sandbox driver applies no layer, so it refuses to run a tool call at all";

pub const layer_not_measured = "this build's sandbox driver was never asked about it";

/// The lowest Landlock ABI palisade accepts, read from its own default so the
/// two cannot drift apart.
pub const landlock_floor: i32 = floor: {
    const field = std.meta.fieldInfo(palisade.Sandbox.Config, .min_landlock_abi);
    break :floor @as(*const i32, @ptrCast(@alignCast(field.attrs.default_value_ptr.?))).*;
};

pub const landlock_too_low = std.fmt.comptimePrint(
    "the kernel has Landlock below ABI {d}, which a tool call needs",
    .{landlock_floor},
);

/// An ABI under the floor is absent and not ok. `Sandbox.spawn` refuses it, so a
/// row that says the layer is there sends a person to look at the wrong one.
fn landlockFor(abi: i32) Probe {
    if (abi < landlock_floor) return .{ .absent = landlock_too_low };
    return .ok;
}

pub const Row = struct {
    name: []const u8,
    state: ui.Layer.State,
    means: []const u8,
    why: []const u8 = "",
    fix: []const u8 = "",
    blocks: bool = false,
};

pub const layers_heading = "Sandbox layers";
pub const first_run_heading = "Before a first run";

pub const refuses_outright =
    "chock doctor: no session can start with this build. Its sandbox driver applies no layer, " ++
    "and Sandbox.spawn refuses before it forks rather than run a tool call unprotected. " ++
    "This is a build for a target Chock has no sandbox driver for. There is nothing to " ++
    "configure and no layer below to turn on.";

pub const Verdict = enum {
    ready,
    degraded,
    blocked,
};

pub fn verdictFor(rows: []const Row) Verdict {
    var verdict: Verdict = .ready;
    for (rows) |row| {
        if (row.state == .on) continue;
        if (row.blocks) return .blocked;
        verdict = .degraded;
    }
    return verdict;
}

pub fn exitFor(verdict: Verdict) Exit {
    return switch (verdict) {
        .ready, .degraded => .finished,
        .blocked => .faulted,
    };
}

pub fn wordFor(row: Row) []const u8 {
    if (row.state == .on) return "OK";
    if (row.blocks) return "BLOCKED";
    return switch (row.state) {
        .on => unreachable,
        .off, .unsupported => row.state.word(),
        .unavailable => "DEGRADED",
    };
}

pub const router_network_fix = "Load it on the host and run again: modprobe " ++ chock_net.network_modules ++
    ". A sandbox cannot make the kernel load a module, and every foreground tool call takes a " ++
    "filtered network, so no tool call runs until this is loaded.";

pub const router_filter_fix = "Load them on the host and run again: modprobe " ++ chock_net.filter_modules ++
    ". A sandbox with a network and no ruleset on it would reach whatever the host can reach, " ++
    "so Chock refuses to start rather than run without the filter.";

pub const router_refusal_fix = "The sandbox builds this inside a network namespace of its own, where it holds " ++
    "CAP_NET_ADMIN, so a refusal here is a fault in Chock and not a setting on this machine. " ++
    "It is worth reporting.";

pub const resolver_files_fix = "The other answer is to give this project a flake.nix dev shell or a " ++
    "chock.zon container image, and the sandbox holds no host /etc at all.";

pub const resolver_files_name = "resolver files";

pub const tool_call_name = "tool call";

pub const required_sink_name = "audit sink";

pub const org_ceiling_name = "org ceiling";

pub fn deviceRow() Row {
    return .{
        .name = "device passthrough",
        .state = .on,
        .means = "this build can bind a USB or serial device node into a sandbox, for a device " ++
            "a project names in its devices block and a policy rule allows",
        .why = "a device node reaches a kernel driver directly. Chock binds it under the same " ++
            "uid and mode the person already has, so a session reaches only what that account " ++
            "could already open, and never a narrower slice of one device",
        .blocks = false,
    };
}

pub const cgroup_floor = "A tool call still gets the rlimit floor, so a session runs. What it loses is the " ++
    "resident memory bound and the per sandbox process count. ";

pub const VantageNote = struct {
    means: []const u8,
    fix: ?[]const u8,
};

const name_width = 17;

const RowSection = enum {
    sandbox,
    first_run,
};

const RowStatus = enum {
    ok,
    off,
    unsupported,
    degraded,
    blocked,
};

pub const DoctorRowReport = struct {
    section: RowSection,
    name: []const u8,
    status: RowStatus,
    means: ?[]const u8,
    why: ?[]const u8,
    fix: ?[]const u8,
};

pub const DoctorReport = struct {
    schema: []const u8 = "chock.doctor",
    version: u32 = 1,
    project: []const u8,
    verdict: Verdict,
    can_start: bool,
    sandbox_driver: LayerFamily,
    not_on_rows: usize,
    blocking_rows: usize,
    driver_refusal: ?[]const u8,
    rows: []const DoctorRowReport,
};

pub fn statusFor(row: Row) RowStatus {
    if (row.state == .on) return .ok;
    if (row.blocks) return .blocked;
    return switch (row.state) {
        .on => unreachable,
        .off => .off,
        .unsupported => .unsupported,
        .unavailable => .degraded,
    };
}

pub fn countNotOn(rows: []const Row) usize {
    var count: usize = 0;
    for (rows) |row| {
        if (row.state != .on) count += 1;
    }
    return count;
}

pub fn countBlocking(rows: []const Row) usize {
    var count: usize = 0;
    for (rows) |row| {
        if (row.state != .on and row.blocks) count += 1;
    }
    return count;
}

fn measure(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) Measured {
    var m = Measured{};
    switch (comptime LayerFamily.forDriver(palisade.Sandbox.guarantees)) {
        .none => {},
        .namespaces => measureLayers(arena, io, env, project_root, &m),
        .seatbelt => measureSeatbelt(arena, io, env, project_root, &m),
    }
    measureHost(arena, gpa, io, env, project_root, &m);
    return m;
}

fn measureHost(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    m: *Measured,
) void {
    m.git_program = measureProgram(arena, io, env, "git", &m.git_probe_failure);
    m.nix_program = measureProgram(arena, io, env, "nix", &m.nix_probe_failure);
    if (m.nix_program != null) {
        m.nix_uids = chock_nix.uidmap.choose(arena, io, env, userNameIn(env)) catch .single;
    }
    m.nix_driver = driverChoice(arena, io, env);
    m.dev_shell = measureDevShell(arena, gpa, io, env, project_root, m.nix_program != null);
    m.container = measureContainer(arena, io, env);
    m.toolchain = measureToolchain(arena, io, env, project_root, m.dev_shell, m.container);
    m.credential = measureCredential(arena, io, env);

    m.session_storage = measureSessionStorage(arena, io, env, project_root);
    switch (m.session_storage.?) {
        .ready => |dir| m.free_bytes = freeBytesNear(dir),
        .directory_missing, .refused => {},
    }

    m.cache = cache: {
        const dir = session_paths.cacheDir(arena, env, project_root) catch |err| break :cache switch (err) {
            error.NoHomeDirectory => .{ .directory_missing = .data },
            error.OutOfMemory => .{ .refused = @errorName(err) },
        };
        _ = session_paths.createCacheDir(io, dir, null) catch |err| break :cache .{ .refused = @errorName(err) };
        break :cache .ok;
    };

    measureCardSeal(arena, io, m);

    const org_bundle = measureOrgBundle(arena, io, env, &m.org_policy_failure);
    m.required_sinks = measureRequiredSinks(arena, io, org_bundle);
    m.org_ceilings = measureOrgCeilings(arena, org_bundle);

    m.write_execute = measureHardening(
        arena,
        io,
        project_root,
        defaultModel(arena, io, env),
        if (org_bundle) |bundle| bundle.rules else &.{},
        &m.project_policy_failure,
    );

    if (m.driver.contains(.network_isolated)) {
        m.resolver_files = measureResolverFiles(io, m.toolchain, "");
    }
}

fn userNameIn(env: *const std.process.Environ.Map) []const u8 {
    return env.get("USER") orelse env.get("LOGNAME") orelse "";
}

/// The sandbox driver this machine's configuration names, and `native` where it
/// names none. Doctor says what a session would get, so a configuration it
/// cannot read is the same as one that chose nothing.
fn driverChoice(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
) chock_policy.sandbox.Driver {
    const config_dir = chock_auth.paths.configDir(arena, env) catch return .native;
    const path = std.fs.path.joinZ(arena, &.{ config_dir, chock_auth.config.file_name }) catch
        return .native;
    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        arena,
        .limited(chock_auth.config.max_file_bytes),
        .of(u8),
        0,
    ) catch return .native;
    // The file holds a credential beside the block, so it does not stay in
    // memory after the one field this reads.
    defer std.crypto.secureZero(u8, source);

    var diag: ?chock_policy.sandbox.Diagnostic = null;
    const block = chock_policy.sandbox.parse(arena, source, &diag) catch return .native;
    return block.chosen();
}
pub fn measureProgram(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
    failure: *?[]const u8,
) ?[]const u8 {
    return chock_nix.proc.resolve(arena, io, env, name) catch |err| switch (err) {
        error.ProgramNotFound => null,
        else => {
            failure.* = @errorName(err);
            return null;
        },
    };
}

pub fn measureSessionStorage(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) SessionStorageState {
    const dir = session_paths.projectDir(arena, env, project_root) catch |err| return switch (err) {
        error.NoHomeDirectory => .{ .directory_missing = .state },
        error.OutOfMemory => .{ .refused = @errorName(err) },
    };
    session_paths.createDirAll(io, dir) catch |err| return .{ .refused = @errorName(err) };

    var name_buffer: [64]u8 = undefined;
    const name = probeDirName(&name_buffer) catch |err| return .{ .refused = @errorName(err) };
    const probe = std.fs.path.join(arena, &.{ dir, name }) catch |err| return .{ .refused = @errorName(err) };
    session_paths.createDirAll(io, probe) catch |err| return .{ .refused = @errorName(err) };
    std.Io.Dir.cwd().deleteTree(io, probe) catch {};
    return .{ .ready = dir };
}

pub fn measureResolverFiles(io: std.Io, toolchain: ToolchainState, host_root: []const u8) ResolverFiles {
    switch (toolchain) {
        .image => |reference| return .{ .from_image = reference },
        .dev_shell, .image_unusable, .none => return .made_inside,
        .host => {},
    }

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    if (under(&buffer, host_root, run.host_toolchain_candidates[0])) |store| {
        if (pathIsDirectory(io, store)) return .made_inside;
    }

    for (chock_net.resolver_substitutions) |one| {
        const target = switch (one) {
            .text => |text| text.target,
            .link => continue,
            .hide => continue,
        };
        const parent = std.fs.path.dirname(target) orelse continue;
        const parent_path = under(&buffer, host_root, parent) orelse continue;
        if (pathIsDirectory(io, parent_path)) return .owned;
    }

    return .made_inside;
}

fn pathIsDirectory(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .directory;
}

fn under(buffer: []u8, root: []const u8, path: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buffer, "{s}{s}", .{ root, path }) catch null;
}

pub fn measureHardening(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    model: []const u8,
    org_rules: []const chock_policy.table.Rule,
    failure: *?[]const u8,
) chock_policy.hardening.WriteExecute {
    var diag: ?chock_policy.table.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const policy = chock_policy.table.Table.loadUnder(
        arena,
        io,
        project_root,
        org_rules,
        &diag,
    ) catch |err| {
        if (err != error.NoPolicyFile) {
            failure.* = if (diag) |*fault|
                std.fmt.allocPrint(arena, "{f}", .{fault}) catch @errorName(err)
            else
                @errorName(err);
        }
        return .strict;
    };

    return chock_policy.hardening.writeExecuteFor(policy.evaluateChain(&.{doctor_agent_kind}, .{
        .agent_kind = doctor_agent_kind,
        .model = model,
        .tool = chock_broker.actions.self_asked_tool,
        .action = chock_policy.hardening.jit_action,
    }, null));
}

const doctor_agent_kind = "main";

pub const no_default_model = "(no default model)";

fn defaultModel(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
) []const u8 {
    const config_dir = chock_auth.paths.configDir(arena, env) catch return no_default_model;
    const config = chock_auth.config.load(arena, io, config_dir, null) catch return no_default_model;
    const named = config.default_model orelse return no_default_model;
    return if (named.len == 0) no_default_model else named;
}

fn measureCardSeal(arena: std.mem.Allocator, io: std.Io, m: *Measured) void {
    if (comptime !@hasDecl(pcsc.platform, "Failure")) {
        m.card_seal = .{ .absent = "this build has no PC/SC transport: macOS reaches a card " ++
            "through a framework that has to be linked, and Chock links no platform library" };
        return;
    } else {
        var driver = pcsc.default(io);
        defer driver.deinit();

        driver.establish() catch |err| {
            const why = if (driver.failure) |failure|
                std.fmt.allocPrint(arena, "{f}", .{failure}) catch @errorName(err)
            else
                @errorName(err);
            m.card_seal = switch (err) {
                error.NotAuthorized, error.ProtocolMismatch => .{ .refused = why },
                else => .{ .absent = why },
            };
            return;
        };

        var names: [4096]u8 = undefined;
        const written = driver.pcsc().listReaders(&names) catch |err| {
            m.card_seal = .{ .absent = @errorName(err) };
            return;
        };

        var list = pcsc.ReaderList.init(names[0..written]);
        var counted: usize = 0;
        while (list.next()) |_| counted += 1;
        m.card_readers = counted;

        m.card_seal = if (counted == 0)
            .{ .absent = "a PC/SC daemon answered and no reader is attached" }
        else
            .ok;
    }
}

const probe_drop_name = ".chock-doctor.probe";

fn measureOrgCeilings(
    arena: std.mem.Allocator,
    maybe_bundle: ?*const chock_policy.org.Bundle,
) []const []const u8 {
    const bundle = maybe_bundle orelse return &.{};

    var found: std.ArrayList([]const u8) = .empty;

    if (bundle.budget) |ceiling| {
        const currency = if (ceiling.currency.len != 0) ceiling.currency else "USD";
        const line = std.fmt.allocPrint(
            arena,
            "a session of this installation may spend at most {d} {s}, and a project that asks " ++
                "for more is refused when it starts",
            .{ ceiling.max_cost, currency },
        ) catch return found.items;
        found.append(arena, line) catch return found.items;
    }

    if (bundle.subagents) |ceiling| {
        const line = if (ceiling.max_depth != null and ceiling.max_width != null)
            std.fmt.allocPrint(
                arena,
                "a spawn tree of this installation reaches at most {d} deep and {d} wide",
                .{ ceiling.max_depth.?, ceiling.max_width.? },
            ) catch return found.items
        else if (ceiling.max_width) |width|
            std.fmt.allocPrint(
                arena,
                "an agent of this installation may start at most {d} subagents",
                .{width},
            ) catch return found.items
        else
            std.fmt.allocPrint(
                arena,
                "a spawn tree of this installation reaches at most {d} deep",
                .{ceiling.max_depth.?},
            ) catch return found.items;
        found.append(arena, line) catch return found.items;
    }

    if (bundle.deny_read.len != 0) {
        const line = std.fmt.allocPrint(
            arena,
            "{d} {s} named by this installation are kept out of every sandbox, whatever a " ++
                "project's own deny_read says",
            .{ bundle.deny_read.len, if (bundle.deny_read.len == 1) "path" else "paths" },
        ) catch return found.items;
        found.append(arena, line) catch return found.items;
    }

    if (bundle.limits) |ceiling| limits: {
        const machine = chock_policy.limits.Machine.read() catch break :limits;
        const processes = resolveCeilingField(ceiling.processes, machine.cpu_count);
        const memory_mib = if (resolveCeilingField(ceiling.memory, machine.memory_bytes)) |bytes|
            bytes / (1024 * 1024)
        else
            null;

        const line = if (processes != null and memory_mib != null)
            std.fmt.allocPrint(
                arena,
                "a sandboxed program of this installation may use at most {d} processes and " ++
                    "threads and {d} MiB of memory, and a project that asks for more is held to " ++
                    "that number",
                .{ processes.?, memory_mib.? },
            ) catch break :limits
        else if (memory_mib) |mib|
            std.fmt.allocPrint(
                arena,
                "a sandboxed program of this installation may use at most {d} MiB of memory, and " ++
                    "a project that asks for more is held to that number",
                .{mib},
            ) catch break :limits
        else
            std.fmt.allocPrint(
                arena,
                "a sandboxed program of this installation may use at most {d} processes and " ++
                    "threads, and a project that asks for more is held to that number",
                .{processes.?},
            ) catch break :limits;
        found.append(arena, line) catch return found.items;
    }

    return found.items;
}

fn resolveCeilingField(text: ?[]const u8, basis: u64) ?u64 {
    const setting = chock_policy.limits.parseSetting(text orelse return null) catch return null;
    return setting.resolve(basis);
}

fn measureRequiredSinks(
    arena: std.mem.Allocator,
    io: std.Io,
    maybe_bundle: ?*const chock_policy.org.Bundle,
) []const SinkProbe {
    const bundle = maybe_bundle orelse return &.{};
    if (bundle.sinks.len == 0) return &.{};

    const probes = arena.alloc(SinkProbe, bundle.sinks.len) catch return &.{};
    for (bundle.sinks, probes) |required, *slot| {
        slot.* = .{
            .kind = required.kind,
            .path = required.path,
            .reached = reachSink(arena, io, required),
        };
    }
    return probes;
}

pub fn measureOrgBundle(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    failure: *?[]const u8,
) ?*const chock_policy.org.Bundle {
    const data_dir = chock_auth.paths.dataDir(arena, env) catch |err| {
        failure.* = switch (err) {
            error.NoHomeDirectory => "the data directory is unknown because neither HOME nor an absolute XDG_DATA_HOME is set",
            error.OutOfMemory => @errorName(err),
        };
        return null;
    };
    const path = std.fs.path.join(arena, &.{ data_dir, chock_policy.org.file_name }) catch |err| {
        failure.* = @errorName(err);
        return null;
    };

    var diag: ?chock_policy.org.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    return chock_policy.org.load(arena, io, path, &diag) catch |err| switch (err) {
        error.NoBundleFile => null,
        else => {
            failure.* = if (diag) |*fault|
                std.fmt.allocPrint(arena, "{f}", .{fault}) catch @errorName(err)
            else
                @errorName(err);
            return null;
        },
    };
}

fn reachSink(
    arena: std.mem.Allocator,
    io: std.Io,
    required: chock_policy.org.RequiredSink,
) Probe {
    switch (required.kind) {
        .issuer => return .{ .absent = "the platform is reached by a session and not by this check" },
        .syslog => {
            var syslog = chock_proto.ship.Syslog{ .path = required.path };
            defer syslog.close();
            syslog.sink().reach(io) catch |err| return .{ .refused = @errorName(err) };
            return .ok;
        },
        .directory => {
            makeDirAll(io, required.path) catch {};
            const path = std.fs.path.join(arena, &.{ required.path, probe_drop_name }) catch
                return .{ .refused = "the probe path could not be built" };
            var drop = chock_proto.ship.FileDrop{ .path = path };
            defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
            defer drop.close(io);
            drop.sink().reach(io) catch |err| return .{ .refused = @errorName(err) };
            return .ok;
        },
    }
}

fn freeBytesNear(path: []const u8) ?u64 {
    const driver = chock_io.default();
    var here: []const u8 = path;
    while (here.len != 0) {
        if (driver.freeBytes(here)) |bytes| return bytes;
        here = std.fs.path.dirname(here) orelse return null;
    }
    return null;
}

pub fn measureDevShell(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    has_nix: bool,
) DevShellState {
    const dir = session_paths.devShellDir(arena, env, project_root) catch |err| return switch (err) {
        error.NoHomeDirectory => .{ .directory_missing = .state },
        error.OutOfMemory => .{ .storage_unavailable = @errorName(err) },
    };
    session_paths.createDevShellDir(io, dir) catch |err| return .{
        .storage_unavailable = @errorName(err),
    };

    var project_diag: ?chock_policy.nix.Diagnostic = null;
    defer if (project_diag) |*d| d.deinit(arena);
    const project = chock_policy.nix.load(arena, io, project_root, &project_diag) catch |err| {
        if (project_diag) |*fault| return .{
            .failed = std.fmt.allocPrint(arena, "{f}", .{fault}) catch @errorName(err),
        };
        return .{ .failed = @errorName(err) };
    };

    const operator = operator: {
        const config_dir = chock_auth.paths.configDir(arena, env) catch break :operator chock_policy.nix.Nix{};
        var operator_diag: ?chock_policy.nix.Diagnostic = null;
        defer if (operator_diag) |*d| d.deinit(arena);
        break :operator chock_policy.nix.loadOperator(arena, io, config_dir, &operator_diag) catch |err| {
            if (operator_diag) |*fault| return .{
                .failed = std.fmt.allocPrint(arena, "{f}", .{fault}) catch @errorName(err),
            };
            return .{ .failed = @errorName(err) };
        };
    };
    const shell_name = project.dev_shell orelse operator.dev_shell;

    var shell_diag: ?chock_nix.Diagnostic = null;
    defer if (shell_diag) |*d| d.deinit(gpa);

    const loaded = chock_nix.DevShell.load(gpa, io, .{
        .project_root = project_root,
        .cache_dir = dir,
        .shell_name = shell_name,
        .host_env = env,
        .diag = &shell_diag,
    }) catch |err| {
        if (!has_nix) return .no_nix;
        if (shell_diag) |*fault| return .{
            .failed = std.fmt.allocPrint(arena, "{f}", .{fault}) catch @errorName(err),
        };
        return .{ .failed = @errorName(err) };
    };
    var shell = loaded orelse return .no_flake;
    defer shell.deinit();
    return .{ .read = shell.evaluated };
}

fn measureContainer(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
) ContainerState {
    const answer = chock_container.Runtime.detect(arena, io, env, null) catch |err| return .{
        .unreachable_runtime = @errorName(err),
    };
    return switch (answer) {
        .not_installed => .not_installed,
        .refused => |refusal| .{ .unreachable_runtime = refusal.text },
        .ready => |found| .{ .ready = .{
            .kind = found.kind,
            .program = found.program,
            .trust = found.trust,
        } },
    };
}

fn measureToolchain(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    dev_shell: DevShellState,
    container: ContainerState,
) ToolchainState {
    const named: ?[]const u8 = switch (chock_container.config.load(arena, io, project_root) catch |err| {
        return .{ .image_unusable = std.fmt.allocPrint(
            arena,
            "the container block of this project's chock.zon could not be read ({t})",
            .{err},
        ) catch "the container block of this project's chock.zon could not be read" };
    }) {
        .none => null,
        .refused => |text| return .{ .image_unusable = text },
        .named => |reference| reference,
    };

    if (named) |reference| {
        const ready = switch (container) {
            .ready => |value| value,
            .not_installed => return .{ .image_unusable = std.fmt.allocPrint(
                arena,
                "this project names the image {s} and no container runtime is installed",
                .{reference},
            ) catch "this project names an image and no container runtime is installed" },
            .unreachable_runtime => |text| return .{ .image_unusable = text },
        };

        var host = chock_container.Runtime.Host{
            .program = ready.program,
            .env = env,
        };
        const present = chock_container.Image.present(arena, io, .{
            .reference = reference,
            .cache_dir = project_root,
            .kind = ready.kind,
            .trust = ready.trust,
            .runner = host.runner(),
        }) catch false;

        if (!present) return .{ .image_unusable = std.fmt.allocPrint(
            arena,
            "this project names the image {s} and it is not on this machine. Run `{s} pull {s}` first",
            .{ reference, ready.kind.program(), reference },
        ) catch "this project names an image that is not on this machine" };

        return .{ .image = reference };
    }

    if (dev_shell == .read) return .dev_shell;

    var count: usize = 0;
    for (run.host_toolchain_candidates) |path| {
        const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch continue;
        if (stat.kind != .directory) continue;
        if (std.mem.eql(u8, path, run.host_toolchain_candidates[0])) return .{ .host = 1 };
        count += 1;
    }
    if (count == 0) return .none;
    return .{ .host = count };
}

pub fn measureCredential(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
) CredentialState {
    const config_dir = chock_auth.paths.configDir(arena, env) catch |err| return switch (err) {
        error.NoHomeDirectory => .{ .directory_missing = .config },
        error.OutOfMemory => .{ .probe_failed = @errorName(err) },
    };
    const data_dir = chock_auth.paths.dataDir(arena, env) catch |err| return switch (err) {
        error.NoHomeDirectory => .{ .directory_missing = .data },
        error.OutOfMemory => .{ .probe_failed = @errorName(err) },
    };

    var config_diag: ?chock_auth.config.Diagnostic = null;
    defer if (config_diag) |*d| d.deinit(arena);
    var config = chock_auth.config.load(arena, io, config_dir, &config_diag) catch |err| {
        if (err == error.NoConfigFile) return .{
            .unconfigured = std.fmt.allocPrint(arena, "there is no configuration at {s}/{s}", .{
                config_dir,
                chock_auth.config.file_name,
            }) catch "there is no configuration",
        };
        if (err == error.OutOfMemory) return .{ .probe_failed = @errorName(err) };
        if (config_diag) |*d| return .{
            .invalid_config = std.fmt.allocPrint(arena, "{f}", .{d}) catch @errorName(err),
        };
        return .{ .probe_failed = @errorName(err) };
    };

    const instance = config.defaultInstance() orelse return .{
        .unconfigured = std.fmt.allocPrint(
            arena,
            "the configuration names {d} providers and no default",
            .{config.instances.len},
        ) catch "the configuration names no default provider",
    };
    if (config.default_model == null) return .{
        .unconfigured = "the configuration names no default model",
    };

    const driver = chock_auth.store.Driver{
        .data_dir = data_dir,
        .store = config.credential_store,
        .env = env,
    };
    const store = chock_auth.store.Store{ .data_dir = data_dir, .secrets = driver.secrets() };
    var lookup_diag: ?chock_auth.lookup.Diagnostic = null;
    defer if (lookup_diag) |*d| d.deinit(arena);
    const resolved = chock_auth.lookup.resolve(
        arena,
        io,
        instance,
        config_dir,
        store,
        &lookup_diag,
    ) catch |err| {
        if (err == error.OutOfMemory) return .{ .probe_failed = @errorName(err) };
        if (lookup_diag) |*d| return .{
            .unreadable = std.fmt.allocPrint(arena, "{f}", .{d}) catch @errorName(err),
        };
        return .{ .unreadable = @errorName(err) };
    };
    if (chock_auth.lookup.credentialIsMissing(instance, resolved.source)) return .{
        .missing = std.fmt.allocPrint(
            arena,
            "the provider {s} talks to {s} and no credential was found",
            .{ instance.name, instance.base_url },
        ) catch "the default provider needs a credential and none was found",
    };
    if (resolved.source == .none) return .not_needed;
    return .{ .found = resolved.source.describe() };
}

const Step = enum(u8) {
    namespaces = 1,
    tmpfs = 2,
    overlayfs = 3,
    seccomp = 4,
    router_network = 5,
    router_filter = 6,
};

pub const Answer = enum(u8) {
    ok = 0,
    absent = 1,
    refused = 2,
    refused_id_map = 3,
};

const record_bytes = 3;

const Plan = struct {
    new_net: bool,
    mount: bool,
    filesystems: bool,
    seccomp: bool,
    router: bool,
};

const ChildReport = struct {
    namespaces: ?Answer = null,
    tmpfs: ?Answer = null,
    overlayfs: ?Answer = null,
    seccomp: ?Answer = null,
    router_network: ?Answer = null,
    router_network_step: u8 = 0,
    router_filter: ?Answer = null,
    router_filter_step: u8 = 0,
    crashed: bool = false,
};

const probe_tmpfs_bytes: u64 = 1 << 20;

const probe_dir_prefix = "doctor.probe";

fn probeDirName(buffer: []u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, probe_dir_prefix ++ "-{d}", .{std.posix.system.getpid()});
}

fn removeDeadProbeRoots(
    arena: std.mem.Allocator,
    io: std.Io,
    project_dir: []const u8,
    comptime remove: fn (std.mem.Allocator, std.Io, []const u8) void,
) void {
    var dir = std.Io.Dir.openDirAbsolute(io, project_dir, .{ .iterate = true }) catch return;
    defer dir.close(io);

    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (!std.mem.startsWith(u8, entry.name, probe_dir_prefix ++ "-")) continue;
        const digits = entry.name[probe_dir_prefix.len + 1 ..];
        const pid = std.fmt.parseInt(std.posix.pid_t, digits, 10) catch continue;
        // Signal 0 is not a member of std.posix.SIG and the enum is open, so it is written this way.
        std.posix.kill(pid, @fromBackingInt(@intCast(0))) catch |err| switch (err) {
            error.ProcessNotFound => {
                const path = std.fs.path.join(arena, &.{ project_dir, entry.name }) catch continue;
                remove(arena, io, path);
            },
            else => {},
        };
    }
}

fn removeSeatbeltProbeRoot(arena: std.mem.Allocator, io: std.Io, root: []const u8) void {
    _ = arena;
    std.Io.Dir.cwd().deleteTree(io, root) catch {};
}

fn measureLayers(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    m: *Measured,
) void {
    if (palisade.linux.landlock.probeAbi()) |abi| {
        m.landlock = landlockFor(abi);
        m.landlock_abi = abi;
    } else |err| {
        m.landlock = switch (err) {
            error.NotSupported => .{ .absent = "the kernel answered that it has no Landlock" },
            error.Unexpected => .{ .refused = "the kernel refused the Landlock version call" },
        };
    }

    m.pidfd = probePidfd();
    m.cgroup_vantage = palisade.linux.cgroup.readVantage();
    m.cgroup = probeCgroup();

    const probe_root = probeRoot(arena, io, env, project_root);
    defer if (probe_root) |root| removeProbeRoot(arena, io, root);

    const filter = palisade.linux.seccomp.build(arena, .{}) catch null;

    const whole = runChild(.{
        .new_net = true,
        .mount = true,
        .filesystems = probe_root != null,
        .seccomp = filter != null,
        .router = true,
    }, probe_root, filter);

    applySeccomp(m, whole, filter);
    applyFilesystems(m, whole, probe_root);
    applyRouter(arena, m, whole);

    if (whole.namespaces == .ok) {
        m.user_namespace = .ok;
        m.mount_namespace = .ok;
        m.pid_namespace = .ok;
        m.ipc_namespace = .ok;
        m.network_namespace = .ok;
        return;
    }

    narrowNamespaces(arena, m, whole, filter);
}

const seatbelt_inside_name = "inside.txt";
const seatbelt_outside_name = "outside.txt";

fn measureSeatbelt(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    m: *Measured,
) void {
    const root = seatbeltProbeRoot(arena, io, env, project_root) orelse {
        m.seatbelt = .{ .refused = "no directory could be made to measure it in" };
        m.rlimits = .{ .refused = "no directory could be made to measure it in" };
        return;
    };
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    const inside_dir = std.fs.path.join(arena, &.{ root, "inside" }) catch return;
    makeDirAll(io, inside_dir) catch {
        m.seatbelt = .{ .refused = "no directory could be made to measure it in" };
        m.rlimits = .{ .refused = "no directory could be made to measure it in" };
        return;
    };
    const inside = std.fs.path.join(arena, &.{ inside_dir, seatbelt_inside_name }) catch return;
    const outside = std.fs.path.join(arena, &.{ root, seatbelt_outside_name }) catch return;
    for ([_][]const u8{ inside, outside }) |path| {
        var file = std.Io.Dir.createFileAbsolute(io, path, .{}) catch {
            m.seatbelt = .{ .refused = "the probe files could not be written" };
            m.rlimits = .{ .refused = "the probe files could not be written" };
            return;
        };
        defer file.close(io);
        file.writeStreamingAll(io, "probe\n") catch {};
    }

    const mounts = [_]palisade.linux.namespace.Mount{.{ .bind = .{
        .source = inside_dir,
        .target = inside_dir,
        .read_only = true,
    } }};
    const rules = [_]palisade.Sandbox.Rule{.{
        .path = inside_dir,
        .access = palisade.linux.landlock.AccessFs.read_only,
    }};

    const quiet = std.Io.Dir.openFileAbsolute(io, "/dev/null", .{ .mode = .read_write }) catch {
        m.seatbelt = .{ .refused = "/dev/null could not be opened" };
        m.rlimits = .{ .refused = "/dev/null could not be opened" };
        return;
    };
    defer quiet.close(io);

    const permitted = seatbeltProbeRan(arena, &mounts, &rules, inside_dir, inside, quiet.handle) orelse {
        m.seatbelt = .{ .refused = "a sandboxed program could not be started at all" };
        m.rlimits = .{ .refused = "a sandboxed program could not be started at all" };
        return;
    };
    m.rlimits = .ok;

    const reached_outside = seatbeltProbeRan(arena, &mounts, &rules, inside_dir, outside, quiet.handle) orelse {
        m.seatbelt = .{ .refused = "the program that should have been refused answered nothing at all" };
        return;
    };

    if (!permitted) {
        m.seatbelt = .{ .refused = "a path the profile permits could not be read, so the profile is wrong" };
    } else if (reached_outside) {
        m.seatbelt = .{ .refused = "a path the profile does not permit was read anyway" };
    } else {
        m.seatbelt = .ok;
    }

    m.tool_call_refused = seatbeltToolCallRefusal(arena, root);
}

fn seatbeltProbeRoot(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) ?[]const u8 {
    const project_dir = session_paths.projectDir(arena, env, project_root) catch return null;
    var name_buffer: [64]u8 = undefined;
    const name = probeDirName(&name_buffer) catch return null;
    const root = std.fs.path.join(arena, &.{ project_dir, name }) catch return null;
    makeDirAll(io, root) catch return null;
    removeDeadProbeRoots(arena, io, project_dir, removeSeatbeltProbeRoot);
    return root;
}

fn seatbeltProbeRan(
    arena: std.mem.Allocator,
    mounts: []const palisade.linux.namespace.Mount,
    rules: []const palisade.Sandbox.Rule,
    cwd: []const u8,
    target: []const u8,
    quiet_fd: std.posix.fd_t,
) ?bool {
    const argv = [_][]const u8{ "/bin/cat", target };
    const term = palisade.Sandbox.spawn(arena, .{
        .root = "/",
        .mounts = mounts,
        .rules = rules,
        .cwd = cwd,
        .env = &.{},
        .stdout_fd = quiet_fd,
        .stderr_fd = quiet_fd,
    }, &argv, .{}) catch return null;
    return switch (term) {
        .exited => |code| code == 0,
        // Killed by a signal says nothing about the boundary, and must never be read as a refusal the sandbox made.
        else => null,
    };
}

fn seatbeltToolCallRefusal(arena: std.mem.Allocator, root: []const u8) ?[]const u8 {
    const also_mounted = [_][]const u8{
        chock_core.scratchpad.sandboxDirFor(root),
        chock_core.cache.sandboxDirFor(root),
        chock_core.tasks.sandboxDirFor(root),
    };
    for (also_mounted) |target| {
        const config = palisade.Sandbox.Config{
            .root = "/",
            .mounts = &.{.{ .bind = .{ .source = root, .target = target, .read_only = false } }},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
        };
        const why = palisade.Sandbox.inexpressibleOnDarwin(config) orelse continue;
        return std.fmt.allocPrint(arena, "a tool call needs {s}, for {s}", .{ why.text(), target }) catch
            "a tool call needs a path to appear somewhere else, and macos has no bind mount";
    }
    return null;
}

fn narrowNamespaces(
    arena: std.mem.Allocator,
    m: *Measured,
    whole: ChildReport,
    filter: ?[]palisade.linux.bpf.Insn,
) void {
    const failed = whole.namespaces orelse Answer.refused;
    const bare = runChild(.{
        .new_net = false,
        .mount = false,
        .filesystems = false,
        .seccomp = whole.seccomp == null and filter != null,
        .router = false,
    }, null, filter);
    applySeccomp(m, bare, filter);

    if (bare.namespaces != Answer.ok) {
        const why = whyFor(failed, namespaceRefusalText(arena, failed));
        m.user_namespace = why;
        m.pid_namespace = why;
        m.ipc_namespace = why;
        m.mount_namespace = .{ .refused = "the user namespace it is built on was refused" };
        m.network_namespace = .{ .refused = "the user namespace it is built on was refused" };
        return;
    }

    m.user_namespace = .ok;
    m.pid_namespace = .ok;
    m.ipc_namespace = .ok;

    const with_mount = runChild(.{
        .new_net = false,
        .mount = true,
        .filesystems = false,
        .seccomp = false,
        .router = false,
    }, null, null);
    if (with_mount.namespaces == Answer.ok) {
        m.mount_namespace = .ok;
        m.network_namespace = whyFor(failed, "the kernel refused a network namespace to this process");
        return;
    }
    m.mount_namespace = whyFor(with_mount.namespaces orelse Answer.refused, "the kernel refused a mount namespace to this process");
    m.network_namespace = .{ .refused = "the mount namespace beside it was refused, so this was never reached" };
}

fn applySeccomp(m: *Measured, report: ChildReport, filter: ?[]palisade.linux.bpf.Insn) void {
    if (filter == null) {
        m.seccomp = .{ .refused = "the filter could not be built, which is chock's own fault and not this machine's" };
        return;
    }
    const answer = report.seccomp orelse return;
    m.seccomp = whyFor(answer, "the kernel refused a seccomp filter to this process");
}

fn applyFilesystems(m: *Measured, report: ChildReport, probe_root: ?[]const u8) void {
    if (probe_root == null) {
        const why = Probe{ .refused = "chock's own session directory could not be made, so nothing could be mounted to find out" };
        m.tmpfs = why;
        m.overlayfs = why;
        return;
    }
    if (report.tmpfs) |answer| {
        m.tmpfs = whyFor(answer, "the kernel refused a tmpfs to this process");
    } else {
        m.tmpfs = .{ .refused = "the mount namespace it needs was refused" };
    }
    if (report.overlayfs) |answer| {
        m.overlayfs = whyFor(answer, "the kernel refused an overlay mount to this process");
    } else {
        m.overlayfs = .{ .refused = "the mount namespace it needs was refused" };
    }
}

pub fn applyRouter(arena: std.mem.Allocator, m: *Measured, report: ChildReport) void {
    const network = report.router_network orelse {
        m.router_network = .{ .refused = router_not_reached };
        m.router_filter = .{ .refused = router_not_reached };
        return;
    };
    m.router_network = routerProbe(
        arena,
        network,
        routerStepName(chock_net.netns.Step, report.router_network_step),
    );

    const filter = report.router_filter orelse {
        m.router_filter = .{ .refused = "the network it filters did not come up, so this was never reached" };
        return;
    };
    m.router_filter = routerProbe(
        arena,
        filter,
        routerStepName(chock_net.nftables.Step, report.router_filter_step),
    );
}

const router_not_reached = "the sandbox's own namespaces did not come up, so nothing asked the kernel for a network";

fn routerProbe(arena: std.mem.Allocator, answer: Answer, step: ?[]const u8) Probe {
    return switch (answer) {
        .ok => .ok,
        .absent => .{ .absent = if (step) |named| std.fmt.allocPrint(
            arena,
            "the {s} step needs a kernel module that is not loaded, and a sandbox cannot make " ++
                "the kernel load one",
            .{named},
        ) catch router_absent_text else router_absent_text },
        .refused, .refused_id_map => .{ .refused = if (step) |named| std.fmt.allocPrint(
            arena,
            "the kernel refused the {s} step",
            .{named},
        ) catch router_refused_text else router_refused_text },
    };
}

const router_absent_text = "a kernel module it needs is not loaded, and a sandbox cannot make the kernel load one";
const router_refused_text = "the kernel refused it";

pub fn routerStepName(comptime Named: type, byte: u8) ?[]const u8 {
    if (byte == 0) return null;
    const step = std.enums.fromInt(Named, byte - 1) orelse return null;
    return @tagName(step);
}

fn whyFor(answer: Answer, refused_text: []const u8) Probe {
    return switch (answer) {
        .ok => .ok,
        .absent => .{ .absent = "the kernel answered that it does not have it" },
        .refused, .refused_id_map => .{ .refused = refused_text },
    };
}

fn namespaceRefusalText(arena: std.mem.Allocator, answer: Answer) []const u8 {
    const measured = switch (answer) {
        .refused_id_map => "the kernel made the user namespace and refused the id map write inside it",
        .ok, .absent, .refused => "the kernel refused a user namespace to this process",
    };
    const detail = palisade.linux.namespace.probeAvailability();
    if (detail != .unavailable) return measured;
    return std.fmt.allocPrint(arena, "{s}, and {f}", .{ measured, detail.unavailable }) catch measured;
}

fn probePidfd() Probe {
    const rc = linux.pidfd_open(linux.getpid(), 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => {
            _ = linux.close(@intCast(rc));
            return .ok;
        },
        .NOSYS => .{ .absent = "this kernel has no pidfd_open" },
        else => .{ .refused = "the kernel refused a handle on this process" },
    };
}

fn probeCgroup() CgroupSupport {
    const limits = palisade.Sandbox.Limits{};
    var made = palisade.linux.cgroup.Cgroup.create(
        chock_net.cgroup_name_prefix,
        limits.memory_bytes orelse probe_tmpfs_bytes,
        limits.processes orelse 1,
        null,
        0,
    );
    defer made.destroy();
    return made.support;
}

fn probeRoot(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) ?[]const u8 {
    const project_dir = session_paths.projectDir(arena, env, project_root) catch return null;
    var name_buffer: [64]u8 = undefined;
    const name = probeDirName(&name_buffer) catch return null;
    const root = std.fs.path.join(arena, &.{ project_dir, name }) catch return null;
    for ([_][]const u8{ "lower", "upper", "work", "merged" }) |leaf| {
        const path = std.fs.path.join(arena, &.{ root, leaf }) catch return null;
        makeDirAll(io, path) catch return null;
    }
    removeDeadProbeRoots(arena, io, project_dir, removeProbeRoot);
    return root;
}

fn removeProbeRoot(arena: std.mem.Allocator, io: std.Io, root: []const u8) void {
    if (std.fmt.allocPrintSentinel(arena, "{s}/work/work", .{root}, 0)) |path| {
        _ = linux.fchmodat(linux.AT.FDCWD, path.ptr, 0o755);
    } else |_| {}
    std.Io.Dir.cwd().deleteTree(io, root) catch {};
}

fn makeDirAll(io: std.Io, path: []const u8) !void {
    if (path.len == 0) return;
    std.Io.Dir.createDirAbsolute(io, path, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => return,
        error.FileNotFound => {
            const parent = std.fs.path.dirname(path) orelse return err;
            try makeDirAll(io, parent);
            std.Io.Dir.createDirAbsolute(io, path, .default_dir) catch |second| switch (second) {
                error.PathAlreadyExists => return,
                else => return second,
            };
        },
        else => return err,
    };
}

pub fn runChild(plan: Plan, probe_root: ?[]const u8, filter: ?[]palisade.linux.bpf.Insn) ChildReport {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{})) != .SUCCESS) return .{};

    const fork_rc = linux.fork();
    if (linux.errno(fork_rc) != .SUCCESS) {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        return .{};
    }

    if (fork_rc == 0) {
        _ = linux.close(fds[0]);
        runProbes(plan, fds[1], probe_root, filter);
        // Never a return: this is a forked child of a program with an arena, open files and a terminal, none of which is this process's to unwind.
        std.process.exit(0);
    }

    _ = linux.close(fds[1]);
    var report = readReport(fds[0]);
    _ = linux.close(fds[0]);

    var status: i32 = undefined;
    var wait_rc = linux.waitpid(@intCast(fork_rc), &status, 0);
    while (linux.errno(wait_rc) == .INTR) wait_rc = linux.waitpid(@intCast(fork_rc), &status, 0);

    report.crashed = status != 0;
    return report;
}

fn readReport(read_fd: i32) ChildReport {
    var report = ChildReport{};
    var buffer: [record_bytes * 8]u8 = undefined;
    var held: usize = 0;

    while (held + record_bytes <= buffer.len) {
        const rc = linux.read(read_fd, buffer[held..].ptr, buffer.len - held);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => break,
        }
        if (rc == 0) break;
        held += rc;
    }

    var index: usize = 0;
    while (index + record_bytes <= held) : (index += record_bytes) {
        const step = std.enums.fromInt(Step, buffer[index]) orelse continue;
        const answer = std.enums.fromInt(Answer, buffer[index + 1]) orelse continue;
        switch (step) {
            .namespaces => report.namespaces = answer,
            .tmpfs => report.tmpfs = answer,
            .overlayfs => report.overlayfs = answer,
            .seccomp => report.seccomp = answer,
            .router_network => {
                report.router_network = answer;
                report.router_network_step = buffer[index + 2];
            },
            .router_filter => {
                report.router_filter = answer;
                report.router_filter_step = buffer[index + 2];
            },
        }
    }
    return report;
}

fn runProbes(plan: Plan, write_fd: i32, probe_root: ?[]const u8, filter: ?[]palisade.linux.bpf.Insn) void {
    const entered = palisade.linux.namespace.enter(.{ .new_net = plan.new_net, .mount = plan.mount }, null);
    if (entered) |_| {
        say(write_fd, .namespaces, .ok);
    } else |err| {
        say(write_fd, .namespaces, switch (err) {
            error.MapFailed => .refused_id_map,
            error.NotPermitted, error.MultiThreaded, error.Unexpected => .refused,
        });
        if (plan.seccomp) sayFilter(write_fd, filter);
        return;
    }

    if (plan.router) probeNetwork(write_fd);

    if (plan.filesystems and plan.mount) {
        if (probe_root) |root| {
            probeMounts(write_fd, root);
        }
    }

    if (plan.seccomp) sayFilter(write_fd, filter);
}

fn probeNetwork(write_fd: i32) void {
    var route_diag: ?chock_net.netns.Diagnostic = null;
    var route = chock_net.netns.Session.open(&route_diag) catch |err| {
        sayDetail(write_fd, .router_network, networkAnswer(err), netnsStepByte(route_diag));
        return;
    };
    defer route.close();
    _ = route.configure(chock_net.netns.params, &route_diag) catch |err| {
        sayDetail(write_fd, .router_network, networkAnswer(err), netnsStepByte(route_diag));
        return;
    };
    say(write_fd, .router_network, .ok);

    var table_diag: ?chock_net.nftables.Diagnostic = null;
    const table = chock_net.nftables.Session.open(&table_diag) catch |err| {
        sayDetail(write_fd, .router_filter, filterAnswer(err), nftablesStepByte(table_diag));
        return;
    };
    defer table.close();
    table.install(&table_diag) catch |err| {
        sayDetail(write_fd, .router_filter, filterAnswer(err), nftablesStepByte(table_diag));
        return;
    };
    say(write_fd, .router_filter, .ok);
}

pub fn networkAnswer(err: chock_net.netns.Error) Answer {
    return switch (err) {
        error.KernelModuleMissing => .absent,
        error.NotPermitted, error.Refused, error.ExchangeFailed => .refused,
        // Chock gives the same parameters every time, so a doctor run cannot
        // reach these: they are a caller mistake, not a host answer.
        error.DeviceNameEmpty,
        error.DeviceNameTooLong,
        error.DeviceNameInvalid,
        error.PrefixTooLong,
        => .refused,
    };
}

pub fn filterAnswer(err: chock_net.nftables.Error) Answer {
    return switch (err) {
        error.KernelModuleMissing => .absent,
        error.NotPermitted, error.Refused, error.ExchangeFailed => .refused,
    };
}

fn netnsStepByte(diag: ?chock_net.netns.Diagnostic) u8 {
    const one = diag orelse return 0;
    return @backingInt(one.step) + 1;
}

fn nftablesStepByte(diag: ?chock_net.nftables.Diagnostic) u8 {
    const one = diag orelse return 0;
    return @backingInt(one.step) + 1;
}

fn probeMounts(write_fd: i32, root: []const u8) void {
    const scratch = palisade.linux.namespace.mountScratch(root, "cap", probe_tmpfs_bytes, null);
    if (scratch) |fd| {
        _ = linux.close(fd);
        say(write_fd, .tmpfs, .ok);
    } else |err| {
        say(write_fd, .tmpfs, mountAnswer(err));
    }

    var scratch_bytes: [6 * std.fs.max_path_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch_bytes);

    var lower_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var upper_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var work_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var merged_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const lower = joinLeaf(&lower_buffer, root, "lower") orelse return;
    const upper = joinLeaf(&upper_buffer, root, "upper") orelse return;
    const work = joinLeaf(&work_buffer, root, "work") orelse return;
    const merged = joinLeaf(&merged_buffer, root, "merged") orelse return;

    if (palisade.linux.namespace.mountOverlay(fba.allocator(), .{
        .lower = lower,
        .upper = upper,
        .work = work,
        .target = merged,
    }, null)) {
        say(write_fd, .overlayfs, .ok);
    } else |err| {
        say(write_fd, .overlayfs, mountAnswer(err));
    }
}

fn mountAnswer(err: palisade.linux.namespace.MountError) Answer {
    return switch (err) {
        error.OverlayNotSupported, error.KernelTooOld => .absent,
        error.NotPermitted,
        error.SourceMissing,
        error.OverlayPathNotPlain,
        error.OutOfMemory,
        error.DenyTargetIsDirectory,
        error.DenyTargetIsSymlink,
        error.BindSourceIsSymlink,
        error.BindSourceOutsideRoot,
        error.BindTargetIsSymlink,
        error.Unexpected,
        => .refused,
    };
}

fn joinLeaf(buffer: []u8, a: []const u8, b: []const u8) ?[]const u8 {
    if (a.len + 1 + b.len > buffer.len) return null;
    @memcpy(buffer[0..a.len], a);
    buffer[a.len] = '/';
    @memcpy(buffer[a.len + 1 ..][0..b.len], b);
    return buffer[0 .. a.len + 1 + b.len];
}

fn sayFilter(write_fd: i32, filter: ?[]palisade.linux.bpf.Insn) void {
    const insns = filter orelse return;
    if (palisade.linux.seccomp.install(palisade.linux.bpf.Prog.init(insns), null)) {
        say(write_fd, .seccomp, .ok);
    } else |err| {
        say(write_fd, .seccomp, switch (err) {
            error.NotSupported => .absent,
            error.NoNewPrivsRefused, error.NotPermitted, error.Rejected, error.Unexpected => .refused,
        });
    }
}

fn say(write_fd: i32, step: Step, answer: Answer) void {
    sayDetail(write_fd, step, answer, 0);
}

fn sayDetail(write_fd: i32, step: Step, answer: Answer, detail: u8) void {
    const record = [record_bytes]u8{ @backingInt(step), @backingInt(answer), detail };
    _ = linux.write(write_fd, &record, record.len);
}

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) anyerror!u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map.*;

    _ = exe_path;

    const options = parseOptions(args) catch |err| switch (err) {
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        else => {
            tty.print(.err, "{s}", .{usage_text});
            return Exit.usage.code();
        },
    };

    const project_root = try resolveProject(arena, io, options.project);

    const measured = measure(arena, gpa, io, &env, project_root);
    const rows = try rowsFor(arena, measured);
    const verdict = verdictFor(rows);
    if (options.format == .json) {
        try reportJson(arena, project_root, measured, rows, verdict);
    } else {
        printReport(project_root, measured, rows, verdict);
    }
    return exitFor(verdict).code();
}

const ParseError = error{ HelpWanted, BadArguments };

fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};
    var format_set = false;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const argument = args[index];
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;
        if (std.mem.eql(u8, argument, "--project")) {
            index += 1;
            if (index >= args.len) return error.BadArguments;
            options.project = args[index];
            continue;
        }
        if (std.mem.eql(u8, argument, "--format")) {
            index += 1;
            if (index >= args.len or format_set) return error.BadArguments;
            format_set = true;
            if (std.mem.eql(u8, args[index], "human")) continue;
            if (std.mem.eql(u8, args[index], "json")) {
                options.format = .json;
                continue;
            }
            return error.BadArguments;
        }
        return error.BadArguments;
    }
    return options;
}

fn resolveProject(arena: std.mem.Allocator, io: std.Io, given: ?[]const u8) ![]const u8 {
    if (given) |path| {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return arena.dupe(u8, path);
        defer dir.close(io);
        const len = dir.realPath(io, &buffer) catch return arena.dupe(u8, path);
        return arena.dupe(u8, buffer[0..len]);
    }
    return std.process.currentPathAlloc(io, arena);
}

const testing = std.testing;

pub fn healthy() Measured {
    return .{
        .driver = palisade.Sandbox.Guarantees.full,
        .family = .namespaces,
        .user_namespace = .ok,
        .mount_namespace = .ok,
        .pid_namespace = .ok,
        .ipc_namespace = .ok,
        .network_namespace = .ok,
        .router_network = .ok,
        .router_filter = .ok,
        .resolver_files = .made_inside,
        .landlock = .ok,
        .landlock_abi = 6,
        .seccomp = .ok,
        .cgroup = .ok,
        .cgroup_vantage = .own,
        .overlayfs = .ok,
        .pidfd = .ok,
        .tmpfs = .ok,
        .device_passthrough = true,
        .git_program = "/run/current-system/sw/bin/git",
        .nix_program = "/run/current-system/sw/bin/nix",
        .dev_shell = .{ .read = false },
        .container = .not_installed,
        .toolchain = .dev_shell,
        .credential = .{ .found = "chock login" },
        .cache = .ok,
        .free_bytes = 8 * 1024 * 1024 * 1024,
        .card_seal = .ok,
        .card_readers = 1,
    };
}

pub fn rowNamed(rows: []const Row, name: []const u8) ?Row {
    for (rows) |row| {
        if (std.mem.eql(u8, row.name, name)) return row;
    }
    return null;
}

test "an invalid nix block is a failed dev shell probe" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{
        .sub_path = "chock.zon",
        .data = ".{ .nix = .{ .dev_shell = 3 } }",
    });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_STATE_HOME", root);

    const measured = measureDevShell(arena, gpa, io, &env, root, false);
    const reason = switch (measured) {
        .failed => |text| text,
        else => return error.TestUnexpectedResult,
    };
    try testing.expect(std.mem.indexOf(u8, reason, "dev_shell field must be a string") != null);
}

test "an invalid operator nix block is a failed dev shell probe" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "chock", .default_dir);
    try tmp.dir.writeFile(io, .{
        .sub_path = "chock/config.zon",
        .data = ".{ .nix = .{ .dev_shell = 3 } }",
    });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_CONFIG_HOME", root);
    try env.put("XDG_STATE_HOME", root);

    const measured = measureDevShell(arena, gpa, io, &env, root, false);
    const reason = switch (measured) {
        .failed => |text| text,
        else => return error.TestUnexpectedResult,
    };
    try testing.expect(std.mem.indexOf(u8, reason, "dev_shell field must be a string") != null);
    try testing.expect(std.mem.indexOf(u8, reason, "config.zon") != null);
}

test "a failed container runtime probe is not reported as not installed" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("PATH", "/bin");

    var failing = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    const measured = measureContainer(failing.allocator(), testing.io, &env);
    const reason = switch (measured) {
        .unreachable_runtime => |text| text,
        else => return error.TestUnexpectedResult,
    };
    try testing.expectEqualStrings("OutOfMemory", reason);
}

test "the report reads the same rules a session reads, and an org bundle can take the row back" {
    const allocator = testing.allocator;
    const source =
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "sandbox.jit", .decision = .allow },
        \\} } }
    ;
    const key: chock_policy.table.Key = .{
        .agent_kind = doctor_agent_kind,
        .model = no_default_model,
        .tool = chock_broker.actions.self_asked_tool,
        .action = chock_policy.hardening.jit_action,
    };

    const alone = try chock_policy.table.Table.parse(allocator, source, null);
    defer chock_policy.table.Table.destroy(allocator, alone);
    try testing.expectEqual(
        chock_policy.hardening.WriteExecute.relaxed,
        chock_policy.hardening.writeExecuteFor(alone.evaluateChain(&.{doctor_agent_kind}, key, null)),
    );

    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = chock_policy.hardening.jit_action, .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(allocator, source, &org_rules, null);
    defer chock_policy.table.Table.destroy(allocator, under_org);
    try testing.expectEqual(
        chock_policy.hardening.WriteExecute.strict,
        chock_policy.hardening.writeExecuteFor(under_org.evaluateChain(&.{doctor_agent_kind}, key, null)),
    );
}

test "the real Darwin driver gives four layers, and still refuses a root of its own" {
    const darwin = palisade.darwin;
    try testing.expectEqual(@as(usize, 4), darwin.guarantees.count());
    for ([_]palisade.Sandbox.Guarantee{ .network_isolated, .signal_isolated, .ipc_isolated, .path_restricted }) |one| {
        try testing.expect(darwin.guarantees.contains(one));
    }
    try testing.expect(!darwin.guarantees.contains(.syscall_restricted));
    try testing.expect(!darwin.guarantees.contains(.bind_mounts));

    // The pre-check, not the spawn: what the driver does when it is asked anyway
    // is palisade's own test, and it needs a Mac to run.
    try testing.expectEqual(
        palisade.Sandbox.Inexpressible.root_is_not_the_real_root,
        palisade.Sandbox.inexpressibleOnDarwin(.{
            .root = "/nonexistent",
            .mounts = &.{},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
        }).?,
    );

    try testing.expectEqual(LayerFamily.seatbelt, LayerFamily.forDriver(darwin.guarantees));
}

test "the tool call row asks the libraries where they really put their paths" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = "/some/session/scratch";
    if (palisade.Sandbox.expresses.moved_paths) {
        const why = seatbeltToolCallRefusal(arena, root).?;
        try testing.expect(std.mem.indexOf(u8, why, "bind mount") != null);
        try testing.expect(std.mem.indexOf(u8, why, chock_core.scratchpad.sandbox_dir) != null);
    } else {
        try testing.expectEqual(@as(?[]const u8, null), seatbeltToolCallRefusal(arena, root));
        for ([_][]const u8{
            chock_core.scratchpad.sandboxDirFor(root),
            chock_core.cache.sandboxDirFor(root),
            chock_core.tasks.sandboxDirFor(root),
        }) |target| try testing.expectEqualStrings(root, target);
    }

    try testing.expectEqual(
        @as(?palisade.Sandbox.Inexpressible, null),
        palisade.Sandbox.inexpressibleOnDarwin(.{
            .root = "/",
            .mounts = &.{.{ .bind = .{ .source = "/x", .target = "/x", .read_only = true } }},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
        }),
    );
    try testing.expectEqual(
        @as(?palisade.Sandbox.Inexpressible, .bind_moves_a_path),
        palisade.Sandbox.inexpressibleOnDarwin(.{
            .root = "/",
            .mounts = &.{.{ .bind = .{ .source = "/x", .target = "/y", .read_only = true } }},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
        }),
    );
}

pub fn broken() Measured {
    var m = healthy();
    const refused = Probe{ .refused = "the kernel refused it to this process" };
    m.user_namespace = refused;
    m.mount_namespace = refused;
    m.pid_namespace = refused;
    m.ipc_namespace = refused;
    m.network_namespace = refused;
    m.router_network = .{ .absent = "the dummy_create step needs a kernel module that is not loaded" };
    m.router_filter = .{ .absent = "the batch_begin step needs a kernel module that is not loaded" };
    m.resolver_files = .owned;
    m.landlock = .{ .absent = "the kernel answered that it has no Landlock" };
    m.landlock_abi = null;
    m.seccomp = refused;
    m.cgroup = .{ .unavailable = .no_delegated_parent };
    m.overlayfs = .{ .absent = "the kernel answered that it does not have it" };
    m.pidfd = refused;
    m.tmpfs = refused;
    m.git_program = null;
    m.nix_program = null;
    m.dev_shell = .{ .failed = "flake.nix does not evaluate" };
    m.container = .{ .unreachable_runtime = "the daemon is not running" };
    m.toolchain = .none;
    m.credential = .{ .unconfigured = "there is no configuration" };
    m.cache = .{ .refused = "CacheDirectoryUnwritable" };
    m.free_bytes = 1024;
    m.card_seal = .{ .absent = "there is no pcscd socket at /run/pcscd/pcscd.comm" };
    m.card_readers = null;
    m.write_execute = .relaxed;
    m.device_passthrough = false;
    return m;
}

test "a required sink is reached through the shipper's own transport, and the probe is removed" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(testing.io, &buffer);
    const root = buffer[0..len];

    const drop_dir = try std.fmt.allocPrint(arena, "{s}/audit", .{root});
    const reached = reachSink(arena, testing.io, .{ .kind = .directory, .path = drop_dir });
    try testing.expectEqual(ui.Layer.State.on, reached.state());

    var opened = try std.Io.Dir.openDirAbsolute(testing.io, drop_dir, .{ .iterate = true });
    defer opened.close(testing.io);
    var it = opened.iterate();
    try testing.expectEqual(@as(?std.Io.Dir.Entry, null), try it.next(testing.io));

    const missing = try std.fmt.allocPrint(arena, "{s}/no-such-socket", .{root});
    const down = reachSink(arena, testing.io, .{ .kind = .syslog, .path = missing });
    try testing.expectEqual(ui.Layer.State.unavailable, down.state());
    try testing.expect(down.why().len != 0);
}

test "the command line takes a project and an output format" {
    try testing.expectEqual(@as(?[]const u8, null), (try parseOptions(&.{})).project);
    try testing.expectEqualStrings("/somewhere", (try parseOptions(&.{ "--project", "/somewhere" })).project.?);
    try testing.expectEqual(Format.json, (try parseOptions(&.{ "--format", "json" })).format);
    try testing.expectEqual(Format.human, (try parseOptions(&.{ "--format", "human" })).format);
    try testing.expectEqual(Format.json, (try parseOptions(&.{ "--project", "/somewhere", "--format", "json" })).format);
    try testing.expectError(error.BadArguments, parseOptions(&.{"--project"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{"--format"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--format", "yaml" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--format", "json", "--format", "human" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{"list"}));
    try testing.expectError(error.HelpWanted, parseOptions(&.{"--help"}));
    try testing.expectError(error.HelpWanted, parseOptions(&.{"-h"}));
}

test "the probe answers map to the three states and never invent a fourth" {
    try testing.expectEqual(ui.Layer.State.on, whyFor(.ok, "x").state());
    try testing.expectEqual(ui.Layer.State.unsupported, whyFor(.absent, "x").state());
    try testing.expectEqual(ui.Layer.State.unavailable, whyFor(.refused, "x").state());
    try testing.expectEqualStrings("x", whyFor(.refused, "x").why());
    try testing.expectEqualStrings("", whyFor(.ok, "x").why());
}

test "a plan that asks for no network builds none, so nothing is ever made on the machine a person is using" {
    switch (comptime LayerFamily.forDriver(palisade.Sandbox.guarantees)) {
        .none, .seatbelt => return error.SkipZigTest,
        .namespaces => {},
    }

    const quiet = runChild(.{
        .new_net = false,
        .mount = false,
        .filesystems = false,
        .seccomp = false,
        .router = false,
    }, null, null);
    try testing.expect(!quiet.crashed);
    try testing.expectEqual(@as(?Answer, null), quiet.router_network);
    try testing.expectEqual(@as(?Answer, null), quiet.router_filter);

    const asked = runChild(.{
        .new_net = true,
        .mount = true,
        .filesystems = false,
        .seccomp = false,
        .router = true,
    }, null, null);
    try testing.expect(!asked.crashed);
    if (asked.namespaces != Answer.ok) return error.SkipZigTest;
    try testing.expect(asked.router_network != null);
}

test "a child that never reached the network says so, and is never read as a kernel that answered no" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    applyRouter(arena, &m, .{});
    try testing.expectEqualStrings(router_not_reached, m.router_network.why());
    try testing.expectEqualStrings(router_not_reached, m.router_filter.why());
    try testing.expect(std.mem.indexOf(u8, router_not_reached, "namespaces") != null);

    try testing.expectEqual(@as(?[]const u8, null), routerStepName(chock_net.netns.Step, 0));
    try testing.expectEqualStrings(
        "open_socket",
        routerStepName(chock_net.netns.Step, @backingInt(chock_net.netns.Step.open_socket) + 1).?,
    );
    try testing.expectEqualStrings(
        "open_socket",
        routerStepName(chock_net.nftables.Step, @backingInt(chock_net.nftables.Step.open_socket) + 1).?,
    );
    try testing.expectEqual(@as(?[]const u8, null), routerStepName(chock_net.netns.Step, 250));

    var unnamed = healthy();
    applyRouter(arena, &unnamed, .{ .namespaces = .ok, .router_network = .absent });
    try testing.expectEqualStrings(router_absent_text, unnamed.router_network.why());
}

pub fn noOverlayHost() Measured {
    var m = healthy();
    m.toolchain = .{ .host = 9 };
    m.resolver_files = .owned;
    m.overlayfs = .{ .absent = "the kernel answered that it does not have it" };
    return m;
}

test "a record from the probe pipe with a byte that names no step is dropped" {
    try testing.expectEqual(@as(?Step, null), std.enums.fromInt(Step, 0));
    try testing.expectEqual(@as(?Step, null), std.enums.fromInt(Step, 200));
    try testing.expectEqual(Step.namespaces, std.enums.fromInt(Step, 1).?);
    try testing.expectEqual(@as(?Answer, null), std.enums.fromInt(Answer, 9));
    try testing.expectEqual(Answer.ok, std.enums.fromInt(Answer, 0).?);
}

test "a Landlock ABI below palisade's floor is absent and not ok" {
    try testing.expectEqual(.ok, std.meta.activeTag(landlockFor(landlock_floor)));
    try testing.expectEqualStrings(
        landlock_too_low,
        landlockFor(landlock_floor - 1).absent,
    );
}
