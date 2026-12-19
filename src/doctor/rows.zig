//! What `chock doctor` prints. Each row says what was found, what it means, and
//! the one thing to do about it.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const palisade = @import("palisade");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");

const directory_help = @import("../directory_help.zig");
const run = @import("../run.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const Exit = @import("../exit.zig").Exit;
const doctor_cmd = @import("../doctor.zig");
const deviceRow = doctor_cmd.deviceRow;
const countNotOn = doctor_cmd.countNotOn;
const first_run_heading = doctor_cmd.first_run_heading;
const landlock_floor = doctor_cmd.landlock_floor;
const resolver_files_fix = doctor_cmd.resolver_files_fix;
const statusFor = doctor_cmd.statusFor;
const DoctorReport = doctor_cmd.DoctorReport;
const DoctorRowReport = doctor_cmd.DoctorRowReport;
const countBlocking = doctor_cmd.countBlocking;
const filterAnswer = doctor_cmd.filterAnswer;
const layer_not_measured = doctor_cmd.layer_not_measured;
const layers_heading = doctor_cmd.layers_heading;
const noOverlayHost = doctor_cmd.noOverlayHost;
const refuses_outright = doctor_cmd.refuses_outright;
const routerStepName = doctor_cmd.routerStepName;
const router_filter_fix = doctor_cmd.router_filter_fix;
const version_line = doctor_cmd.version_line;
const VantageNote = doctor_cmd.VantageNote;
const Verdict = doctor_cmd.Verdict;
const exitFor = doctor_cmd.exitFor;
const applyRouter = doctor_cmd.applyRouter;
const cgroup_floor = doctor_cmd.cgroup_floor;
const driver_gives_nothing = doctor_cmd.driver_gives_nothing;
const measureResolverFiles = doctor_cmd.measureResolverFiles;
const networkAnswer = doctor_cmd.networkAnswer;
const no_default_model = doctor_cmd.no_default_model;
const org_ceiling_name = doctor_cmd.org_ceiling_name;
const required_sink_name = doctor_cmd.required_sink_name;
const resolver_files_name = doctor_cmd.resolver_files_name;
const router_network_fix = doctor_cmd.router_network_fix;
const router_refusal_fix = doctor_cmd.router_refusal_fix;
const rowNamed = doctor_cmd.rowNamed;
const runChild = doctor_cmd.runChild;
const tool_call_name = doctor_cmd.tool_call_name;
const verdictFor = doctor_cmd.verdictFor;
const wordFor = doctor_cmd.wordFor;
const Answer = doctor_cmd.Answer;
const CacheState = doctor_cmd.CacheState;
const CgroupSupport = doctor_cmd.CgroupSupport;
const CgroupVantage = doctor_cmd.CgroupVantage;
const ContainerState = doctor_cmd.ContainerState;
const CredentialState = doctor_cmd.CredentialState;
const DevShellState = doctor_cmd.DevShellState;
const LayerFamily = doctor_cmd.LayerFamily;
const Measured = doctor_cmd.Measured;
const Probe = doctor_cmd.Probe;
const ResolverFiles = doctor_cmd.ResolverFiles;
const Row = doctor_cmd.Row;
const SessionStorageState = doctor_cmd.SessionStorageState;
const SinkProbe = doctor_cmd.SinkProbe;
const ToolchainState = doctor_cmd.ToolchainState;
const broken = doctor_cmd.broken;
const healthy = doctor_cmd.healthy;
const measureCredential = doctor_cmd.measureCredential;
const measureDevShell = doctor_cmd.measureDevShell;
const measureHardening = doctor_cmd.measureHardening;
const measureOrgBundle = doctor_cmd.measureOrgBundle;
const measureProgram = doctor_cmd.measureProgram;
const measureSessionStorage = doctor_cmd.measureSessionStorage;

const testing = std.testing;

pub fn rowsFor(arena: std.mem.Allocator, m: Measured) std.mem.Allocator.Error![]const Row {
    var rows: std.ArrayList(Row) = .empty;

    if (m.family == .seatbelt) try appendSeatbeltRows(arena, m, &rows);
    if (m.family == .namespaces) {
        try rows.append(arena, .{
            .name = "user namespace",
            .state = m.user_namespace.state(),
            .means = if (m.user_namespace == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "a tool call would keep your own user id: {s}", .{
                    m.user_namespace.why(),
                }),
            .why = "this process can make one, so a tool call runs as a user id of its own",
            .fix = if (m.user_namespace == .ok) "" else "Every other layer is built on this one. Set kernel.unprivileged_userns_clone to 1, " ++
                "or remove the container or policy that turns it off.",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "mount namespace",
            .state = m.mount_namespace.state(),
            .means = if (m.mount_namespace == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "the workspace cannot be mounted: {s}", .{
                    m.mount_namespace.why(),
                }),
            .why = "the workspace can appear at the project's own path and nothing else can",
            .fix = if (m.mount_namespace == .ok) "" else "This is the layer Sandbox.spawn is named after. Without it there is no sandbox.",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "pid namespace",
            .state = m.pid_namespace.state(),
            .means = if (m.pid_namespace == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "a tool call could signal any process you own: {s}", .{
                    m.pid_namespace.why(),
                }),
            .why = "a tool call sees its own processes and can signal no other",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "ipc namespace",
            .state = m.ipc_namespace.state(),
            .means = if (m.ipc_namespace == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "shared memory would cross the boundary: {s}", .{
                    m.ipc_namespace.why(),
                }),
            .why = "shared memory and message queues do not cross the boundary",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "net namespace",
            .state = m.network_namespace.state(),
            .means = if (m.network_namespace == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "a tool call would reach the network freely: {s}", .{
                    m.network_namespace.why(),
                }),
            .why = "a tool call reaches no host unless a policy brokers the connection",
            .blocks = true,
        });

        if (m.driver.contains(.network_isolated)) {
            try rows.append(arena, try routerRow(
                arena,
                "router network",
                m.router_network,
                "the sandbox has a network of its own: loopback, one blackhole device, an address, and a default route through it",
                router_network_fix,
            ));
            try rows.append(arena, try routerRow(
                arena,
                "router filter",
                m.router_filter,
                "the kernel itself filters that network, so a connection reaches only an address a policy let out",
                router_filter_fix,
            ));
            try rows.append(arena, try resolverFilesRow(arena, m.resolver_files, m.overlayfs));
        }

        try rows.append(arena, .{
            .name = "landlock",
            .state = m.landlock.state(),
            .means = if (m.landlock == .ok)
                (if (m.landlock_abi) |abi| try std.fmt.allocPrint(arena, "ABI {d}", .{abi}) else "")
            else
                try std.fmt.allocPrint(arena, "no path restriction at all: {s}", .{
                    m.landlock.why(),
                }),
            .why = "the paths a tool call may open are named by the kernel itself",
            .fix = if (m.landlock == .ok) "" else std.fmt.comptimePrint(
                "Landlock needs ABI {d}, which is kernel 6.12 or later, and lsm=landlock on" ++
                    " the kernel command line. Sandbox.spawn refuses a lower one rather than" ++
                    " run with one layer missing.",
                .{landlock_floor},
            ),
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "seccomp",
            .state = m.seccomp.state(),
            .means = if (m.seccomp == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "no system call filter: {s}", .{m.seccomp.why()}),
            .why = "the system calls a tool call may make are filtered",
            .fix = if (m.seccomp == .ok) "" else "The filter needs CONFIG_SECCOMP_FILTER and no_new_privs. Sandbox.spawn refuses without it.",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "write^execute",
            .state = switch (m.write_execute) {
                .strict => .on,
                .relaxed => .off,
            },
            .means = switch (m.write_execute) {
                .strict => "",
                .relaxed => try std.fmt.allocPrint(
                    arena,
                    "this project's policy answers allow for {s}, so a page can be writable and " ++
                        "executable at the same time",
                    .{chock_policy.hardening.jit_action},
                ),
            },
            .why = "a page cannot be writable and executable at the same time, which raises the cost of running injected code",
            .fix = switch (m.write_execute) {
                .strict => "",
                .relaxed => "A run time with a just in time compiler needs this. Every other layer is " ++
                    "unchanged, and an organisation can refuse it with one rule in its policy bundle.",
            },
            .blocks = false,
        });

        try rows.append(arena, .{
            .name = "pidfd",
            .state = m.pidfd.state(),
            .means = if (m.pidfd == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "a call could not be cancelled safely: {s}", .{
                    m.pidfd.why(),
                }),
            .why = "a cancelled tool call is signalled by handle, so a late cancel reaches nothing rather than a stranger",
            .fix = if (m.pidfd == .ok) "" else "pidfd_open needs kernel 5.3 or later. Any kernel with Landlock already has it, " ++
                "so a machine that fails only here is unusual and worth reporting.",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "disk cap tmpfs",
            .state = m.tmpfs.state(),
            .means = if (m.tmpfs == .ok)
                ""
            else
                try std.fmt.allocPrint(arena, "no capped writable area: {s}", .{m.tmpfs.why()}),
            .why = "the sandbox's own writable areas are held in memory with a hard cap on each",
            .fix = if (m.tmpfs == .ok) "" else "A tmpfs is the only capacity limit an unprivileged process can put on a filesystem, " ++
                "and Sandbox.spawn refuses rather than give an uncapped directory instead.",
            .blocks = true,
        });

        try rows.append(arena, .{
            .name = "overlayfs",
            .state = m.overlayfs.state(),
            .means = if (m.overlayfs == .ok)
                ""
            else
                try std.fmt.allocPrint(
                    arena,
                    "a project with no git of its own has no workspace: {s}",
                    .{m.overlayfs.why()},
                ),
            .why = "a project with no git of its own still gets a workspace, and a routed sandbox " ++
                "takes a host /etc for itself",
            .fix = if (m.overlayfs == .ok) "" else "A git project is unaffected: it gets a worktree. " ++
                "Rootless overlayfs needs kernel 5.11 or later.",
            .blocks = false,
        });

        try rows.append(arena, try cgroupRow(arena, m.cgroup, m.cgroup_vantage));
    }

    if (m.device_passthrough) try rows.append(arena, deviceRow());

    try rows.append(arena, gitRow(m));
    try rows.append(arena, nixRow(m));
    try rows.append(arena, try nixBuildRow(arena, m));
    try rows.append(arena, try devShellRow(arena, m.dev_shell));
    if (try containerRow(arena, m.container, m.toolchain)) |row| try rows.append(arena, row);
    try rows.append(arena, try toolchainRow(arena, m.toolchain));
    try rows.append(arena, try credentialRow(arena, m.credential));
    if (m.session_storage) |state| try rows.append(arena, try sessionStorageRow(arena, state));
    try rows.append(arena, try cacheRow(arena, m.cache));
    try rows.append(arena, try freeSpaceRow(arena, m.free_bytes));
    try rows.append(arena, try cardSealRow(arena, m.card_seal, m.card_readers));
    for (m.required_sinks) |one| try rows.append(arena, try requiredSinkRow(arena, one));
    if (m.org_policy_failure) |reason| try rows.append(arena, .{
        .name = "org policy",
        .state = .unavailable,
        .means = reason,
        .fix = "Check the diagnostic. Repair an invalid or unreadable org-policy.zon, or resolve the reported system failure. " ++
            "Chock refuses to start while its installation policy cannot be loaded.",
        .blocks = true,
    });
    if (m.project_policy_failure) |reason| try rows.append(arena, .{
        .name = "project policy",
        .state = .unavailable,
        .means = reason,
        .fix = "Check the diagnostic. Repair an invalid or unreadable chock.zon, or resolve the reported system failure. " ++
            "Chock refuses to start while project policy cannot be loaded.",
        .blocks = true,
    });
    for (m.org_ceilings) |means| try rows.append(arena, .{
        .name = org_ceiling_name,
        .state = .on,
        .means = means,
        .why = "an organisation can cap what a project of this installation does, and these are " ++
            "the caps it set. A project's own chock.zon may narrow them and can never widen one",
    });

    return rows.toOwnedSlice(arena);
}

pub fn routerRow(
    arena: std.mem.Allocator,
    name: []const u8,
    probe: Probe,
    why: []const u8,
    absent_fix: []const u8,
) std.mem.Allocator.Error!Row {
    return .{
        .name = name,
        .state = probe.state(),
        .means = if (probe == .ok)
            ""
        else
            try std.fmt.allocPrint(arena, "no foreground tool call can start: {s}", .{probe.why()}),
        .why = why,
        .fix = switch (probe) {
            .ok => "",
            .absent => absent_fix,
            .refused => router_refusal_fix,
        },
        .blocks = true,
    };
}

pub fn resolverFilesRow(
    arena: std.mem.Allocator,
    files: ResolverFiles,
    overlayfs: Probe,
) std.mem.Allocator.Error!Row {
    const why = "the sandbox writes its own resolv.conf, nsswitch.conf and hosts, so a program in it " ++
        "asks the sandbox's own resolver and no other";
    return switch (files) {
        .not_read => .{
            .name = resolver_files_name,
            .state = .unsupported,
            .means = layer_not_measured,
        },
        .made_inside => .{
            .name = resolver_files_name,
            .state = .on,
            .means = "",
            .why = why,
        },
        .owned => if (overlayfs == .ok) .{
            .name = resolver_files_name,
            .state = .on,
            .means = "this host's own /etc is bound into the sandbox, and a routed call takes that " ++
                "directory for itself with an overlay, so what the host keeps there does not matter",
            .why = why,
        } else .{
            .name = resolver_files_name,
            .state = .unavailable,
            .means = try std.fmt.allocPrint(
                arena,
                "no foreground tool call can start: this host's own /etc is bound into the sandbox, " ++
                    "and the overlay a routed call takes it with was refused ({s})",
                .{overlayfs.why()},
            ),
            .why = why,
            .fix = "Rootless overlayfs needs kernel 5.11 or later. " ++ resolver_files_fix,
            .blocks = true,
        },
        .from_image => |reference| .{
            .name = resolver_files_name,
            .state = .on,
            .means = try std.fmt.allocPrint(
                arena,
                "the /etc a routed sandbox holds comes from the image {s}, so this host's own says " ++
                    "nothing about it, and nothing here unpacked one to read it",
                .{reference},
            ),
            .why = why,
        },
    };
}

pub fn appendSeatbeltRows(
    arena: std.mem.Allocator,
    m: Measured,
    rows: *std.ArrayList(Row),
) std.mem.Allocator.Error!void {
    try rows.append(arena, .{
        .name = "seatbelt",
        .state = m.seatbelt.state(),
        .means = if (m.seatbelt == .ok)
            ""
        else
            try std.fmt.allocPrint(arena, "no path restriction at all: {s}", .{m.seatbelt.why()}),
        .why = "the paths a tool call may open are named by the kernel itself, and a descriptor it never opened is no way in",
        .fix = if (m.seatbelt == .ok) "" else "sandbox_init is in libSystem on every macOS. A refusal here is a fault in Chock's own " ++
            "profile, not a setting, so it is worth reporting.",
        .blocks = true,
    });

    try rows.append(arena, .{
        .name = "network",
        .state = m.seatbelt.state(),
        .means = if (m.seatbelt == .ok) "" else "the profile that closes it did not go on",
        .why = "a tool call reaches no host, and no unix socket on this machine either",
        .blocks = true,
    });
    try rows.append(arena, .{
        .name = "signal reach",
        .state = m.seatbelt.state(),
        .means = if (m.seatbelt == .ok) "" else "the profile that closes it did not go on",
        .why = "a tool call can signal its own processes and no other process you own",
        .blocks = true,
    });
    try rows.append(arena, .{
        .name = "ipc",
        .state = m.seatbelt.state(),
        .means = if (m.seatbelt == .ok) "" else "the profile that closes it did not go on",
        .why = "shared memory and message queues do not cross the boundary",
        .blocks = true,
    });

    try rows.append(arena, .{
        .name = "rlimit floor",
        .state = m.rlimits.state(),
        .means = if (m.rlimits == .ok)
            "cpu time, size of one file and open files"
        else
            try std.fmt.allocPrint(arena, "no bound on what a tool call takes: {s}", .{m.rlimits.why()}),
        .why = "a runaway tool call is ended by the kernel rather than by a person watching it",
        .blocks = true,
    });

    try rows.append(arena, .{
        .name = "memory ceiling",
        .state = .unsupported,
        .means = "macos has no cgroup, so nothing bounds how much memory a tool call takes",
    });
    try rows.append(arena, .{
        .name = "mapped memory",
        .state = .unsupported,
        .means = "setrlimit answers EINVAL for both RLIMIT_AS and RLIMIT_DATA, and a 512 MiB mapping still succeeded",
    });
    try rows.append(arena, .{
        .name = "process count",
        .state = .unsupported,
        .means = "RLIMIT_NPROC counts every process of the user, not this sandbox, so setting it would bound you and not the agent",
    });
    try rows.append(arena, .{
        .name = "disk cap tmpfs",
        .state = .unsupported,
        .means = "an ordinary user on macos cannot mount a filesystem, so there is no capped writable area to give",
    });

    try rows.append(arena, .{
        .name = "syscall filter",
        .state = .unsupported,
        .means = "a per call denial compiles and applies and does nothing: ptrace still returned 0. " ++
            "The only form with any effect stops execve as well",
    });
    try rows.append(arena, .{
        .name = "process list",
        .state = .unsupported,
        .means = "a tool call reads the whole host process table through sysctl, and taking that away stops ordinary software starting. " ++
            "It can act on none of them: see the signal reach row",
    });
    try rows.append(arena, .{
        .name = "workspace mount",
        .state = .unsupported,
        .means = "macos has no bind mount, so the workspace cannot appear at the project's own path. " ++
            "It appears at its own, and a tool call works there",
        .fix = "This gap is permanent. An absolute path a tool call writes into a file " ++
            "names the workspace, which is deleted when the session ends.",
    });

    try rows.append(arena, toolCallRow(m));
}

pub fn toolCallRow(m: Measured) Row {
    if (m.tool_call_refused) |why| return .{
        .name = tool_call_name,
        .state = .unavailable,
        .means = why,
        .fix = "Every layer above is on. What is missing is that a tool call still asks for a path to appear " ++
            "somewhere else, and Sandbox.spawn refuses rather than run one unprotected.",
        .blocks = true,
    };
    return .{
        .name = tool_call_name,
        .state = .on,
        .means = "",
        .why = "a tool call really runs here, inside the profile every row above measured",
    };
}

pub fn requiredSinkRow(arena: std.mem.Allocator, one: SinkProbe) std.mem.Allocator.Error!Row {
    const what = switch (one.kind) {
        .directory => "directory",
        .syslog => "syslog socket",
        .issuer => "platform",
    };
    if (one.kind == .issuer) return .{
        .name = required_sink_name,
        .state = .unsupported,
        .means = "this installation ships every session log to the platform that issued " ++
            "its org policy, with the login this machine holds there. Reaching it needs " ++
            "that login and the network, so it is not tested here",
        .fix = "Log in again on that platform if a session reports a gap at the end.",
        .blocks = false,
    };
    if (one.reached == .ok) return .{
        .name = required_sink_name,
        .state = .on,
        .means = try std.fmt.allocPrint(
            arena,
            "this installation requires the {s} {s}, and it was reached",
            .{ what, one.path },
        ),
    };
    return .{
        .name = required_sink_name,
        .state = one.reached.state(),
        .means = try std.fmt.allocPrint(
            arena,
            "this installation requires the {s} {s}, and it could not be reached: {s}. " ++
                "A session still starts and the log keeps every line the sink missed, and it " ++
                "exits {d} when that tail is still on this machine at the end",
            .{ what, one.path, one.reached.why(), Exit.audit_gap.code() },
        ),
        .fix = "Nobody typed this sink: an org policy bundle requires it. Start the collector " ++
            "that reads it, or ask whoever installed this Chock.",
        .blocks = false,
    };
}

pub fn cgroupRow(
    arena: std.mem.Allocator,
    support: ?CgroupSupport,
    vantage: ?CgroupVantage,
) std.mem.Allocator.Error!Row {
    const found = support orelse return .{
        .name = "cgroup v2",
        .state = .unsupported,
        .means = "no memory or process bound was asked for: " ++ driver_gives_nothing,
    };
    const view = vantageNote(vantage);
    return .{
        .name = "cgroup v2",
        .state = switch (found) {
            .ok, .supplied => .on,
            .off => .off,
            .unsupported => .unsupported,
            .unavailable => .unavailable,
        },
        .means = switch (found) {
            .ok => "",
            else => try std.fmt.allocPrint(arena, "{f}. The rlimit floor still applies{s}", .{ found, view.means }),
        },
        .why = "the memory and pids controllers are delegated, so a tool call has a resident memory bound and a process count bound",
        .fix = switch (found) {
            .ok, .off, .supplied => "",
            .unsupported, .unavailable => view.fix orelse fixFor(found),
        },
        .blocks = false,
    };
}

pub fn vantageNote(vantage: ?CgroupVantage) VantageNote {
    const ask_here = cgroup_floor ++ "This chock is inside the container, so the controllers have to be " ++
        "delegated there. Run chock doctor outside it to measure the machine itself.";

    const known = vantage orelse return .{ .means = "", .fix = null };
    return switch (known) {
        .own, .none => .{ .means = "", .fix = null },
        .foreign => .{
            .means = ". This process is in a cgroup namespace, so that is the answer for the " ++
                "cgroup tree it can see and not for the machine outside it",
            .fix = ask_here,
        },
        .not_mounted => .{
            .means = ". The kernel has a cgroup v2 hierarchy and this process can see no tree " ++
                "mounted, so that is the answer for this view and not for the machine outside it",
            .fix = ask_here,
        },
        .unknown => .{
            .means = ". Which cgroup holds this process could not be read, so the answer may be " ++
                "for its own view and not for the machine",
            .fix = null,
        },
    };
}

pub fn fixFor(found: CgroupSupport) []const u8 {
    const ask_init = cgroup_floor ++ "Ask the machine's init system to delegate the controllers to your user slice.";
    const ask_where = cgroup_floor ++ "The controllers are already delegated above this process and no directory " ++
        "could be made under them, so this is about which cgroup chock was started in. Start it from a session " ++
        "your own user manager owns.";

    return switch (found) {
        .ok, .off, .supplied => "",
        .unsupported, .unavailable => |reason| switch (reason) {
            .no_cgroup2_tree,
            .no_cgroup2_mount,
            .not_in_unified_hierarchy,
            .cgroup_path_too_long,
            .no_delegated_parent,
            .write_refused,
            => ask_init,
            .create_refused => ask_where,
        },
    };
}

pub fn gitRow(m: Measured) Row {
    if (m.git_program) |path| return .{
        .name = "git",
        .state = .on,
        .means = path,
        .why = "the session works in a worktree of your project, so your own tree is never edited",
    };
    if (m.git_probe_failure) |reason| return .{
        .name = "git",
        .state = .unavailable,
        .means = reason,
        .fix = "Chock could not check PATH for git. Fix the reported failure and run doctor again.",
        .blocks = true,
    };
    return .{
        .name = "git",
        .state = .unavailable,
        .means = "not on this machine's PATH, so no session can build a workspace and no session can start",
        .fix = "Install git. Chock runs it to make the worktree a session works in and to apply the work back.",
        .blocks = true,
    };
}

pub fn nixRow(m: Measured) Row {
    if (m.nix_program) |path| return .{
        .name = "nix",
        .state = .on,
        .means = path,
    };
    if (m.nix_probe_failure) |reason| return .{
        .name = "nix",
        .state = .unavailable,
        .means = reason,
        .fix = "Chock could not check PATH for nix. Fix the reported failure and run doctor again.",
        .blocks = false,
    };
    return .{
        .name = "nix",
        .state = .off,
        .means = "not on this machine's PATH, so a project's dev shell cannot be read and no program can be provisioned",
        .fix = "Only a project with a flake.nix needs it. Install nix, or run chock from a shell that has it.",
        .blocks = false,
    };
}

/// What a nix build of a session gets on this machine. A build needs a bind
/// mount for the store it builds in, and a user namespace for the sandbox nix
/// gives a builder. macos has neither, so there the row says what the microvm
/// driver would give instead.
pub fn nixBuildRow(arena: std.mem.Allocator, m: Measured) std.mem.Allocator.Error!Row {
    if (m.nix_program == null) return .{
        .name = "nix build",
        .state = .off,
        .means = "there is no nix on this machine to build with",
        .fix = "Install nix. Only a project that asks for a build needs it.",
        .blocks = false,
    };
    if (builtin.os.tag == .macos and m.nix_driver == .native) return .{
        .name = "nix build",
        .state = .off,
        .means = "macos has no bind mount and no user namespace, so a build has no store of " ++
            "its own and nix cannot sandbox a builder",
        .fix = "Set .sandbox = .{ .driver = \"microvm\" } in the configuration. The guest is a " ++
            "linux kernel, which has both.",
        .blocks = false,
    };
    return .{
        .name = "nix build",
        .state = .on,
        .means = try std.fmt.allocPrint(arena, "a build gets {s}", .{switch (m.nix_uids) {
            .daemon => "a uid range, so nix-daemon runs inside and a builder takes a uid of its own",
            .single => "one uid, which every builder shares",
        }}),
    };
}
pub fn devShellRow(arena: std.mem.Allocator, state: DevShellState) std.mem.Allocator.Error!Row {
    return switch (state) {
        .no_flake => .{
            .name = "dev shell",
            .state = .off,
            .means = "this project states no flake.nix, so tool calls do not get a toolchain of the project's own",
            .fix = "Write a flake.nix with a dev shell to narrow what a session mounts.",
        },
        .read => |evaluated| .{
            .name = "dev shell",
            .state = .on,
            .means = if (evaluated) "evaluated with nix" else "read from the cache",
            .why = "every tool call gets this project's own toolchain",
        },
        .failed => |reason| .{
            .name = "dev shell",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "nix could not read it: {s}", .{reason}),
            .fix = "A session still runs. The toolchain row says what it mounts instead.",
        },
        .directory_missing => |kind| .{
            .name = "dev shell",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(
                arena,
                "its state directory is unknown because neither HOME nor an absolute {s} is set",
                .{directory_help.variable(kind)},
            ),
            .fix = try std.fmt.allocPrint(
                arena,
                "Set HOME or an absolute {s}. A session still runs on another toolchain until then.",
                .{directory_help.variable(kind)},
            ),
        },
        .storage_unavailable => |reason| .{
            .name = "dev shell",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "its state directory could not be made: {s}", .{reason}),
            .fix = "Make the Chock state directory writable. A session still runs on another toolchain until then.",
        },
        .no_nix => .{
            .name = "dev shell",
            .state = .unavailable,
            .means = "this project has a flake.nix and this machine has no nix to read it with",
            .fix = "A session still runs on the host toolchain. Install nix to get this project's own.",
        },
    };
}

pub fn containerRow(
    arena: std.mem.Allocator,
    state: ContainerState,
    toolchain: ToolchainState,
) std.mem.Allocator.Error!?Row {
    const wanted = switch (toolchain) {
        .image, .image_unusable => true,
        .dev_shell, .host, .none => false,
    };

    return switch (state) {
        .not_installed => if (!wanted) null else .{
            .name = "container runtime",
            .state = .off,
            .means = "none is on this machine's PATH, and this project names a container image",
            .fix = "Install podman, which needs no daemon and unpacks an image with your own " ++
                "privilege, or install docker, whose daemon runs as root by default.",
        },
        .unreachable_runtime => |text| if (!wanted) null else .{
            .name = "container runtime",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "it is installed and did not answer: {s}", .{text}),
            .fix = "Start the runtime's daemon, or install podman, which has none.",
        },
        .ready => |ready| .{
            .name = "container runtime",
            .state = .on,
            .means = try std.fmt.allocPrint(arena, "{s}", .{ready.kind.displayName()}),
            .why = "a project with no Nix can name a container image, and its files become the toolchain",
            .fix = if (ready.trust.isPrivileged())
                try std.fmt.allocPrint(
                    arena,
                    "Warning: {s}. The sandbox a tool call runs in is unchanged. Podman rootless " ++
                        "is the stronger position.",
                    .{ready.trust.text()},
                )
            else
                "",
        },
    };
}

pub fn toolchainRow(arena: std.mem.Allocator, state: ToolchainState) std.mem.Allocator.Error!Row {
    return switch (state) {
        .dev_shell => .{
            .name = "toolchain",
            .state = .on,
            .means = "this project's own dev shell",
            .why = "a tool call runs the project's own programs and the sandbox mounts that closure and no more",
        },
        .image => |reference| .{
            .name = "toolchain",
            .state = .on,
            .means = try std.fmt.allocPrint(arena, "the image {s}, already on this machine", .{reference}),
            .why = "a tool call runs the image's own programs. The image is a source of files and " ++
                "nothing runs in a container",
        },
        .image_unusable => |why| .{
            .name = "toolchain",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "no session can start: {s}", .{why}),
            .fix = "Chock reads the image before the session starts and never during one, because " ++
                "a tool call has no network and no daemon socket.",
            .blocks = true,
        },
        .host => |count| .{
            .name = "toolchain",
            .state = .on,
            .means = try std.fmt.allocPrint(
                arena,
                "this machine's own programs, with {d} system directories mounted read only",
                .{count},
            ),
            .why = "a tool call can run what this machine has",
            .fix = "This is the widest answer. Narrow it with a flake.nix dev shell, or with " ++
                ".container = .{ .image = \"...\" } in chock.zon.",
        },
        .none => .{
            .name = "toolchain",
            .state = .unavailable,
            .means = "no session can start: there is nothing for a tool call to run a program from",
            .fix = "This project states no dev shell and no container image, and none of the usual " ++
                "system directories is on this machine either. Give the project a flake.nix with a " ++
                "dev shell, or a chock.zon holding .container = .{ .image = \"...\" }.",
            .blocks = true,
        },
    };
}

pub fn credentialRow(arena: std.mem.Allocator, state: CredentialState) std.mem.Allocator.Error!Row {
    return switch (state) {
        .found => |source| .{
            .name = "credential",
            .state = .on,
            .means = try std.fmt.allocPrint(arena, "found: {s}", .{source}),
        },
        .not_needed => .{
            .name = "credential",
            .state = .off,
            .means = "this provider asks for none, which is what a local endpoint is",
        },
        .missing => |reason| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "no session can be started: {s}", .{reason}),
            .fix = "Run chock login for this provider instance.",
            .blocks = true,
        },
        .directory_missing => |kind| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(
                arena,
                "no session can be started: HOME and {s} do not select an absolute directory",
                .{directory_help.variable(kind)},
            ),
            .fix = try std.fmt.allocPrint(
                arena,
                "Set HOME or an absolute {s}.",
                .{directory_help.variable(kind)},
            ),
            .blocks = true,
        },
        .unconfigured => |reason| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "no session can be started: {s}", .{reason}),
            .fix = "Run chock config init, edit its provider and model, then run chock login if that provider needs a credential.",
            .blocks = true,
        },
        .invalid_config => |reason| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "the existing configuration is invalid: {s}", .{reason}),
            .fix = "Edit the existing configuration file. `chock config init` never replaces it.",
            .blocks = true,
        },
        .probe_failed => |reason| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "Chock could not check the configuration: {s}", .{reason}),
            .fix = "Resolve the reported failure and run `chock doctor` again.",
            .blocks = true,
        },
        .unreadable => |reason| .{
            .name = "credential",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "the credential could not be read: {s}", .{reason}),
            .fix = "Run chock login for this provider instance.",
            .blocks = true,
        },
    };
}

test "an unconfigured credential points to the safe configuration initializer" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const row = try credentialRow(arena_state.allocator(), .{ .unconfigured = "there is no configuration" });
    try testing.expect(std.mem.indexOf(u8, row.fix, "chock config init") != null);
    try testing.expect(row.blocks);
}

test "an invalid existing configuration tells the user to edit it instead of initializing over it" {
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
        .data = ".{ .providers = 3 }",
    });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_CONFIG_HOME", root);
    try env.put("XDG_DATA_HOME", root);

    const state = measureCredential(arena, io, &env);
    const reason = switch (state) {
        .invalid_config => |text| text,
        else => return error.TestUnexpectedResult,
    };
    const row = try credentialRow(arena, state);
    try testing.expect(reason.len != 0);
    try testing.expect(std.mem.indexOf(u8, row.means, "existing configuration is invalid") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "Edit the existing configuration") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "never replaces it") != null);
    try testing.expect(row.blocks);
}

test "credential probe allocation failures do not look like missing configuration" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("HOME", "/home/tester");

    var failing = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    const state = measureCredential(failing.allocator(), testing.io, &env);
    const reason = switch (state) {
        .probe_failed => |text| text,
        else => return error.TestUnexpectedResult,
    };
    const row = try credentialRow(arena, state);
    try testing.expectEqualStrings("OutOfMemory", reason);
    try testing.expect(std.mem.indexOf(u8, row.means, "could not check the configuration") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "config init") == null);
    try testing.expect(row.blocks);
}

test "a missing credential directory names the environment value that fixes it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const row = try credentialRow(arena_state.allocator(), .{ .directory_missing = .data });
    try testing.expect(std.mem.indexOf(u8, row.means, "XDG_DATA_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "XDG_DATA_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "config init") == null);
    try testing.expect(row.blocks);
}

test "a missing cache directory names the environment value that fixes it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const row = try cacheRow(arena_state.allocator(), .{ .directory_missing = .data });
    try testing.expect(std.mem.indexOf(u8, row.means, "XDG_DATA_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "XDG_DATA_HOME") != null);
    try testing.expect(!row.blocks);
}

test "failed program probes are not reported as missing installations" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("PATH", "/bin");

    var failure: ?[]const u8 = null;
    var failing = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expect(measureProgram(
        failing.allocator(),
        testing.io,
        &env,
        "git",
        &failure,
    ) == null);
    try testing.expectEqualStrings("OutOfMemory", failure.?);

    const git = gitRow(.{ .git_probe_failure = failure });
    try testing.expect(std.mem.indexOf(u8, git.means, "OutOfMemory") != null);
    try testing.expect(std.mem.indexOf(u8, git.fix, "Install git") == null);
    try testing.expect(git.blocks);

    const nix = nixRow(.{ .nix_probe_failure = failure });
    try testing.expect(std.mem.indexOf(u8, nix.means, "OutOfMemory") != null);
    try testing.expect(std.mem.indexOf(u8, nix.fix, "Install nix") == null);
    try testing.expect(!nix.blocks);
}

pub fn sessionStorageRow(
    arena: std.mem.Allocator,
    state: SessionStorageState,
) std.mem.Allocator.Error!Row {
    return switch (state) {
        .ready => |path| .{
            .name = "session storage",
            .state = .on,
            .means = path,
            .why = "the session log and workspace can be written outside the project",
        },
        .directory_missing => |kind| .{
            .name = "session storage",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(
                arena,
                "its state directory is unknown because neither HOME nor an absolute {s} is set",
                .{directory_help.variable(kind)},
            ),
            .fix = try std.fmt.allocPrint(
                arena,
                "Set HOME or an absolute {s}. No session can start until its log and workspace have a location.",
                .{directory_help.variable(kind)},
            ),
            .blocks = true,
        },
        .refused => |reason| .{
            .name = "session storage",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "its directory could not be made: {s}", .{reason}),
            .fix = "Make the Chock state directory writable. No session can start until its log and workspace can be stored.",
            .blocks = true,
        },
    };
}

pub fn cacheRow(arena: std.mem.Allocator, state: CacheState) std.mem.Allocator.Error!Row {
    return switch (state) {
        .ok => .{
            .name = "toolchain cache",
            .state = .on,
            .means = "",
            .why = "the directory a compiler writes into is there and writable",
        },
        .directory_missing => |kind| .{
            .name = "toolchain cache",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(
                arena,
                "its data directory is unknown because neither HOME nor an absolute {s} is set",
                .{directory_help.variable(kind)},
            ),
            .fix = try std.fmt.allocPrint(
                arena,
                "Set HOME or an absolute {s}. A session still runs, but compilers otherwise recompile from nothing.",
                .{directory_help.variable(kind)},
            ),
        },
        .refused => |reason| .{
            .name = "toolchain cache",
            .state = .unavailable,
            .means = try std.fmt.allocPrint(arena, "it could not be made: {s}", .{reason}),
            .fix = "A session still runs. A compiler in it has nowhere but the workspace to write, " ++
                "so every session recompiles from nothing.",
        },
    };
}

pub fn cardSealRow(
    arena: std.mem.Allocator,
    probe: Probe,
    readers: ?usize,
) std.mem.Allocator.Error!Row {
    return .{
        .name = "card seal",
        .state = probe.state(),
        .means = if (probe == .ok) try std.fmt.allocPrint(
            arena,
            "a PC/SC daemon answered and named {d} reader(s)",
            .{readers orelse 0},
        ) else try std.fmt.allocPrint(arena, "no card key on this machine: {s}", .{probe.why()}),
        .why = "a card key can be tried, so a seal can reach level 2 or level 1",
        .fix = if (probe == .ok) "" else "A session still runs and `chock sessions seal` still signs, with a software key, " ++
            "and the level it used is inside the bytes the signature covers.",
        .blocks = false,
    };
}

pub fn freeSpaceRow(arena: std.mem.Allocator, free: ?u64) std.mem.Allocator.Error!Row {
    const floor = chock_core.tools.default_workspace_free_floor_bytes;
    const bytes = free orelse return .{
        .name = "workspace space",
        .state = .unavailable,
        .means = "the free space could not be read, which is not the same as no room",
        .fix = "A session still runs. A writing tool call is refused only when the reading works and answers too little.",
        .blocks = false,
    };
    if (bytes >= floor) return .{
        .name = "workspace space",
        .state = .on,
        .means = try std.fmt.allocPrint(arena, "{d} MiB free, over the {d} MiB floor", .{
            bytes / (1024 * 1024),
            floor / (1024 * 1024),
        }),
    };
    return .{
        .name = "workspace space",
        .state = .unavailable,
        .means = try std.fmt.allocPrint(arena, "{d} MiB free, under the {d} MiB floor", .{
            bytes / (1024 * 1024),
            floor / (1024 * 1024),
        }),
        .fix = "Every writing tool call is refused under the floor, so a session starts and gets nothing done. Free some space.",
        .blocks = true,
    };
}

pub fn reportJson(
    arena: std.mem.Allocator,
    project_root: []const u8,
    measured: Measured,
    rows: []const Row,
    verdict: Verdict,
) !void {
    const reports = try arena.alloc(DoctorRowReport, rows.len);
    for (rows, reports) |row, *report| {
        report.* = .{
            .section = if (isFirstRunRow(row)) .first_run else .sandbox,
            .name = row.name,
            .status = statusFor(row),
            .means = if (row.means.len == 0) null else row.means,
            .why = if (row.why.len == 0) null else row.why,
            .fix = if (row.fix.len == 0) null else row.fix,
        };
    }
    const encoded = try std.json.Stringify.valueAlloc(arena, DoctorReport{
        .project = project_root,
        .verdict = verdict,
        .can_start = verdict != .blocked,
        .sandbox_driver = measured.family,
        .not_on_rows = countNotOn(rows),
        .blocking_rows = countBlocking(rows),
        .driver_refusal = if (measured.family == .none) refuses_outright else null,
        .rows = reports,
    }, .{});
    tty.out(.plain, "{s}\n", .{encoded});

    if (measured.family == .none) tty.print(.err, "{s}\n\n", .{refuses_outright});
    if (verdict == .blocked) tty.print(
        .err,
        "chock doctor: a session cannot start here. Rows that stop a first run: {d} of {d}.\n",
        .{ countBlocking(rows), rows.len },
    );
}

pub fn printReport(project_root: []const u8, m: Measured, rows: []const Row, verdict: Verdict) void {
    tty.out(.plain, "{s}\n", .{version_line});

    tty.detail("{s}\n", .{project_root});
    tty.out(.plain, "\n", .{});

    if (m.family == .none) {
        tty.print(.err, "{s}\n\n", .{refuses_outright});
    } else {
        tty.out(.plain, "{s}\n", .{layers_heading});
        for (rows) |row| {
            if (isFirstRunRow(row)) continue;
            printRow(row);
        }
        tty.out(.plain, "\n", .{});
    }

    tty.out(.plain, "{s}\n", .{first_run_heading});
    for (rows) |row| {
        if (!isFirstRunRow(row)) continue;
        printRow(row);
    }
    tty.out(.plain, "\n", .{});

    if (tty.verbose()) tty.out(.plain, "{s}\n\n", .{chock_core.redact.not_a_boundary});

    switch (verdict) {
        .ready => tty.out(.plain, "chock doctor: a session can start here, with every row on.\n", .{}),
        .degraded => tty.out(
            .plain,
            "chock doctor: a session can start here. Rows that are not on: {d} of {d}. None of them stops a first run.\n",
            .{ countNotOn(rows), rows.len },
        ),
        .blocked => tty.print(
            .err,
            "chock doctor: a session cannot start here. Rows that stop a first run: {d} of {d}.\n",
            .{ countBlocking(rows), rows.len },
        ),
    }
}

pub fn isFirstRunRow(row: Row) bool {
    for ([_][]const u8{
        "git",
        "nix",
        "dev shell",
        "container runtime",
        "toolchain",
        "credential",
        "session storage",
        "toolchain cache",
        "workspace space",
        "card seal",
        "org policy",
        "project policy",
        required_sink_name,
    }) |name| {
        if (std.mem.eql(u8, row.name, name)) return true;
    }
    return false;
}

pub fn printRow(row: Row) void {
    if (row.means.len == 0) {
        tty.out(.plain, "  {s} {s: <17}  {s}\n", .{
            row.state.glyph(),
            row.name,
            wordFor(row),
        });
    } else {
        tty.out(.plain, "  {s} {s: <17}  {s: <8}  {s}\n", .{
            row.state.glyph(),
            row.name,
            wordFor(row),
            row.means,
        });
    }
    if (row.state == .on and row.why.len != 0 and tty.verbose()) {
        tty.out(.dim, "      {s}\n", .{row.why});
    }
    if (row.fix.len != 0) tty.out(.plain, "      {s}\n", .{row.fix});
}

test "an invalid installed org policy is a blocking doctor row" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "chock", .default_dir);
    try tmp.dir.writeFile(io, .{
        .sub_path = "chock/org-policy.zon",
        .data = ".{ .version = \"not a number\" }",
    });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_DATA_HOME", root);

    var failure: ?[]const u8 = null;
    try testing.expect(measureOrgBundle(arena, io, &env, &failure) == null);
    try testing.expect(std.mem.indexOf(u8, failure.?, "org policy bundle") != null);

    const rows = try rowsFor(arena, .{ .org_policy_failure = failure });
    const row = rowNamed(rows, "org policy").?;
    try testing.expectEqual(ui.Layer.State.unavailable, row.state);
    try testing.expect(row.blocks);
    try testing.expect(std.mem.indexOf(u8, row.fix, "org-policy.zon") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "resolve the reported system failure") != null);
}

test "an invalid project policy blocks doctor instead of assuming strict hardening" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{
        .sub_path = "chock.zon",
        .data = ".{ .policy = .{ .rules = 4 } }",
    });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];

    var failure: ?[]const u8 = null;
    _ = measureHardening(arena, io, root, no_default_model, &.{}, &failure);
    try testing.expect(failure != null);

    const rows = try rowsFor(arena, .{ .project_policy_failure = failure });
    const row = rowNamed(rows, "project policy").?;
    try testing.expectEqual(ui.Layer.State.unavailable, row.state);
    try testing.expect(row.blocks);
    try testing.expect(isFirstRunRow(row));
    try testing.expect(std.mem.indexOf(u8, row.fix, "chock.zon") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "resolve the reported system failure") != null);
}

test "a missing state home is not reported as a project without a flake" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();

    const measured = measureDevShell(arena, gpa, testing.io, &env, "/project", false);
    const kind = switch (measured) {
        .directory_missing => |value| value,
        else => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(directory_help.Kind.state, kind);

    const row = try devShellRow(arena, measured);
    try testing.expect(std.mem.indexOf(u8, row.means, "XDG_STATE_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "XDG_STATE_HOME") != null);
}

test "a missing state home blocks first run through the session storage row" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();

    const measured = measureSessionStorage(arena, testing.io, &env, "/project");
    const kind = switch (measured) {
        .directory_missing => |value| value,
        else => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(directory_help.Kind.state, kind);

    const row = try sessionStorageRow(arena, measured);
    try testing.expect(std.mem.indexOf(u8, row.means, "XDG_STATE_HOME") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "No session can start") != null);
    try testing.expect(row.blocks);
    try testing.expectEqual(Verdict.blocked, verdictFor(&.{row}));
}

test "an unusable dev shell state directory is not reported as a project without a flake" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "not-a-directory", .data = "occupied" });
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];
    const state_home = try std.fs.path.join(arena, &.{ root, "not-a-directory" });

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_STATE_HOME", state_home);

    var capture: tty.Capture = undefined;
    capture.start(io, gpa);
    defer capture.stop(io);

    const measured = measureDevShell(arena, gpa, io, &env, root, false);
    const reason = switch (measured) {
        .storage_unavailable => |text| text,
        else => return error.TestUnexpectedResult,
    };
    try testing.expect(reason.len != 0);
    try testing.expect(std.mem.indexOf(u8, capture.err(), "making the session directory") != null);

    const row = try devShellRow(arena, measured);
    try testing.expect(std.mem.indexOf(u8, row.means, "state directory") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "writable") != null);
}

test "a layer this machine has is still reported absent when the measurement says absent" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.landlock = .{ .absent = "the kernel answered that it has no Landlock" };
    m.landlock_abi = null;
    m.overlayfs = .{ .absent = "the kernel answered that it does not have it" };
    m.tmpfs = .{ .absent = "the kernel answered that it does not have it" };

    const rows = try rowsFor(arena, m);

    try testing.expectEqual(ui.Layer.State.unsupported, rowNamed(rows, "landlock").?.state);
    try testing.expectEqual(ui.Layer.State.unsupported, rowNamed(rows, "overlayfs").?.state);
    try testing.expectEqual(ui.Layer.State.unsupported, rowNamed(rows, "disk cap tmpfs").?.state);

    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "user namespace").?.state);
    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "seccomp").?.state);
}

test "a layer the machine has and this process may not use is BLOCKED, not NONE" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.user_namespace = .{ .refused = "the kernel refused a user namespace to this process" };
    const rows = try rowsFor(arena, m);

    const row = rowNamed(rows, "user namespace").?;
    try testing.expectEqual(ui.Layer.State.unavailable, row.state);
    try testing.expect(row.blocks);
    try testing.expectEqualStrings("BLOCKED", wordFor(row));
    try testing.expect(row.state != .unsupported);
    try testing.expect(std.mem.indexOf(u8, row.fix, "unprivileged_userns_clone") != null);
}

test "a project that gave up the write and execute rule does not read like one that kept it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const strict_rows = try rowsFor(arena, healthy());
    const strict = rowNamed(strict_rows, "write^execute").?;
    try testing.expectEqual(ui.Layer.State.on, strict.state);
    try testing.expectEqualStrings("OK", wordFor(strict));

    var m = healthy();
    m.write_execute = .relaxed;
    const relaxed_rows = try rowsFor(arena, m);
    const relaxed = rowNamed(relaxed_rows, "write^execute").?;
    try testing.expectEqual(ui.Layer.State.off, relaxed.state);
    try testing.expectEqualStrings("OFF", wordFor(relaxed));

    try testing.expect(relaxed.state != .unsupported);
    try testing.expect(relaxed.state != .unavailable);

    try testing.expect(std.mem.indexOf(u8, relaxed.means, chock_policy.hardening.jit_action) != null);

    try testing.expect(!strict.blocks);
    try testing.expect(!relaxed.blocks);
}

test "a cgroup refusal measured inside a namespace says so, and never blames a working init system" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.cgroup = .{ .unavailable = .no_delegated_parent };

    m.cgroup_vantage = .own;
    const on_the_machine = rowNamed(try rowsFor(arena, m), "cgroup v2").?;
    try testing.expect(std.mem.indexOf(u8, on_the_machine.means, "namespace") == null);
    try testing.expect(std.mem.indexOf(u8, on_the_machine.fix, "init system") != null);

    m.cgroup_vantage = .foreign;
    const in_a_container = rowNamed(try rowsFor(arena, m), "cgroup v2").?;
    try testing.expect(std.mem.indexOf(u8, in_a_container.means, "cgroup namespace") != null);
    try testing.expect(std.mem.indexOf(u8, in_a_container.means, "not for the machine outside it") != null);
    try testing.expect(std.mem.indexOf(u8, in_a_container.fix, "init system") == null);
    try testing.expect(std.mem.indexOf(u8, in_a_container.fix, "outside it") != null);
    try testing.expect(!std.mem.eql(u8, on_the_machine.means, in_a_container.means));

    m.cgroup = .{ .unavailable = .no_cgroup2_mount };
    m.cgroup_vantage = .not_mounted;
    const hidden = rowNamed(try rowsFor(arena, m), "cgroup v2").?;
    try testing.expectEqual(ui.Layer.State.unavailable, hidden.state);
    try testing.expect(!hidden.blocks);
    try testing.expectEqualStrings("DEGRADED", wordFor(hidden));
    try testing.expect(std.mem.indexOf(u8, hidden.means, "not for the machine outside it") != null);

    m.cgroup = .{ .unavailable = .no_delegated_parent };
    m.cgroup_vantage = .unknown;
    const unproven = rowNamed(try rowsFor(arena, m), "cgroup v2").?;
    try testing.expect(std.mem.indexOf(u8, unproven.means, "may be") != null);
    try testing.expect(!std.mem.eql(u8, unproven.means, on_the_machine.means));

    m.cgroup = .{ .unavailable = .create_refused };
    m.cgroup_vantage = .own;
    const refused = rowNamed(try rowsFor(arena, m), "cgroup v2").?;
    try testing.expect(std.mem.indexOf(u8, refused.fix, "init system") == null);
    try testing.expect(std.mem.indexOf(u8, refused.fix, "already delegated") != null);
    try testing.expect(!std.mem.eql(u8, refused.fix, on_the_machine.fix));
}

test "the report is readable with no colour: every row carries a glyph, a word, and a sentence when something is wrong" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.cgroup = .{ .unavailable = .no_delegated_parent };
    m.seccomp = .{ .refused = "the kernel refused a seccomp filter to this process" };
    m.dev_shell = .no_flake;
    const rows = try rowsFor(arena, m);

    try testing.expect(rows.len > 0);
    var not_on: usize = 0;
    for (rows) |row| {
        try testing.expect(row.name.len != 0);
        try testing.expect(row.state.glyph().len != 0);
        try testing.expect(wordFor(row).len != 0);
        if (row.state == .on) {
            try testing.expect(row.means.len != 0 or row.why.len != 0);
            continue;
        }
        not_on += 1;
        try testing.expect(row.means.len != 0);
    }
    try testing.expect(not_on >= 2);

    const stated: Row = .{ .name = "stated", .state = .on, .means = "" };
    try testing.expectEqualStrings("OK", wordFor(stated));
    try testing.expectEqualStrings("OFF", wordFor(.{ .name = "x", .state = .off, .means = "y" }));
    try testing.expectEqualStrings("NONE", wordFor(.{ .name = "x", .state = .unsupported, .means = "y" }));
    try testing.expectEqualStrings("DEGRADED", wordFor(.{ .name = "x", .state = .unavailable, .means = "y" }));
    for ([_]ui.Layer.State{ .off, .unsupported, .unavailable }) |state| {
        try testing.expectEqualStrings("BLOCKED", wordFor(.{
            .name = "x",
            .state = state,
            .means = "y",
            .blocks = true,
        }));
    }

    const cgroup_row = rowNamed(rows, "cgroup v2").?;
    try testing.expect(cgroup_row.fix.len != 0);
    try testing.expect(std.mem.indexOf(u8, cgroup_row.means, "rlimit floor") != null);
}

test "the word BLOCKED stands beside exactly the rows the footer counts" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.dev_shell = .{ .failed = "nix could not evaluate it" };
    m.credential = .{ .unconfigured = "no provider is named in config.zon" };
    const rows = try rowsFor(arena, m);

    var said: usize = 0;
    for (rows) |row| {
        const says_blocked = std.mem.eql(u8, wordFor(row), "BLOCKED");
        try testing.expectEqual(row.state != .on and row.blocks, says_blocked);
        if (says_blocked) said += 1;
    }
    try testing.expectEqual(countBlocking(rows), said);
    try testing.expectEqual(@as(usize, 1), said);

    const dev = rowNamed(rows, "dev shell").?;
    try testing.expectEqual(ui.Layer.State.unavailable, dev.state);
    try testing.expect(!dev.blocks);
    try testing.expectEqualStrings("DEGRADED", wordFor(dev));
    try testing.expectEqualStrings("BLOCKED", wordFor(rowNamed(rows, "credential").?));

    var no_landlock = healthy();
    no_landlock.landlock = .{ .absent = "the kernel answered that it has no Landlock" };
    no_landlock.landlock_abi = null;
    const kernel_rows = try rowsFor(arena, no_landlock);
    const landlock = rowNamed(kernel_rows, "landlock").?;
    try testing.expectEqual(ui.Layer.State.unsupported, landlock.state);
    try testing.expect(landlock.blocks);
    try testing.expectEqualStrings("BLOCKED", wordFor(landlock));
}

test "the printed report says BLOCKED as many times as its own footer counts" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = Measured{
        .driver = palisade.darwin.guarantees,
        .family = .seatbelt,
        .seatbelt = .ok,
        .rlimits = .ok,
    };
    m.git_program = "/usr/bin/git";
    m.nix_program = "/run/current-system/sw/bin/nix";
    m.toolchain = .{ .host = 4 };
    m.cache = .ok;
    m.free_bytes = 8 * 1024 * 1024 * 1024;
    m.dev_shell = .{ .failed = "nix could not evaluate it" };
    m.credential = .{ .unconfigured = "no provider is named in config.zon" };

    const rows = try rowsFor(arena, m);
    const verdict = verdictFor(rows);
    try testing.expectEqual(Verdict.blocked, verdict);

    tty.configure(.{});
    defer tty.configure(.{});

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    printReport("/some/project", m, rows, verdict);
    tty.flushOut();

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, said.out(), "BLOCKED"));
    try testing.expectEqual(countBlocking(rows), std.mem.count(u8, said.out(), "BLOCKED"));
    try testing.expect(std.mem.indexOf(u8, said.err(), "Rows that stop a first run: 1 of") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "DEGRADED") != null);
}

test "the JSON report gives automation a versioned verdict and sectioned rows" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var measured = healthy();
    measured.dev_shell = .{ .failed = "nix could not evaluate it" };
    measured.credential = .{ .unconfigured = "no provider is named in config.zon" };
    const rows = try rowsFor(arena, measured);
    const verdict = verdictFor(rows);
    try testing.expectEqual(Verdict.blocked, verdict);

    tty.configure(.{});
    defer tty.configure(.{});
    var capture: tty.Capture = undefined;
    capture.start(testing.io, testing.allocator);
    defer capture.stop(testing.io);

    try reportJson(arena, "/some/project", measured, rows, verdict);
    tty.flushOut();

    const parsed = try std.json.parseFromSlice(DoctorReport, testing.allocator, capture.out(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("chock.doctor", parsed.value.schema);
    try testing.expectEqual(@as(u32, 1), parsed.value.version);
    try testing.expectEqualStrings("/some/project", parsed.value.project);
    try testing.expectEqual(Verdict.blocked, parsed.value.verdict);
    try testing.expect(!parsed.value.can_start);
    try testing.expectEqual(LayerFamily.namespaces, parsed.value.sandbox_driver);
    try testing.expectEqual(countNotOn(rows), parsed.value.not_on_rows);
    try testing.expectEqual(countBlocking(rows), parsed.value.blocking_rows);
    try testing.expect(parsed.value.driver_refusal == null);
    try testing.expectEqual(rows.len, parsed.value.rows.len);

    var saw_sandbox = false;
    var saw_first_run = false;
    var saw_blocked_credential = false;
    for (parsed.value.rows) |row| {
        saw_sandbox = saw_sandbox or row.section == .sandbox;
        saw_first_run = saw_first_run or row.section == .first_run;
        if (std.mem.eql(u8, row.name, "credential")) {
            saw_blocked_credential = row.status == .blocked and row.fix != null;
        }
    }
    try testing.expect(saw_sandbox);
    try testing.expect(saw_first_run);
    try testing.expect(saw_blocked_credential);
    try testing.expect(std.mem.indexOf(u8, capture.err(), "a session cannot start here") != null);
}

test "a machine where no tool call could work does not read as a machine a session can start on" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.toolchain = .none;
    const rows = try rowsFor(arena, m);
    try testing.expect(rowNamed(rows, "toolchain").?.blocks);
    try testing.expectEqual(Verdict.blocked, verdictFor(rows));

    m.toolchain = .{ .host = 6 };
    const wide = try rowsFor(arena, m);
    const row = rowNamed(wide, "toolchain").?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expect(!row.blocks);
    try testing.expect(std.mem.indexOf(u8, row.fix, "flake.nix") != null);
    try testing.expectEqual(Verdict.ready, verdictFor(wide));

    m.toolchain = .{ .image_unusable = "run `docker pull debian:stable-slim` first" };
    const missing = try rowsFor(arena, m);
    try testing.expect(rowNamed(missing, "toolchain").?.blocks);
    try testing.expectEqual(Verdict.blocked, verdictFor(missing));
}

test "the container row appears only where it matters, and its trust position is never a layer" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.container = .{ .ready = .{ .kind = .docker, .program = "/usr/bin/docker", .trust = .root_daemon } };
    const with_docker = try rowsFor(arena, m);
    const row = rowNamed(with_docker, "container runtime").?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expect(!row.blocks);
    try testing.expect(std.mem.indexOf(u8, row.fix, "Warning") != null);
    try testing.expectEqual(Verdict.ready, verdictFor(with_docker));
    try testing.expectEqual(healthy().family, LayerFamily.forDriver(healthy().driver));

    m.container = .{ .ready = .{ .kind = .podman, .program = "/usr/bin/podman", .trust = .user_only } };
    const rootless = try rowsFor(arena, m);
    try testing.expectEqual(@as(usize, 0), rowNamed(rootless, "container runtime").?.fix.len);

    m.container = .not_installed;
    const quiet = try rowsFor(arena, m);
    try testing.expectEqual(@as(?Row, null), rowNamed(quiet, "container runtime"));

    m.container = .{ .unreachable_runtime = "the daemon is not running" };
    const silent = try rowsFor(arena, m);
    try testing.expectEqual(@as(?Row, null), rowNamed(silent, "container runtime"));

    m.toolchain = .{ .image_unusable = "no container runtime is installed" };
    m.container = .not_installed;
    const wanted = try rowsFor(arena, m);
    try testing.expectEqual(ui.Layer.State.off, rowNamed(wanted, "container runtime").?.state);
    try testing.expect(!rowNamed(wanted, "container runtime").?.blocks);
    try testing.expect(rowNamed(wanted, "toolchain").?.blocks);
}

test "a build whose driver applies no layer gets one sentence and no layer rows" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = Measured{ .driver = palisade.Sandbox.Guarantees.empty, .family = .none };
    m.credential = .{ .found = "chock login" };
    m.cache = .ok;
    m.free_bytes = 8 * 1024 * 1024 * 1024;
    m.dev_shell = .no_flake;

    const rows = try rowsFor(arena, m);

    for ([_][]const u8{
        "user namespace",
        "mount namespace",
        "pid namespace",
        "ipc namespace",
        "net namespace",
        "router network",
        "router filter",
        resolver_files_name,
        "landlock",
        "seccomp",
        "pidfd",
        "disk cap tmpfs",
        "overlayfs",
        "cgroup v2",
    }) |name| {
        try testing.expectEqual(@as(?Row, null), rowNamed(rows, name));
    }

    try testing.expect(rowNamed(rows, "credential") != null);
    try testing.expect(rowNamed(rows, "workspace space") != null);

    try testing.expect(std.mem.indexOf(u8, refuses_outright, "Sandbox.spawn refuses") != null);
    try testing.expect(std.mem.indexOf(u8, refuses_outright, "no sandbox driver") != null);
    try testing.expect(std.mem.indexOf(u8, refuses_outright, "nothing to configure") != null);
}

test "a seatbelt build gets darwin's own rows, and none of the eleven linux ones" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = Measured{
        .driver = palisade.darwin.guarantees,
        .family = .seatbelt,
        .seatbelt = .ok,
        .rlimits = .ok,
    };
    m.credential = .{ .found = "chock login" };
    m.cache = .ok;
    m.free_bytes = 8 * 1024 * 1024 * 1024;
    m.dev_shell = .no_flake;
    m.git_program = "/usr/bin/git";
    m.toolchain = .{ .host = 4 };
    m.tool_call_refused = "a tool call needs a path to appear somewhere else";

    const rows = try rowsFor(arena, m);

    for ([_][]const u8{ "user namespace", "mount namespace", "landlock", "seccomp", "pidfd", "cgroup v2", "overlayfs" }) |name| {
        try testing.expectEqual(@as(?Row, null), rowNamed(rows, name));
    }
    for ([_][]const u8{ "seatbelt", "network", "signal reach", "ipc" }) |name| {
        try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, name).?.state);
    }
    for ([_][]const u8{ "memory ceiling", "mapped memory", "process count", "disk cap tmpfs" }) |name| {
        const row = rowNamed(rows, name).?;
        try testing.expectEqual(ui.Layer.State.unsupported, row.state);
        try testing.expect(!row.blocks);
        try testing.expect(row.means.len != 0);
    }
    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "rlimit floor").?.state);

    const tool_call = rowNamed(rows, tool_call_name).?;
    try testing.expect(tool_call.blocks);
    try testing.expectEqual(Verdict.blocked, verdictFor(rows));

    m.tool_call_refused = null;
    const runs = try rowsFor(arena, m);
    try testing.expectEqual(ui.Layer.State.on, rowNamed(runs, tool_call_name).?.state);
    try testing.expectEqual(Verdict.degraded, verdictFor(runs));
}

test "the exit code says whether a first run can work here, and degraded is not a failure" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ready = try rowsFor(arena, healthy());
    try testing.expectEqual(Verdict.ready, verdictFor(ready));
    try testing.expectEqual(@as(u8, 0), exitFor(verdictFor(ready)).code());

    var degraded = healthy();
    degraded.cgroup = .{ .unavailable = .no_delegated_parent };
    degraded.overlayfs = .{ .absent = "the kernel answered that it does not have it" };
    degraded.nix_program = null;
    const degraded_rows = try rowsFor(arena, degraded);
    try testing.expectEqual(Verdict.degraded, verdictFor(degraded_rows));
    try testing.expectEqual(@as(u8, 0), exitFor(verdictFor(degraded_rows)).code());

    var blocked = healthy();
    blocked.landlock = .{ .absent = "the kernel answered that it has no Landlock" };
    blocked.landlock_abi = null;
    const blocked_rows = try rowsFor(arena, blocked);
    try testing.expectEqual(Verdict.blocked, verdictFor(blocked_rows));
    try testing.expectEqual(Exit.faulted, exitFor(verdictFor(blocked_rows)));
    try testing.expect(exitFor(verdictFor(blocked_rows)).code() != 0);
    try testing.expect(exitFor(verdictFor(blocked_rows)) != .usage);
}

test "every row that stops a first run is one Sandbox.spawn or chock run really refuses on" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const rows = try rowsFor(arena, broken());
    for (rows) |row| try testing.expect(row.state != .on);

    const blocking = [_][]const u8{
        "user namespace",
        "mount namespace",
        "pid namespace",
        "ipc namespace",
        "net namespace",
        "router network",
        "router filter",
        resolver_files_name,
        "landlock",
        "seccomp",
        "pidfd",
        "disk cap tmpfs",
        "credential",
        "git",
        "toolchain",
        "workspace space",
    };
    const not_blocking = [_][]const u8{
        "overlayfs",
        "cgroup v2",
        "nix",
        "nix build",
        "dev shell",
        "toolchain cache",
        "card seal",
        "write^execute",
    };
    for (blocking) |name| try testing.expect(rowNamed(rows, name).?.blocks);
    for (not_blocking) |name| try testing.expect(!rowNamed(rows, name).?.blocks);
    try testing.expectEqual(blocking.len + not_blocking.len, rows.len);
}

test "a provider that asks for no credential is not a machine that cannot run" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.credential = .not_needed;
    const rows = try rowsFor(arena, m);
    try testing.expect(!rowNamed(rows, "credential").?.blocks);
    try testing.expectEqual(Verdict.degraded, verdictFor(rows));
    try testing.expectEqual(@as(u8, 0), exitFor(verdictFor(rows)).code());
}

test "free space that could not be read is never reported as no room" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var unknown = healthy();
    unknown.free_bytes = null;
    const unknown_rows = try rowsFor(arena, unknown);
    const unknown_row = rowNamed(unknown_rows, "workspace space").?;
    try testing.expect(!unknown_row.blocks);
    try testing.expect(std.mem.indexOf(u8, unknown_row.means, "not the same as no room") != null);

    var full = healthy();
    full.free_bytes = 1024;
    const full_rows = try rowsFor(arena, full);
    try testing.expect(rowNamed(full_rows, "workspace space").?.blocks);
    try testing.expectEqual(Verdict.blocked, verdictFor(full_rows));
}

test "an audit sink this installation requires and cannot reach is reported and stops nothing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    m.required_sinks = &.{.{
        .kind = .directory,
        .path = "/var/audit/chock",
        .reached = .{ .refused = "AccessDenied" },
    }};
    const rows = try rowsFor(arena, m);

    const row = rowNamed(rows, required_sink_name).?;
    try testing.expect(!row.blocks);
    try testing.expectEqual(ui.Layer.State.unavailable, row.state);
    try testing.expect(std.mem.indexOf(u8, row.means, "/var/audit/chock") != null);
    try testing.expect(std.mem.indexOf(u8, row.means, "AccessDenied") != null);
    try testing.expect(std.mem.indexOf(u8, row.means, "still starts") != null);
    const code = try std.fmt.allocPrint(arena, "exits {d}", .{Exit.audit_gap.code()});
    try testing.expect(std.mem.indexOf(u8, row.means, code) != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "org policy bundle") != null);

    try testing.expectEqual(Verdict.degraded, verdictFor(rows));
    try testing.expectEqual(@as(u8, 0), exitFor(verdictFor(rows)).code());

    try testing.expect(isFirstRunRow(row));
}

test "a required sink that was reached says so, and an installation with no bundle adds no row" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var reached = healthy();
    reached.required_sinks = &.{
        .{ .kind = .directory, .path = "/var/audit/chock", .reached = .ok },
        .{ .kind = .syslog, .path = "/dev/log", .reached = .ok },
    };
    const reached_rows = try rowsFor(arena, reached);

    var found: usize = 0;
    for (reached_rows) |row| {
        if (!std.mem.eql(u8, row.name, required_sink_name)) continue;
        try testing.expectEqual(ui.Layer.State.on, row.state);
        try testing.expectEqualStrings("", row.fix);
        found += 1;
    }
    try testing.expectEqual(@as(usize, 2), found);
    try testing.expect(std.mem.indexOf(u8, reached_rows[reached_rows.len - 2].means, "/var/audit/chock") != null);
    try testing.expect(std.mem.indexOf(u8, reached_rows[reached_rows.len - 1].means, "/dev/log") != null);
    try testing.expectEqual(Verdict.ready, verdictFor(reached_rows));

    const plain = try rowsFor(arena, healthy());
    try testing.expectEqual(@as(?Row, null), rowNamed(plain, required_sink_name));
    try testing.expectEqual(reached_rows.len - 2, plain.len);
}

test "a daemon that refused is DEGRADED and a machine with no reader is NONE" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var refused = healthy();
    refused.card_seal = .{ .refused = "pcscd accepted the connection and closed it without answering" };
    refused.card_readers = null;
    const refused_rows = try rowsFor(arena, refused);
    const refused_row = rowNamed(refused_rows, "card seal").?;
    try testing.expectEqual(ui.Layer.State.unavailable, refused_row.state);
    try testing.expect(std.mem.indexOf(u8, refused_row.means, "closed it without answering") != null);
    try testing.expectEqualStrings("DEGRADED", wordFor(refused_row));

    var empty = healthy();
    empty.card_seal = .{ .absent = "a PC/SC daemon answered and no reader is attached" };
    empty.card_readers = 0;
    const empty_rows = try rowsFor(arena, empty);
    const empty_row = rowNamed(empty_rows, "card seal").?;
    try testing.expectEqual(ui.Layer.State.unsupported, empty_row.state);
    try testing.expectEqualStrings("NONE", wordFor(empty_row));

    try testing.expect(!refused_row.blocks);
    try testing.expect(!empty_row.blocks);
    try testing.expectEqual(Verdict.degraded, verdictFor(refused_rows));
    try testing.expectEqual(@as(u8, 0), exitFor(verdictFor(refused_rows)).code());
}

test "a card seal row that is on says how many readers were named" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var three = healthy();
    three.card_readers = 3;
    const rows = try rowsFor(arena, three);
    const row = rowNamed(rows, "card seal").?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expect(std.mem.indexOf(u8, row.means, "3 reader") != null);
    try testing.expectEqualStrings("", row.fix);
}

test "the card seal is reported before a first run, not as a sandbox layer" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const rows = try rowsFor(arena, healthy());
    try testing.expect(isFirstRunRow(rowNamed(rows, "card seal").?));
}

test "the report opens with the version, on an ordinary run and not only with --verbose" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const m = healthy();
    const rows = try rowsFor(arena, m);

    tty.configure(.{});
    defer tty.configure(.{});

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    printReport("/some/project", m, rows, verdictFor(rows));
    tty.flushOut();

    const first = std.mem.sliceTo(said.out(), '\n');
    try testing.expectEqualStrings(version_line, first);
    try testing.expect(std.mem.indexOf(u8, said.err(), version_line) == null);
    try testing.expect(std.mem.indexOf(u8, said.out(), first_run_heading).? > first.len);
}

test "the report says what redaction is not, with --verbose, in the words the module argued for" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const m = healthy();
    const rows = try rowsFor(arena, m);

    {
        tty.configure(.{});
        defer tty.configure(.{});

        var quiet: tty.Capture = undefined;
        quiet.start(testing.io, testing.allocator);
        defer quiet.stop(testing.io);

        printReport("/some/project", m, rows, verdictFor(rows));
        tty.flushOut();

        try testing.expect(std.mem.indexOf(u8, quiet.out(), "Redaction") == null);
    }

    tty.configure(.{ .verbose = true });
    defer tty.configure(.{});

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    printReport("/some/project", m, rows, verdictFor(rows));
    tty.flushOut();

    try testing.expect(std.mem.indexOf(u8, said.out(), chock_core.redact.not_a_boundary) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "/some/project") != null);
    const at = std.mem.indexOf(u8, said.out(), chock_core.redact.not_a_boundary).?;
    try testing.expect(at > std.mem.indexOf(u8, said.out(), layers_heading).?);
    try testing.expect(at > std.mem.indexOf(u8, said.out(), first_run_heading).?);
    try testing.expect(std.mem.indexOf(u8, said.out(), "redaction   ") == null);
}

test "the router rows are built by really building a network and really filtering it" {
    switch (comptime LayerFamily.forDriver(palisade.Sandbox.guarantees)) {
        .none, .seatbelt => return error.SkipZigTest,
        .namespaces => {},
    }

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const report = runChild(.{
        .new_net = true,
        .mount = true,
        .filesystems = false,
        .seccomp = false,
        .router = true,
    }, null, null);

    try testing.expect(!report.crashed);

    if (report.namespaces != Answer.ok) return error.SkipZigTest;

    const network = report.router_network orelse return error.TestUnexpectedResult;
    if (network != Answer.ok) {
        try testing.expect(routerStepName(chock_net.netns.Step, report.router_network_step) != null);
        return;
    }

    const filter = report.router_filter orelse return error.TestUnexpectedResult;
    if (filter != Answer.ok) {
        try testing.expect(routerStepName(chock_net.nftables.Step, report.router_filter_step) != null);
        return;
    }

    var m = healthy();
    m.router_network = .{ .absent = "stated, and overwritten by the measurement below" };
    m.router_filter = .{ .absent = "stated, and overwritten by the measurement below" };
    applyRouter(arena, &m, report);
    const rows = try rowsFor(arena, m);
    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "router network").?.state);
    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "router filter").?.state);
}

test "a kernel that has no module names the call and the modprobe line, and one that refused does not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqual(Answer.absent, networkAnswer(error.KernelModuleMissing));
    try testing.expectEqual(Answer.absent, filterAnswer(error.KernelModuleMissing));
    for ([_]chock_net.netns.Error{ error.NotPermitted, error.Refused, error.ExchangeFailed }) |err| {
        try testing.expectEqual(Answer.refused, networkAnswer(err));
    }
    for ([_]chock_net.nftables.Error{ error.NotPermitted, error.Refused, error.ExchangeFailed }) |err| {
        try testing.expectEqual(Answer.refused, filterAnswer(err));
    }

    var m = healthy();
    applyRouter(arena, &m, .{
        .namespaces = .ok,
        .router_network = .ok,
        .router_filter = .absent,
        .router_filter_step = @backingInt(chock_net.nftables.Step.relay_rule) + 1,
    });
    const rows = try rowsFor(arena, m);

    const filter = rowNamed(rows, "router filter").?;
    try testing.expectEqual(ui.Layer.State.unsupported, filter.state);
    try testing.expectEqualStrings("BLOCKED", wordFor(filter));
    try testing.expect(filter.blocks);
    try testing.expect(std.mem.indexOf(u8, filter.means, "relay_rule") != null);
    if (chock_net.filter_modules.len != 0) {
        try testing.expect(std.mem.indexOf(u8, filter.fix, "modprobe") != null);
        try testing.expect(std.mem.indexOf(u8, filter.fix, chock_net.filter_modules) != null);
        for ([_][]const u8{
            "nf_tables",
            "nf_nat",
            "nft_chain_nat",
            "nft_redir",
            "nft_reject",
            "nf_conntrack",
        }) |module| {
            try testing.expect(std.mem.indexOf(u8, filter.fix, module) != null);
        }
    }
    try testing.expectEqual(ui.Layer.State.on, rowNamed(rows, "router network").?.state);

    var no_dummy = healthy();
    applyRouter(arena, &no_dummy, .{
        .namespaces = .ok,
        .router_network = .absent,
        .router_network_step = @backingInt(chock_net.netns.Step.dummy_create) + 1,
    });
    const dummy_rows = try rowsFor(arena, no_dummy);
    const network = rowNamed(dummy_rows, "router network").?;
    try testing.expect(std.mem.indexOf(u8, network.means, "dummy_create") != null);
    if (chock_net.network_modules.len != 0) {
        try testing.expect(std.mem.indexOf(u8, network.fix, "modprobe") != null);
        try testing.expect(std.mem.indexOf(
            u8,
            network.fix,
            chock_net.network_modules,
        ) != null);
        try testing.expect(std.mem.indexOf(u8, network.fix, "nft_redir") == null);
    }
    const never = rowNamed(dummy_rows, "router filter").?;
    try testing.expect(std.mem.indexOf(u8, never.means, "did not come up") != null);
    try testing.expect(std.mem.indexOf(u8, never.fix, "modprobe") == null);

    var refused = healthy();
    applyRouter(arena, &refused, .{
        .namespaces = .ok,
        .router_network = .refused,
        .router_network_step = @backingInt(chock_net.netns.Step.route4_add) + 1,
    });
    const refused_rows = try rowsFor(arena, refused);
    const row = rowNamed(refused_rows, "router network").?;
    try testing.expectEqual(ui.Layer.State.unavailable, row.state);
    try testing.expect(std.mem.indexOf(u8, row.means, "route4_add") != null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "modprobe") == null);
    try testing.expect(std.mem.indexOf(u8, row.fix, "worth reporting") != null);
}

test "a host whose resolv.conf is a link starts a routed sandbox, and the row says the sandbox owns /etc" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(testing.io, &root_buffer)];

    try testing.expectEqual(
        ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .{ .host = 9 }, root),
    );

    try tmp.dir.createDir(testing.io, "etc", .default_dir);
    try tmp.dir.symLink(
        testing.io,
        "../run/systemd/resolve/stub-resolv.conf",
        "etc/resolv.conf",
        .{},
    );
    try testing.expectEqual(
        if (chock_net.resolver_substitutions.len != 0)
            ResolverFiles.owned
        else
            ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .{ .host = 9 }, root),
    );

    var linked = healthy();
    linked.toolchain = .{ .host = 9 };
    linked.resolver_files = .owned;
    const row = rowNamed(try rowsFor(arena, linked), resolver_files_name).?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expect(!row.blocks);
    try testing.expect(std.mem.indexOf(u8, row.means, "overlay") != null);

    try tmp.dir.deleteFile(testing.io, "etc/resolv.conf");
    try testing.expectEqual(
        if (chock_net.resolver_substitutions.len != 0)
            ResolverFiles.owned
        else
            ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .{ .host = 9 }, root),
    );

    const refused = rowNamed(try rowsFor(arena, noOverlayHost()), resolver_files_name).?;
    try testing.expectEqual(ui.Layer.State.unavailable, refused.state);
    try testing.expect(refused.blocks);
    try testing.expectEqualStrings("BLOCKED", wordFor(refused));
    try testing.expect(std.mem.indexOf(u8, refused.means, "overlay") != null);
    try testing.expect(std.mem.indexOf(u8, refused.fix, "5.11") != null);
    try testing.expect(std.mem.indexOf(u8, refused.fix, "dev shell") != null);
    try testing.expect(std.mem.indexOf(u8, refused.fix, "container image") != null);

    try tmp.dir.symLink(testing.io, "../run/systemd/resolve/stub-resolv.conf", "etc/resolv.conf", .{});
    try tmp.dir.createDir(testing.io, "nix", .default_dir);
    try tmp.dir.createDir(testing.io, "nix/store", .default_dir);
    try testing.expectEqual(
        ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .{ .host = 9 }, root),
    );
}

test "a toolchain that puts no host /etc in the sandbox is never blocked by the host's own" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(testing.io, &root_buffer)];
    try tmp.dir.createDir(testing.io, "etc", .default_dir);
    try tmp.dir.symLink(testing.io, "../run/systemd/resolve/stub-resolv.conf", "etc/resolv.conf", .{});

    try testing.expectEqual(
        ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .dev_shell, root),
    );
    try testing.expectEqual(
        ResolverFiles.made_inside,
        measureResolverFiles(testing.io, .none, root),
    );

    const measured = measureResolverFiles(testing.io, .{ .image = "docker.io/library/alpine:3.20" }, root);
    try testing.expectEqualStrings("docker.io/library/alpine:3.20", measured.from_image);

    var m = healthy();
    m.resolver_files = measured;
    const rows = try rowsFor(arena, m);
    const row = rowNamed(rows, resolver_files_name).?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expect(!row.blocks);
    try testing.expect(std.mem.indexOf(u8, row.means, "alpine:3.20") != null);
    try testing.expect(std.mem.indexOf(u8, row.means, "nothing here unpacked one") != null);
}

test "a build whose driver isolates no network gets none of the three router rows" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var m = healthy();
    try testing.expect(rowNamed(try rowsFor(arena, m), "router network") != null);

    m.driver.remove(.network_isolated);
    const rows = try rowsFor(arena, m);
    for ([_][]const u8{ "router network", "router filter", resolver_files_name }) |name| {
        try testing.expectEqual(@as(?Row, null), rowNamed(rows, name));
    }
    try testing.expect(rowNamed(rows, "landlock") != null);
    try testing.expect(rowNamed(rows, "net namespace") != null);
}

test "a machine that cannot route says so in its exit code, because every tool call takes a filtered network" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var no_modules = healthy();
    applyRouter(arena, &no_modules, .{
        .namespaces = .ok,
        .router_network = .ok,
        .router_filter = .absent,
        .router_filter_step = @backingInt(chock_net.nftables.Step.batch_begin) + 1,
    });
    const rows = try rowsFor(arena, no_modules);
    try testing.expectEqual(Verdict.blocked, verdictFor(rows));
    try testing.expectEqual(@as(u8, 2), exitFor(verdictFor(rows)).code());
    try testing.expectEqual(@as(usize, 1), countBlocking(rows));

    const linked_rows = try rowsFor(arena, noOverlayHost());
    try testing.expectEqual(Verdict.blocked, verdictFor(linked_rows));
    try testing.expectEqual(@as(u8, 2), exitFor(verdictFor(linked_rows)).code());

    try testing.expectEqual(Verdict.ready, verdictFor(try rowsFor(arena, healthy())));
    try testing.expectEqual(@as(u8, 0), exitFor(.ready).code());
}

test "the three router rows are sandbox layers and are printed under that heading" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const rows = try rowsFor(arena, healthy());
    for ([_][]const u8{ "router network", "router filter", resolver_files_name }) |name| {
        try testing.expect(!isFirstRunRow(rowNamed(rows, name).?));
    }

    var seen: usize = 0;
    var net_namespace: usize = 0;
    var landlock: usize = 0;
    var first_router: usize = 0;
    for (rows, 0..) |row, index| {
        if (std.mem.eql(u8, row.name, "net namespace")) net_namespace = index;
        if (std.mem.eql(u8, row.name, "landlock")) landlock = index;
        if (std.mem.eql(u8, row.name, "router network")) {
            first_router = index;
            seen += 1;
        }
        if (std.mem.eql(u8, row.name, "router filter")) seen += 1;
        if (std.mem.eql(u8, row.name, resolver_files_name)) seen += 1;
    }
    try testing.expectEqual(@as(usize, 3), seen);
    try testing.expectEqual(net_namespace + 1, first_router);
    try testing.expectEqual(first_router + 3, landlock);
}

test "an org ceiling is reported, and an installation with no bundle adds no row" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var capped = healthy();
    capped.org_ceilings = &.{
        "a session of this installation may spend at most 5 USD",
        "a spawn tree of this installation reaches at most 3 deep and 2 wide",
    };
    const rows = try rowsFor(arena, capped);

    var found: usize = 0;
    for (rows) |row| {
        if (!std.mem.eql(u8, row.name, org_ceiling_name)) continue;
        try testing.expectEqual(ui.Layer.State.on, row.state);
        try testing.expectEqualStrings("", row.fix);
        try testing.expect(!row.blocks);
        found += 1;
    }
    try testing.expectEqual(@as(usize, 2), found);
    try testing.expectEqual(Verdict.ready, verdictFor(rows));

    const plain = try rowsFor(arena, healthy());
    for (plain) |row| {
        try testing.expect(!std.mem.eql(u8, row.name, org_ceiling_name));
    }
}

test "device passthrough is a fact this build's driver can act on, and a build with none gets no row" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var on = healthy();
    on.device_passthrough = true;
    const rows_on = try rowsFor(arena, on);
    const row = rowNamed(rows_on, "device passthrough").?;
    try testing.expectEqual(ui.Layer.State.on, row.state);
    try testing.expectEqualStrings("", row.fix);
    try testing.expect(!row.blocks);
    try testing.expectEqual(Verdict.ready, verdictFor(rows_on));

    var off = healthy();
    off.device_passthrough = false;
    const rows_off = try rowsFor(arena, off);
    try testing.expectEqual(@as(?Row, null), rowNamed(rows_off, "device passthrough"));
}
