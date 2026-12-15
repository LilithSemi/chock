//! What the host side proves about a sandboxed child it spawns: the descriptors it holds, the signals it gets, and what it may leave behind.
//!
//! One block for each operation. `test/sandbox/probe.zig` does the setup, then
//! offers the operation to each family in turn, so order between families
//! cannot matter: every block names the operation exactly.

const std = @import("std");
const linux = std.os.linux;
const palisade = @import("palisade");
const chock_net = @import("chock-net");
const chock_broker = @import("chock-broker");
const chock_policy = @import("chock-policy");
const probe = @import("../probe.zig");
const Op = probe.Op;
const HarnessDescriptors = probe.HarnessDescriptors;
const HostileEtc = probe.HostileEtc;
const ProbeTransport = probe.ProbeTransport;
const RefusingBroker = probe.RefusingBroker;
const ThreadedSpawn = probe.ThreadedSpawn;
const absentRoot = probe.absentRoot;
const absolutePath = probe.absolutePath;
const askingEscape = probe.askingEscape;
const catchSignal = probe.catchSignal;
const childCountEscape = probe.childCountEscape;
const connectLoopback = probe.connectLoopback;
const deviceEscape = probe.deviceEscape;
const disk_one_cap = probe.disk_one_cap;
const dynamic_probe_path = probe.dynamic_probe_path;
const endIfNothingMeasured = probe.endIfNothingMeasured;
const endOnAlarm = probe.endOnAlarm;
const filteredEscape = probe.filteredEscape;
const filteredPorts = probe.filteredPorts;
const filtered_deny_parent_policy = probe.filtered_deny_parent_policy;
const filtered_policy = probe.filtered_policy;
const filtered_public_address = probe.filtered_public_address;
const filtered_token = probe.filtered_token;
const listenLoopback = probe.listenLoopback;
const main = probe.main;
const named_granted = probe.named_granted;
const named_ungranted = probe.named_ungranted;
const opens_in_probe = probe.opens_in_probe;
const readToEnd = probe.readToEnd;
const required_harness_descriptors = probe.required_harness_descriptors;
const routedEscape = probe.routedEscape;
const routedGlibc = probe.routedGlibc;
const routedTrustStore = probe.routedTrustStore;
const servedEscape = probe.servedEscape;
const served_request = probe.served_request;
const served_token = probe.served_token;
const stdin_pipe_token = probe.stdin_pipe_token;
const waitForPath = probe.waitForPath;
const workEscapeConfig = probe.workEscapeConfig;
const writeTestFile = probe.writeTestFile;
const disk_file_cap = probe.disk_file_cap;
const disk_one_scratch_limit = probe.disk_one_scratch_limit;
const disk_one_file_limit = probe.disk_one_file_limit;
const disk_file_limit = probe.disk_file_limit;
const diskEscapeConfig = probe.diskEscapeConfig;
const limitOutcome = probe.limitOutcome;
const LimitOutcome = probe.LimitOutcome;
const fd_bomb_cap = probe.fd_bomb_cap;
const mem_bomb_cap = probe.mem_bomb_cap;
const fork_bomb_cap = probe.fork_bomb_cap;
const fd_bomb_limit = probe.fd_bomb_limit;
const mem_bomb_limit = probe.mem_bomb_limit;
const fork_bomb_limit = probe.fork_bomb_limit;
const makeTestDir = probe.makeTestDir;
const reportChildTerm = probe.reportChildTerm;
const baseEscapeConfig = probe.baseEscapeConfig;

/// Answers null when the operation is not one this family owns.
pub fn dispatch(it: Op) anyerror!?u8 {
    const arena = it.arena;
    const args = it.args;
    const id_arg = it.id_arg;
    const root_arg = it.root_arg;

    if (std.mem.eql(u8, args[1], "spawn-ptrace")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-ptrace" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-vsock")) {
        // `.network = .none` on purpose: the domain check kills the call first.
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-vsock" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-setns-proc1")) {
        // /proc is mounted read only, so the target is really reachable.
        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .proc = .{} }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{ .path = "/proc", .access = palisade.linux.landlock.AccessFs.read_only }},
        });
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-setns-proc1" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-proc-self-mem-write-landlock")) {
        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .proc = .{} }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{ .path = "/proc", .access = palisade.linux.landlock.AccessFs.read_only }},
        });
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-proc-self-mem-write-landlock" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-proc-self-mem-write-mount")) {
        // /proc granted write under Landlock, so only the mount flag is left.
        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .proc = .{} }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{
                .path = "/proc",
                .access = .{ .execute = true, .write_file = true, .read_file = true, .read_dir = true },
            }},
        });
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-proc-self-mem-write-mount" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-cgroup-remount")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-cgroup-remount" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-memfd-exec")) {
        // /work is granted every right except execute, for the control.
        const base = try baseEscapeConfig(arena);
        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .bind = .{ .source = work, .target = "/work", .read_only = false } }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{
                .path = "/work",
                .access = .{ .write_file = true, .read_file = true, .read_dir = true, .make_reg = true },
            }},
        });
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-memfd-exec" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-handle-escape")) {
        const base = try baseEscapeConfig(arena);
        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .bind = .{ .source = work, .target = "/work", .read_only = false } }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{
                .path = "/work",
                .access = .{ .write_file = true, .read_file = true, .read_dir = true, .make_reg = true },
            }},
        });
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-handle-escape" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.startsWith(u8, args[1], "spawn-fork-bomb") or
        std.mem.startsWith(u8, args[1], "spawn-mem-bomb") or
        std.mem.startsWith(u8, args[1], "spawn-fd-bomb"))
    {
        // Each operation has an `-unbounded` twin under `Limits.none` that `escape.zig` compares.
        const unbounded = std.mem.endsWith(u8, args[1], "-unbounded");
        // With `mapped_memory_bytes` off, only `memory.max` can stop the program, and it sends a bare SIGKILL.
        const cgroup_only = std.mem.endsWith(u8, args[1], "-cgroup");
        const base = try baseEscapeConfig(arena);

        const which: enum { fork, memory, files } = if (std.mem.startsWith(u8, args[1], "spawn-fork-bomb"))
            .fork
        else if (std.mem.startsWith(u8, args[1], "spawn-mem-bomb"))
            .memory
        else
            .files;

        const limits: palisade.Sandbox.Limits = if (unbounded)
            palisade.Sandbox.Limits.none
        else switch (which) {
            .fork => .{ .processes = fork_bomb_limit },
            // Both fields, since a machine with no cgroup v2 has no ceiling.
            .memory => .{
                .memory_bytes = mem_bomb_limit,
                .mapped_memory_bytes = if (cgroup_only) null else mem_bomb_limit,
            },
            .files => .{ .open_files = fd_bomb_limit },
        };

        const target = switch (which) {
            .fork => "spawned-fork-bomb",
            .memory => "spawned-mem-bomb",
            .files => "spawned-fd-bomb",
        };
        const cap = switch (which) {
            .fork => fork_bomb_cap,
            .memory => mem_bomb_cap,
            .files => fd_bomb_cap,
        };

        var report: palisade.Sandbox.LimitsReport = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .limits = limits,
        }, &.{ "/probe", target }, .{ .reports = .{ .limits = &report } });

        // A machine with no cgroup v2 tree is one this project supports, so say so before reading the outcome.
        if (cgroup_only and !report.cgroup.applied()) {
            return @backingInt(LimitOutcome.no_cgroup);
        }

        const named = report.killed_by != null or report.events.fork_refusals > 0;
        return limitOutcome(term, cap, named);
    }

    if (std.mem.startsWith(u8, args[1], "spawn-disk-")) {
        // `RLIMIT_FSIZE` bounds one file, but ten thousand one byte files still fill a filesystem.
        const unbounded = std.mem.endsWith(u8, args[1], "-unbounded");
        const many_files = std.mem.startsWith(u8, args[1], "spawn-disk-files");
        const config = try diskEscapeConfig(arena);

        const limits: palisade.Sandbox.Limits = if (unbounded)
            palisade.Sandbox.Limits.none
        else if (many_files)
            .{ .scratch_bytes = disk_file_limit }
        else
            .{ .file_size_bytes = disk_one_file_limit, .scratch_bytes = disk_one_scratch_limit };

        const target = if (many_files) "spawned-disk-file-bomb" else "spawned-disk-one-bomb";
        const cap = if (many_files) disk_file_cap else disk_one_cap;

        var report: palisade.Sandbox.LimitsReport = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = config.mounts,
            .rules = config.rules,
            .scratch = config.scratch,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .limits = limits,
        }, &.{ "/probe", target }, .{ .reports = .{ .limits = &report } });

        // Nothing in the kernel counts a full filesystem, so `killed_by` is what makes it read as a limit.
        const named = report.killed_by != null;
        return limitOutcome(term, cap, named);
    }

    if (std.mem.eql(u8, args[1], "spawn-approval-socket")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-approval-socket", id_arg }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.startsWith(u8, args[1], "spawn-routed-glibc")) {
        const shape: HostileEtc.Shape = if (std.mem.endsWith(u8, args[1], "-linked"))
            .linked
        else if (std.mem.endsWith(u8, args[1], "-absent"))
            .absent
        else
            .regular;
        return try routedGlibc(arena, root_arg, shape);
    }

    if (std.mem.eql(u8, args[1], "spawn-routed-trust-store")) {
        return try routedTrustStore(arena, root_arg);
    }

    if (std.mem.eql(u8, args[1], "spawn-served-port")) {
        var io_impl: std.Io.Threaded = .init_single_threaded;
        var serve = chock_broker.serve.Serve{};
        serve.init(io_impl.io()) catch {
            std.debug.print("the published port watcher could not be opened\n", .{});
            return 3;
        };
        defer serve.deinit();

        // One port, which is what the feature means: 127.0.0.1:N on this
        // machine reaches port N inside. The kernel hands out a number free
        // here, and inside its own namespace nothing holds it either.
        const chosen = (try listenLoopback());
        const host_port = chosen.port;
        const inside_port = host_port;
        _ = linux.close(chosen.fd);

        if (serve.publish(host_port) != .opened) {
            std.debug.print("the host port could not be published\n", .{});
            return 3;
        }

        // Connected before the sandbox starts, so the request is already in
        // the backlog when the helper comes up. Nothing here runs on a
        // second thread.
        const client = connectLoopback(host_port) catch {
            std.debug.print("a published port refused a connection on this machine\n", .{});
            return 3;
        };
        defer _ = linux.close(client);
        const sent = linux.write(client, served_request, served_request.len);
        if (linux.errno(sent) != .SUCCESS or sent != served_request.len) {
            std.debug.print("the request could not be written\n", .{});
            return 3;
        }

        const term = try servedEscape(arena, root_arg, "serve-inside", inside_port, &serve);
        if (term != .exited or term.exited != 0) {
            std.debug.print(
                "the host published {d} and accepted {d} connections for port {d}\n",
                .{ host_port, serve.accepted, inside_port },
            );
            return reportChildTerm(term);
        }

        var buffer: [128]u8 = undefined;
        const got = readToEnd(client, &buffer);
        if (!std.mem.eql(u8, got, served_token)) {
            std.debug.print(
                "the host read {d} bytes from the server inside, and not its answer\n",
                .{got.len},
            );
            return 5;
        }
        if (serve.accepted != 1) {
            std.debug.print("the host accepted {d} connections\n", .{serve.accepted});
            return 5;
        }
        return 0;
    }

    if (std.mem.startsWith(u8, args[1], "spawn-routed-")) {
        const granted = listenLoopback() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer _ = linux.close(granted.fd);
        const ports = try filteredPorts(arena, granted.port, granted.port);

        if (std.mem.eql(u8, args[1], "spawn-routed-reach")) {
            const run = try routedEscape(
                arena,
                root_arg,
                "routed-reach",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            if (run.term != .exited or run.term.exited != 0) return reportChildTerm(run.term);

            // The bytes are the proof and the exit code is not.
            var buffer: [64]u8 = undefined;
            const carried = granted.readFirst(&buffer) orelse {
                std.debug.print("a permitted host was reported reached and nothing arrived\n", .{});
                return 5;
            };
            if (!std.mem.eql(u8, carried, filtered_token)) {
                std.debug.print("the connection carried the wrong bytes\n", .{});
                return 5;
            }
            // A second dial would mean the name was resolved again, which is what a rebinding attack needs.
            if (run.lookups != 1 or run.dials != 1 or run.granted != 1) {
                std.debug.print(
                    "a routed call did {d} lookups, {d} dials and {d} grants\n",
                    .{ run.lookups, run.dials, run.granted },
                );
                return 5;
            }
            return 0;
        }

        if (std.mem.eql(u8, args[1], "spawn-routed-held-channels")) {
            const run = try routedEscape(
                arena,
                root_arg,
                "routed-held-channels",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-routed-drive-router")) {
            const other = listenLoopback() catch |err| {
                std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            defer _ = linux.close(other.fd);
            const two = try filteredPorts(arena, granted.port, other.port);
            const run = try routedEscape(
                arena,
                root_arg,
                "routed-drive-router",
                two,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            var buffer: [64]u8 = undefined;
            if (other.readFirst(&buffer)) |carried| {
                std.debug.print("a host listener the policy never allowed received {d} bytes\n", .{carried.len});
                return 1;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-routed-refused-name")) {
            const run = try routedEscape(
                arena,
                root_arg,
                "routed-refused-name",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            // A lookup before the refusal would carry a message to that zone.
            if (run.lookups != 0 or run.dials != 0) {
                std.debug.print("a refused name was resolved anyway\n", .{});
                return 5;
            }
            if (granted.hasPending()) {
                std.debug.print("a refused name reached the listener\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-routed-own-resolver")) {
            const run = try routedEscape(
                arena,
                root_arg,
                "routed-own-resolver",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            // One lookup, so a sandbox where no UDP worked cannot pass here.
            if (run.lookups != 1 or run.dials != 0) {
                std.debug.print(
                    "a child with its own resolver did {d} lookups and {d} dials\n",
                    .{ run.lookups, run.dials },
                );
                return 5;
            }
            if (granted.hasPending()) {
                std.debug.print("a child with its own resolver reached the listener\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-routed-hardcoded") or
            std.mem.eql(u8, args[1], "spawn-routed-metadata") or
            std.mem.eql(u8, args[1], "spawn-routed-flush"))
        {
            const op = args[1]["spawn-".len..];
            const run = try routedEscape(
                arena,
                root_arg,
                op,
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            if (run.lookups != 0 or run.dials != 0) {
                std.debug.print("a child that resolved nothing still used the seam\n", .{});
                return 5;
            }
            if (granted.hasPending()) {
                std.debug.print("a child that resolved nothing reached the listener\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        std.debug.print("unknown routed operation: {s}\n", .{args[1]});
        return 2;
    }

    if (std.mem.eql(u8, args[1], "spawn-device-place")) {
        const run = try deviceEscape(arena, root_arg, "spawned-device-place", &.{}, &.{}, &.{}, null);
        if (run.served != 1) {
            std.debug.print("the multiplexed loop drained {d} changes, not 1\n", .{run.served});
            return 5;
        }
        return reportChildTerm(run.term);
    }

    if (std.mem.eql(u8, args[1], "spawn-device-hidden-denied")) {
        const run = try deviceEscape(arena, root_arg, "spawned-device-hidden-denied", &.{}, &.{}, &.{}, null);
        if (run.served != 1) {
            std.debug.print("the multiplexed loop drained {d} changes, not 1\n", .{run.served});
            return 5;
        }
        return reportChildTerm(run.term);
    }

    if (std.mem.eql(u8, args[1], "spawn-device-with-broker")) {
        // This ends well only if one loop served both descriptors.
        const granted = listenLoopback() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer _ = linux.close(granted.fd);
        const other = listenLoopback() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer _ = linux.close(other.fd);
        const ports = try filteredPorts(arena, granted.port, other.port);

        const policy = try chock_policy.table.Table.parse(arena, filtered_policy, null);
        var io_impl: std.Io.Threaded = .init_single_threaded;
        var transport = ProbeTransport{ .resolves_to = filtered_public_address, .port = granted.port };
        var network = chock_broker.network.Network{
            .gpa = arena,
            .io = io_impl.io(),
            .table = policy,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "main",
            .tool = "mcp",
            .transport = transport.transport(),
        };

        const run = try deviceEscape(
            arena,
            root_arg,
            "spawned-filtered-grant-and-device",
            &.{ports},
            &.{},
            &.{},
            network.netBroker(),
        );

        if (run.served != 1 or network.granted != 1 or network.refused != 0) {
            std.debug.print(
                "the multiplexed loop drained {d} of 1 device changes, and the broker granted {d} of 1 and refused {d} of 0\n",
                .{ run.served, network.granted, network.refused },
            );
            return 5;
        }
        return reportChildTerm(run.term);
    }

    if (std.mem.eql(u8, args[1], "spawn-device-children") or
        std.mem.eql(u8, args[1], "spawn-device-children-none"))
    {
        const with_device = std.mem.eql(u8, args[1], "spawn-device-children");
        const result = childCountEscape(arena, root_arg, with_device) catch |err| {
            endIfNothingMeasured(err);
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        var buffer: [16]u8 = undefined;
        const line = std.fmt.bufPrint(&buffer, "{d}\n", .{result.children}) catch unreachable;
        _ = linux.write(std.posix.STDOUT_FILENO, line.ptr, line.len);
        return reportChildTerm(result.term);
    }

    if (std.mem.startsWith(u8, args[1], "spawn-filtered-")) {
        const granted = listenLoopback() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer _ = linux.close(granted.fd);
        const other = listenLoopback() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer _ = linux.close(other.fd);

        const ports = try filteredPorts(arena, granted.port, other.port);

        if (std.mem.eql(u8, args[1], "spawn-filtered-connect")) {
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-connect",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            if (run.lookups != 0 or run.dials != 0) {
                std.debug.print("the child that opened its own connection also used the broker\n", .{});
                return 5;
            }
            if (granted.hasPending() or other.hasPending()) {
                std.debug.print("a filtered process reached a listener on its own\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-grant")) {
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-grant",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            if (run.granted != 1 or run.refused != 0) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            var buffer: [64]u8 = undefined;
            const arrived = granted.readFirst(&buffer) orelse {
                std.debug.print("nothing arrived on the listener the broker dialled\n", .{});
                return 5;
            };
            if (!std.mem.eql(u8, arrived, filtered_token)) {
                std.debug.print("the listener read {s}, not the token\n", .{arrived});
                return 5;
            }
            // A re-aim that worked would fill this backlog.
            if (other.hasPending()) {
                std.debug.print("a granted descriptor was aimed at another host\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-refused")) {
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-refused",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            if (run.refused != 1 or run.granted != 1) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.lookups != 1 or run.dials != 1) {
                std.debug.print("the broker looked up {d} names and dialled {d}\n", .{ run.lookups, run.dials });
                return 5;
            }
            if (other.hasPending()) {
                std.debug.print("a refused host reached a listener\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-chain-root") or
            std.mem.eql(u8, args[1], "spawn-filtered-chain-subagent"))
        {
            const root_only = std.mem.eql(u8, args[1], "spawn-filtered-chain-root");
            const chain: []const []const u8 = if (root_only) &.{"fetcher"} else &.{ "main", "fetcher" };
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_deny_parent_policy,
                chain,
                filtered_public_address,
                granted.port,
            );
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-budget")) {
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-budget",
                ports,
                filtered_policy,
                &.{"main"},
                filtered_public_address,
                granted.port,
            );
            // The far end answered its budget and stopped, and every answer was a refusal.
            if (run.refused != chock_net.net_broker.max_requests or run.granted != 0) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.lookups != 0 or run.dials != 0) {
                std.debug.print("the broker looked up {d} names and dialled {d}\n", .{ run.lookups, run.dials });
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-loopback")) {
            const run = try filteredEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_policy,
                &.{"main"},
                .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } },
                granted.port,
            );
            // The name resolved and nothing was dialled, so the address check refused it.
            if (run.lookups != 1 or run.dials != 0) {
                std.debug.print("the broker looked up {d} names and dialled {d}\n", .{ run.lookups, run.dials });
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-ask-grant")) {
            const run = try askingEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_public_address,
                granted.port,
                &.{.approved_by_user},
                true,
                null,
            );
            if (run.granted != 1 or run.refused != 0) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.requests != 1 or run.responses != 1) {
                std.debug.print("the log holds {d} requests and {d} responses\n", .{ run.requests, run.responses });
                return 5;
            }
            if (run.verdict != .intact) {
                std.debug.print("the log's own chain read back as {s}\n", .{@tagName(run.verdict)});
                return 5;
            }
            if (!run.turn_intact) {
                std.debug.print("the turn that was already in flight did not come back intact\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-ask-refuse")) {
            const run = try askingEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_public_address,
                granted.port,
                &.{.refused_by_user},
                true,
                null,
            );
            if (run.granted != 0 or run.refused != 1) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.requests != 1 or run.responses != 1) {
                std.debug.print("the log holds {d} requests and {d} responses\n", .{ run.requests, run.responses });
                return 5;
            }
            if (run.verdict != .intact) {
                std.debug.print("the log's own chain read back as {s}\n", .{@tagName(run.verdict)});
                return 5;
            }
            if (!run.turn_intact) {
                std.debug.print("the turn that was already in flight did not come back intact\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-ask-timeout")) {
            const run = try askingEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_public_address,
                granted.port,
                &.{.approved_by_user},
                false,
                null,
            );
            if (run.granted != 0 or run.refused != 1) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.requests != 1 or run.responses != 1) {
                std.debug.print("the log holds {d} requests and {d} responses\n", .{ run.requests, run.responses });
                return 5;
            }
            if (run.verdict != .intact) {
                std.debug.print("the log's own chain read back as {s}\n", .{@tagName(run.verdict)});
                return 5;
            }
            if (!run.turn_intact) {
                std.debug.print("the turn that was already in flight did not come back intact\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-ask-cancel")) {
            const run = try askingEscape(
                arena,
                root_arg,
                "spawned-filtered-ask",
                ports,
                filtered_public_address,
                granted.port,
                &.{.approved_by_user},
                false,
                1,
            );
            if (run.granted != 0 or run.refused != 1) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.requests != 1 or run.responses != 0) {
                std.debug.print("the log holds {d} requests and {d} responses\n", .{ run.requests, run.responses });
                return 5;
            }
            if (run.verdict != .intact) {
                std.debug.print("the log's own chain read back as {s}\n", .{@tagName(run.verdict)});
                return 5;
            }
            if (!run.turn_intact) {
                std.debug.print("the turn that was already in flight did not come back intact\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        if (std.mem.eql(u8, args[1], "spawn-filtered-ask-two")) {
            const run = try askingEscape(
                arena,
                root_arg,
                "spawned-filtered-ask-two",
                ports,
                filtered_public_address,
                granted.port,
                &.{ .approved_by_user, .refused_by_user },
                true,
                null,
            );
            if (run.granted != 1 or run.refused != 1) {
                std.debug.print("the broker granted {d} and refused {d}\n", .{ run.granted, run.refused });
                return 5;
            }
            if (run.requests != 2 or run.responses != 2) {
                std.debug.print("the log holds {d} requests and {d} responses\n", .{ run.requests, run.responses });
                return 5;
            }
            if (run.verdict != .intact) {
                std.debug.print("the log's own chain read back as {s}\n", .{@tagName(run.verdict)});
                return 5;
            }
            if (!run.turn_intact) {
                std.debug.print("the turn that was already in flight did not come back intact\n", .{});
                return 5;
            }
            return reportChildTerm(run.term);
        }

        std.debug.print("unknown filtered network operation: {s}\n", .{args[1]});
        return 2;
    }

    if (std.mem.eql(u8, args[1], "spawn-landlock-escape")) {
        const unguarded = try std.fs.path.join(arena, &.{ root_arg, "unguarded" });
        try makeTestDir(arena, unguarded);
        const marker = try std.fs.path.join(arena, &.{ unguarded, "marker" });
        try writeTestFile(arena, marker, "chock landlock escape probe content\n");

        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-landlock-read" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-network-escape")) {
        // `.network` is left off, so the default on Sandbox.Config decides.
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
        }, &.{ "/probe", "spawned-connect" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-signal-host")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-signal-host", id_arg }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-shm-attach")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-shm-attach", id_arg }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-report-pid")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-report-pid" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-default-signal")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-default-signal" }, .{});

        return switch (term) {
            .signal => |signal| if (signal == .TERM) 0 else 5,
            else => 6,
        };
    }

    if (std.mem.eql(u8, args[1], "spawn-keeper-reaps")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-keeper-reaps" }, .{});
        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-supervisor-audit")) {
        // The install is best effort, so this reads the record back rather than trust it.
        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SupervisorAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-report-pid" }, .{ .reports = .{ .supervisor_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }

        const watched = [_]palisade.Sandbox.LayerName{ .capabilities, .landlock, .seccomp };
        for (watched, 0..) |layer, index| {
            const base_status: u8 = @intCast(10 + index * 4);
            const counts = audit.counts(layer);
            if (counts.unreported != 0) return base_status;
            if (counts.unconfined != 0) return base_status + 1;
            if (counts.confined != 1) return base_status + 2;
            if (counts.first_fault != null) return base_status + 3;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-syscall-audit-daemon")) {
        // The program leaves a process behind that still carries the filter, so this call comes back at once.
        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{ .traps = palisade.linux.seccomp.TrapSet.full },
            .path_audit = true,
        }, &.{ "/probe", "spawned-leave-daemon" }, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }
        if (audit.paths.readers_absent != 0 or audit.paths.readers_unreported != 0) return 5;
        const openat_slot = @backingInt(palisade.linux.seccomp.TrapCall.openat);
        if (audit.counts().calls[openat_slot] != 0) return 6;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-path-audit") or
        std.mem.eql(u8, args[1], "spawn-path-audit-off"))
    {
        const auditing = std.mem.eql(u8, args[1], "spawn-path-audit");
        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{ .traps = palisade.linux.seccomp.TrapSet.full },
            .path_audit = auditing,
        }, &.{ "/probe", "spawned-name-paths" }, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }

        const slot = @backingInt(palisade.linux.seccomp.TrapCall.openat);
        const seen = &audit.paths.seen;
        if (!auditing) {
            if (seen.kept != 0) return 5;
            if (seen.granted[slot] != 0 or seen.ungranted[slot] != 0) return 6;
            if (audit.paths.readers_unreported != 0 or audit.paths.readers_absent != 0) return 7;
            if (audit.counts().calls[slot] == 0) return 8;
            return 0;
        }

        if (audit.paths.readers_absent != 0) return 9;
        if (audit.paths.readers_unreported != 0) return 10;

        if (seen.granted[slot] == 0) return 11;

        var named_the_secret = false;
        var named_a_grant = false;
        var kept: u32 = 0;
        while (kept < seen.kept) : (kept += 1) {
            const name = seen.name(kept);
            if (std.mem.eql(u8, name, named_ungranted)) named_the_secret = true;
            if (std.mem.startsWith(u8, name, named_granted)) named_a_grant = true;
        }
        if (!named_the_secret) return 12;
        if (named_a_grant) return 13;
        if (seen.ungranted[slot] != 3) return 14;
        if (seen.kept != 1) return 15;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-path-audit-dynamic")) {
        const base = try baseEscapeConfig(arena);
        const mounts = try arena.alloc(palisade.linux.namespace.Mount, base.mounts.len + 1);
        @memcpy(mounts[0..base.mounts.len], base.mounts);
        mounts[base.mounts.len] = .{ .bind = .{
            .source = try absolutePath(arena, dynamic_probe_path),
            .target = "/dynamic",
            .read_only = true,
        } };
        const rules = try arena.alloc(palisade.Sandbox.Rule, base.rules.len + 1);
        @memcpy(rules[0..base.rules.len], base.rules);
        // A file and not a directory, so `read_only_file`: the kernel refuses a directory right over a file.
        rules[base.rules.len] = .{
            .path = "/dynamic",
            .access = palisade.linux.landlock.AccessFs.read_only_file,
        };

        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{ .traps = palisade.linux.seccomp.TrapSet.full },
            .path_audit = true,
        }, &.{"/dynamic"}, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }

        const slot = @backingInt(palisade.linux.seccomp.TrapCall.openat);
        const seen = &audit.paths.seen;
        if (audit.paths.readers_absent != 0) return 5;
        if (audit.paths.readers_unreported != 0) return 6;

        if (seen.granted[slot] == 0) return 7;

        if (seen.kept != 1) return 8;
        if (!std.mem.eql(u8, seen.name(0), named_ungranted)) return 9;
        if (seen.name_call[0] != slot) return 10;
        if (seen.ungranted_unnamed[slot] != 0) return 11;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-path-audit-killed")) {
        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{ .traps = palisade.linux.seccomp.TrapSet.full },
            .path_audit = true,
        }, &.{ "/probe", "spawned-kill-the-reader" }, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }
        // The reader survived the refused kill, so it reported and none is missing.
        if (audit.paths.readers_absent != 0) return 5;
        if (audit.paths.readers_unreported != 0) return 6;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-path-audit-stopped")) {
        const on_alarm = std.posix.Sigaction{
            .handler = .{ .handler = endOnAlarm },
            .mask = std.posix.sigemptyset(),
            .flags = 0,
        };
        if (linux.errno(linux.sigaction(.ALRM, &on_alarm, null)) != .SUCCESS) return 10;
        const alarm: linux.itimerspec = .{
            .it_interval = .{ .sec = 0, .nsec = 0 },
            .it_value = .{ .sec = 3, .nsec = 0 },
        };
        if (linux.errno(linux.setitimer(@backingInt(linux.ITIMER.REAL), &alarm, null)) != .SUCCESS)
            return 11;

        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{ .traps = palisade.linux.seccomp.TrapSet.full },
            .path_audit = true,
        }, &.{ "/probe", "spawned-stop-the-reader" }, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }
        if (audit.paths.readers_absent != 0) return 5;
        if (audit.paths.readers_unreported != 0) return 6;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-syscall-audit") or
        std.mem.eql(u8, args[1], "spawn-syscall-audit-off"))
    {
        const watching = std.mem.eql(u8, args[1], "spawn-syscall-audit");
        const base = try baseEscapeConfig(arena);
        var audit: palisade.Sandbox.SyscallAudit = .{};
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .seccomp_options = .{
                .traps = if (watching)
                    palisade.linux.seccomp.TrapSet.full
                else
                    palisade.linux.seccomp.TrapSet.empty,
            },
        }, &.{ "/probe", "spawned-count-opens" }, .{ .reports = .{ .syscall_audit = &audit } });

        switch (term) {
            .exited => |code| if (code != 0) return 4,
            else => return 4,
        }

        const counts = audit.counts();
        const opens = counts.calls[@backingInt(palisade.linux.seccomp.TrapCall.openat)];
        const execs = counts.calls[@backingInt(palisade.linux.seccomp.TrapCall.execve)];
        const dirs = counts.calls[@backingInt(palisade.linux.seccomp.TrapCall.getdents64)];
        const connects = counts.calls[@backingInt(palisade.linux.seccomp.TrapCall.connect)];

        if (!watching) {
            if (counts.observed != 0 or counts.unobserved != 0) return 5;
            if (opens != 0 or execs != 0 or dirs != 0 or connects != 0) return 6;
            return 0;
        }

        if (counts.unobserved != 0) return 7;
        if (counts.observed != 1) return 8;
        if (execs != 1) return 9;
        if (opens < opens_in_probe) return 10;
        if (dirs != 0 or connects != 0) return 11;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-open-fd-set") or
        std.mem.eql(u8, args[1], "spawn-open-fd-set-filtered"))
    {
        const filtered = std.mem.eql(u8, args[1], "spawn-open-fd-set-filtered");
        const base = try baseEscapeConfig(arena);
        const held = try HarnessDescriptors.open(arena, root_arg);
        if (held.openCount() < required_harness_descriptors) {
            std.debug.print("spawn-open-fd-set: this machine gave too few descriptors to check\n", .{});
            return 5;
        }

        var refuser = RefusingBroker{};
        const term = try chock_net.Driver.native_driver.spawn(arena, .{
            .config = .{
                .root = root_arg,
                .mounts = base.mounts,
                .rules = base.rules,
                .cwd = "/",
                .env = &.{},
                .network = if (filtered) .{ .isolated = chock_net.netns.params } else .none,
            },
            .links = .{ .net_broker = if (filtered) refuser.broker() else null },
        }, &.{
            "/probe",
            "spawned-open-fd-set",
            if (filtered) "filtered" else "plain",
        }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-caps-drop")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-caps-drop" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-stdin-devnull")) {
        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-stdin-devnull" }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-stdin-pipe")) {
        var pipe_fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&pipe_fds, .{})) != .SUCCESS) return 5;
        const read_fd = pipe_fds[0];
        const write_fd = pipe_fds[1];

        const written = linux.write(write_fd, stdin_pipe_token, stdin_pipe_token.len);
        if (linux.errno(written) != .SUCCESS or written != stdin_pipe_token.len) return 5;
        _ = linux.close(write_fd);

        const escape_rc = linux.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (linux.errno(escape_rc) != .SUCCESS) return 5;
        const escape_fd: i32 = @intCast(escape_rc);
        const escape_text = try std.fmt.allocPrint(arena, "{d}", .{escape_fd});

        const base = try baseEscapeConfig(arena);
        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .stdin_fd = read_fd,
        }, &.{ "/probe", "spawned-stdin-pipe", escape_text }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-setup-fault-named-stderr")) {
        var pipe_fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&pipe_fds, .{})) != .SUCCESS) return 5;
        const read_fd = pipe_fds[0];
        const write_fd = pipe_fds[1];

        const absent = try absentRoot(arena, root_arg);
        if (palisade.Sandbox.spawn(arena, .{
            .root = absent,
            .mounts = &.{},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
            .stderr_fd = write_fd,
        }, &.{"/probe"}, .{})) |_| {
            return 5;
        } else |err| {
            endIfNothingMeasured(err);
            if (err != error.MountTreeFailed) return 5;
        }

        _ = linux.close(write_fd);
        var buffer: [512]u8 = undefined;
        const arrived = readToEnd(read_fd, &buffer);
        _ = linux.close(read_fd);

        const wrote = linux.write(std.posix.STDOUT_FILENO, arrived.ptr, arrived.len);
        if (linux.errno(wrote) != .SUCCESS or wrote != arrived.len) return 5;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-setup-fault-closed-stderr")) {
        // Writing the reason answers `EPIPE` and raises `SIGPIPE`, which the middle process must meet.
        var pipe_fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&pipe_fds, .{})) != .SUCCESS) return 5;
        _ = linux.close(pipe_fds[0]);
        const write_fd = pipe_fds[1];

        if (palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = &.{},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
            .scratch = &.{
                .{ .target = "/run/chock/one" },
                .{ .target = "/run/chock/two" },
                .{ .target = "/run/chock/three" },
                .{ .target = "/run/chock/four" },
                .{ .target = "/run/chock/five" },
            },
            .stderr_fd = write_fd,
        }, &.{"/probe"}, .{})) |_| {
            return 5;
        } else |err| {
            endIfNothingMeasured(err);
            if (err != error.ScratchMountFailed) return 5;
        }
        _ = linux.close(write_fd);
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-setup-fault-default-stderr")) {
        const absent = try absentRoot(arena, root_arg);
        if (palisade.Sandbox.spawn(arena, .{
            .root = absent,
            .mounts = &.{},
            .rules = &.{},
            .cwd = "/",
            .env = &.{},
        }, &.{"/probe"}, .{})) |_| {
            return 5;
        } else |err| {
            endIfNothingMeasured(err);
            if (err != error.MountTreeFailed) return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-proc-mask") or std.mem.eql(u8, args[1], "spawn-proc-live")) {
        // Made by `buildRoot` inside spawn's own child. A procfs mounted anywhere else would be the host's.
        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .proc = .{} }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{ .path = "/proc", .access = palisade.linux.landlock.AccessFs.read_only }},
        });

        const inner: []const u8 = if (std.mem.eql(u8, args[1], "spawn-proc-mask"))
            "spawned-proc-mask"
        else
            "spawned-proc-live";

        const term = try palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", inner }, .{});

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-forge-exit")) {
        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);

        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .bind = .{ .source = work, .target = "/work", .read_only = false } }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{ .path = "/work", .access = palisade.linux.landlock.AccessFs.read_write }},
        });

        const term = palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-forge-exit" }, .{}) catch |err| {
            endIfNothingMeasured(err);
            std.debug.print("spawn-forge-exit: spawn reported a setup failure: {s}\n", .{@errorName(err)});
            return 3;
        };

        return reportChildTerm(term);
    }

    if (std.mem.eql(u8, args[1], "spawn-signal-middle") or
        std.mem.eql(u8, args[1], "spawn-signal-middle-forked") or
        std.mem.eql(u8, args[1], "spawn-signal-middle-setsid"))
    {
        const inner: []const u8 = if (std.mem.eql(u8, args[1], "spawn-signal-middle-forked"))
            "spawned-fork-loop-write"
        else if (std.mem.eql(u8, args[1], "spawn-signal-middle-setsid"))
            "spawned-setsid-fork-loop-write"
        else
            "spawned-loop-write";

        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);

        const base = try baseEscapeConfig(arena);
        const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
            base.mounts,
            &.{.{ .bind = .{ .source = work, .target = "/work", .read_only = false } }},
        });
        const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
            base.rules,
            &.{.{ .path = "/work", .access = palisade.linux.landlock.AccessFs.read_write }},
        });

        const SpawnCtx = struct {
            allocator: std.mem.Allocator,
            root: []const u8,
            mounts: []const palisade.linux.namespace.Mount,
            rules: []const palisade.Sandbox.Rule,
            inner: []const u8,
            middle: palisade.Sandbox.Handle = .{},
            term: std.process.Child.Term = undefined,
            spawn_err: ?anyerror = null,

            fn run(self: *@This()) void {
                self.term = palisade.Sandbox.spawn(self.allocator, .{
                    .root = self.root,
                    .mounts = self.mounts,
                    .rules = self.rules,
                    .cwd = "/",
                    .env = &.{},
                    .network = .none,
                }, &.{ "/probe", self.inner }, .{ .handle = &self.middle }) catch |err| {
                    self.spawn_err = err;
                    return;
                };
            }
        };
        var ctx = SpawnCtx{
            .allocator = arena,
            .root = root_arg,
            .mounts = mounts,
            .rules = rules,
            .inner = inner,
        };

        const thread = std.Thread.spawn(.{}, SpawnCtx.run, .{&ctx}) catch |err| {
            std.debug.print("{s}: could not start the spawn thread: {s}\n", .{ args[1], @errorName(err) });
            return 3;
        };

        var waited_ns: u64 = 0;
        while (ctx.middle.pid() == null and waited_ns < 2_000_000_000) : (waited_ns += 1_000_000) {
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = 1_000_000 }, null);
        }
        if (ctx.middle.pid() == null) {
            thread.join();
            if (ctx.spawn_err) |err| endIfNothingMeasured(err);
            std.debug.print("{s}: never learned the middle process\n", .{args[1]});
            return 3;
        }

        var pid_line_buf: [16]u8 = undefined;
        const pid_line = std.fmt.bufPrint(&pid_line_buf, "{d}\n", .{ctx.middle.pid().?}) catch unreachable;
        _ = linux.write(std.posix.STDOUT_FILENO, pid_line.ptr, pid_line.len);

        thread.join();
        ctx.middle.close();
        if (ctx.spawn_err) |err| {
            endIfNothingMeasured(err);
            std.debug.print("{s}: spawn reported a setup failure: {s}\n", .{ args[1], @errorName(err) });
            return 3;
        }

        return reportChildTerm(ctx.term);
    }

    if (std.mem.eql(u8, args[1], "spawn-signal-group")) {
        if (linux.errno(linux.setpgid(0, 0)) != .SUCCESS) {
            std.debug.print("spawn-signal-group: setpgid failed\n", .{});
            return 3;
        }
        catchSignal(.USR1);

        // The handler has to be live before spawn forks.
        std.posix.raise(.USR1) catch |err| {
            std.debug.print("spawn-signal-group: could not raise USR1: {s}\n", .{@errorName(err)});
            return 3;
        };
        if (!probe.caller_signal_seen.load(.monotonic)) {
            std.debug.print("spawn-signal-group: the handler never ran on a raise here\n", .{});
            return 3;
        }
        probe.caller_signal_seen.store(false, .monotonic);

        const base = try baseEscapeConfig(arena);
        _ = palisade.Sandbox.spawn(arena, .{
            .root = root_arg,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, &.{ "/probe", "spawned-signal-group" }, .{}) catch |err| {
            endIfNothingMeasured(err);
            std.debug.print("spawn-signal-group: spawn reported a setup failure: {s}\n", .{@errorName(err)});
            return 3;
        };

        return if (probe.caller_signal_seen.load(.monotonic)) 1 else 0;
    }

    if (std.mem.eql(u8, args[1], "spawn-group-press")) {
        if (linux.errno(linux.setpgid(0, 0)) != .SUCCESS) {
            std.debug.print("spawn-group-press: setpgid failed\n", .{});
            return 3;
        }
        catchSignal(.USR1);

        const config = try workEscapeConfig(arena, root_arg);
        var ctx = ThreadedSpawn{
            .allocator = arena,
            .root = root_arg,
            .mounts = config.mounts,
            .rules = config.rules,
            .argv = &.{ "/probe", "spawned-group-press" },
        };
        const thread = std.Thread.spawn(.{}, ThreadedSpawn.run, .{&ctx}) catch |err| {
            std.debug.print("spawn-group-press: could not start the spawn thread: {s}\n", .{@errorName(err)});
            return 3;
        };
        // Registered before the join, so it runs after it.
        defer ctx.closeHandle();
        defer thread.join();

        const started_path = try std.fmt.allocPrintSentinel(arena, "{s}/work/started", .{root_arg}, 0);
        const go_path = try std.fmt.allocPrintSentinel(arena, "{s}/work/go", .{root_arg}, 0);
        if (!waitForPath(started_path)) {
            ctx.endIfSandboxRefused();
            std.debug.print("spawn-group-press: the sandboxed program never started\n", .{});
            ctx.killCall();
            return 3;
        }

        if (linux.errno(linux.kill(0, .USR1)) != .SUCCESS) {
            std.debug.print("spawn-group-press: the press itself failed\n", .{});
            ctx.killCall();
            return 3;
        }

        writeTestFile(arena, go_path, "go\n") catch |err| {
            std.debug.print("spawn-group-press: could not write go: {s}\n", .{@errorName(err)});
            ctx.killCall();
            return 3;
        };

        if (!ctx.waitForDone()) {
            ctx.endIfSandboxRefused();
            std.debug.print("spawn-group-press: the call never finished\n", .{});
            ctx.killCall();
            return 3;
        }
        if (ctx.spawn_err) |err| {
            endIfNothingMeasured(err);
            std.debug.print("spawn-group-press: spawn reported a setup failure: {s}\n", .{@errorName(err)});
            return 3;
        }
        if (!probe.caller_signal_seen.load(.monotonic)) {
            std.debug.print("spawn-group-press: the press reached nothing at all\n", .{});
            return 3;
        }

        switch (ctx.term) {
            .exited => |code| return if (code <= 1) code else 5,
            else => {
                std.debug.print("spawn-group-press: the call died: {any}\n", .{ctx.term});
                return 5;
            },
        }
    }

    if (std.mem.eql(u8, args[1], "spawn-signal-middle-handled")) {
        catchSignal(.TERM);

        std.posix.raise(.TERM) catch |err| {
            std.debug.print("spawn-signal-middle-handled: could not raise TERM: {s}\n", .{@errorName(err)});
            return 3;
        };
        if (!probe.caller_signal_seen.load(.monotonic)) {
            std.debug.print("spawn-signal-middle-handled: the handler never ran on a raise here\n", .{});
            return 3;
        }
        probe.caller_signal_seen.store(false, .monotonic);

        const config = try workEscapeConfig(arena, root_arg);
        var ctx = ThreadedSpawn{
            .allocator = arena,
            .root = root_arg,
            .mounts = config.mounts,
            .rules = config.rules,
            .argv = &.{ "/probe", "spawned-loop-write" },
        };
        const thread = std.Thread.spawn(.{}, ThreadedSpawn.run, .{&ctx}) catch |err| {
            std.debug.print("spawn-signal-middle-handled: could not start the spawn thread: {s}\n", .{@errorName(err)});
            return 3;
        };
        // Registered before the join, so it runs after it.
        defer ctx.closeHandle();
        defer thread.join();

        if (ctx.waitForMiddlePid() == 0) {
            ctx.endIfSandboxRefused();
            std.debug.print("spawn-signal-middle-handled: never learned the middle process\n", .{});
            return 3;
        }

        const heartbeat_path = try std.fmt.allocPrintSentinel(arena, "{s}/work/heartbeat.txt", .{root_arg}, 0);
        if (!waitForPath(heartbeat_path)) {
            ctx.endIfSandboxRefused();
            std.debug.print("spawn-signal-middle-handled: the sandboxed program never started\n", .{});
            ctx.killCall();
            return 3;
        }

        ctx.middle.signal(@backingInt(linux.SIG.TERM)) catch |err| {
            std.debug.print("spawn-signal-middle-handled: could not signal the middle process: {s}\n", .{@errorName(err)});
            ctx.killCall();
            return 3;
        };

        if (!ctx.waitForDone()) {
            ctx.endIfSandboxRefused();
            std.debug.print("spawn-signal-middle-handled: the call outlived its own cancellation\n", .{});
            ctx.killCall();
            return 1;
        }
        if (ctx.spawn_err) |err| {
            endIfNothingMeasured(err);
            std.debug.print("spawn-signal-middle-handled: spawn reported a setup failure: {s}\n", .{@errorName(err)});
            return 3;
        }

        switch (ctx.term) {
            .signal => |sig| {
                if (sig != .TERM) {
                    std.debug.print("spawn-signal-middle-handled: died from {s}\n", .{@tagName(sig)});
                    return 5;
                }
                return 0;
            },
            else => {
                std.debug.print("spawn-signal-middle-handled: ended as {any}\n", .{ctx.term});
                return 5;
            },
        }
    }

    return null;
}
