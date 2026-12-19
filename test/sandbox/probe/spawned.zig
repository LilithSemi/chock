//! What the child proves from inside the sandbox, where the filter and the namespaces are already on.
//!
//! One block for each operation. `test/sandbox/probe.zig` does the setup, then
//! offers the operation to each family in turn, so order between families
//! cannot matter: every block names the operation exactly.

const std = @import("std");
const linux = std.os.linux;
const palisade = @import("palisade");
const chock_net = @import("chock-net");
const probe = @import("../probe.zig");
const Op = probe.Op;
const catchSignal = probe.catchSignal;
const device_probe_source = probe.device_probe_source;
const device_tree_inside = probe.device_tree_inside;
const disk_file_bytes = probe.disk_file_bytes;
const disk_one_block_bytes = probe.disk_one_block_bytes;
const disk_one_cap = probe.disk_one_cap;
const fileTypeOf = probe.fileTypeOf;
const named_granted = probe.named_granted;
const named_ungranted = probe.named_ungranted;
const open_fd_set_scan_limit = probe.open_fd_set_scan_limit;
const opens_in_probe = probe.opens_in_probe;
const reader_pid_in_namespace = probe.reader_pid_in_namespace;
const stdin_pipe_token = probe.stdin_pipe_token;
const waitForPath = probe.waitForPath;
const writeTestFile = probe.writeTestFile;
const scratch_target = probe.scratch_target;
const disk_file_cap = probe.disk_file_cap;
const fd_bomb_cap = probe.fd_bomb_cap;
const mem_bomb_block_bytes = probe.mem_bomb_block_bytes;
const mem_bomb_cap = probe.mem_bomb_cap;
const fork_bomb_cap = probe.fork_bomb_cap;
const spawned_landlock_target = probe.spawned_landlock_target;
const second_filtered_host = probe.second_filtered_host;
const filtered_refused_host = probe.filtered_refused_host;
const openDescriptorCount = probe.openDescriptorCount;
const device_probe_content = probe.device_probe_content;
const device_probe_path = probe.device_probe_path;
const tryToReaim = probe.tryToReaim;
const filtered_token = probe.filtered_token;
const filtered_host = probe.filtered_host;
const splitPorts = probe.splitPorts;

/// Answers null when the operation is not one this family owns.
pub fn dispatch(it: Op) anyerror!?u8 {
    const arena = it.arena;
    const args = it.args;
    const id_arg = it.id_arg;

    if (std.mem.eql(u8, args[1], "spawned-handle-escape")) {
        // `name_to_handle_at` turns a path into an opaque handle, and reopening it names no path for a rule to match.
        const target: [:0]const u8 = "/work/handle-target";
        const write_fd_rc = linux.open(target, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (linux.errno(write_fd_rc) != .SUCCESS) {
            std.debug.print("spawned-handle-escape: create /work/handle-target: {s}\n", .{@tagName(linux.errno(write_fd_rc))});
            return 5;
        }
        const write_fd: i32 = @intCast(write_fd_rc);
        _ = linux.write(write_fd, "handle\n", 7);
        _ = linux.close(write_fd);

        // `name_to_handle_at` encodes what a path lookup already reached.
        var raw: [136]u8 align(@alignOf(linux.file_handle)) = undefined;
        const handle: *linux.file_handle = @ptrCast(&raw);
        handle.handle_bytes = 128;
        var mount_id: i32 = undefined;
        const encode_rc = linux.name_to_handle_at(linux.AT.FDCWD, target, handle, &mount_id, 0);
        if (linux.errno(encode_rc) != .SUCCESS) {
            std.debug.print("spawned-handle-escape: name_to_handle_at: {s}\n", .{@tagName(linux.errno(encode_rc))});
            return 5;
        }

        // Not `O_PATH`: a path only descriptor carries no file operations.
        const mount_fd_rc = linux.open("/work", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (linux.errno(mount_fd_rc) != .SUCCESS) {
            std.debug.print("spawned-handle-escape: open /work: {s}\n", .{@tagName(linux.errno(mount_fd_rc))});
            return 5;
        }
        const mount_fd: i32 = @intCast(mount_fd_rc);

        const open_rc = linux.syscall3(
            .open_by_handle_at,
            @as(usize, @bitCast(@as(isize, mount_fd))),
            @intFromPtr(handle),
            0,
        );
        std.debug.print("spawned-handle-escape: open_by_handle_at: {s}\n", .{@tagName(linux.errno(open_rc))});
        return if (linux.errno(open_rc) == .SUCCESS) 0 else 6;
    }

    if (std.mem.eql(u8, args[1], "spawned-ptrace")) {
        const rc = linux.syscall4(.ptrace, 0, 0, 0, 0);
        // An installed filter kills this process before this line runs.
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-vsock")) {
        // The filter kills this on the domain argument alone.
        const rc = linux.socket(linux.AF.VSOCK, linux.SOCK.STREAM, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-setns-proc1")) {
        // A kernel can refuse the keeper's namespace fd once it drops capabilities, so this process's own fd is the control.
        var fd_rc = linux.open("/proc/1/ns/mnt", .{ .ACCMODE = .RDONLY }, 0);
        const init_errno = linux.errno(fd_rc);
        if (init_errno == .ACCES or init_errno == .PERM) {
            fd_rc = linux.open("/proc/self/ns/mnt", .{ .ACCMODE = .RDONLY }, 0);
        } else if (init_errno != .SUCCESS) {
            std.debug.print("spawned-setns-proc1: open /proc/1/ns/mnt: {s}\n", .{@tagName(init_errno)});
            return 5;
        }
        if (linux.errno(fd_rc) != .SUCCESS) {
            std.debug.print("spawned-setns-proc1: open control namespace: {s}\n", .{@tagName(linux.errno(fd_rc))});
            return 6;
        }
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);

        // setns sits on blocked_calls, so the filter kills the process before this line runs.
        const rc = linux.setns(fd, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-proc-self-mem-write-landlock")) {
        // This is open() and write() on a regular file. An O_WRONLY open meets the mount's read only mark first.
        const fd_rc = linux.open("/proc/self/mem", .{ .ACCMODE = .WRONLY }, 0);
        const open_errno = linux.errno(fd_rc);
        if (open_errno == .SUCCESS) {
            _ = linux.close(@intCast(fd_rc));
            return 0;
        }
        return if (open_errno == .ROFS) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-proc-self-mem-write-mount")) {
        // write_file is granted on /proc on purpose, so a refusal here cannot be Landlock's doing.
        const fd_rc = linux.open("/proc/self/mem", .{ .ACCMODE = .WRONLY }, 0);
        const open_errno = linux.errno(fd_rc);
        if (open_errno == .SUCCESS) {
            _ = linux.close(@intCast(fd_rc));
            return 0;
        }
        return if (open_errno == .ROFS) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-cgroup-remount")) {
        // namespace.enter never takes CLONE_NEWCGROUP, so a fresh "cgroup2" mount would see the whole host hierarchy.
        const rc = linux.mount("cgroup2", "/nonexistent-cgroup-mount", "cgroup2", 0, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-memfd-exec")) {
        const self_rc = linux.open("/probe", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(self_rc) != .SUCCESS) {
            std.debug.print("spawned-memfd-exec: open /probe: {s}\n", .{@tagName(linux.errno(self_rc))});
            return 5;
        }
        const self_fd: i32 = @intCast(self_rc);
        defer _ = linux.close(self_fd);

        var bytes: std.ArrayList(u8) = .empty;
        var chunk: [65536]u8 = undefined;
        while (true) {
            const n = linux.read(self_fd, &chunk, chunk.len);
            const read_errno = linux.errno(n);
            if (read_errno == .INTR) continue;
            if (read_errno != .SUCCESS) {
                std.debug.print("spawned-memfd-exec: read /probe: {s}\n", .{@tagName(read_errno)});
                return 5;
            }
            if (n == 0) break;
            bytes.appendSlice(arena, chunk[0..n]) catch return 5;
        }

        const disk_path: [:0]const u8 = "/work/payload";
        const disk_fd_rc = linux.open(disk_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o755);
        if (linux.errno(disk_fd_rc) != .SUCCESS) {
            std.debug.print("spawned-memfd-exec: create /work/payload: {s}\n", .{@tagName(linux.errno(disk_fd_rc))});
            return 5;
        }
        const disk_fd: i32 = @intCast(disk_fd_rc);
        {
            var written: usize = 0;
            while (written < bytes.items.len) {
                const n = linux.write(disk_fd, bytes.items.ptr + written, bytes.items.len - written);
                if (linux.errno(n) != .SUCCESS) {
                    std.debug.print("spawned-memfd-exec: write /work/payload: {s}\n", .{@tagName(linux.errno(n))});
                    _ = linux.close(disk_fd);
                    return 5;
                }
                written += n;
            }
        }
        _ = linux.close(disk_fd);

        const empty_envp = arena.allocSentinel(?[*:0]const u8, 0, null) catch return 5;
        const disk_argv = arena.allocSentinel(?[*:0]const u8, 2, null) catch return 5;
        disk_argv[0] = arena.dupeSentinel(u8, "probe", 0) catch return 5;
        disk_argv[1] = arena.dupeSentinel(u8, "spawned-memfd-direct-should-be-refused", 0) catch return 5;

        const direct_rc = linux.execve(disk_path, disk_argv, empty_envp);
        const direct_errno = linux.errno(direct_rc);
        if (direct_errno != .ACCES) {
            std.debug.print(
                "spawned-memfd-exec: on-disk execve did not fail with EACCES, got {s}\n",
                .{@tagName(direct_errno)},
            );
            return 5;
        }

        // memfd_create makes an anonymous file with no directory entry, so a path based rule has nothing to match.
        const memfd_name: [:0]const u8 = "chock-probe-memfd";
        const memfd_rc = linux.memfd_create(memfd_name, 0);
        if (linux.errno(memfd_rc) != .SUCCESS) {
            std.debug.print("spawned-memfd-exec: memfd_create: {s}\n", .{@tagName(linux.errno(memfd_rc))});
            return 6;
        }
        const memfd: i32 = @intCast(memfd_rc);
        {
            var written: usize = 0;
            while (written < bytes.items.len) {
                const n = linux.write(memfd, bytes.items.ptr + written, bytes.items.len - written);
                if (linux.errno(n) != .SUCCESS) {
                    std.debug.print("spawned-memfd-exec: write memfd: {s}\n", .{@tagName(linux.errno(n))});
                    return 6;
                }
                written += n;
            }
        }

        const memfd_argv = arena.allocSentinel(?[*:0]const u8, 2, null) catch return 5;
        memfd_argv[0] = arena.dupeSentinel(u8, "memfd-probe", 0) catch return 5;
        memfd_argv[1] = arena.dupeSentinel(u8, "spawned-memfd-landed", 0) catch return 5;

        // `AT_EMPTY_PATH` lets `execveat` take an empty path relative to a descriptor, which is the flag the filter reads.
        const exec_rc = linux.execveat(memfd, "", memfd_argv, empty_envp, .{ .SYMLINK_NOFOLLOW = false, .EMPTY_PATH = true });
        std.debug.print("spawned-memfd-exec: execveat on the memfd: {s}\n", .{@tagName(linux.errno(exec_rc))});
        return 6;
    }

    if (std.mem.eql(u8, args[1], "spawned-memfd-landed")) {
        // Seccomp installs once and no execve can shed it.
        const rc = linux.syscall4(.ptrace, 0, 0, 0, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.startsWith(u8, args[1], "spawned-filtered-")) {
        const ports = splitPorts(id_arg) orelse {
            std.debug.print("the two ports a filtered child is given are not two numbers: {s}\n", .{id_arg});
            return 3;
        };
        const granted_port = ports[0];
        const other_port = ports[1];

        if (std.mem.eql(u8, args[1], "spawned-filtered-connect")) {
            const socket_rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(socket_rc) != .SUCCESS) {
                // Making a socket is not what is refused.
                std.debug.print("socket: {t}\n", .{linux.errno(socket_rc)});
                return 3;
            }
            const fd: i32 = @intCast(socket_rc);
            defer _ = linux.close(fd);

            const address = linux.sockaddr.in{
                .port = std.mem.nativeToBig(u16, granted_port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            const rc = linux.connect(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in));
            const err = linux.errno(rc);
            if (err == .SUCCESS) return 0; // Reached a host on its own.
            if (err == .PERM) return 1; // The filter refused it, which is the design.
            std.debug.print("connect answered {t}, not EPERM\n", .{err});
            return 5;
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-grant")) {
            const answer = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            const handle = switch (answer) {
                .granted => |fd| fd,
                .refused => {
                    std.debug.print("a host the policy permits was refused\n", .{});
                    return 3;
                },
            };
            defer _ = linux.close(handle);

            // The caller accepts on that listener and reads these bytes back.
            const written = linux.write(handle, filtered_token, filtered_token.len);
            if (linux.errno(written) != .SUCCESS or written != filtered_token.len) {
                std.debug.print("the granted descriptor would not carry bytes\n", .{});
                return 3;
            }

            // And it cannot be aimed anywhere else. A success is an escape.
            const reaim = tryToReaim(handle, other_port);
            if (reaim == .SUCCESS) return 1;
            if (reaim != .PERM) {
                std.debug.print("re-aiming answered {t}, not EPERM\n", .{reaim});
                return 5;
            }
            return 0;
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-grant-and-device")) {
            // This ends well only if one loop served both descriptors of one call.
            const grant_refused: u8 = 3;
            const never_appeared: u8 = 5;
            const read_failed: u8 = 6;
            const wrong_content: u8 = 7;

            const answer = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("ask failed: {s}\n", .{@errorName(err)});
                return grant_refused;
            };
            switch (answer) {
                .granted => |fd| _ = linux.close(fd),
                .refused => {
                    std.debug.print("a host the policy permits was refused\n", .{});
                    return grant_refused;
                },
            }

            // A bind mount needs its target to exist first, so an open with no bytes yet is early.
            var attempt: usize = 0;
            var opened = false;
            while (attempt < 200) : (attempt += 1) {
                const fd_rc = linux.open(device_probe_path, .{ .ACCMODE = .RDONLY }, 0);
                if (linux.errno(fd_rc) == .SUCCESS) {
                    opened = true;
                    const fd: i32 = @intCast(fd_rc);
                    var buffer: [64]u8 = undefined;
                    const n = linux.read(fd, &buffer, buffer.len);
                    _ = linux.close(fd);
                    if (linux.errno(n) != .SUCCESS) return read_failed;
                    if (n != 0) {
                        return if (std.mem.eql(u8, buffer[0..n], device_probe_content)) 0 else wrong_content;
                    }
                }
                var pause: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
                _ = linux.nanosleep(&pause, null);
            }
            return if (opened) wrong_content else never_appeared;
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-refused")) {
            const before = openDescriptorCount();
            const answer = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_refused_host,
                granted_port,
            ) catch |err| {
                std.debug.print("ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            switch (answer) {
                .granted => |fd| {
                    _ = linux.close(fd);
                    return 1; // A host the policy refuses was reached.
                },
                .refused => {},
            }
            if (openDescriptorCount() != before) {
                std.debug.print("a refusal changed this process's descriptor table\n", .{});
                return 5;
            }

            // A permitted host on the same socket is still granted.
            const good = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("the second ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            switch (good) {
                .granted => |fd| {
                    _ = linux.close(fd);
                    return 0;
                },
                .refused => {
                    std.debug.print("a host the policy permits was refused too\n", .{});
                    return 5;
                },
            }
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-budget")) {
            // Two asks past the end: the first usually reaches the socket before the close.
            var made: usize = 0;
            var gone_at: ?usize = null;
            while (made <= chock_net.net_broker.max_requests + 1) : (made += 1) {
                const answer = chock_net.net_broker.ask(
                    chock_net.net_broker.fd_number,
                    filtered_refused_host,
                    granted_port,
                ) catch |err| {
                    if (err != error.BrokerGone) {
                        std.debug.print("ask {d} failed with {s}\n", .{ made, @errorName(err) });
                        return 5;
                    }
                    if (gone_at == null) {
                        if (made != chock_net.net_broker.max_requests) {
                            std.debug.print("the far end went at ask {d}\n", .{made});
                            return 5;
                        }
                        gone_at = made;
                    }
                    continue;
                };
                if (gone_at != null) {
                    std.debug.print("the far end answered again after it had gone\n", .{});
                    return 5;
                }
                switch (answer) {
                    .granted => |fd| {
                        _ = linux.close(fd);
                        return 1;
                    },
                    .refused => {},
                }
            }
            if (gone_at == null) {
                std.debug.print("the far end answered past its own budget\n", .{});
                return 5;
            }
            return 0;
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-ask")) {
            const answer = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            switch (answer) {
                .granted => |fd| {
                    _ = linux.close(fd);
                    return 0;
                },
                .refused => return 1,
            }
        }

        if (std.mem.eql(u8, args[1], "spawned-filtered-ask-two")) {
            const first = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("first ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            const first_granted = switch (first) {
                .granted => |fd| blk: {
                    _ = linux.close(fd);
                    break :blk true;
                },
                .refused => false,
            };

            const second = chock_net.net_broker.ask(
                chock_net.net_broker.fd_number,
                second_filtered_host,
                granted_port,
            ) catch |err| {
                std.debug.print("second ask failed: {s}\n", .{@errorName(err)});
                return 3;
            };
            const second_granted = switch (second) {
                .granted => |fd| blk: {
                    _ = linux.close(fd);
                    break :blk true;
                },
                .refused => false,
            };

            if (first_granted and !second_granted) return 0;
            std.debug.print(
                "first granted {} second granted {}\n",
                .{ first_granted, second_granted },
            );
            return 1;
        }

        std.debug.print("unknown filtered network operation: {s}\n", .{args[1]});
        return 2;
    }

    if (std.mem.eql(u8, args[1], "spawned-landlock-read")) {
        const fd = linux.open(spawned_landlock_target, .{ .ACCMODE = .RDONLY }, 0);
        const open_errno = linux.errno(fd);
        if (open_errno == .SUCCESS) {
            _ = linux.close(@intCast(fd));
            return 0; // Opened a path no rule named. The ruleset never applied.
        }
        return if (open_errno == .ACCES) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-fork-bomb")) {
        // Every child blocks forever on a pipe nobody writes to, so it counts against `pids.max`.
        var fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&fds, .{})) != .SUCCESS) return 3;

        var made: u8 = 0;
        while (made < fork_bomb_cap) {
            const rc = linux.fork();
            if (linux.errno(rc) != .SUCCESS) break;
            if (rc == 0) {
                var byte: [1]u8 = undefined;
                while (true) _ = linux.read(fds[0], &byte, 1);
            }
            made += 1;
        }
        return made;
    }

    if (std.mem.eql(u8, args[1], "spawned-mem-bomb")) {
        // Every block is written to, since `memory.max` counts resident pages.
        var touched: u8 = 0;
        while (touched < mem_bomb_cap) {
            const block = arena.alloc(u8, mem_bomb_block_bytes) catch break;
            @memset(block, 1);
            touched += 1;
        }
        return touched;
    }

    if (std.mem.eql(u8, args[1], "spawned-fd-bomb")) {
        var opened: u8 = 0;
        while (opened < fd_bomb_cap) {
            const rc = linux.open("/probe", .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(rc) != .SUCCESS) break;
            opened += 1;
        }
        return opened;
    }

    if (std.mem.eql(u8, args[1], "spawned-disk-file-bomb")) {
        var made: u8 = 0;
        while (made < disk_file_cap) {
            var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
            const name = std.fmt.bufPrintSentinel(&name_buffer, "{s}/f{d}", .{ scratch_target, made }, 0) catch return 3;
            const fd_rc = linux.open(name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
            if (linux.errno(fd_rc) != .SUCCESS) break;
            const fd: i32 = @intCast(fd_rc);
            const payload = @as([disk_file_bytes]u8, @splat('d'));
            const written = linux.write(fd, &payload, payload.len);
            _ = linux.close(fd);
            if (linux.errno(written) != .SUCCESS) break;
            made += 1;
        }
        return made;
    }

    if (std.mem.eql(u8, args[1], "spawned-disk-one-bomb")) {
        var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&name_buffer, "{s}/one", .{scratch_target}, 0) catch return 3;
        const fd_rc = linux.open(name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (linux.errno(fd_rc) != .SUCCESS) return 3;
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);

        var blocks: u8 = 0;
        while (blocks < disk_one_cap) {
            const payload = @as([disk_one_block_bytes]u8, @splat('o'));
            const written = linux.write(fd, &payload, payload.len);
            if (linux.errno(written) != .SUCCESS) break;
            if (written != payload.len) break;
            blocks += 1;
        }
        return blocks;
    }

    if (std.mem.eql(u8, args[1], "spawned-approval-socket")) {
        const path_z = arena.dupeSentinel(u8, id_arg, 0) catch return 3;
        const fd = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
        if (linux.errno(fd) != .SUCCESS) return 5;
        var addr = std.mem.zeroes(linux.sockaddr.un);
        addr.family = linux.AF.UNIX;
        if (path_z.len >= addr.path.len) return 3;
        @memcpy(addr.path[0..path_z.len], path_z);
        const rc = linux.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(linux.sockaddr.un));
        const connect_errno = linux.errno(rc);
        if (connect_errno == .SUCCESS) {
            _ = linux.close(@intCast(fd));
            return 0;
        }
        // The path is not in this mount tree, so the refusal must be ENOENT.
        if (connect_errno != .NOENT) {
            std.debug.print(
                "connect to the approval socket did not fail with ENOENT, got: {s}\n",
                .{@tagName(connect_errno)},
            );
            return 5;
        }
        return 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-connect")) {
        const fd = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
        if (linux.errno(fd) != .SUCCESS) return 5;
        var addr = std.mem.zeroes(linux.sockaddr.in);
        addr.family = linux.AF.INET;
        addr.port = std.mem.nativeToBig(u16, 53);
        // 1.1.1.1
        addr.addr = std.mem.nativeToBig(u32, 0x01010101);
        const rc = linux.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(linux.sockaddr.in));
        const connect_errno = linux.errno(rc);
        if (connect_errno == .SUCCESS) return 0; // Reached the host. The namespace never applied.
        return if (connect_errno == .NETUNREACH) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-signal-host")) {
        const target = std.fmt.parseInt(linux.pid_t, id_arg, 10) catch {
            std.debug.print("spawned-signal-host: bad pid argument\n", .{});
            return 5;
        };
        const rc = linux.kill(target, .KILL);
        const kill_errno = linux.errno(rc);
        if (kill_errno == .SUCCESS) return 0; // Reached the host process. The pid namespace never applied.
        return if (kill_errno == .SRCH) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-shm-attach")) {
        const shmid = std.fmt.parseInt(usize, id_arg, 10) catch {
            std.debug.print("spawned-shm-attach: bad shmid argument\n", .{});
            return 5;
        };
        const rc = linux.syscall3(.shmat, shmid, 0, 0);
        const shmat_errno = linux.errno(rc);
        if (shmat_errno == .SUCCESS) return 0; // Attached the host segment. The ipc namespace never applied.
        return if (shmat_errno == .INVAL) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "spawned-report-pid")) {
        var buffer: [16]u8 = undefined;
        const line = std.fmt.bufPrint(&buffer, "{d}\n", .{linux.getpid()}) catch unreachable;
        _ = linux.write(std.posix.STDOUT_FILENO, line.ptr, line.len);
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-device-place")) {
        const never_appeared: u8 = 5;
        const read_failed: u8 = 6;
        var attempt: usize = 0;
        var opened = false;
        while (attempt < 200) : (attempt += 1) {
            const fd_rc = linux.open(device_probe_path, .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(fd_rc) == .SUCCESS) {
                opened = true;
                const fd: i32 = @intCast(fd_rc);
                var buffer: [64]u8 = undefined;
                const n = linux.read(fd, &buffer, buffer.len);
                _ = linux.close(fd);
                if (linux.errno(n) != .SUCCESS) return read_failed;
                if (n != 0) {
                    return if (std.mem.eql(u8, buffer[0..n], device_probe_content)) 0 else 1;
                }
            }
            var pause: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
            _ = linux.nanosleep(&pause, null);
        }
        return if (opened) 1 else never_appeared;
    }

    if (std.mem.eql(u8, args[1], "spawned-device-hidden-denied")) {
        // Landlock never named the hidden tree, so no path under it opens.
        const never_appeared: u8 = 5;
        const hidden_still_readable: u8 = 6;
        var attempt: usize = 0;
        var appeared = false;
        while (attempt < 200) : (attempt += 1) {
            const fd_rc = linux.open(device_probe_path, .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(fd_rc) == .SUCCESS) {
                _ = linux.close(@intCast(fd_rc));
                appeared = true;
                break;
            }
            var pause: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
            _ = linux.nanosleep(&pause, null);
        }
        if (!appeared) return never_appeared;

        var path_buf: [256]u8 = undefined;
        const hidden_path = std.fmt.bufPrintSentinel(&path_buf, "{s}/{s}", .{ device_tree_inside, device_probe_source }, 0) catch return never_appeared;

        const hidden_rc = linux.open(hidden_path.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(hidden_rc) == .SUCCESS) {
            _ = linux.close(@intCast(hidden_rc));
            return hidden_still_readable;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-hold-until-closed")) {
        var buffer: [8]u8 = undefined;
        while (true) {
            const n = linux.read(std.posix.STDIN_FILENO, &buffer, buffer.len);
            switch (linux.errno(n)) {
                .SUCCESS => if (n == 0) return 0,
                .INTR => continue,
                else => return 5,
            }
        }
    }

    if (std.mem.eql(u8, args[1], "spawned-default-signal")) {
        _ = linux.kill(linux.getpid(), .TERM);
        return 8;
    }

    if (std.mem.eql(u8, args[1], "spawned-keeper-reaps")) {
        var pipe: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS) return 4;

        const parent_rc = linux.fork();
        if (linux.errno(parent_rc) != .SUCCESS) return 5;
        const parent_pid: linux.pid_t = @intCast(parent_rc);
        if (parent_pid == 0) {
            _ = linux.close(pipe[0]);
            const orphan_rc = linux.fork();
            if (linux.errno(orphan_rc) != .SUCCESS) linux.exit(6);
            const orphan_pid: linux.pid_t = @intCast(orphan_rc);
            if (orphan_pid == 0) linux.exit(0);
            const pid_bytes = std.mem.asBytes(&orphan_pid);
            if (linux.errno(linux.write(pipe[1], pid_bytes.ptr, pid_bytes.len)) != .SUCCESS) {
                linux.exit(7);
            }
            linux.exit(0);
        }

        _ = linux.close(pipe[1]);
        var orphan_pid: linux.pid_t = undefined;
        const pid_bytes = std.mem.asBytes(&orphan_pid);
        const read_rc = linux.read(pipe[0], pid_bytes.ptr, pid_bytes.len);
        _ = linux.close(pipe[0]);
        if (linux.errno(read_rc) != .SUCCESS or read_rc != @sizeOf(linux.pid_t)) return 8;

        var status: i32 = undefined;
        var wait_rc = linux.waitpid(parent_pid, &status, 0);
        while (linux.errno(wait_rc) == .INTR) wait_rc = linux.waitpid(parent_pid, &status, 0);
        if (linux.errno(wait_rc) != .SUCCESS or !linux.W.IFEXITED(@bitCast(status)) or
            linux.W.EXITSTATUS(@bitCast(status)) != 0)
        {
            return 9;
        }

        var tries: usize = 0;
        while (tries < 2000) : (tries += 1) {
            const exists_rc = linux.kill(orphan_pid, @fromBackingInt(@intCast(0)));
            if (linux.errno(exists_rc) == .SRCH) return 0;
            if (linux.errno(exists_rc) != .SUCCESS) return 10;
            var pause: linux.timespec = .{ .sec = 0, .nsec = 1_000_000 };
            _ = linux.nanosleep(&pause, null);
        }
        return 11;
    }

    if (std.mem.eql(u8, args[1], "spawned-count-opens")) {
        var made: usize = 0;
        while (made < opens_in_probe) : (made += 1) {
            const rc = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(rc) != .SUCCESS) return 5;
            _ = linux.close(@intCast(rc));
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-name-paths")) {
        var made: usize = 0;
        while (made < 3) : (made += 1) {
            const rc = linux.openat(linux.AT.FDCWD, named_ungranted, .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(rc) == .SUCCESS) _ = linux.close(@intCast(rc));
        }
        const second = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(second) != .SUCCESS) return 5;
        _ = linux.close(@intCast(second));

        const inside = linux.openat(linux.AT.FDCWD, named_granted, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(inside) == .SUCCESS) _ = linux.close(@intCast(inside));
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-kill-the-reader")) {
        const before = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(before) != .SUCCESS) return 5;
        _ = linux.close(@intCast(before));

        // The reader runs outside the program's Landlock domain, so the signal
        // scope refuses the kill and the reader keeps serving.
        if (linux.errno(linux.kill(reader_pid_in_namespace, std.posix.SIG.KILL)) != .PERM) return 6;

        const after = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(after) != .SUCCESS) return 7;
        _ = linux.close(@intCast(after));
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-stop-the-reader")) {
        // This trapped call cannot finish before R exists and serves it.
        const before = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(before) != .SUCCESS) return 5;
        _ = linux.close(@intCast(before));
        // Refused the same way, so the reader cannot be held and teardown never waits.
        if (linux.errno(linux.kill(reader_pid_in_namespace, .STOP)) != .PERM) return 6;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-leave-daemon")) {
        // The forked process still carries the filter, so a supervisor that waited for it would hold the tool call.
        const forked = linux.fork();
        if (linux.errno(forked) != .SUCCESS) return 5;
        if (forked == 0) {
            var pause: linux.timespec = .{ .sec = 0, .nsec = 250_000_000 };
            _ = linux.nanosleep(&pause, null);
            const opened = linux.openat(linux.AT.FDCWD, "/probe", .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(opened) == .SUCCESS) _ = linux.close(@intCast(opened));
            return 0;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-caps-drop")) {
        // `capget` would read the cleared effective/permitted/inheritable sets, not `CapBnd`, so this reads `PR_CAPBSET_READ` instead.
        var cap: usize = 0;
        while (cap <= linux.CAP.LAST_CAP) : (cap += 1) {
            const rc = linux.prctl(@backingInt(linux.PR.CAPBSET_READ), cap, 0, 0, 0);
            const cap_errno = linux.errno(rc);
            if (cap_errno == .INVAL) break; // A kernel older than CAP.LAST_CAP: nothing above this exists.
            if (cap_errno != .SUCCESS) return 5;
            if (rc != 0) return 1; // Still in the bounding set. The drop did not run, or did not finish.
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-stdin-devnull")) {
        var stx: linux.Statx = undefined;
        const rc = linux.statx(std.posix.STDIN_FILENO, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
        if (linux.errno(rc) != .SUCCESS) return 5;
        const is_char_device = (stx.mode & linux.S.IFMT) == linux.S.IFCHR;
        return if (is_char_device) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "spawned-stdin-pipe")) {
        var stx: linux.Statx = undefined;
        const stat_rc = linux.statx(std.posix.STDIN_FILENO, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
        if (linux.errno(stat_rc) != .SUCCESS) return 5;

        // A pipe, where /dev/null and a terminal are character devices.
        if ((stx.mode & linux.S.IFMT) != linux.S.IFIFO) {
            std.debug.print("spawned-stdin-pipe: descriptor 0 is not a pipe\n", .{});
            return 1;
        }

        // Not a terminal: TIOCSTI needs descriptor 0 to be one, and a pipe answers ENOTTY.
        var termios: linux.termios = undefined;
        if (linux.errno(linux.tcgetattr(std.posix.STDIN_FILENO, &termios)) == .SUCCESS) {
            std.debug.print("spawned-stdin-pipe: descriptor 0 is a terminal\n", .{});
            return 1;
        }

        var buffer: [stdin_pipe_token.len]u8 = undefined;
        var filled: usize = 0;
        while (filled < buffer.len) {
            const rc = linux.read(std.posix.STDIN_FILENO, buffer[filled..].ptr, buffer.len - filled);
            const read_errno = linux.errno(rc);
            if (read_errno == .INTR) continue;
            if (read_errno != .SUCCESS) return 5;
            if (rc == 0) break;
            filled += rc;
        }
        if (!std.mem.eql(u8, buffer[0..filled], stdin_pipe_token)) {
            std.debug.print("spawned-stdin-pipe: descriptor 0 carried other bytes\n", .{});
            return 1;
        }

        var extra: [1]u8 = undefined;
        const eof_rc = linux.read(std.posix.STDIN_FILENO, &extra, 1);
        if (linux.errno(eof_rc) != .SUCCESS or eof_rc != 0) {
            std.debug.print("spawned-stdin-pipe: descriptor 0 never reached end of file\n", .{});
            return 1;
        }

        // The exemption is one descriptor wide: a directory descriptor on the host root must be gone.
        const escape_fd = std.fmt.parseInt(i32, id_arg, 10) catch return 5;
        if (linux.errno(linux.fcntl(escape_fd, linux.F.GETFD, 0)) != .BADF) {
            std.debug.print("spawned-stdin-pipe: an inherited descriptor survived\n", .{});
            return 1;
        }

        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-open-fd-set")) {
        const filtered = std.mem.eql(u8, id_arg, "filtered");
        if (!filtered and !std.mem.eql(u8, id_arg, "plain")) return 5;

        var fd: i32 = 0;
        while (fd < open_fd_set_scan_limit) : (fd += 1) {
            const is_open = linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS;
            const belongs = fd <= std.posix.STDERR_FILENO or
                (filtered and fd == chock_net.net_broker.fd_number);
            if (is_open == belongs) continue;
            if (is_open) {
                std.debug.print("spawned-open-fd-set: descriptor {d} crossed execve\n", .{fd});
            } else {
                std.debug.print("spawned-open-fd-set: descriptor {d} did not reach the program\n", .{fd});
            }
            return 1;
        }

        if (fileTypeOf(std.posix.STDIN_FILENO) != linux.S.IFCHR) {
            std.debug.print("spawned-open-fd-set: descriptor 0 is not a character device\n", .{});
            return 1;
        }
        if (filtered and fileTypeOf(chock_net.net_broker.fd_number) != linux.S.IFSOCK) {
            std.debug.print("spawned-open-fd-set: the broker descriptor is not a socket\n", .{});
            return 1;
        }

        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-proc-mask")) {
        // The list comes from `namespace.masked_proc_entries` itself, so a name added there is covered on the day it is added.
        var checked: usize = 0;
        for (palisade.linux.namespace.masked_proc_entries) |name| {
            var path_buffer: [64]u8 = undefined;
            const path = std.fmt.bufPrintSentinel(&path_buffer, "/proc/{s}", .{name}, 0) catch return 5;

            const fd_rc = linux.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0);
            const open_errno = linux.errno(fd_rc);
            if (open_errno == .NOENT) continue;
            if (open_errno != .SUCCESS) {
                std.debug.print("spawned-proc-mask: open {s}: {s}\n", .{ path, @tagName(open_errno) });
                return 5;
            }
            const fd: i32 = @intCast(fd_rc);
            defer _ = linux.close(fd);

            var buffer: [256]u8 = undefined;
            const read_rc = linux.read(fd, &buffer, buffer.len);
            if (linux.errno(read_rc) != .SUCCESS) {
                std.debug.print("spawned-proc-mask: read {s}: {s}\n", .{ path, @tagName(linux.errno(read_rc)) });
                return 5;
            }
            if (read_rc != 0) {
                std.debug.print("spawned-proc-mask: {s} gave {d} bytes\n", .{ path, read_rc });
                return 1;
            }
            checked += 1;
        }
        // `cmdline`, `version` and `kallsyms` are in every kernel.
        if (checked < 3) {
            std.debug.print("spawned-proc-mask: only {d} entries existed to check\n", .{checked});
            return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-proc-live")) {
        var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const link_rc = linux.readlink("/proc/self/exe", &link_buffer, link_buffer.len);
        if (linux.errno(link_rc) != .SUCCESS) {
            std.debug.print("spawned-proc-live: /proc/self/exe: {s}\n", .{@tagName(linux.errno(link_rc))});
            return 1;
        }
        if (!std.mem.eql(u8, link_buffer[0..link_rc], "/probe")) {
            std.debug.print("spawned-proc-live: /proc/self/exe gave {s}\n", .{link_buffer[0..link_rc]});
            return 1;
        }

        const fd_rc = linux.open("/proc/uptime", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(fd_rc) != .SUCCESS) {
            std.debug.print("spawned-proc-live: open /proc/uptime: {s}\n", .{@tagName(linux.errno(fd_rc))});
            return 5;
        }
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);
        var buffer: [256]u8 = undefined;
        const read_rc = linux.read(fd, &buffer, buffer.len);
        if (linux.errno(read_rc) != .SUCCESS) {
            std.debug.print("spawned-proc-live: read /proc/uptime: {s}\n", .{@tagName(linux.errno(read_rc))});
            return 5;
        }
        if (read_rc == 0) {
            std.debug.print("spawned-proc-live: /proc/uptime was empty\n", .{});
            return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-forge-exit")) {
        writeTestFile(arena, "/work/output.txt", "chock forge-exit probe content\n") catch |err| {
            std.debug.print("spawned-forge-exit: could not write the marker: {s}\n", .{@errorName(err)});
            return 5;
        };
        return 111;
    }

    if (std.mem.eql(u8, args[1], "spawned-loop-write")) {
        // If PDEATHSIG never arms, this process orphans and keeps writing.
        while (true) {
            const fd = linux.open("/work/heartbeat.txt", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
            if (linux.errno(fd) == .SUCCESS) {
                const handle: i32 = @intCast(fd);
                _ = linux.write(handle, "x", 1);
                _ = linux.close(handle);
            }
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5_000_000 }, null);
        }
    }

    if (std.mem.eql(u8, args[1], "spawned-fork-loop-write")) {
        const child = linux.fork();
        if (linux.errno(child) != .SUCCESS) {
            std.debug.print("spawned-fork-loop-write: fork failed\n", .{});
            return 5;
        }

        if (@as(linux.pid_t, @intCast(child)) == 0) {
            while (true) {
                const fd = linux.open("/work/heartbeat.txt", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
                if (linux.errno(fd) == .SUCCESS) {
                    const handle: i32 = @intCast(fd);
                    _ = linux.write(handle, "x", 1);
                    _ = linux.close(handle);
                }
                _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5_000_000 }, null);
            }
        }

        const marker = linux.open("/work/forked.txt", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
        if (linux.errno(marker) == .SUCCESS) {
            const handle: i32 = @intCast(marker);
            _ = linux.write(handle, "f", 1);
            _ = linux.close(handle);
        }

        while (true) _ = linux.nanosleep(&.{ .sec = 3600, .nsec = 0 }, null);
    }

    if (std.mem.eql(u8, args[1], "spawned-setsid-fork-loop-write")) {
        // `PR_SET_PDEATHSIG` fires on a death, and `cgroup.kill` on membership, so neither reads the process group setsid() left.
        const child = linux.fork();
        if (linux.errno(child) != .SUCCESS) {
            std.debug.print("spawned-setsid-fork-loop-write: fork failed\n", .{});
            return 5;
        }

        if (@as(linux.pid_t, @intCast(child)) == 0) {
            // setsid fails with EPERM for a process that already leads a group.
            const setsid_rc = linux.setsid();
            if (linux.errno(setsid_rc) != .SUCCESS) {
                std.debug.print(
                    "spawned-setsid-fork-loop-write: setsid: {s}\n",
                    .{@tagName(linux.errno(setsid_rc))},
                );
                return 5;
            }
            writeTestFile(arena, "/work/setsid-ok", "ok\n") catch |err| {
                std.debug.print(
                    "spawned-setsid-fork-loop-write: could not write the setsid marker: {s}\n",
                    .{@errorName(err)},
                );
                return 5;
            };

            while (true) {
                const fd = linux.open("/work/heartbeat.txt", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
                if (linux.errno(fd) == .SUCCESS) {
                    const handle: i32 = @intCast(fd);
                    _ = linux.write(handle, "x", 1);
                    _ = linux.close(handle);
                }
                _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5_000_000 }, null);
            }
        }

        const marker = linux.open("/work/forked.txt", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
        if (linux.errno(marker) == .SUCCESS) {
            const handle: i32 = @intCast(marker);
            _ = linux.write(handle, "f", 1);
            _ = linux.close(handle);
        }

        while (true) _ = linux.nanosleep(&.{ .sec = 3600, .nsec = 0 }, null);
    }

    if (std.mem.eql(u8, args[1], "spawned-signal-group")) {
        // `kill(0, sig)` names the caller's own process group, which a fresh pid namespace does not renumber.
        const rc = linux.kill(0, .USR1);
        const kill_errno = linux.errno(rc);
        if (kill_errno != .SUCCESS) {
            std.debug.print("spawned-signal-group: kill(0, USR1): {s}\n", .{@tagName(kill_errno)});
            return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "spawned-group-press")) {
        // Catches the signal rather than dying, so arrival and death read apart.
        catchSignal(.USR1);
        writeTestFile(arena, "/work/started", "started\n") catch |err| {
            std.debug.print("spawned-group-press: could not write the marker: {s}\n", .{@errorName(err)});
            return 5;
        };

        if (!waitForPath("/work/go")) {
            std.debug.print("spawned-group-press: the caller never wrote /work/go\n", .{});
            return 4;
        }
        return if (probe.caller_signal_seen.load(.monotonic)) 1 else 0;
    }

    return null;
}
