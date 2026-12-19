//! The calls the seccomp filter refuses. A death by SIGSYS is the pass.
//!
//! One block for each operation. `test/sandbox/probe.zig` does the setup, then
//! offers the operation to each family in turn, so order between families
//! cannot matter: every block names the operation exactly.

const std = @import("std");
const linux = std.os.linux;
const probe = @import("../probe.zig");
const Op = probe.Op;

/// The protection bits and the mapping flags the filter is tested against.
const prot_read: u32 = 0x1;
const prot_write: u32 = 0x2;
const prot_exec: u32 = 0x4;
const map_private_anon: u32 = 0x02 | 0x20;
const removeShmSegment = probe.removeShmSegment;
const createShmSegment = probe.createShmSegment;
const ringRefusal = probe.ringRefusal;

/// Answers null when the operation is not one this family owns.
pub fn dispatch(it: Op) anyerror!?u8 {
    const args = it.args;

    if (std.mem.eql(u8, args[1], "ptrace")) {
        const rc = linux.syscall4(.ptrace, 0, 0, 0, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "umount-protected")) {
        // The path need not be a real mount point, since the filter kills the call first.
        const rc = linux.umount2("/work/chock.zon", linux.MNT.DETACH);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "open-tree-attr-protected")) {
        // open_tree_attr is open_tree and mount_setattr in one call. Without OPEN_TREE_CLONE it acts on the live mount.
        const MountAttr = extern struct {
            attr_set: u64 = 0,
            attr_clr: u64 = 0,
            propagation: u64 = 0,
            userns_fd: u64 = 0,
        };
        const mount_attr_rdonly: u64 = 0x00000001;
        var attr = MountAttr{ .attr_clr = mount_attr_rdonly };
        const path: [*:0]const u8 = "/work/chock.zon";
        const rc = linux.syscall5(
            .open_tree_attr,
            @as(usize, @bitCast(@as(isize, linux.AT.FDCWD))),
            @intFromPtr(path),
            0,
            @intFromPtr(&attr),
            @sizeOf(MountAttr),
        );
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "userfaultfd")) {
        const rc = linux.syscall1(.userfaultfd, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "io-uring-setup")) {
        var params: linux.io_uring_params = std.mem.zeroes(linux.io_uring_params);
        const rc = linux.io_uring_setup(1, &params);
        return ringRefusal(rc);
    }

    if (std.mem.eql(u8, args[1], "io-uring-enter")) {
        // This probe holds no ring, so a handed over ring would stay usable if the filter did not refuse first.
        const rc = linux.syscall6(.io_uring_enter, @bitCast(@as(isize, -1)), 1, 0, 0, 0, 0);
        return ringRefusal(rc);
    }

    if (std.mem.eql(u8, args[1], "io-uring-register")) {
        const rc = linux.syscall4(.io_uring_register, @bitCast(@as(isize, -1)), 0, 0, 0);
        return ringRefusal(rc);
    }

    if (std.mem.eql(u8, args[1], "io-uring-then-work")) {
        var params: linux.io_uring_params = std.mem.zeroes(linux.io_uring_params);
        const rc = linux.io_uring_setup(1, &params);
        if (linux.errno(rc) != .PERM) return 4;
        if (linux.getpid() <= 0) return 4;
        return 0;
    }

    if (std.mem.eql(u8, args[1], "getpid")) {
        _ = linux.getpid();
        return 0;
    }

    if (std.mem.eql(u8, args[1], "personality-rwx")) {
        const read_implies_exec: usize = 0x0400000;
        const rc = linux.syscall1(.personality, read_implies_exec);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "personality-read")) {
        const read_current: usize = 0xffffffff;
        const rc = linux.syscall1(.personality, read_current);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "mmap-wx")) {
        const prot: linux.PROT = @bitCast(prot_write | prot_exec);
        const flags: linux.MAP = @bitCast(map_private_anon);
        const rc = linux.mmap(null, 4096, prot, flags, -1, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "ptrace-relaxed")) {
        // The relaxed setting turns off one rule, so this must still die.
        const rc = linux.syscall4(.ptrace, 0, 0, 0, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "io-uring-setup-relaxed")) {
        var params: linux.io_uring_params = std.mem.zeroes(linux.io_uring_params);
        const rc = linux.io_uring_setup(1, &params);
        return ringRefusal(rc);
    }

    if (std.mem.eql(u8, args[1], "mmap-wx-relaxed")) {
        const prot: linux.PROT = @bitCast(prot_write | prot_exec);
        const flags: linux.MAP = @bitCast(map_private_anon);
        const rc = linux.mmap(null, 4096, prot, flags, -1, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "mmap-then-exec")) {
        const rw: linux.PROT = @bitCast(prot_read | prot_write);
        const flags: linux.MAP = @bitCast(map_private_anon);
        const rc = linux.mmap(null, 4096, rw, flags, -1, 0);
        if (linux.errno(rc) != .SUCCESS) return 1;
        const addr: [*]u8 = @ptrFromInt(rc);
        addr[0] = 0xc0; // Write to the page while it is not executable.
        const rx: linux.PROT = @bitCast(prot_read | prot_exec);
        const rc2 = linux.mprotect(addr, 4096, rx);
        return if (linux.errno(rc2) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "pkey-wx")) {
        const rw: linux.PROT = @bitCast(prot_read | prot_write);
        const flags: linux.MAP = @bitCast(map_private_anon);
        const rc = linux.mmap(null, 4096, rw, flags, -1, 0);
        if (linux.errno(rc) != .SUCCESS) return 1;
        const rc2 = linux.syscall4(.pkey_mprotect, rc, 4096, prot_write | prot_exec, 0);
        return if (linux.errno(rc2) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "shmat-exec")) {
        const shmid = createShmSegment() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer removeShmSegment(shmid);
        const shm_exec: usize = 0x8000;
        const rc = linux.syscall3(.shmat, shmid, 0, shm_exec);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "shmat-plain")) {
        const shmid = createShmSegment() catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        defer removeShmSegment(shmid);
        const rc = linux.syscall3(.shmat, shmid, 0, 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    return null;
}
