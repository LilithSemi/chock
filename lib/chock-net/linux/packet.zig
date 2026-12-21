//! Unix socket messages and optional descriptor transfer.
const std = @import("std");
const linux = std.os.linux;

pub fn send(fd: i32, bytes: []const u8, handle: ?i32) bool {
    var iov = [1]std.posix.iovec_const{.{ .base = bytes.ptr, .len = bytes.len }};
    var control: [control_bytes]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    if (handle) |one| {
        const header: *linux.cmsghdr = @ptrCast(&control);
        header.* = .{ .len = cmsg_len, .level = linux.SOL.SOCKET, .type = linux.SCM.RIGHTS };
        @memcpy(control[cmsg_data_offset..][0..@sizeOf(i32)], std.mem.asBytes(&one));
    }
    const message = linux.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = if (handle != null) &control else null,
        .controllen = if (handle != null) control.len else 0,
        .flags = 0,
    };
    return linux.sendmsg(fd, &message, linux.MSG.NOSIGNAL) == bytes.len;
}

pub const Received = union(enum) {
    packet: struct { len: usize, flags: u32, handle: ?i32 },
    nothing,
    peer_gone,
};

pub fn receive(fd: i32, bytes: []u8, rights: bool) Received {
    var iov = [1]std.posix.iovec{.{ .base = bytes.ptr, .len = bytes.len }};
    var control: [control_bytes]u8 align(@alignOf(linux.cmsghdr)) = undefined;
    var message = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = if (rights) &control else null,
        .controllen = if (rights) control.len else 0,
        .flags = 0,
    };
    const rc = linux.recvmsg(fd, &message, if (rights) linux.MSG.CMSG_CLOEXEC else 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN, .INTR => return .nothing,
        else => return .peer_gone,
    }
    const handle = if (rights) firstReceivedFd(&message, &control) else null;
    if (rc == 0) {
        if (handle) |one| _ = linux.close(one);
        return .peer_gone;
    }
    return .{ .packet = .{ .len = rc, .flags = message.flags, .handle = handle } };
}

pub fn makePair() error{SocketFailed}![2]i32 {
    var fds: [2]i32 = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &fds);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    return fds;
}

fn cmsgAlign(len: usize) usize {
    const width: usize = @sizeOf(usize);
    return (len + width - 1) & ~(width - 1);
}

pub const cmsg_data_offset: usize = cmsgAlign(@sizeOf(linux.cmsghdr));

pub const cmsg_len: usize = cmsg_data_offset + @sizeOf(i32);

pub const control_bytes: usize = cmsg_data_offset + cmsgAlign(@sizeOf(i32));

fn firstReceivedFd(message: *const linux.msghdr, control: []align(@alignOf(linux.cmsghdr)) const u8) ?i32 {
    if (message.controllen < cmsg_len) return null;

    const header: *const linux.cmsghdr = @ptrCast(@alignCast(control.ptr));
    if (header.level != linux.SOL.SOCKET or header.type != linux.SCM.RIGHTS) return null;
    if (header.len < cmsg_len or header.len > message.controllen) return null;

    const payload = header.len - cmsg_data_offset;
    const count = payload / @sizeOf(i32);
    if (count == 0) return null;

    var first: i32 = undefined;
    @memcpy(std.mem.asBytes(&first), control[cmsg_data_offset..][0..@sizeOf(i32)]);
    var index: usize = 1;
    while (index < count) : (index += 1) {
        var extra: i32 = undefined;
        @memcpy(std.mem.asBytes(&extra), control[cmsg_data_offset + index * @sizeOf(i32) ..][0..@sizeOf(i32)]);
        _ = linux.close(extra);
    }
    if ((message.flags & linux.MSG.CTRUNC) != 0) {
        _ = linux.close(first);
        return null;
    }
    return first;
}
