//! What the `chock-vmm` module is on a build that cannot run a guest.

const std = @import("std");
const types = @import("vmm_types.zig");

pub const available = false;
pub const snapshots = false;

pub const Sev = types.Sev;

pub const Options = types.Options(Share, "");

const Share = struct { name: []const u8, host_path: []const u8, writable: bool };

pub const fork_sets_control = types.fork_sets_control;

pub fn shareCovers(path: []const u8, root: []const u8) bool {
    if (root.len == 0) return false;
    if (!std.mem.startsWith(u8, path, root)) return false;
    if (path.len == root.len) return true;
    if (root[root.len - 1] == '/') return true;
    return path[root.len] == '/';
}

pub fn shareNameFor(
    allocator: std.mem.Allocator,
    taken: []const Options.Share,
    directory: []const u8,
) std.mem.Allocator.Error![]const u8 {
    _ = taken;
    return allocator.dupe(u8, std.fs.path.basename(directory));
}

pub const Reached = types.Reached;

pub const Reaches = types.Reaches;

pub fn serveReaching(
    io: std.Io,
    control: std.posix.fd_t,
    reaches: Reaches,
    stopping: *std.atomic.Value(bool),
) void {
    _ = io;
    _ = control;
    _ = reaches;
    _ = stopping;
}

pub const Fault = types.Fault;

pub const ForkError = types.ForkError;

pub const SendError = types.SendError;

pub const SnapshotError = types.SnapshotError;

pub const ReadyError = types.ReadyError;

pub const Child = struct {
    pid: std.posix.pid_t,
    control: i32,
    sev: Sev = .off,

    pub fn sendShares(
        self: *Child,
        allocator: std.mem.Allocator,
        shares: []const Options.Share,
    ) SendError!void {
        _ = self;
        _ = allocator;
        _ = shares;
        return error.Broke;
    }

    pub fn waitReady(self: *Child, io: std.Io, limit_ms: u64) ReadyError!void {
        _ = self;
        _ = io;
        _ = limit_ms;
        return error.GuestGone;
    }

    pub fn snapshotStop(self: *Child) SnapshotError!void {
        _ = self;
        return error.Broke;
    }

    pub fn fault(self: *Child) ?Fault {
        _ = self;
        return .{ .said = "this build runs no guest" };
    }

    pub fn kill(self: *Child) void {
        _ = self;
    }

    pub fn stop(self: *Child) void {
        _ = self;
    }

    pub fn wait(self: *Child) u8 {
        _ = self;
        return 1;
    }
};

pub fn forkHost(io: std.Io, options: Options, console_fd: std.posix.fd_t) ForkError!Child {
    _ = io;
    _ = options;
    _ = console_fd;
    return error.NoGuest;
}

pub const Attached = types.Attached;

pub const AttachError = types.AttachError;

pub fn attach(
    io: std.Io,
    socket_path: []const u8,
    shares: anytype,
    port: u32,
    refused: anytype,
) AttachError!Attached {
    _ = io;
    _ = socket_path;
    _ = shares;
    _ = port;
    _ = refused;
    return error.NoGuest;
}
