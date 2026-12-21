//! Types shared by the guest controller and its unavailable implementation.

const std = @import("std");

pub fn Options(comptime ShareType: type, comptime cmdline_default: []const u8) type {
    return struct {
        kernel: []const u8 = "",
        initrd: ?[]const u8 = null,
        cmdline: []const u8 = cmdline_default,
        memory_mb: u64 = 512,
        cpus: u32 = 1,
        session: []const u8 = "",
        port: u32 = 1024,
        shares: []const Share = &.{},
        seconds: ?u64 = null,
        /// Resume a stopped guest instead of booting the kernel and initrd.
        restore: ?[]const u8 = null,
        /// Where a snapshot-stop command writes the stopped guest.
        save: ?[]const u8 = null,
        control: i32,

        pub const Share = ShareType;
    };
}

pub const Sev = enum {
    off,
    sev,

    pub fn text(self: Sev) []const u8 {
        return switch (self) {
            .off => "off",
            .sev => "sev",
        };
    }

    pub fn fromText(said: []const u8) Sev {
        if (std.mem.eql(u8, said, "sev")) return .sev;
        return .off;
    }
};

pub const Fault = struct {
    said: []const u8,
    detail: []const u8 = "",
};

pub const ForkError = error{
    NoChannel,
    NoFork,
    NoGuest,
};

pub const SendError = error{
    OutOfMemory,
    Broke,
};

pub const SnapshotError = error{Broke};

pub const ReadyError = error{
    GuestRefused,
    GuestGone,
    GuestSlow,
};

pub const Attached = struct {
    control: std.posix.fd_t,
    stream: std.posix.fd_t,
};

pub const AttachError = error{
    NoGuest,
    ShareRefused,
    NoStream,
};

pub const Reached = union(enum) {
    connected: std.posix.fd_t,
    refused,
};

pub const Reaches = struct {
    ptr: *anyopaque,
    decide: *const fn (ptr: *anyopaque, text: []const u8, port: u16) Reached,
};

pub const fork_sets_control: i32 = -1;
