//! Who can end the process that holds a guest, by the guest's socket path.
//! The process that started a guest registers here, and a call that finds the guest unresponsive asks for it to be ended.
const std = @import("std");

pub const Stop = struct {
    ptr: *anyopaque,
    run: *const fn (ptr: *anyopaque) void,
};

const max_entries = 16;

const Entry = struct {
    path: []const u8,
    instance: u64,
    stop: Stop,
};

var counter: std.atomic.Value(u64) = .init(1);

/// A value no other guest of this process has had. A stop or a timer made for one guest can then be told from one made for a later guest on the same path.
pub fn newInstance() u64 {
    return counter.fetchAdd(1, .monotonic);
}

var lock: std.Io.Mutex = .init;
var entries: [max_entries]?Entry = @splat(null);

/// The path is borrowed, so it must stay valid until `remove` returns.
pub fn add(io: std.Io, path: []const u8, instance: u64, stop: Stop) bool {
    lock.lockUncancelable(io);
    defer lock.unlock(io);
    for (&entries) |*slot| {
        if (slot.* != null) continue;
        slot.* = .{ .path = path, .instance = instance, .stop = stop };
        return true;
    }
    return false;
}

pub fn remove(io: std.Io, path: []const u8) void {
    lock.lockUncancelable(io);
    defer lock.unlock(io);
    for (&entries) |*slot| {
        const one = slot.* orelse continue;
        if (std.mem.eql(u8, one.path, path)) slot.* = null;
    }
}

/// Null when nothing is registered for the path.
pub fn instanceOf(io: std.Io, path: []const u8) ?u64 {
    lock.lockUncancelable(io);
    defer lock.unlock(io);
    for (entries) |slot| {
        const one = slot orelse continue;
        if (std.mem.eql(u8, one.path, path)) return one.instance;
    }
    return null;
}

/// Runs the stop under the lock, so `remove` returning means no stop is still running.
pub fn end(io: std.Io, path: []const u8, instance: u64) bool {
    lock.lockUncancelable(io);
    defer lock.unlock(io);
    for (entries) |slot| {
        const one = slot orelse continue;
        if (!std.mem.eql(u8, one.path, path) or one.instance != instance) continue;
        one.stop.run(one.stop.ptr);
        return true;
    }
    return false;
}

const testing = std.testing;

test "a registered stop runs once for its path and not after it is removed" {
    var count: usize = 0;
    const Counter = struct {
        fn run(ptr: *anyopaque) void {
            const n: *usize = @ptrCast(@alignCast(ptr));
            n.* += 1;
        }
    };
    const path = "/tmp/guest-a";
    const first = newInstance();
    const second = newInstance();
    try testing.expect(first != second);
    try testing.expect(add(testing.io, path, first, .{ .ptr = &count, .run = Counter.run }));
    try testing.expectEqual(@as(?u64, first), instanceOf(testing.io, path));
    try testing.expect(!end(testing.io, "/tmp/guest-b", first));
    try testing.expect(!end(testing.io, path, second));
    try testing.expectEqual(@as(usize, 0), count);
    try testing.expect(end(testing.io, path, first));
    try testing.expectEqual(@as(usize, 1), count);
    remove(testing.io, path);
    try testing.expect(!end(testing.io, path, first));
    try testing.expectEqual(@as(usize, 1), count);
}
