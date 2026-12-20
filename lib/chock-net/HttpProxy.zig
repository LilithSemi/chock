//! Adapts an HTTP client to a SOCKS tunnel. The HTTP client still
//! owns the request and verifies TLS against the original hostname.

const std = @import("std");
const SocksProxy = @import("SocksProxy.zig");
const Io = std.Io;
const net = Io.net;

const Self = @This();

// An Io vtable has one userdata pointer. Own the backend so the SOCKS hooks
// can recover this proxy while the other operations still see a Threaded.
threaded: Io.Threaded,
vtable: Io.VTable,
origin_host: [net.HostName.max_len]u8,
origin_host_len: usize,
origin_port: u16,
proxy: SocksProxy,
pinned_address: ?net.IpAddress = null,

pub fn init(allocator: std.mem.Allocator, base_url: []const u8, proxy_url: []const u8) !Self {
    const origin = try std.Uri.parse(base_url);
    const protocol = std.http.Client.Protocol.fromUri(origin) orelse return error.InvalidProviderUrl;
    return initForUri(allocator, origin, protocol, try SocksProxy.parse(proxy_url));
}

pub fn initPinned(allocator: std.mem.Allocator, origin: std.Uri, proxy: SocksProxy, address: net.IpAddress) !Self {
    const protocol = std.http.Client.Protocol.fromUri(origin) orelse return error.InvalidProviderUrl;
    var result = try initForUri(allocator, origin, protocol, proxy);
    result.pinned_address = address;
    return result;
}

fn initForUri(allocator: std.mem.Allocator, origin: std.Uri, protocol: std.http.Client.Protocol, proxy: SocksProxy) !Self {
    var host_buffer: [net.HostName.max_len]u8 = undefined;
    const origin_host = try net.HostName.fromUri(origin, &host_buffer);
    const origin_host_len = origin_host.bytes.len;
    var owned_host: [net.HostName.max_len]u8 = undefined;
    @memcpy(owned_host[0..origin_host_len], origin_host.bytes);
    return .{
        .threaded = .init(allocator, .{}),
        .vtable = undefined,
        .origin_host = owned_host,
        .origin_host_len = origin_host_len,
        .origin_port = origin.port orelse if (protocol == .tls) @as(u16, 443) else 80,
        .proxy = proxy,
    };
}

pub fn deinit(self: *Self) void {
    self.threaded.deinit();
}

pub fn io(self: *Self) Io {
    var wrapped = self.threaded.io();
    self.vtable = wrapped.vtable.*;
    self.vtable.netLookup = lookup;
    self.vtable.netConnectIp = connect;
    wrapped.vtable = &self.vtable;
    return wrapped;
}

fn fromUserdata(userdata: ?*anyopaque) *Self {
    const threaded: *Io.Threaded = @ptrCast(@alignCast(userdata));
    return @fieldParentPtr("threaded", threaded);
}

// The HTTP client needs a lookup result to drive its TCP connection. Return a
// marker for this origin only. The SOCKS handshake performs any real lookup.
fn lookup(
    userdata: ?*anyopaque,
    host: net.HostName,
    resolved: *Io.Queue(net.HostName.LookupResult),
    options: net.HostName.LookupOptions,
) net.HostName.LookupError!void {
    const self = fromUserdata(userdata);
    const underlying = self.threaded.io();
    defer resolved.close(underlying);
    if (!std.ascii.eqlIgnoreCase(host.bytes, self.origin_host[0..self.origin_host_len]) or options.port != self.origin_port) {
        return error.UnknownHostName;
    }
    resolved.putOne(underlying, .{ .address = .{ .ip4 = .unspecified(options.port) } }) catch |err| switch (err) {
        error.Closed => unreachable,
        error.Canceled => return error.Canceled,
    };
}

fn connect(
    userdata: ?*anyopaque,
    address: *const net.IpAddress,
    options: net.IpAddress.ConnectOptions,
) net.IpAddress.ConnectError!net.Socket {
    const self = fromUserdata(userdata);
    if (options.mode != .stream or address.* != .ip4 or
        !std.mem.eql(u8, &address.ip4.bytes, &.{ 0, 0, 0, 0 }) or
        address.ip4.port != self.origin_port) return error.AccessDenied;

    const underlying = self.threaded.io();
    const stream = if (self.pinned_address) |pinned|
        try self.proxy.openAddress(underlying, pinned)
    else
        try self.proxy.open(underlying, self.origin_host[0..self.origin_host_len], self.origin_port);
    return stream.socket;
}
