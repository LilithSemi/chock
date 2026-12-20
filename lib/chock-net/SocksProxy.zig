//! Opens a SOCKS5 TCP tunnel to a hostname or an already approved IP address.

const std = @import("std");
const zurl_net = @import("zurl-net");
const Io = std.Io;
const net = Io.net;
const Self = @This();

host: zurl_net.tcp.Host,
port: u16,
kind: zurl_net.proxy.Kind,
uri: std.Uri,

pub fn parse(url: []const u8) !Self {
    const uri = try std.Uri.parse(url);
    const kind: zurl_net.proxy.Kind = if (std.ascii.eqlIgnoreCase(uri.scheme, "socks5h"))
        .socks5h
    else if (std.ascii.eqlIgnoreCase(uri.scheme, "socks5"))
        .socks5
    else
        return error.InvalidSocksProxy;
    const component = uri.host orelse return error.InvalidSocksProxy;
    const host = switch (component) {
        .raw, .percent_encoded => |text| text,
    };
    return .{
        .host = try zurl_net.tcp.Host.init(std.mem.trim(u8, host, "[]")),
        .port = uri.port orelse 1080,
        .kind = kind,
        .uri = uri,
    };
}

pub fn openAddress(self: *const Self, io: Io, address: net.IpAddress) net.IpAddress.ConnectError!net.Stream {
    var buffer: [64]u8 = undefined;
    return self.open(io, writeAddress(address, &buffer), address.getPort());
}

fn writeAddress(address: net.IpAddress, buffer: *[64]u8) []const u8 {
    return switch (address) {
        .ip4 => |a| std.fmt.bufPrint(buffer, "{d}.{d}.{d}.{d}", .{
            a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3],
        }) catch unreachable,
        .ip6 => |a| std.fmt.bufPrint(buffer, "{f}", .{
            net.Ip6Address.Unresolved{ .bytes = a.bytes, .interface_name = null },
        }) catch unreachable,
    };
}

fn isAddress(host: []const u8) bool {
    _ = net.IpAddress.parse(host, 0) catch return false;
    return true;
}

fn resolve(io: Io, host: []const u8, port: u16) net.IpAddress.ConnectError!net.IpAddress {
    const name = net.HostName.init(host) catch return error.HostUnreachable;
    var storage: [32]net.HostName.LookupResult = undefined;
    var queue: Io.Queue(net.HostName.LookupResult) = .init(&storage);
    var lookup = io.async(net.HostName.lookup, .{ name, io, &queue, .{ .port = port } });
    defer lookup.cancel(io) catch {};
    var first: ?net.IpAddress = null;
    while (queue.getOne(io)) |result| {
        if (result == .address and first == null) first = result.address;
    } else |err| switch (err) {
        error.Closed => {},
        error.Canceled => return error.Canceled,
    }
    return first orelse error.HostUnreachable;
}

pub fn open(self: *const Self, underlying: Io, host: []const u8, port: u16) net.IpAddress.ConnectError!net.Stream {
    const Result = union(enum) {
        tunnel: net.IpAddress.ConnectError!net.Stream,
        deadline: Io.Cancelable!void,
    };
    var buffer: [2]Result = undefined;
    var race: Io.Select(Result) = .init(underlying, &buffer);
    defer while (race.cancel()) |result| {
        if (result == .tunnel) {
            if (result.tunnel) |stream| stream.close(underlying) else |_| {}
        }
    };
    race.concurrent(.tunnel, tunnel, .{ self, underlying, host, port }) catch return error.SystemResources;
    race.concurrent(.deadline, Io.sleep, .{ underlying, .fromSeconds(15), .awake }) catch return error.SystemResources;
    return switch (try race.await()) {
        .tunnel => |stream| stream,
        .deadline => |deadline| {
            try deadline;
            return error.Timeout;
        },
    };
}

fn tunnel(self: *const Self, underlying: Io, host: []const u8, port: u16) net.IpAddress.ConnectError!net.Stream {
    var address_buffer: [64]u8 = undefined;
    const target = if (self.kind == .socks5 and !isAddress(host))
        writeAddress(try resolve(underlying, host, port), &address_buffer)
    else
        host;
    const stream = zurl_net.tcp.dial(underlying, self.host, self.port, .{}) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.ConnectionRefused,
    };
    errdefer stream.close(underlying);

    var user_buffer: [zurl_net.proxy.socks_credential_len_max]u8 = undefined;
    var password_buffer: [zurl_net.proxy.socks_credential_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &user_buffer);
    defer std.crypto.secureZero(u8, &password_buffer);
    var runner: zurl_net.proxy.Runner = .{ .step = .{ .socks = .{
        .kind = self.kind,
        .target = .{ .host = target, .port = port },
        .credential = .{
            .user = if (self.uri.user) |user| user.toRaw(&user_buffer) catch return error.AccessDenied else "",
            .password = if (self.uri.password) |password|
                password.toRaw(&password_buffer) catch return error.AccessDenied
            else
                "",
        },
    } } };
    const upgrade = runner.upgrade();
    if (!upgrade.run(upgrade.ctx, underlying, stream)) {
        const failure = runner.failure orelse return error.ConnectionRefused;
        return if (failure == error.ProxyCanceled) error.Canceled else error.ConnectionRefused;
    }
    return stream;
}
