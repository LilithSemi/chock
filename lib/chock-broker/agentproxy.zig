//! An ssh agent proxy joined to the person's agent, only while one approved push
//! runs. It cannot judge a signature by its bytes. It reads the agent framing
//! and passes only a key list request and a sign request, so a call cannot
//! remove, lock or add a key.

const std = @import("std");
const chock_proto = @import("chock-proto");

const diagnostic = @import("diagnostic.zig");
const socket = @import("socket.zig");

pub const Diagnostic = diagnostic.Diagnostic;

pub const env_socket = "SSH_AUTH_SOCK";

pub const socket_name = "a";

pub const max_links: usize = 4;

pub const buffer_bytes: usize = 8192;

pub const max_passes: usize = 64;

/// The most bytes of one request, length prefix included. A longer request is
/// refused and the link ends.
pub const max_request_bytes: usize = 16 * 1024;

const agent_failure = [_]u8{ 0, 0, 0, 1, 5 };
const request_identities: u8 = 11;
const sign_request: u8 = 13;

/// `std.posix` has no `close` in Zig 0.16.
fn closeHandle(handle: std.posix.fd_t) void {
    _ = std.posix.system.close(handle);
}

const Link = struct {
    inside: ?std.posix.fd_t = null,
    host: ?std.posix.fd_t = null,
    pending: [max_request_bytes]u8 = undefined,
    have: usize = 0,

    fn free(self: Link) bool {
        return self.inside == null;
    }

    fn drop(self: *Link) void {
        if (self.inside) |handle| closeHandle(handle);
        if (self.host) |handle| closeHandle(handle);
        self.* = .{};
    }
};

pub const Proxy = struct {
    server: std.Io.net.Server,
    socket_path: []const u8,
    host_socket: []const u8,
    owner_uid: std.posix.uid_t,
    links: [max_links]Link = @splat(.{}),
    accepted: usize = 0,
    refused: usize = 0,
    strangers: usize = 0,
    denied: usize = 0,
    to_agent: usize = 0,
    to_sandbox: usize = 0,
    diagnostic: ?Diagnostic = null,

    pub const OpenError = socket.Endpoint.OpenError;

    /// The parent directory is Landlock read-only in the sandbox, so a sandboxed process can't replace the socket.
    pub fn open(
        io: std.Io,
        path: []const u8,
        host_socket: []const u8,
        diag: ?*?Diagnostic,
    ) OpenError!Proxy {
        const address = try socket.addressFor(path, diag);

        const parent = std.fs.path.dirname(path) orelse return error.SocketUnavailable;
        try socket.ensureDir(io, parent, diag);

        std.Io.Dir.deleteFileAbsolute(io, path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => {
                _ = diagnostic.note(diag, .{ .socket_not_removed = .{ .path = path, .err = err } });
                return error.SocketUnavailable;
            },
        };

        const server = address.listen(io, .{ .kernel_backlog = 2 }) catch |err| {
            _ = diagnostic.note(diag, .{ .socket_not_opened = .{ .path = path, .err = err } });
            return error.SocketUnavailable;
        };

        return .{
            .server = server,
            .socket_path = path,
            .host_socket = host_socket,
            .owner_uid = std.posix.system.getuid(),
        };
    }

    /// The capability to sign lasts until this call: run it on every exit from an approved push, failing or not.
    pub fn close(self: *Proxy, io: std.Io) void {
        for (&self.links) |*link| link.drop();
        self.server.deinit(io);
        std.Io.Dir.deleteFileAbsolute(io, self.socket_path) catch {};
    }

    pub fn busy(self: *const Proxy) bool {
        for (self.links) |link| {
            if (!link.free()) return true;
        }
        return false;
    }

    pub fn step(self: *Proxy, io: std.Io, budget_ms: i32) void {
        var passes: usize = 0;
        while (passes < max_passes) : (passes += 1) {
            if (!self.onePass(io, if (passes == 0) budget_ms else 0)) return;
        }
    }

    fn onePass(self: *Proxy, io: std.Io, timeout_ms: i32) bool {
        var fds: [1 + 2 * max_links]std.posix.pollfd = undefined;
        var owners: [1 + 2 * max_links]usize = undefined;
        var count: usize = 0;

        fds[count] = .{ .fd = self.server.socket.handle, .events = std.posix.POLL.IN, .revents = 0 };
        owners[count] = max_links;
        count += 1;

        for (&self.links, 0..) |*link, index| {
            if (link.free()) continue;
            fds[count] = .{ .fd = link.inside.?, .events = std.posix.POLL.IN, .revents = 0 };
            owners[count] = index;
            count += 1;
            fds[count] = .{ .fd = link.host.?, .events = std.posix.POLL.IN, .revents = 0 };
            owners[count] = index;
            count += 1;
        }

        const ready = std.posix.poll(fds[0..count], timeout_ms) catch return false;
        if (ready == 0) return false;

        var moved = false;
        if (fds[0].revents & std.posix.POLL.IN != 0) {
            self.takeOne(io);
            moved = true;
        }

        // Walk backwards, so a dropped slot cannot move the entries still to read.
        var at = count;
        while (at > 1) {
            at -= 1;
            const index = owners[at];
            var link = &self.links[index];
            if (link.free()) continue;
            const revents = fds[at].revents;
            if (revents == 0) continue;
            const from_inside = fds[at].fd == link.inside;
            if (revents & std.posix.POLL.IN != 0) {
                if (self.pump(link, from_inside)) {
                    moved = true;
                    continue;
                }
                link.drop();
                moved = true;
                continue;
            }
            if (revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
                link.drop();
                moved = true;
            }
        }
        return moved;
    }

    fn takeOne(self: *Proxy, io: std.Io) void {
        const stream = self.server.accept(io) catch return;
        const inside = stream.socket.handle;
        var joined = false;
        defer if (!joined) closeHandle(inside);

        const uid = socket.peerUid(inside) orelse {
            self.strangers += 1;
            return;
        };
        if (uid != self.owner_uid) {
            self.strangers += 1;
            _ = diagnostic.note(&self.diagnostic, .{ .client_uid_refused = .{
                .uid = uid,
                .owner_uid = self.owner_uid,
            } });
            return;
        }

        const slot = self.freeSlot() orelse {
            self.refused += 1;
            return;
        };

        const address = chock_proto.control.unixAddress(self.host_socket) catch {
            self.refused += 1;
            return;
        };
        const agent = address.connect(io) catch {
            self.refused += 1;
            return;
        };

        slot.* = .{ .inside = inside, .host = agent.socket.handle };
        self.accepted += 1;
        joined = true;
    }

    fn freeSlot(self: *Proxy) ?*Link {
        for (&self.links) |*link| {
            if (link.free()) return link;
        }
        return null;
    }

    fn pump(self: *Proxy, link: *Link, from_inside: bool) bool {
        const source = if (from_inside) link.inside.? else link.host.?;
        const target = if (from_inside) link.host.? else link.inside.?;

        if (!from_inside) {
            var buffer: [buffer_bytes]u8 = undefined;
            const read = std.posix.read(source, &buffer) catch return false;
            if (read == 0) return false;
            if (!socket.writeAll(target, buffer[0..read])) return false;
            self.to_sandbox += read;
            return true;
        }

        const read = std.posix.read(source, link.pending[link.have..]) catch return false;
        if (read == 0) return false;
        link.have += read;

        while (link.have >= 4) {
            const body = std.mem.readInt(u32, link.pending[0..4], .big);
            if (body == 0 or body > max_request_bytes - 4) return false;
            const total = 4 + @as(usize, body);
            if (link.have < total) break;

            const kind = link.pending[4];
            if (kind == request_identities or kind == sign_request) {
                if (!socket.writeAll(target, link.pending[0..total])) return false;
                self.to_agent += total;
            } else {
                self.denied += 1;
                if (!socket.writeAll(source, &agent_failure)) return false;
            }
            std.mem.copyForwards(u8, link.pending[0 .. link.have - total], link.pending[total..link.have]);
            link.have -= total;
        }
        return true;
    }
};

comptime {
    for (@typeInfo(Proxy).@"struct".field_names, @typeInfo(Proxy).@"struct".field_types) |field_name, _| {
        const name = field_name;
        if (std.mem.indexOf(u8, name, "key") != null or
            std.mem.indexOf(u8, name, "secret") != null or
            std.mem.indexOf(u8, name, "signature") != null)
        {
            @compileError("agentproxy.Proxy must hold no key: remove the field " ++ name ++
                ". The proxy moves bytes and the key stays on the host.");
        }
    }
}

test "the proxy answers REMOVE_ALL_IDENTITIES with failure and sends nothing upstream" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, ".", &root_buffer);
    const root = root_buffer[0..root_len];

    var upstream_path_buffer: [128]u8 = undefined;
    const upstream_path = try std.fmt.bufPrint(&upstream_path_buffer, "{s}/up", .{root});
    var proxy_path_buffer: [128]u8 = undefined;
    const proxy_path = try std.fmt.bufPrint(&proxy_path_buffer, "{s}/p/a", .{root});

    const upstream_address = try chock_proto.control.unixAddress(upstream_path);
    var upstream = try upstream_address.listen(io, .{});
    defer upstream.deinit(io);

    var proxy = try Proxy.open(io, proxy_path, upstream_path, null);
    defer proxy.close(io);

    const client_address = try chock_proto.control.unixAddress(proxy_path);
    const client = try client_address.connect(io);
    defer closeHandle(client.socket.handle);

    proxy.step(io, 200);
    const remove_all = [_]u8{ 0, 0, 0, 1, 19 };
    try std.testing.expect(socket.writeAll(client.socket.handle, &remove_all));
    proxy.step(io, 200);

    const upstream_link = try upstream.accept(io);
    defer closeHandle(upstream_link.socket.handle);
    var upstream_seen: [16]u8 = undefined;
    var upstream_len: usize = 0;
    if (socket.readable(upstream_link.socket.handle, 200)) {
        upstream_len = try std.posix.read(upstream_link.socket.handle, &upstream_seen);
    }
    try std.testing.expectEqual(@as(usize, 0), upstream_len);

    const failure = [_]u8{ 0, 0, 0, 1, 5 };
    var reply: [16]u8 = undefined;
    var reply_len: usize = 0;
    if (socket.readable(client.socket.handle, 200)) {
        reply_len = try std.posix.read(client.socket.handle, &reply);
    }
    try std.testing.expectEqualSlices(u8, &failure, reply[0..reply_len]);
}

test "the proxy passes a key list request and refuses a LOCK split over two writes" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, ".", &root_buffer);
    const root = root_buffer[0..root_len];

    var upstream_path_buffer: [128]u8 = undefined;
    const upstream_path = try std.fmt.bufPrint(&upstream_path_buffer, "{s}/up", .{root});
    var proxy_path_buffer: [128]u8 = undefined;
    const proxy_path = try std.fmt.bufPrint(&proxy_path_buffer, "{s}/p/a", .{root});

    const upstream_address = try chock_proto.control.unixAddress(upstream_path);
    var upstream = try upstream_address.listen(io, .{});
    defer upstream.deinit(io);

    var proxy = try Proxy.open(io, proxy_path, upstream_path, null);
    defer proxy.close(io);

    const client_address = try chock_proto.control.unixAddress(proxy_path);
    const client = try client_address.connect(io);
    defer closeHandle(client.socket.handle);

    proxy.step(io, 200);
    const upstream_link = try upstream.accept(io);
    defer closeHandle(upstream_link.socket.handle);

    const list = [_]u8{ 0, 0, 0, 1, 11 };
    try std.testing.expect(socket.writeAll(client.socket.handle, &list));
    proxy.step(io, 200);
    var seen: [16]u8 = undefined;
    try std.testing.expect(socket.readable(upstream_link.socket.handle, 200));
    const got = try std.posix.read(upstream_link.socket.handle, &seen);
    try std.testing.expectEqualSlices(u8, &list, seen[0..got]);

    const lock = [_]u8{ 0, 0, 0, 3, 22, 'a', 'b' };
    try std.testing.expect(socket.writeAll(client.socket.handle, lock[0..3]));
    proxy.step(io, 50);
    try std.testing.expect(socket.writeAll(client.socket.handle, lock[3..]));
    proxy.step(io, 200);
    try std.testing.expect(!socket.readable(upstream_link.socket.handle, 100));

    const failure = [_]u8{ 0, 0, 0, 1, 5 };
    var reply: [16]u8 = undefined;
    try std.testing.expect(socket.readable(client.socket.handle, 200));
    const reply_len = try std.posix.read(client.socket.handle, &reply);
    try std.testing.expectEqualSlices(u8, &failure, reply[0..reply_len]);
}
