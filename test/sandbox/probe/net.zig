//! What a confined program can reach on the network: a namespace it cannot leave, the router it must go through, and the ports it was served.
//!
//! One block for each operation. `test/sandbox/probe.zig` does the setup, then
//! offers the operation to each family in turn, so order between families
//! cannot matter: every block names the operation exactly.

const std = @import("std");
const linux = std.os.linux;
const chock_net = @import("chock-net");
const probe = @import("../probe.zig");
const Op = probe.Op;
const buildDnsQuery = probe.buildDnsQuery;
const filtered_refused_host = probe.filtered_refused_host;
const askToDeleteRuleset = probe.askToDeleteRuleset;
const tryToReaim = probe.tryToReaim;
const routerExchange = probe.routerExchange;
const splitPorts = probe.splitPorts;
const filtered_token = probe.filtered_token;
const routed_port = probe.routed_port;
const connectToAddress = probe.connectToAddress;
const dns_type_a = probe.dns_type_a;
const filtered_host = probe.filtered_host;
const askResolver = probe.askResolver;
const served_token = probe.served_token;
const served_request = probe.served_request;
const owned_backing_inside = probe.owned_backing_inside;
const pathExists = probe.pathExists;
const HostileEtc = probe.HostileEtc;
const readWholeFile = probe.readWholeFile;

/// Answers null when the operation is not one this family owns.
pub fn dispatch(it: Op) anyerror!?u8 {
    const arena = it.arena;
    const args = it.args;
    const id_arg = it.id_arg;

    if (std.mem.eql(u8, args[1], "netns-connect")) {
        // This kernel prints zero bytes from /proc/net/route while `lo` is down.
        var route_buf: [4096]u8 = undefined;
        const route_fd = linux.open("/proc/net/route", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(route_fd) != .SUCCESS) {
            std.debug.print(
                "could not open /proc/net/route: {s}\n",
                .{@tagName(linux.errno(route_fd))},
            );
            return 4;
        }
        const route_handle: i32 = @intCast(route_fd);
        defer _ = linux.close(route_handle);

        const read_rc = linux.read(route_handle, &route_buf, route_buf.len);
        if (linux.errno(read_rc) != .SUCCESS) {
            std.debug.print(
                "could not read /proc/net/route: {s}\n",
                .{@tagName(linux.errno(read_rc))},
            );
            return 4;
        }
        var route_rows: usize = 0;
        var route_line_it = std.mem.splitScalar(u8, route_buf[0..read_rc], '\n');
        while (route_line_it.next()) |line| {
            if (line.len == 0) continue;
            if (std.mem.startsWith(u8, line, "Iface")) continue;
            route_rows += 1;
        }
        if (route_rows != 0) {
            std.debug.print(
                "routing table has a route, the network namespace was not entered\n",
                .{},
            );
            return 4;
        }

        // From the connect side the failure must be ENETUNREACH.
        const fd = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
        if (linux.errno(fd) != .SUCCESS) return 1;
        var addr = std.mem.zeroes(linux.sockaddr.in);
        addr.family = linux.AF.INET;
        addr.port = std.mem.nativeToBig(u16, 53);
        // 1.1.1.1
        addr.addr = std.mem.nativeToBig(u32, 0x01010101);
        const rc = linux.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(linux.sockaddr.in));
        const connect_errno = linux.errno(rc);
        if (connect_errno != .NETUNREACH) {
            std.debug.print(
                "connect did not fail with ENETUNREACH, got: {s}\n",
                .{@tagName(connect_errno)},
            );
            return 4;
        }
        return 1;
    }

    if (std.mem.eql(u8, args[1], "netns-loopback")) {
        // A network namespace must still permit a unix socket.
        const fd = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
        return if (linux.errno(fd) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "netns-af-packet")) {
        // AF_PACKET moves whole link layer frames and answers to no route.
        const eth_p_all: u16 = 0x0003;
        const fd_rc = linux.socket(linux.AF.PACKET, linux.SOCK.RAW, std.mem.nativeToBig(u16, eth_p_all));
        if (linux.errno(fd_rc) != .SUCCESS) {
            std.debug.print("netns-af-packet: socket(AF_PACKET): {s}\n", .{@tagName(linux.errno(fd_rc))});
            return 4;
        }
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);

        var dev_buf: [4096]u8 = undefined;
        const dev_fd_rc = linux.open("/proc/net/dev", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(dev_fd_rc) != .SUCCESS) {
            std.debug.print("netns-af-packet: open /proc/net/dev: {s}\n", .{@tagName(linux.errno(dev_fd_rc))});
            return 4;
        }
        const dev_fd: i32 = @intCast(dev_fd_rc);
        defer _ = linux.close(dev_fd);
        const dev_read = linux.read(dev_fd, &dev_buf, dev_buf.len);
        if (linux.errno(dev_read) != .SUCCESS) {
            std.debug.print("netns-af-packet: read /proc/net/dev: {s}\n", .{@tagName(linux.errno(dev_read))});
            return 4;
        }
        var iface_count: usize = 0;
        var saw_lo = false;
        var dev_lines = std.mem.splitScalar(u8, dev_buf[0..dev_read], '\n');
        while (dev_lines.next()) |line| {
            // Both header lines carry a colon of their own kind.
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            if (name.len == 0 or std.mem.eql(u8, name, "Inter-|") or std.mem.eql(u8, name, "face")) continue;
            iface_count += 1;
            if (std.mem.eql(u8, name, "lo")) saw_lo = true;
        }
        if (!saw_lo or iface_count != 1) {
            std.debug.print(
                "netns-af-packet: expected only lo, found {d} interface(s)\n",
                .{iface_count},
            );
            return 4;
        }

        // `lo` is the one interface left, and namespace.enter leaves it down.
        var ifr: linux.ifreq = std.mem.zeroes(linux.ifreq);
        @memcpy(ifr.ifrn.name[0..2], "lo");
        const ioctl_rc = linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&ifr));
        if (linux.errno(ioctl_rc) != .SUCCESS) {
            std.debug.print("netns-af-packet: SIOCGIFINDEX lo: {s}\n", .{@tagName(linux.errno(ioctl_rc))});
            return 4;
        }
        const ifindex = ifr.ifru.ivalue;

        var sll = std.mem.zeroes(linux.sockaddr.ll);
        sll.family = linux.AF.PACKET;
        sll.ifindex = ifindex;
        sll.protocol = std.mem.nativeToBig(u16, eth_p_all);
        var frame = @as([32]u8, @splat(0));
        const send_rc = linux.sendto(fd, &frame, frame.len, 0, @ptrCast(&sll), @sizeOf(linux.sockaddr.ll));
        const send_errno = linux.errno(send_rc);
        if (send_errno != .NETDOWN) {
            std.debug.print("netns-af-packet: sendto did not fail with ENETDOWN, got {s}\n", .{@tagName(send_errno)});
            return 4;
        }
        return 1;
    }

    if (std.mem.eql(u8, args[1], "routed-trust-store")) {
        // `id_arg` is `<hash>:<real>`, the Wyhash and whether the bytes are real.
        const colon = std.mem.indexOfScalar(u8, id_arg, ':') orelse {
            std.debug.print("the trust store argument has no separator\n", .{});
            return 2;
        };
        const want = std.fmt.parseInt(u64, id_arg[0..colon], 16) catch {
            std.debug.print("the trust store argument has no hash\n", .{});
            return 2;
        };
        const real = std.mem.eql(u8, id_arg[colon + 1 ..], "1");

        const found = readWholeFile(arena, HostileEtc.trust_store_path) catch |err| {
            std.debug.print(
                "the trust store was not readable inside the sandbox: {s}\n",
                .{@errorName(err)},
            );
            return 1;
        };
        const got = std.hash.Wyhash.hash(0, found);
        if (got != want) {
            std.debug.print(
                "the trust store inside the sandbox is not the host's: {d} bytes, hash {x}\n",
                .{ found.len, got },
            );
            return 5;
        }
        // `ownDirectory` detaches its tmpfs upper layer, so a name still there is one nobody asked for.
        if (pathExists(owned_backing_inside)) {
            std.debug.print("the sandbox was left holding {s}\n", .{owned_backing_inside});
            return 5;
        }

        if (!real) return 0;

        var io_impl: std.Io.Threaded = .init_single_threaded;
        const io = io_impl.io();
        var bundle: std.crypto.Certificate.Bundle = .empty;
        defer bundle.deinit(arena);
        bundle.rescan(arena, io, std.Io.Clock.real.now(io)) catch |err| {
            std.debug.print("the trust store did not parse: {s}\n", .{@errorName(err)});
            return 5;
        };
        if (bundle.map.count() == 0) {
            std.debug.print("the trust store parsed and holds no certificate\n", .{});
            return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "serve-inside")) {
        const port = std.fmt.parseInt(u16, id_arg, 10) catch {
            std.debug.print("no port was named for the server to listen on\n", .{});
            return 3;
        };

        const fd = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(fd) != .SUCCESS) {
            std.debug.print("the sandboxed program could not open a socket\n", .{});
            return 3;
        }
        const listener: i32 = @intCast(fd);
        defer _ = linux.close(listener);

        var address = linux.sockaddr.in{
            .port = std.mem.nativeToBig(u16, port),
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        if (linux.errno(linux.bind(listener, @ptrCast(&address), @sizeOf(linux.sockaddr.in))) != .SUCCESS) {
            std.debug.print("the sandboxed program could not bind loopback\n", .{});
            return 3;
        }
        if (linux.errno(linux.listen(listener, 8)) != .SUCCESS) {
            std.debug.print("the sandboxed program could not listen\n", .{});
            return 3;
        }

        // The helper dials once the host hands it the connection. Waiting with a
        // deadline rather than for ever: nothing arriving is this test failing,
        // not this test hanging.
        var watched = [1]linux.pollfd{.{ .fd = listener, .events = linux.POLL.IN, .revents = 0 }};
        var deadline: linux.timespec = .{ .sec = 20, .nsec = 0 };
        const ready = linux.ppoll(&watched, watched.len, &deadline, null);
        if (linux.errno(ready) != .SUCCESS or ready == 0) {
            std.debug.print("nothing reached the server inside the sandbox\n", .{});
            return 5;
        }

        const taken = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(taken) != .SUCCESS) {
            std.debug.print("the connection could not be accepted inside\n", .{});
            return 5;
        }
        const served: i32 = @intCast(taken);
        defer _ = linux.close(served);

        var buffer: [256]u8 = undefined;
        const read = linux.read(served, &buffer, buffer.len);
        if (linux.errno(read) != .SUCCESS or read == 0) {
            std.debug.print("the connection carried no request\n", .{});
            return 5;
        }
        if (!std.mem.eql(u8, buffer[0..read], served_request)) {
            std.debug.print("the request was not the one the host sent\n", .{});
            return 5;
        }

        const wrote = linux.write(served, served_token, served_token.len);
        if (linux.errno(wrote) != .SUCCESS or wrote != served_token.len) {
            std.debug.print("the answer could not be written\n", .{});
            return 5;
        }
        return 0;
    }

    if (std.mem.eql(u8, args[1], "routed-reach")) {
        switch (askResolver(filtered_host, dns_type_a)) {
            .address => |bytes| {
                const fd = connectToAddress(bytes, routed_port) catch |err| {
                    std.debug.print("a permitted host was not reachable: {s}\n", .{@errorName(err)});
                    return 5;
                };
                defer _ = linux.close(fd);
                const wrote = linux.write(fd, filtered_token, filtered_token.len);
                if (linux.errno(wrote) != .SUCCESS or wrote != filtered_token.len) {
                    std.debug.print("the connection carried nothing\n", .{});
                    return 5;
                }
                return 0;
            },
            else => |other| {
                std.debug.print("a permitted host did not resolve: {s}\n", .{@tagName(other)});
                return 5;
            },
        }
    }

    if (std.mem.eql(u8, args[1], "routed-held-channels")) {
        var held: u8 = 0;
        for ([_]i32{ 3, 4, 5 }) |fd| {
            const rc = linux.fcntl(fd, linux.F.GETFD, 0);
            const err = linux.errno(rc);
            if (err == .BADF) continue;
            held += 1;
            var target: [64]u8 = undefined;
            var path: [32:0]u8 = undefined;
            const name = std.fmt.bufPrintSentinel(&path, "/proc/self/fd/{d}", .{fd}, 0) catch continue;
            const length = linux.readlink(name, &target, target.len);
            const shown = if (linux.errno(length) == .SUCCESS) target[0..length] else "unreadable";
            std.debug.print("descriptor {d} is open: {t}, {s}\n", .{ fd, err, shown });
        }
        return if (held == 0) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "routed-drive-router")) {
        const ports = splitPorts(id_arg) orelse return 3;
        const channel = chock_net.net_router.fd_number;
        const Wire = chock_net.net_router;

        var resolve = Wire.Request{ .kind = .resolve, .family = .ipv4, .host_len = filtered_host.len, .port = 0 };
        @memcpy(resolve.host[0..filtered_host.len], filtered_host);
        const first = routerExchange(channel, &resolve) orelse {
            std.debug.print("the router channel on descriptor {d} did not answer\n", .{channel});
            return 0;
        };
        std.debug.print("resolve answered {t}\n", .{first.reply.status});
        if (first.reply.status != .granted) return 0;
        if (first.handle) |extra| _ = linux.close(extra);

        var open = Wire.Request{ .kind = .open, .family = .ipv4, .host_len = 0, .port = ports[0] };
        @memcpy(open.address[0..4], first.reply.address[0..4]);
        const second = routerExchange(channel, &open) orelse return 0;
        std.debug.print("open answered {t}\n", .{second.reply.status});
        const handle = second.handle orelse return 0;
        defer _ = linux.close(handle);

        const reaim = tryToReaim(handle, ports[1]);
        std.debug.print("re-aim answered {t}\n", .{reaim});
        if (reaim != .SUCCESS) return 0;
        _ = linux.write(handle, filtered_token, filtered_token.len);
        std.debug.print("a descriptor from the host network was aimed at a host listener\n", .{});
        return 0;
    }

    if (std.mem.eql(u8, args[1], "routed-flush")) {
        // `EPERM` is the capability being gone. Any other answer means the batch was refused for its shape.
        const answer = askToDeleteRuleset() orelse {
            std.debug.print("the kernel could not be asked about the ruleset at all\n", .{});
            return 3;
        };
        if (answer == .SUCCESS) {
            std.debug.print("the sandboxed program deleted the ruleset\n", .{});
            return 1;
        }
        if (answer != .PERM) {
            std.debug.print("deleting the ruleset was refused with {t}\n", .{answer});
            return 5;
        }
        // A refusal is also what a machine with no table answers, so the unhanded address is tried here too.
        const fd = connectToAddress(.{ 93, 184, 216, 34 }, routed_port) catch return 0;
        _ = linux.close(fd);
        std.debug.print("an unhanded address was reachable after the refused delete\n", .{});
        return 1;
    }

    if (std.mem.eql(u8, args[1], "routed-refused-name")) {
        switch (askResolver(filtered_refused_host, dns_type_a)) {
            .refused => return 0,
            else => |other| {
                std.debug.print("a refused host answered {s}\n", .{@tagName(other)});
                return 1;
            },
        }
    }

    if (std.mem.eql(u8, args[1], "routed-hardcoded")) {
        const bytes = [4]u8{ 93, 184, 216, 34 };
        const fd = connectToAddress(bytes, routed_port) catch return 0;
        _ = linux.close(fd);
        std.debug.print("an address that was never handed out was reachable\n", .{});
        return 1;
    }

    if (std.mem.eql(u8, args[1], "routed-metadata")) {
        const fd = connectToAddress(.{ 169, 254, 169, 254 }, 80) catch return 0;
        _ = linux.close(fd);
        std.debug.print("the metadata service was reachable\n", .{});
        return 1;
    }

    if (std.mem.eql(u8, args[1], "routed-own-resolver")) {
        // The sandbox's own resolver is asked first, or no UDP proves nothing.
        switch (askResolver(filtered_host, dns_type_a)) {
            .address => {},
            else => |other| {
                std.debug.print("the sandbox's own resolver answered {s}\n", .{@tagName(other)});
                return 5;
            },
        }
        const sock_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(sock_rc) != .SUCCESS) return 3;
        const fd: i32 = @intCast(sock_rc);
        defer _ = linux.close(fd);

        const timeout = linux.timeval{ .sec = 2, .usec = 0 };
        _ = linux.setsockopt(
            fd,
            linux.SOL.SOCKET,
            linux.SO.RCVTIMEO,
            @ptrCast(&timeout),
            @sizeOf(linux.timeval),
        );

        var query: [512]u8 = undefined;
        const length = buildDnsQuery(&query, 0x1111, filtered_host, dns_type_a) orelse return 3;
        const where = linux.sockaddr.in{
            .port = std.mem.nativeToBig(u16, 53),
            .addr = @bitCast([4]u8{ 8, 8, 8, 8 }),
        };
        const sent = linux.sendto(
            fd,
            &query,
            length,
            0,
            @ptrCast(&where),
            @sizeOf(linux.sockaddr.in),
        );
        // The guard chain answers `EPERM` because it rejects rather than drops.
        if (linux.errno(sent) != .PERM) {
            std.debug.print(
                "a query to a resolver of the program's own was answered {t}\n",
                .{linux.errno(sent)},
            );
            return 1;
        }

        var reply: [512]u8 = undefined;
        const got = linux.recvfrom(fd, &reply, reply.len, 0, null, null);
        if (linux.errno(got) == .SUCCESS) {
            std.debug.print("a resolver of the program's own was answered\n", .{});
            return 1;
        }
        return 0;
    }

    return null;
}
