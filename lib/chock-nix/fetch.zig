//! Network targets and approval for flake input fetches.

const std = @import("std");

pub const Fetch = struct {
    subject: []const u8,
    url: []const u8,
    host: []const u8,
    port: u16,
};

pub const Unreadable = struct {
    subject: []const u8,
    url: []const u8,
    why: Why,

    pub const Why = enum {
        scheme_unknown,
        no_host,
        port_not_a_port,
    };
};

pub const UrlError = error{
    UrlSchemeUnknown,
    UrlHasNoHost,
    UrlPortNotAPort,
};

pub const Target = struct {
    host: []const u8,
    port: u16,
};

pub const schemes = [_]struct { name: []const u8, port: u16 }{
    .{ .name = "https", .port = 443 },
    .{ .name = "http", .port = 80 },
    .{ .name = "ftp", .port = 21 },
    .{ .name = "git", .port = 9418 },
    .{ .name = "ssh", .port = 22 },
};

pub fn portOf(scheme: []const u8) ?u16 {
    for (schemes) |one| {
        if (std.ascii.eqlIgnoreCase(scheme, one.name)) return one.port;
    }
    return null;
}

pub fn withoutTransport(url: []const u8) []const u8 {
    const mark = std.mem.indexOf(u8, url, "://") orelse return url;
    const plus = std.mem.lastIndexOfScalar(u8, url[0..mark], '+') orelse return url;
    return url[plus + 1 ..];
}

pub fn targetOf(given: []const u8) UrlError!Target {
    const url = withoutTransport(given);
    const mark = std.mem.indexOf(u8, url, "://") orelse return error.UrlSchemeUnknown;
    const default_port = portOf(url[0..mark]) orelse return error.UrlSchemeUnknown;

    const rest = url[mark + 3 ..];
    const authority = rest[0 .. std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len];
    // A user name and a password belong to nobody's policy key.
    const after_user = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at|
        authority[at + 1 ..]
    else
        authority;
    if (after_user.len == 0) return error.UrlHasNoHost;
    // An address in brackets is the one host shape whose colons are not a port boundary, so it is refused rather than parsed: the action namer takes only letters, digits, hyphen and dot.
    if (after_user[0] == '[') return error.UrlHasNoHost;

    if (std.mem.lastIndexOfScalar(u8, after_user, ':')) |colon| {
        const host = after_user[0..colon];
        if (host.len == 0) return error.UrlHasNoHost;
        const port = std.fmt.parseInt(u16, after_user[colon + 1 ..], 10) catch
            return error.UrlPortNotAPort;
        if (port == 0) return error.UrlPortNotAPort;
        return .{ .host = host, .port = port };
    }
    return .{ .host = after_user, .port = default_port };
}

pub fn unreadableRefusal(
    allocator: std.mem.Allocator,
    one: Unreadable,
) std.mem.Allocator.Error![]u8 {
    return switch (one.why) {
        .scheme_unknown => std.fmt.allocPrint(
            allocator,
            "{s} fetches {s}, and that is not a scheme this reads. Only http and https can be " ++
                "named as a host and a port, so nothing was built. Use an input that fetches " ++
                "over https.",
            .{ one.subject, one.url },
        ),
        .no_host => std.fmt.allocPrint(
            allocator,
            "{s} fetches {s}, which names no host this can put to a rule, so nothing was built.",
            .{ one.subject, one.url },
        ),
        .port_not_a_port => std.fmt.allocPrint(
            allocator,
            "{s} fetches {s}, whose port is not a port, so nothing was built.",
            .{ one.subject, one.url },
        ),
    };
}

pub const Verdict = union(enum) {
    permitted,
    refused: []const u8,
};

pub const RuleAnswer = enum {
    allow,
    deny,
    unsettled,
};

pub const Gate = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        permit_all: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            wanted: []const Fetch,
        ) std.mem.Allocator.Error!Verdict,
        rule_for: *const fn (ptr: *anyopaque, one: Fetch) RuleAnswer,
    };

    pub fn permitAll(
        self: Gate,
        allocator: std.mem.Allocator,
        wanted: []const Fetch,
    ) std.mem.Allocator.Error!Verdict {
        if (wanted.len == 0) return .permitted;
        return self.vtable.permit_all(self.ptr, allocator, wanted);
    }

    pub fn ruleFor(self: Gate, one: Fetch) RuleAnswer {
        return self.vtable.rule_for(self.ptr, one);
    }

    pub const refusing: Gate = .{ .ptr = undefined, .vtable = &refusing_vtable };

    const refusing_vtable: VTable = .{
        .permit_all = refuseFn,
        .rule_for = settlesNothing,
    };

    fn refuseFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: []const Fetch,
    ) std.mem.Allocator.Error!Verdict {
        return .{ .refused = "this session can ask nobody about a host" };
    }

    fn settlesNothing(_: *anyopaque, _: Fetch) RuleAnswer {
        return .unsettled;
    }
};

const testing = std.testing;

test "a url becomes a host and a port, and a scheme this does not know is refused" {
    const secure = try targetOf("https://example.com/a/b.tar.gz");
    try testing.expectEqualStrings("example.com", secure.host);
    try testing.expectEqual(@as(u16, 443), secure.port);

    const plain = try targetOf("http://example.com/a");
    try testing.expectEqualStrings("example.com", plain.host);
    try testing.expectEqual(@as(u16, 80), plain.port);

    const named = try targetOf("https://example.com:8443/a?q=1#f");
    try testing.expectEqualStrings("example.com", named.host);
    try testing.expectEqual(@as(u16, 8443), named.port);

    const with_user = try targetOf("https://someone:secret@example.com/a");
    try testing.expectEqualStrings("example.com", with_user.host);

    const plain_ftp = try targetOf("ftp://ftp.gmplib.org/pub/gmp-6.3.0/gmp-6.3.0.tar.bz2");
    try testing.expectEqualStrings("ftp.gmplib.org", plain_ftp.host);
    try testing.expectEqual(@as(u16, 21), plain_ftp.port);

    const git_daemon = try targetOf("git://sourceware.org/git/systemtap.git");
    try testing.expectEqualStrings("sourceware.org", git_daemon.host);
    try testing.expectEqual(@as(u16, 9418), git_daemon.port);

    const secure_shell = try targetOf("ssh://git@example.com/a.git");
    try testing.expectEqualStrings("example.com", secure_shell.host);
    try testing.expectEqual(@as(u16, 22), secure_shell.port);

    const over_https = try targetOf("git+https://git.example.com/a/b.git");
    try testing.expectEqualStrings("git.example.com", over_https.host);
    try testing.expectEqual(@as(u16, 443), over_https.port);

    const over_ssh = try targetOf("git+ssh://git@example.com/a.git");
    try testing.expectEqualStrings("example.com", over_ssh.host);
    try testing.expectEqual(@as(u16, 22), over_ssh.port);

    const over_http = try targetOf("git+http://git.example.com/a.git");
    try testing.expectEqual(@as(u16, 80), over_http.port);

    try testing.expectError(error.UrlSchemeUnknown, targetOf("sftp://example.com/a"));
    try testing.expectError(error.UrlSchemeUnknown, targetOf("s3://example.com/a"));
    try testing.expectError(error.UrlSchemeUnknown, targetOf("mirror://gnu/a.tar.gz"));
    try testing.expectError(error.UrlSchemeUnknown, targetOf("example.com/a"));

    try testing.expectError(error.UrlHasNoHost, targetOf("https:///a/b"));
    try testing.expectError(error.UrlHasNoHost, targetOf("https://[2001:db8::1]/a"));
    try testing.expectError(error.UrlPortNotAPort, targetOf("https://example.com:http/a"));
    try testing.expectError(error.UrlPortNotAPort, targetOf("https://example.com:0/a"));
}
