//! `chock logout`: end one platform login, on the platform and in the store.

const std = @import("std");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");

const Exit = @import("exit.zig").Exit;
const directory_help = @import("directory_help.zig");
const trust = @import("trust.zig");
const platform_api = @import("platform.zig");
const tty = @import("tty.zig");

const usage_text =
    \\Usage: chock logout --platform <https-url> [options]
    \\
    \\Options:
    \\  --platform <https-url>     End the login on this Chock platform. The credential is
    \\                             revoked on the platform and then dropped from the store.
    \\  --org <uuid>               Which organization to log out of, when this machine holds
    \\                             a login for more than one on that platform.
    \\  -h, --help                 Print this text.
    \\
;

const Options = struct {
    platform: ?[]const u8 = null,
    org: ?[]const u8 = null,
};

const ParseError = error{ HelpWanted, BadArguments };

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map.*;

    _ = exe_path;

    const options = parseOptions(args) catch |err| switch (err) {
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        error.BadArguments => return Exit.usage.code(),
    };

    const platform_url = options.platform orelse {
        tty.print(.err, "chock logout: --platform names the platform to log out of.\n\n{s}", .{usage_text});
        return Exit.usage.code();
    };

    const config_dir = chock_auth.paths.configDir(arena, &env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("logout", .config);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    const data_dir = chock_auth.paths.dataDir(arena, &env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("logout", .data);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    const credential_store = chock_auth.config.credentialStore(arena, io, config_dir);
    const driver = chock_auth.store.Driver{
        .data_dir = data_dir,
        .store = credential_store,
        .env = &env,
    };

    return platformLogout(arena, gpa, io, &env, driver.secrets(), data_dir, platform_url, options);
}

fn platformLogout(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    platform_url: []const u8,
    options: Options,
) !u8 {
    const endpoints = platform_api.endpointsFor(arena, platform_url) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.UrlNotSafe => {
            tty.print(
                .err,
                "chock logout: a platform url must be https, and carry no path, user name, query " ++
                    "or fragment.\n",
                .{},
            );
            return Exit.usage.code();
        },
    };

    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*one| one.deinit(gpa);

    var logins = chock_auth.platform.read(gpa, io, data_dir, &diag) catch |err| {
        reportStoreFault("the platform logins could not be read", &diag, err);
        return Exit.faulted.code();
    };
    defer logins.deinit();

    const org = whichOrg(&logins, endpoints.base, options) orelse return Exit.usage.code();

    var loaded = chock_auth.platform.load(gpa, io, secrets, org, &diag) catch |err| {
        reportStoreFault("the platform login could not be read", &diag, err);
        return Exit.faulted.code();
    } orelse {
        // The index named this login and the store has no value for it. The
        // entry is the only thing left to drop.
        tty.print(
            .warn,
            "chock logout: the index named a login for organization {s} and the store holds no " ++
                "credential for it, so there was nothing to revoke. The entry is dropped.\n",
            .{org},
        );
        return forgetAndReport(gpa, io, secrets, data_dir, org, &diag);
    };
    defer loaded.deinit();
    const held = loaded.value();

    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);

    const answer = platform_api.revoke(
        gpa,
        zurl_transport.transport(),
        endpoints,
        held.access_token,
        held.refresh_token,
    ) catch |err| {
        // The credential may still be live on the platform, so it stays in the
        // store. Dropping it here would leave a login nobody can end.
        tty.print(
            .err,
            "chock logout: the platform would not revoke this login ({t}). It is still stored, " ++
                "so this can be run again.\n",
            .{err},
        );
        return Exit.faulted.code();
    };

    switch (answer) {
        .done => tty.print(
            .plain,
            "chock logout: revoked the {t} login \"{s}\" for organization {s} at {s}.\n",
            .{ held.subject_kind, held.subject, held.org, held.platform_url },
        ),
        .already_gone => tty.print(
            .plain,
            "chock logout: the platform had already ended this login, so only the stored " ++
                "credential was left to drop.\n",
            .{},
        ),
    }
    return forgetAndReport(gpa, io, secrets, data_dir, org, &diag);
}

/// Which org to log out of, or null when the person has to say.
fn whichOrg(
    logins: *const chock_auth.platform.Logins,
    base: []const u8,
    options: Options,
) ?[]const u8 {
    if (options.org) |named| {
        if (logins.find(base, named) != null) return named;
        tty.print(
            .err,
            "chock logout: this machine holds no login for organization {s} at {s}.\n",
            .{ named, base },
        );
        return null;
    }

    var found: ?[]const u8 = null;
    var count: usize = 0;
    for (logins.entries()) |entry| {
        if (!std.mem.eql(u8, entry.platform_url, base)) continue;
        count += 1;
        if (found == null) found = entry.org;
    }

    if (count == 0) {
        tty.print(.err, "chock logout: this machine holds no login at {s}.\n", .{base});
        return null;
    }
    if (count > 1) {
        tty.print(
            .err,
            "chock logout: this machine holds {d} logins at {s}, so say which organization:\n",
            .{ count, base },
        );
        for (logins.entries()) |entry| {
            if (!std.mem.eql(u8, entry.platform_url, base)) continue;
            tty.print(.err, "  chock logout --platform {s} --org {s}\n", .{ base, entry.org });
        }
        return null;
    }
    return found;
}

fn forgetAndReport(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    org: []const u8,
    diag: *?chock_auth.store.Diagnostic,
) !u8 {
    chock_auth.platform.forget(gpa, io, secrets, data_dir, org, diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StoreCannotRemove => {
            // The revoke already happened, so what is left is a dead value in a
            // store this build cannot delete from.
            const name = chock_auth.platform.keyName(gpa, org) catch return Exit.faulted.code();
            defer gpa.free(name);
            tty.print(
                .warn,
                "chock logout: this credentials store does not delete, so the revoked value is " ++
                    "still in it under \"{s}\". Remove it where the store declares it.\n",
                .{name},
            );
            return Exit.finished.code();
        },
        else => {
            reportStoreFault("the platform login could not be dropped", diag, err);
            return Exit.faulted.code();
        },
    };
    return Exit.finished.code();
}

fn reportStoreFault(
    what: []const u8,
    diag: *?chock_auth.store.Diagnostic,
    err: anyerror,
) void {
    if (diag.*) |*one| {
        tty.print(.err, "chock logout: {s}: {f}\n", .{ what, one });
    } else {
        tty.print(.err, "chock logout: {s}: {s}\n", .{ what, @errorName(err) });
    }
}

fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) return error.HelpWanted;

        const name, const inline_value = splitOption(arg);
        if (std.mem.eql(u8, name, "--platform")) {
            options.platform = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock logout: --platform needs an https url.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            if (!std.mem.startsWith(u8, options.platform.?, "https://")) {
                tty.print(.err, "chock logout: a platform url must start with https://.\n", .{});
                return error.BadArguments;
            }
            continue;
        }
        if (std.mem.eql(u8, name, "--org")) {
            options.org = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock logout: --org needs an organization uuid.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            if (!chock_auth.platform.orgIsAcceptable(options.org.?)) {
                tty.print(.err, "chock logout: --org takes an organization uuid.\n", .{});
                return error.BadArguments;
            }
            continue;
        }
        tty.print(.err, "chock logout: {s} is not an option of this command.\n\n{s}", .{ arg, usage_text });
        return error.BadArguments;
    }
    return options;
}

fn splitOption(arg: []const u8) struct { []const u8, ?[]const u8 } {
    if (std.mem.indexOfScalar(u8, arg, '=')) |at| {
        return .{ arg[0..at], arg[at + 1 ..] };
    }
    return .{ arg, null };
}

const testing = std.testing;

fn dirOf(buffer: []u8, dir: std.Io.Dir) ![]const u8 {
    const length = try dir.realPath(testing.io, buffer);
    return buffer[0..length];
}

fn anEntry(org: []const u8, subject: []const u8) chock_auth.platform.IndexEntry {
    return .{
        .platform_url = "https://platform.example",
        .org = org,
        .subject = subject,
        .subject_kind = .person,
        .stored_ms = 1_700_000_000_000,
    };
}

const org_one = "0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e";
const org_two = "11111111-2222-4333-8444-555555555555";

test "--platform takes one https url and --org takes a uuid" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const good = try parseOptions(&.{ "--platform", "https://platform.example" });
    try testing.expectEqualStrings("https://platform.example", good.platform.?);
    try testing.expectEqual(@as(?[]const u8, null), good.org);

    const with_org = try parseOptions(&.{ "--platform=https://platform.example", "--org", org_one });
    try testing.expectEqualStrings(org_one, with_org.org.?);

    try testing.expectError(error.HelpWanted, parseOptions(&.{"--help"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--platform", "http://platform.example" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--platform", "file:///etc/passwd" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{"--platform"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--platform", "https://a.example", "--org", "not-a-uuid" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{"--provider"}));
}

test "one login on a platform needs no org, and two name both commands" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    try chock_auth.platform.record(testing.allocator, testing.io, data_dir, anEntry(org_one, "ross"), null);
    {
        var logins = try chock_auth.platform.read(testing.allocator, testing.io, data_dir, null);
        defer logins.deinit();
        try testing.expectEqualStrings(
            org_one,
            whichOrg(&logins, "https://platform.example", .{}).?,
        );
    }

    try chock_auth.platform.record(testing.allocator, testing.io, data_dir, anEntry(org_two, "other"), null);
    var logins = try chock_auth.platform.read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(
        @as(?[]const u8, null),
        whichOrg(&logins, "https://platform.example", .{}),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds 2 logins") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), org_one) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), org_two) != null);

    // Named, each one is found, and neither answers for the other platform.
    try testing.expectEqualStrings(
        org_two,
        whichOrg(&logins, "https://platform.example", .{ .org = org_two }).?,
    );
    try testing.expectEqual(
        @as(?[]const u8, null),
        whichOrg(&logins, "https://other.example", .{ .org = org_two }),
    );
}

test "a platform with no login says so, and names no organization" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try dirOf(&buffer, tmp.dir);

    var logins = try chock_auth.platform.read(testing.allocator, testing.io, data_dir, null);
    defer logins.deinit();
    try testing.expectEqual(
        @as(?[]const u8, null),
        whichOrg(&logins, "https://platform.example", .{}),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no login") != null);
}
