//! Where a session's log goes after the run. A sink is a file drop or a url,
//! and a sink the installation requires cannot be dropped by a project.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const oauth = @import("oauth-core");

const audit_sink = @import("../audit_sink.zig");
const trust = @import("../trust.zig");
const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const run = @import("../run.zig");
const Options = run.Options;
const absoluteDir = run.absoluteDir;
const dropPathIn = run.dropPathIn;
const exitWithAudit = run.exitWithAudit;
const parseOptions = run.parseOptions;
const reaches = run.reaches;
const start = run.start;

const testing = std.testing;
const run_testing = @import("testing.zig");
const KeptSecret = run_testing.KeptSecret;
const RecordingObserver = run_testing.RecordingObserver;
const PrinterStep = @import("printer.zig").PrinterStep;

pub const PlannedSink = struct {
    kind: Kind,
    /// The directory, the socket, or the address.
    path: []const u8,
    required: bool = false,

    /// A url sink comes from a flag or the configuration. An issuer sink comes
    /// from a bundle and carries the issuer that signed it.
    const Kind = enum { directory, syslog, url, issuer };

    pub fn kindOf(wanted: chock_policy.org.RequiredSink.Kind) Kind {
        return switch (wanted) {
            .directory => .directory,
            .syslog => .syslog,
            .issuer => .issuer,
        };
    }
};

pub fn auditSinks(
    arena: std.mem.Allocator,
    io: std.Io,
    options: Options,
    org_bundle: ?*const chock_policy.org.Bundle,
    session_id: []const u8,
) std.mem.Allocator.Error![]const PlannedSink {
    var planned: std.ArrayList(PlannedSink) = .empty;

    if (org_bundle) |bundle| for (bundle.sinks) |one| {
        try addPlannedSink(arena, &planned, .{
            .kind = PlannedSink.kindOf(one.kind),
            .path = switch (one.kind) {
                .directory => try dropPathIn(arena, io, one.path, session_id),
                .syslog => one.path,
                .issuer => bundle.issuer,
            },
            .required = true,
        });
    };

    if (options.export_dir) |dir| try addPlannedSink(arena, &planned, .{
        .kind = .directory,
        .path = try dropPathIn(arena, io, try absoluteDir(arena, io, dir), session_id),
    });
    if (options.export_syslog) |path| try addPlannedSink(arena, &planned, .{
        .kind = .syslog,
        .path = path,
    });
    if (options.export_url) |url| try addPlannedSink(arena, &planned, .{
        .kind = .url,
        .path = url,
    });

    return planned.toOwnedSlice(arena);
}

fn addPlannedSink(
    arena: std.mem.Allocator,
    planned: *std.ArrayList(PlannedSink),
    one: PlannedSink,
) std.mem.Allocator.Error!void {
    for (planned.items) |held| {
        if (held.kind == one.kind and std.mem.eql(u8, held.path, one.path)) return;
    }
    try planned.append(arena, one);
}

const max_sinks: usize = chock_policy.org.max_sinks + 2;

pub const ShippingReport = struct {
    entries: [max_sinks]Entry = undefined,
    count: usize = 0,

    const Entry = struct {
        name: []const u8,
        health: chock_proto.ship.Health,
        required: bool = false,

        fn gap(self: Entry) bool {
            return self.health.stalled_at != null or self.health.refused != 0;
        }
    };

    pub fn add(self: *ShippingReport, one: Entry) void {
        if (self.count >= self.entries.len) return;
        self.entries[self.count] = one;
        self.count += 1;
    }

    pub fn slice(self: *const ShippingReport) []const Entry {
        return self.entries[0..self.count];
    }

    pub fn requiredGap(self: *const ShippingReport) bool {
        for (self.slice()) |one| {
            if (one.required and one.gap()) return true;
        }
        return false;
    }
};

pub fn reportShipping(report: *const ShippingReport) void {
    for (report.slice()) |one| {
        if (!one.health.wantsSaying()) {
            tty.print(.plain, "chock run: {d} lines of this session's log reached {s}{s}.\n", .{
                one.health.delivered,
                one.name,
                if (one.required) ", which this installation requires" else "",
            });
            continue;
        }
        if (!one.required) {
            tty.print(.warn, "chock run: the audit sink {s}: {f}\n", .{ one.name, &one.health });
            continue;
        }
        tty.print(
            .warn,
            "chock run: {s} is an audit sink this installation's org policy requires: {f}\n",
            .{ one.name, &one.health },
        );
        if (!one.gap()) continue;
        tty.print(
            .warn,
            "chock run: part of this session's record is on this machine and nowhere else. The " ++
                "session itself is not a failure, because a session must not fail because an " ++
                "audit sink is down. The record is, and a session that otherwise finished " ++
                "reports it as exit {d}.\n",
            .{Exit.audit_gap.code()},
        );
    }
}

/// What a url sink needs besides the address: the store the login sits in and
/// the roots it verifies against.
pub const SinkLogin = struct {
    gpa: std.mem.Allocator,
    data_dir: []const u8,
    secrets: chock_auth.store.Secrets,
    env: *const std.process.Environ.Map,
};

pub const Sinks = struct {
    drops: [max_sinks]chock_proto.ship.FileDrop = @splat(.{ .path = "" }),
    syslogs: [max_sinks]chock_proto.ship.Syslog = @splat(.{ .path = "" }),
    platforms: [max_sinks]audit_sink.Platform = undefined,
    logins: [max_sinks]audit_sink.LoginTokens = undefined,
    renewals: [max_sinks]oauth.ZurlTransport = undefined,
    https: [max_sinks]chock_proto.ship.Http = undefined,
    drop_count: usize = 0,
    syslog_count: usize = 0,
    http_count: usize = 0,
    /// Read once and kept, because a url sink borrows its org name from here.
    index: ?chock_auth.platform.Logins = null,
    sending: [max_sinks]Exporter.Sending = undefined,
    count: usize = 0,

    pub fn open(
        self: *Sinks,
        io: std.Io,
        options: Options,
        planned: []const PlannedSink,
        session_id: []const u8,
        login: ?SinkLogin,
    ) void {
        const continued = options.adopt or options.continue_newest or options.session != null;
        for (planned) |one| {
            if (self.count >= self.sending.len) return;
            const sink = switch (one.kind) {
                .directory => made: {
                    if (self.drop_count >= self.drops.len) return;
                    const slot = &self.drops[self.drop_count];
                    self.drop_count += 1;
                    slot.path = one.path;
                    break :made slot.sink();
                },
                .syslog => made: {
                    if (self.syslog_count >= self.syslogs.len) return;
                    const slot = &self.syslogs[self.syslog_count];
                    self.syslog_count += 1;
                    slot.path = one.path;
                    break :made slot.sink();
                },
                .url, .issuer => made: {
                    if (self.http_count >= self.https.len) continue;
                    const found = if (one.kind == .issuer)
                        self.loginThatIssued(io, login, one.path)
                    else
                        self.loginOnPlatform(io, login, one.path);
                    const where = found orelse {
                        self.sayNoLogin(one);
                        continue;
                    };
                    break :made self.openUrl(io, where, session_id, login.?) orelse continue;
                },
            };
            self.sending[self.count] = .{
                .name = one.path,
                .required = one.required,
                .shipper = .{ .sink = sink, .session = session_id, .continued = continued },
            };
            self.count += 1;
        }
    }

    pub fn loginOnPlatform(self: *Sinks, io: std.Io, login: ?SinkLogin, url: []const u8) ?audit_sink.Where {
        const held = login orelse return null;
        return audit_sink.whereOnPlatform(self.indexNow(io, held) orelse return null, url);
    }

    pub fn loginThatIssued(self: *Sinks, io: std.Io, login: ?SinkLogin, issuer: []const u8) ?audit_sink.Where {
        const held = login orelse return null;
        return audit_sink.whereForIssuer(self.indexNow(io, held) orelse return null, issuer);
    }

    pub fn indexNow(self: *Sinks, io: std.Io, held: SinkLogin) ?*const chock_auth.platform.Logins {
        if (self.index == null) {
            self.index = chock_auth.platform.read(held.gpa, io, held.data_dir, null) catch return null;
        }
        return &self.index.?;
    }

    pub fn sayNoLogin(self: *Sinks, one: PlannedSink) void {
        _ = self;
        switch (one.kind) {
            .issuer => tty.print(
                .warn,
                "chock run: nothing is shipped to the platform that issued the org policy, " ++
                    "because this machine holds no login for {s}. Log in again there and " ++
                    "start again.\n",
                .{one.path},
            ),
            else => tty.print(
                .warn,
                "chock run: nothing is shipped to {s}, because this machine holds no login " ++
                    "there. Run `chock login {s}` and start again.\n",
                .{ one.path, one.path },
            ),
        }
    }

    /// Null when the session name cannot stand in a path, which no name Chock
    /// makes ever is.
    pub fn openUrl(
        self: *Sinks,
        io: std.Io,
        where: audit_sink.Where,
        session_id: []const u8,
        held: SinkLogin,
    ) ?chock_proto.ship.Sink {
        audit_sink.checkUrl(where.url) catch return null;
        audit_sink.checkSession(session_id) catch return null;

        const slot = self.http_count;
        self.http_count += 1;
        self.renewals[slot] = .init(io);
        self.renewals[slot].ca = trust.fromEnv(held.env);
        self.logins[slot] = .{
            .gpa = held.gpa,
            .secrets = held.secrets,
            .data_dir = held.data_dir,
            .transport = self.renewals[slot].transport(),
            .org = where.org,
        };
        self.platforms[slot] = .{
            .gpa = held.gpa,
            .base = where.url,
            .session = session_id,
            .ca = trust.ownFromEnv(held.env),
        };
        self.https[slot] = .{
            .gpa = held.gpa,
            .transport = self.platforms[slot].transport(),
            .tokens = self.logins[slot].source(),
        };
        return self.https[slot].sink();
    }

    pub fn slice(self: *Sinks) []Exporter.Sending {
        return self.sending[0..self.count];
    }

    pub fn anyRequired(self: *const Sinks) bool {
        for (self.sending[0..self.count]) |one| {
            if (one.required) return true;
        }
        return false;
    }

    pub fn close(self: *Sinks, io: std.Io) void {
        for (self.syslogs[0..self.syslog_count]) |*one| one.close();
        for (self.drops[0..self.drop_count]) |*one| one.close(io);
        for (self.https[0..self.http_count]) |*one| one.deinit();
        for (self.platforms[0..self.http_count]) |*one| one.close();
        for (self.logins[0..self.http_count]) |*one| one.close();
        if (self.index) |*one| one.deinit();
        self.index = null;
    }
};

pub const Exporter = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    inner: chock_core.Loop.Observer,
    sinks: []Sending,
    said: bool = false,

    const Sending = struct {
        name: []const u8,
        shipper: chock_proto.ship.Shipper,
        required: bool = false,
    };

    pub fn observer(self: *Exporter) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    pub fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onEvent(id, ev);
        self.push();
    }

    pub fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onPiece(piece);
    }

    pub fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *Exporter = @ptrCast(@alignCast(ptr));
        self.inner.onNotice(text);
    }

    pub fn push(self: *Exporter) void {
        for (self.sinks) |*one| {
            const before = one.shipper.health.faults;
            one.shipper.push(self.gpa, self.io, self.storage);
            if (one.shipper.health.faults == before or self.said) continue;
            self.said = true;
            self.sayFault(one.*);
        }
    }

    pub fn sayFault(self: *Exporter, one: Sending) void {
        var buffer: [512]u8 = undefined;
        const why = @errorName(one.shipper.health.first_fault orelse error.Unexpected);
        const text = if (one.required) std.fmt.bufPrint(
            &buffer,
            "{s} could not be reached ({s}). This installation's org policy requires that sink. " ++
                "The session carries on, because it must not fail because an audit sink is down, " ++
                "and the log keeps every line the sink missed until it comes back.",
            .{ one.name, why },
        ) catch return else std.fmt.bufPrint(
            &buffer,
            "the audit sink {s} could not be reached ({s}). The session carries on, and the log " ++
                "keeps every line the sink missed until it comes back.",
            .{ one.name, why },
        ) catch return;
        self.inner.onNotice(text);
    }

    pub fn probe(self: *Exporter) void {
        self.push();
    }

    pub fn finish(self: *Exporter, report: *ShippingReport) void {
        for (self.sinks) |*one| {
            one.shipper.finish(self.gpa, self.io, self.storage);
            report.add(.{
                .name = one.name,
                .health = one.shipper.health,
                .required = one.required,
            });
        }
    }
};

test "the two export options are off unless asked for, and each takes a value" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const plain = try parseOptions(arena, &.{"a message"});
    try testing.expectEqual(@as(?[]const u8, null), plain.export_dir);
    try testing.expectEqual(@as(?[]const u8, null), plain.export_syslog);

    const both = try parseOptions(arena, &.{
        "--export-dir",    "/var/audit/chock",
        "--export-syslog", "/dev/log",
        "go",
    });
    try testing.expectEqualStrings("/var/audit/chock", both.export_dir.?);
    try testing.expectEqualStrings("/dev/log", both.export_syslog.?);
    try testing.expectEqual(@as(usize, 1), both.message_words.len);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);
    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--export-dir"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--export-dir needs a value") != null);
    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(arena, &.{"--export-syslog"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--export-syslog needs a value") != null);
}

test "an exporter with no sink passes every call through byte for byte" {
    const gpa = testing.allocator;

    var direct = RecordingObserver{ .gpa = gpa };
    defer direct.deinit();
    var wrapped_inner = RecordingObserver{ .gpa = gpa };
    defer wrapped_inner.deinit();

    var backing = try chock_proto.storage.Memory.init(gpa, "01TESTSESSION");
    defer backing.deinit();

    var exporter = Exporter{
        .gpa = gpa,
        .io = testing.io,
        .storage = backing.storage(),
        .inner = wrapped_inner.observer(),
        .sinks = &.{},
    };

    const steps = [_]PrinterStep{
        .{ .event = .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } } },
        .{ .piece = .{ .text = "half an answer" } },
        .{ .piece = .{ .reasoning = "thinking" } },
        .{ .event = .{ .session_end = .{ .reason = .finished, .detail = "" } } },
    };

    for ([_]chock_core.Loop.Observer{ direct.observer(), exporter.observer() }) |watcher| {
        for (steps, 0..) |step, index| switch (step) {
            .event => |ev| watcher.onEvent(index, ev),
            .piece => |piece| watcher.onPiece(piece),
        };
        watcher.onNotice("the harness is waiting");
    }

    try testing.expectEqualStrings(direct.said.items, wrapped_inner.said.items);
    try testing.expect(direct.said.items.len != 0);

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 0), report.count);
}

test "a session that exported nothing says nothing about export" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const nothing = ShippingReport{};
    reportShipping(&nothing);
    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());
}

test "a sink that worked says one line, and a sink that went down says the whole state" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    var worked = ShippingReport{};
    worked.add(.{ .name = "/var/audit/chock/01JQ.jsonl", .health = .{ .delivered = 12 } });
    reportShipping(&worked);
    try testing.expect(std.mem.indexOf(u8, said.err(), "12 lines") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "/var/audit/chock/01JQ.jsonl") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "could not be reached") == null);

    said.clear();
    var down = ShippingReport{};
    down.add(.{ .name = "/dev/log", .health = .{
        .delivered = 3,
        .faults = 4,
        .first_fault = error.ConnectionRefused,
        .stalled_at = 512,
    } });
    reportShipping(&down);
    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "/dev/log") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "ConnectionRefused") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "512") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "on this machine and nowhere else") != null);
}

test "the first time a sink cannot be reached, whoever is watching is told at once" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TESTSESSION");
    defer backing.deinit();
    const store = backing.storage();
    {
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 1000);
    }

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const missing = try std.fmt.allocPrint(gpa, "{s}/nothing-here", .{dir_path});
    defer gpa.free(missing);

    var syslog = chock_proto.ship.Syslog{ .path = missing };
    defer syslog.close();
    var sinks = [_]Exporter.Sending{.{
        .name = missing,
        .shipper = .{ .sink = syslog.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sinks,
    };

    const watcher = exporter.observer();
    watcher.onEvent(16, .{ .session_end = .{ .reason = .finished, .detail = "" } });
    try testing.expect(std.mem.indexOf(u8, watching.said.items, "could not be reached") != null);
    try testing.expect(std.mem.indexOf(u8, watching.said.items, "The session carries on") != null);

    const after_first = std.mem.count(u8, watching.said.items, "could not be reached");
    try testing.expectEqual(@as(usize, 1), after_first);
    for (0..3) |_| watcher.onEvent(16, .{ .session_end = .{ .reason = .finished, .detail = "" } });
    try testing.expectEqual(
        @as(usize, 1),
        std.mem.count(u8, watching.said.items, "could not be reached"),
    );

    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, watching.said.items, "event 16"));

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expect(report.entries[0].health.wantsSaying());
    try testing.expectEqual(@as(u64, 0), report.entries[0].health.delivered);
}

test "a session's log reaches the file drop line by line, and verifies there" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);

    const log_path = try std.fmt.allocPrintSentinel(gpa, "{s}/session.jsonl", .{dir_path}, 0);
    defer gpa.free(log_path);
    const drop_path = try std.fmt.allocPrint(gpa, "{s}/copy.jsonl", .{dir_path});
    defer gpa.free(drop_path);

    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, log_path, "01TESTSESSION"),
    };
    const store = backing.storage();
    defer store.close(io);

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();
    var drop = chock_proto.ship.FileDrop{ .path = drop_path };
    defer drop.close(io);
    var sinks = [_]Exporter.Sending{.{
        .name = drop_path,
        .shipper = .{ .sink = drop.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sinks,
    };
    const watcher = exporter.observer();

    var locked = try store.lock(io);
    for ([_]chock_proto.event.Event{
        .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    }, 0..) |ev, index| {
        const id = try locked.append(gpa, io, ev, @intCast(1000 + index));
        watcher.onEvent(id, ev);
        const so_far = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
        defer gpa.free(so_far);
        try testing.expect(std.mem.count(u8, so_far, "\n") == index + 2);
    }
    try locked.unlock(io);

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expect(!report.entries[0].health.wantsSaying());

    const original = try std.Io.Dir.cwd().readFileAlloc(io, log_path, gpa, .limited(1 << 20));
    defer gpa.free(original);
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
    defer gpa.free(copy);
    try testing.expectEqualStrings(original, copy);
}

test "the two export options really build the two sinks, and neither builds none" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const wanted = try std.fmt.allocPrint(arena, "{s}/audit", .{dir_path});
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    {
        try testing.expectEqual(
            @as(usize, 0),
            (try auditSinks(arena, io, .{}, null, id)).len,
        );
        var none = Sinks{};
        defer none.close(io);
        none.open(io, .{}, &.{}, id, null);
        try testing.expectEqual(@as(usize, 0), none.count);
        try testing.expect(!none.anyRequired());
    }

    const from_flags = try auditSinks(arena, io, .{ .export_dir = wanted }, null, id);
    const drop_path = from_flags[0].path;
    try testing.expect(std.mem.startsWith(u8, drop_path, wanted));
    try testing.expect(std.mem.endsWith(u8, drop_path, "/" ++ id ++ ".jsonl"));
    try testing.expect(!from_flags[0].required);
    var made = try std.Io.Dir.cwd().openDir(io, wanted, .{});
    made.close(io);

    var both = Sinks{};
    defer both.close(io);
    both.open(
        io,
        .{},
        &.{
            .{ .kind = .directory, .path = drop_path },
            .{ .kind = .syslog, .path = "/dev/log" },
        },
        id,
        null,
    );
    try testing.expectEqual(@as(usize, 2), both.count);

    const named = both.slice();
    try testing.expectEqualStrings(drop_path, named[0].name);
    try testing.expectEqualStrings(id, named[0].shipper.session);
    try testing.expectEqualStrings("/dev/log", named[1].name);
    try testing.expectEqualStrings(id, named[1].shipper.session);
    try testing.expect(!named[0].shipper.continued);
    try testing.expect(!named[1].shipper.continued);

    for ([_]Options{
        .{ .export_syslog = "/dev/log", .adopt = true },
        .{ .export_syslog = "/dev/log", .continue_newest = true },
        .{ .export_syslog = "/dev/log", .session = id },
    }) |carried_on| {
        var again = Sinks{};
        defer again.close(io);
        again.open(io, carried_on, try auditSinks(arena, io, carried_on, null, id), id, null);
        try testing.expectEqual(@as(usize, 1), again.count);
        try testing.expect(again.slice()[0].shipper.continued);
    }

    var report: ShippingReport = .{};
    for (named) |one| report.add(.{ .name = one.name, .health = one.shipper.health });
    both.close(io);
    try testing.expectEqualStrings(drop_path, report.entries[0].name);
    try testing.expectEqualStrings("/dev/log", report.entries[1].name);
}

test "an issuer sink ships with the login whose org the bundle names" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    try chock_auth.platform.record(gpa, io, data_dir, .{
        .platform_url = "https://platform.example",
        .org = "acme",
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 1000,
    }, null);

    const bundle = try chock_policy.org.parse(
        gpa,
        ".{ .issuer = \"https://platform.example/orgs/acme\", " ++
            ".sinks = .{ .{ .kind = .issuer, .path = \"\" } }, .rules = .{} }",
        null,
    );
    defer chock_policy.org.destroy(gpa, bundle);

    const planned = try auditSinks(arena, io, .{}, bundle, id);
    try testing.expectEqual(@as(usize, 1), planned.len);
    try testing.expectEqual(PlannedSink.Kind.issuer, planned[0].kind);
    try testing.expectEqualStrings("https://platform.example/orgs/acme", planned[0].path);
    try testing.expect(planned[0].required);

    var kept = KeptSecret{};
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const login: SinkLogin = .{
        .gpa = gpa,
        .data_dir = data_dir,
        .secrets = kept.secrets(),
        .env = &env,
    };

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, planned, id, login);

    try testing.expectEqual(@as(usize, 1), sinks.count);
    try testing.expectEqual(@as(usize, 1), sinks.http_count);
    try testing.expectEqualStrings("https://platform.example", sinks.platforms[0].base);
    try testing.expectEqualStrings("acme", sinks.logins[0].org);
    try testing.expectEqualStrings(id, sinks.platforms[0].session);
}

test "an export url must be https, and it is planned as a sink of its own kind" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(arena, &.{ "--export-url", "http://platform.example" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "not an https address") != null);
    said.clear();

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const options = try parseOptions(arena, &.{ "--export-url", "https://platform.example" });
    const planned = try auditSinks(arena, io, options, null, id);
    try testing.expectEqual(@as(usize, 1), planned.len);
    try testing.expectEqual(PlannedSink.Kind.url, planned[0].kind);
    try testing.expectEqualStrings("https://platform.example", planned[0].path);
    try testing.expect(!planned[0].required);
}

test "a url sink is not opened when this machine holds no login on that platform" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    var kept = KeptSecret{};
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(
        io,
        .{},
        &.{.{ .kind = .url, .path = "https://platform.example" }},
        id,
        .{
            .gpa = gpa,
            .data_dir = data_dir,
            .secrets = kept.secrets(),
            .env = &env,
        },
    );

    try testing.expectEqual(@as(usize, 0), sinks.count);
    try testing.expect(std.mem.indexOf(u8, said.err(), "holds no login") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "chock login https://platform.example") != null);
}

test "a project cannot drop a sink its installation required, and can add one of its own" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    const required_dir = try std.fmt.allocPrint(arena, "{s}/org-audit", .{dir_path});
    const own_dir = try std.fmt.allocPrint(arena, "{s}/my-audit", .{dir_path});
    const source = try std.fmt.allocPrintSentinel(
        arena,
        ".{{ .subject = \"ross@example.org\", .rules = .{{}}, .sinks = .{{ " ++
            ".{{ .kind = .directory, .path = \"{s}\" }}, " ++
            ".{{ .kind = .syslog, .path = \"/dev/log\" }} }} }}",
        .{required_dir},
        0,
    );
    const bundle = try chock_policy.org.parse(arena, source, null);

    {
        const only_required = try auditSinks(arena, io, .{}, bundle, id);
        try testing.expectEqual(@as(usize, 2), only_required.len);
        try testing.expect(only_required[0].required);
        try testing.expect(only_required[1].required);
        try testing.expect(std.mem.startsWith(u8, only_required[0].path, required_dir));
        try testing.expectEqualStrings("/dev/log", only_required[1].path);
    }

    const both = try auditSinks(arena, io, .{ .export_dir = own_dir }, bundle, id);
    try testing.expectEqual(@as(usize, 3), both.len);
    try testing.expect(both[0].required and both[1].required);
    try testing.expect(!both[2].required);
    try testing.expect(std.mem.startsWith(u8, both[2].path, own_dir));
    try testing.expect(std.mem.startsWith(u8, both[0].path, required_dir));

    const same = try auditSinks(
        arena,
        io,
        .{ .export_dir = required_dir, .export_syslog = "/dev/log" },
        bundle,
        id,
    );
    try testing.expectEqual(@as(usize, 2), same.len);
    try testing.expect(same[0].required);
    try testing.expect(same[1].required);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, both, id, null);
    try testing.expectEqual(@as(usize, 3), sinks.count);
    try testing.expect(sinks.anyRequired());
    try testing.expectEqual(@as(usize, 2), sinks.drop_count);
    try testing.expectEqual(@as(usize, 1), sinks.syslog_count);
    for (sinks.slice(), both) |sending, planned| {
        try testing.expectEqualStrings(planned.path, sending.name);
        try testing.expectEqual(planned.required, sending.required);
    }
    try testing.expect(sinks.drops[0].sink().ptr != sinks.drops[1].sink().ptr);
}

test "an installation with no bundle plans exactly the sinks the command line named" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);
    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    const wanted = try std.fmt.allocPrint(arena, "{s}/audit", .{dir_path});

    const planned = try auditSinks(
        arena,
        io,
        .{ .export_dir = wanted, .export_syslog = "/dev/log" },
        null,
        id,
    );
    try testing.expectEqual(@as(usize, 2), planned.len);
    try testing.expectEqual(PlannedSink.Kind.directory, planned[0].kind);
    try testing.expectEqualStrings(
        try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ wanted, id }),
        planned[0].path,
    );
    try testing.expectEqual(PlannedSink.Kind.syslog, planned[1].kind);
    try testing.expectEqualStrings("/dev/log", planned[1].path);
    try testing.expect(!planned[0].required);
    try testing.expect(!planned[1].required);

    var sinks = Sinks{};
    defer sinks.close(io);
    sinks.open(io, .{}, planned, id, null);
    try testing.expect(!sinks.anyRequired());

    const older = try chock_policy.org.parse(arena, ".{ .subject = \"ross\", .rules = .{} }", null);
    var under_older = Sinks{};
    defer under_older.close(io);
    under_older.open(io, .{}, try auditSinks(arena, io, .{}, older, id), id, null);
    try testing.expectEqual(@as(usize, 0), under_older.count);
    try testing.expect(!under_older.anyRequired());

    var optional_gap = ShippingReport{};
    optional_gap.add(.{ .name = "/tmp/audit", .health = .{
        .faults = 3,
        .first_fault = error.NoSpaceLeft,
        .stalled_at = 88,
    } });
    try testing.expect(!optional_gap.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &optional_gap));
}

test "a required sink that cannot be reached is said at the start, and leaves the exit code" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);

    const log_path = try std.fmt.allocPrintSentinel(gpa, "{s}/session.jsonl", .{dir_path}, 0);
    defer gpa.free(log_path);
    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, log_path, "01TESTSESSION"),
    };
    const store = backing.storage();
    defer store.close(io);

    try tmp.dir.writeFile(io, .{ .sub_path = "blocked", .data = "not a directory" });
    const unreachable_path = try std.fmt.allocPrint(gpa, "{s}/blocked/audit/s.jsonl", .{dir_path});
    defer gpa.free(unreachable_path);

    var watching = RecordingObserver{ .gpa = gpa };
    defer watching.deinit();
    var drop = chock_proto.ship.FileDrop{ .path = unreachable_path };
    defer drop.close(io);
    var sending = [_]Exporter.Sending{.{
        .name = unreachable_path,
        .required = true,
        .shipper = .{ .sink = drop.sink(), .session = "01TESTSESSION" },
    }};
    var exporter = Exporter{
        .gpa = gpa,
        .io = io,
        .storage = store,
        .inner = watching.observer(),
        .sinks = &sending,
    };

    exporter.probe();
    const at_start = watching.said.items;
    try testing.expect(std.mem.indexOf(u8, at_start, unreachable_path) != null);
    try testing.expect(std.mem.indexOf(u8, at_start, "org policy requires") != null);
    try testing.expect(std.mem.indexOf(u8, at_start, "carries on") != null);

    {
        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};
        _ = try locked.append(gpa, io, .{ .session_start = .{
            .agent_kind = "main",
            .model_alias = "m",
            .parent_session = "",
        } }, 1000);
        _ = try locked.append(gpa, io, .{
            .session_end = .{ .reason = .finished, .detail = "" },
        }, 2000);
    }
    exporter.observer().onEvent(1, .{ .session_end = .{ .reason = .finished, .detail = "" } });

    var report: ShippingReport = .{};
    exporter.finish(&report);
    try testing.expectEqual(@as(usize, 1), report.count);
    try testing.expectEqual(@as(u64, 0), report.entries[0].health.delivered);
    try testing.expect(report.entries[0].required);
    try testing.expect(report.entries[0].gap());

    try testing.expect(report.requiredGap());
    try testing.expectEqual(Exit.audit_gap, exitWithAudit(.finished, &report));

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);
    reportShipping(&report);
    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "org policy requires") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "on this machine and nowhere else") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "exit 9") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "must not fail") != null);
}

test "a required sink that came back leaves no gap, and a broken session keeps its own code" {
    var recovered = ShippingReport{};
    recovered.add(.{ .name = "/var/audit/chock/01JQ.jsonl", .required = true, .health = .{
        .delivered = 40,
        .faults = 6,
        .first_fault = error.ConnectionRefused,
        .stalled_at = null,
        .recovered = true,
    } });
    try testing.expect(!recovered.entries[0].gap());
    try testing.expect(!recovered.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &recovered));

    var refused = ShippingReport{};
    refused.add(.{ .name = "/dev/log", .required = true, .health = .{
        .delivered = 39,
        .refused = 1,
        .first_refusal = "the line is larger than one syslog datagram",
    } });
    try testing.expect(refused.requiredGap());
    try testing.expectEqual(Exit.audit_gap, exitWithAudit(.finished, &refused));

    for ([_]Exit{ .faulted, .refused, .budget, .no_progress, .turn_limit, .handed_over }) |ended| {
        try testing.expectEqual(ended, exitWithAudit(ended, &refused));
    }

    const nothing = ShippingReport{};
    try testing.expect(!nothing.requiredGap());
    try testing.expectEqual(Exit.finished, exitWithAudit(.finished, &nothing));
}

test "a required sink that worked says so, and names the installation rather than a flag" {
    const gpa = testing.allocator;
    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    var worked = ShippingReport{};
    worked.add(.{
        .name = "/var/audit/chock/01JQ.jsonl",
        .required = true,
        .health = .{ .delivered = 12 },
    });
    reportShipping(&worked);
    try testing.expect(std.mem.indexOf(u8, said.err(), "12 lines") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "this installation requires") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "exit 9") == null);
}

test "a relative export directory is resolved rather than aborting the session" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved = try absoluteDir(arena, testing.io, "logs/audit");
    try testing.expect(std.fs.path.isAbsolute(resolved));
    try testing.expect(std.mem.endsWith(u8, resolved, "logs/audit"));

    try testing.expectEqualStrings("/var/log/chock", try absoluteDir(arena, testing.io, "/var/log/chock"));

    const tidied = try absoluteDir(arena, testing.io, "./logs/../audit");
    try testing.expect(std.mem.endsWith(u8, tidied, "/audit"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, tidied, ".."));
}
