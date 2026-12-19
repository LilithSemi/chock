//! Shipping a session log off the machine it was written on. Nothing here
//! writes to a log, locks one, or appends an event. Not named `export`, which
//! is a keyword in Zig.

const std = @import("std");
const chain = @import("chain.zig");
const storage = @import("storage.zig");

pub const Delivery = union(enum) {
    delivered,
    refused: []const u8,
};

pub const Sink = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        send: *const fn (ptr: *anyopaque, io: std.Io, record: Record) anyerror!Delivery,
        flush: *const fn (ptr: *anyopaque, io: std.Io) anyerror!void,
        /// Null for a sink that cannot say, so the shipper sends from the start.
        resumeAt: *const fn (ptr: *anyopaque, io: std.Io) anyerror!?u64,
        /// Nothing is sent, so a probe leaves no record in an audit trail.
        reach: *const fn (ptr: *anyopaque, io: std.Io) anyerror!void,
    };

    pub fn send(self: Sink, io: std.Io, record: Record) anyerror!Delivery {
        return self.vtable.send(self.ptr, io, record);
    }

    pub fn flush(self: Sink, io: std.Io) anyerror!void {
        return self.vtable.flush(self.ptr, io);
    }

    pub fn resumeAt(self: Sink, io: std.Io) anyerror!?u64 {
        return self.vtable.resumeAt(self.ptr, io);
    }

    pub fn reach(self: Sink, io: std.Io) anyerror!void {
        return self.vtable.reach(self.ptr, io);
    }
};

pub const Record = struct {
    session: []const u8,
    id: u64,
    /// Exactly the on-disk bytes, no newline; re-encoding would read as tampering.
    line: []const u8,
    kind: Kind,

    pub const Kind = enum { header, event };
};

pub const Health = struct {
    delivered: u64 = 0,
    refused: u64 = 0,
    first_refusal: ?[]const u8 = null,
    faults: u64 = 0,
    first_fault: ?anyerror = null,
    stalled_at: ?u64 = null,
    recovered: bool = false,
    /// A duplicate is found at the far end by identifier; a gap is found by
    /// nobody.
    resent_from_start: bool = false,

    pub fn wantsSaying(self: Health) bool {
        return self.faults != 0 or self.refused != 0 or self.stalled_at != null or
            self.recovered or self.resent_from_start;
    }

    pub fn format(self: *const Health, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{d} lines of the session log reached the sink", .{self.delivered});
        if (self.refused != 0) {
            try writer.print(", {d} could not travel it ({s})", .{
                self.refused,
                self.first_refusal orelse "no reason given",
            });
        }
        if (self.faults != 0) {
            try writer.print(", and the sink could not be reached {d} {s} (first: {s})", .{
                self.faults,
                if (self.faults == 1) "time" else "times",
                @errorName(self.first_fault orelse error.Unexpected),
            });
        }
        if (self.stalled_at) |offset| {
            try writer.print(
                ". Nothing has been shipped from byte {d} of the log onward, so that tail is on this machine and nowhere else",
                .{offset},
            );
        } else if (self.recovered) {
            try writer.print(
                ". The sink came back and was given everything it missed, so there is no gap",
                .{},
            );
        }
        if (self.resent_from_start) {
            try writer.print(
                ". This sink cannot say what it already holds, so the whole log was sent again rather than risking a gap",
                .{},
            );
        }
        try writer.print(".", .{});
    }
};

pub const Shipper = struct {
    sink: Sink,
    session: []const u8,
    cursor: u64 = 0,
    /// No replay yields the header, which the far end needs to anchor.
    sent_header: bool = false,
    continued: bool = false,
    started: bool = false,
    health: Health = .{},

    pub fn start(self: *Shipper, io: std.Io) void {
        if (self.started) return;
        self.started = true;
        const held = self.sink.resumeAt(io) catch |err| {
            // An error must never read as "the sink has it all", or the gap stays silent.
            self.note(err, 0);
            self.health.resent_from_start = self.continued;
            return;
        } orelse {
            self.health.resent_from_start = self.continued;
            return;
        };
        if (held == 0) return;
        self.sent_header = true;
        self.cursor = held;
    }

    /// It can fail at nothing: an audit sink must not stop a session.
    pub fn push(self: *Shipper, gpa: std.mem.Allocator, io: std.Io, store: storage.Storage) void {
        self.start(io);

        if (!self.sent_header) {
            var buffer: [storage.max_header_bytes]u8 = undefined;
            const header = store.headerLine(io, &buffer) catch |err| {
                self.note(err, 0);
                return;
            };
            switch (self.deliver(io, .{
                .session = self.session,
                .id = 0,
                .line = header,
                .kind = .header,
            }, 0)) {
                .stop => return,
                .carry_on => self.sent_header = true,
            }
        }

        var replay = store.replay(gpa, io, self.cursor) catch |err| switch (err) {
            // The cursor sits at the end of the file, which is not a fault.
            error.OffsetOutOfRange => return,
            else => {
                self.note(err, self.cursor);
                return;
            },
        };
        defer replay.deinit();

        while (true) {
            // Before the call: a failed `next` has already stepped past the line it choked on.
            const at = replay.at();
            const parsed = replay.next(io) catch |err| {
                self.note(err, at);
                return;
            } orelse {
                self.health.stalled_at = null;
                return;
            };
            defer parsed.deinit();

            switch (self.deliver(io, .{
                .session = self.session,
                .id = parsed.value.id,
                .line = replay.line(),
                .kind = .event,
            }, at)) {
                .stop => return,
                .carry_on => self.cursor = replay.at(),
            }
        }
    }

    /// The last line is `session.end`, telling a whole record from a stopped one.
    pub fn finish(self: *Shipper, gpa: std.mem.Allocator, io: std.Io, store: storage.Storage) void {
        self.push(gpa, io, store);
        self.sink.flush(io) catch |err| self.note(err, self.cursor);
    }

    const Step = enum { carry_on, stop };

    fn deliver(self: *Shipper, io: std.Io, record: Record, at: u64) Step {
        const answer = self.sink.send(io, record) catch |err| {
            self.note(err, at);
            return .stop;
        };
        switch (answer) {
            .delivered => {
                self.health.delivered += 1;
                if (self.health.faults != 0) self.health.recovered = true;
            },
            .refused => |why| {
                self.health.refused += 1;
                if (self.health.first_refusal == null) self.health.first_refusal = why;
            },
        }
        self.health.stalled_at = null;
        return .carry_on;
    }

    fn note(self: *Shipper, err: anyerror, at: u64) void {
        self.health.faults += 1;
        if (self.health.first_fault == null) self.health.first_fault = err;
        self.health.stalled_at = at;
    }
};

/// The file is byte for byte the log, so writes are positional, not appended.
pub const FileDrop = struct {
    path: []const u8,
    file: ?std.Io.File = null,
    written: u64 = 0,

    pub fn sink(self: *FileDrop) Sink {
        return .{ .ptr = self, .vtable = &file_drop_vtable };
    }

    pub fn close(self: *FileDrop, io: std.Io) void {
        const file = self.file orelse return;
        self.file = null;
        file.close(io);
    }

    fn openIfNeeded(self: *FileDrop, io: std.Io) !std.Io.File {
        if (self.file) |file| return file;
        const file = try std.Io.Dir.cwd().createFile(io, self.path, .{ .truncate = false });
        errdefer file.close(io);
        self.written = try file.length(io);
        self.file = file;
        return file;
    }

    fn sendFn(ptr: *anyopaque, io: std.Io, record: Record) anyerror!Delivery {
        const self: *FileDrop = @ptrCast(@alignCast(ptr));
        const file = try self.openIfNeeded(io);
        try file.writePositionalAll(io, record.line, self.written);
        try file.writePositionalAll(io, "\n", self.written + record.line.len);
        self.written += record.line.len + 1;
        return .delivered;
    }

    fn flushFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        const self: *FileDrop = @ptrCast(@alignCast(ptr));
        const file = self.file orelse return;
        try file.sync(io);
    }

    fn resumeAtFn(ptr: *anyopaque, io: std.Io) anyerror!?u64 {
        const self: *FileDrop = @ptrCast(@alignCast(ptr));
        _ = try self.openIfNeeded(io);
        // The file is byte for byte the log, so its own length is a log offset.
        return self.written;
    }

    fn reachFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        const self: *FileDrop = @ptrCast(@alignCast(ptr));
        _ = try self.openIfNeeded(io);
    }
};

const file_drop_vtable = Sink.VTable{
    .send = FileDrop.sendFn,
    .flush = FileDrop.flushFn,
    .resumeAt = FileDrop.resumeAtFn,
    .reach = FileDrop.reachFn,
};

pub const syslog_facility: u8 = 10;

pub const syslog_severity: u8 = 5;

pub const syslog_priority: u8 = syslog_facility * 8 + syslog_severity;

pub const syslog_app_name = "chock";

/// One RFC 5424 message per log line. The timestamp is `NILVALUE`, so the
/// receiver stamps its own.
pub const Syslog = struct {
    path: []const u8,
    handle: ?std.posix.fd_t = null,

    pub const linux_path = "/dev/log";
    pub const darwin_path = "/var/run/syslog";

    pub fn defaultPath() []const u8 {
        return switch (@import("builtin").os.tag) {
            .macos, .ios, .tvos, .watchos, .visionos => darwin_path,
            else => linux_path,
        };
    }

    pub const Error = error{
        SyslogSocketRefused,
        SyslogPathTooLong,
        SyslogUnreachable,
        SyslogWriteFailed,
    };

    pub fn sink(self: *Syslog) Sink {
        return .{ .ptr = self, .vtable = &syslog_vtable };
    }

    pub fn close(self: *Syslog) void {
        const handle = self.handle orelse return;
        self.handle = null;
        _ = std.posix.system.close(handle);
    }

    fn connectIfNeeded(self: *Syslog) Error!std.posix.fd_t {
        if (self.handle) |handle| return handle;

        var address: std.posix.sockaddr.un = .{ .path = @splat(0) };
        if (self.path.len >= address.path.len) return error.SyslogPathTooLong;
        @memcpy(address.path[0..self.path.len], self.path);

        // `std.Io.net.UnixAddress` connects a stream, not a datagram, so this uses `std.posix`.
        const made = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.DGRAM, 0);
        if (std.posix.errno(made) != .SUCCESS) return error.SyslogSocketRefused;
        const handle: std.posix.fd_t = @intCast(made);
        errdefer _ = std.posix.system.close(handle);

        const joined = std.posix.system.connect(
            handle,
            @ptrCast(&address),
            @intCast(@sizeOf(std.posix.sockaddr.un)),
        );
        if (std.posix.errno(joined) != .SUCCESS) return error.SyslogUnreachable;

        self.handle = handle;
        return handle;
    }

    pub fn frame(
        gpa: std.mem.Allocator,
        record: Record,
    ) std.mem.Allocator.Error![]u8 {
        return std.fmt.allocPrint(gpa, "<{d}>1 - - {s} - {s} - {s}", .{
            syslog_priority,
            syslog_app_name,
            if (record.session.len == 0) "-" else record.session,
            record.line,
        });
    }

    fn sendFn(ptr: *anyopaque, io: std.Io, record: Record) anyerror!Delivery {
        _ = io;
        const self: *Syslog = @ptrCast(@alignCast(ptr));
        const handle = try self.connectIfNeeded();

        var stack: [2048]u8 = undefined;
        var fixed: std.heap.FixedBufferAllocator = .init(&stack);
        var heap: ?[]u8 = null;
        defer if (heap) |bytes| std.heap.page_allocator.free(bytes);

        const message = frame(fixed.allocator(), record) catch built: {
            const bytes = try frame(std.heap.page_allocator, record);
            heap = bytes;
            break :built bytes;
        };

        const rc = std.posix.system.write(handle, message.ptr, message.len);
        const written: isize = @bitCast(@as(usize, @bitCast(rc)));
        if (written >= 0 and @as(usize, @intCast(written)) == message.len) return .delivered;
        return switch (std.posix.errno(rc)) {
            // The kernel refuses an over-size datagram rather than truncating it.
            .MSGSIZE => .{ .refused = "the line is larger than one syslog datagram" },
            // A datagram sends whole or not at all, so a short write is a fault.
            .SUCCESS => error.SyslogWriteFailed,
            else => error.SyslogWriteFailed,
        };
    }

    fn flushFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        _ = ptr;
        _ = io;
    }

    fn resumeAtFn(ptr: *anyopaque, io: std.Io) anyerror!?u64 {
        _ = ptr;
        _ = io;
        // A syslog daemon holds nothing this process can read back.
        return null;
    }

    fn reachFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        _ = io;
        const self: *Syslog = @ptrCast(@alignCast(ptr));
        _ = try self.connectIfNeeded();
    }
};

const syslog_vtable = Sink.VTable{
    .send = Syslog.sendFn,
    .flush = Syslog.flushFn,
    .resumeAt = Syslog.resumeAtFn,
    .reach = Syslog.reachFn,
};

/// What a sink needs from the network. This library imports chock-io and
/// nothing else, so the caller gives the transport, and the rules below are
/// tested with no socket.
pub const Transport = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    /// Read before the next call: a transport may hold `body` in a buffer it reuses.
    pub const Answer = struct {
        status: u16,
        /// The `chock-held` byte count, or null when the reply carried none.
        held: ?u64 = null,
        /// What the far end said, which is JSON for every refusal it knows.
        body: []const u8 = "",
    };

    pub const VTable = struct {
        /// One line at one offset. The transport adds the newline the far end wants.
        postLine: *const fn (
            ptr: *anyopaque,
            io: std.Io,
            token: []const u8,
            offset: u64,
            line: []const u8,
        ) anyerror!Answer,
        /// Nothing is sent, so a probe leaves no record in an audit trail.
        head: *const fn (ptr: *anyopaque, io: std.Io, token: []const u8) anyerror!Answer,
        putSeal: *const fn (
            ptr: *anyopaque,
            io: std.Io,
            token: []const u8,
            sidecar: []const u8,
        ) anyerror!Answer,
    };

    pub fn postLine(
        self: Transport,
        io: std.Io,
        token: []const u8,
        offset: u64,
        line: []const u8,
    ) anyerror!Answer {
        return self.vtable.postLine(self.ptr, io, token, offset, line);
    }

    pub fn head(self: Transport, io: std.Io, token: []const u8) anyerror!Answer {
        return self.vtable.head(self.ptr, io, token);
    }

    pub fn putSeal(self: Transport, io: std.Io, token: []const u8, sidecar: []const u8) anyerror!Answer {
        return self.vtable.putSeal(self.ptr, io, token, sidecar);
    }
};

/// Where the bearer token comes from. A 401 asks for `renew` once.
pub const TokenSource = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        bearer: *const fn (ptr: *anyopaque, io: std.Io) anyerror![]const u8,
        renew: *const fn (ptr: *anyopaque, io: std.Io) anyerror![]const u8,
    };

    pub fn bearer(self: TokenSource, io: std.Io) anyerror![]const u8 {
        return self.vtable.bearer(self.ptr, io);
    }

    pub fn renew(self: TokenSource, io: std.Io) anyerror![]const u8 {
        return self.vtable.renew(self.ptr, io);
    }
};

/// Ships a log to a platform over HTTP, one line a call. A fault stops the
/// network for `quiet_ms`; a refusal stops it for the rest of the session,
/// because the far end calls every refusal it sends permanent.
pub const Http = struct {
    gpa: std.mem.Allocator,
    transport: Transport,
    tokens: TokenSource,
    /// Nothing goes out for this long after a fault. Zero tries every time.
    quiet_ms: i64 = 30_000,

    /// Owned here, because `Health.first_refusal` keeps the slice a send gave back.
    refusal: ?[]u8 = null,
    quiet_until: ?std.Io.Timestamp = null,

    pub const Error = error{
        /// Not reached, or it answered that it is unwell.
        SinkUnavailable,
        /// A token this sink asked to renew once and still could not use.
        SinkUnauthorized,
        /// Inside the quiet window, so no call was made.
        SinkQuiet,
        /// It answered 200 and no byte count, which anchors nothing.
        SinkSaidNothingHeld,
    };

    pub fn sink(self: *Http) Sink {
        return .{ .ptr = self, .vtable = &http_vtable };
    }

    pub fn deinit(self: *Http) void {
        if (self.refusal) |text| self.gpa.free(text);
        self.refusal = null;
    }

    /// The reason the far end gave for refusing this session for good.
    pub fn refusedForGood(self: *const Http) ?[]const u8 {
        return self.refusal;
    }

    /// What the platform holds, or null when it holds nothing of this session.
    pub fn heldBytes(self: *Http, io: std.Io) anyerror!?u64 {
        const held = try self.probe(io);
        return if (held == 0) null else held;
    }

    /// Puts the seal sidecar beside a log the platform already holds.
    pub fn sendSeal(self: *Http, io: std.Io, sidecar: []const u8) anyerror!Delivery {
        if (self.refusal) |text| return .{ .refused = text };
        const answer = try self.call(io, .{ .seal = sidecar });
        return self.delivery(io, answer);
    }

    const Ask = union(enum) {
        line: struct { offset: u64, bytes: []const u8 },
        head,
        seal: []const u8,
    };

    /// One call, with one renewal. A second 401 is a fault and not a refusal:
    /// a refusal is the far end's answer about the bytes, never about the caller.
    fn call(self: *Http, io: std.Io, what: Ask) anyerror!Transport.Answer {
        try self.waited(io);
        var token = self.tokens.bearer(io) catch |err| return self.faulted(io, err);
        var renewed = false;
        while (true) {
            const answer = self.ask(io, token, what) catch |err| return self.faulted(io, err);
            if (answer.status != 401) return answer;
            if (renewed) return self.faulted(io, Error.SinkUnauthorized);
            renewed = true;
            token = self.tokens.renew(io) catch |err| return self.faulted(io, err);
        }
    }

    fn ask(self: *Http, io: std.Io, token: []const u8, what: Ask) anyerror!Transport.Answer {
        return switch (what) {
            .line => |one| self.transport.postLine(io, token, one.offset, one.bytes),
            .head => self.transport.head(io, token),
            .seal => |sidecar| self.transport.putSeal(io, token, sidecar),
        };
    }

    fn waited(self: *Http, io: std.Io) Error!void {
        const until = self.quiet_until orelse return;
        if (std.Io.Timestamp.now(io, .awake).nanoseconds < until.nanoseconds) return Error.SinkQuiet;
        self.quiet_until = null;
    }

    fn faulted(self: *Http, io: std.Io, err: anyerror) anyerror {
        if (self.quiet_ms > 0) {
            self.quiet_until = std.Io.Timestamp.now(io, .awake)
                .addDuration(.fromMilliseconds(self.quiet_ms));
        }
        return err;
    }

    /// One reply as one delivery. A 4xx that is not 401, 408 or 429 is the far
    /// end saying these bytes will never be taken, so the session is done.
    fn delivery(self: *Http, io: std.Io, answer: Transport.Answer) anyerror!Delivery {
        if (answer.status >= 200 and answer.status < 300) {
            self.quiet_until = null;
            return .delivered;
        }
        if (answer.status == 408 or answer.status == 429 or answer.status >= 500) {
            return self.faulted(io, Error.SinkUnavailable);
        }
        return .{ .refused = try self.keepRefusal(answer) };
    }

    fn keepRefusal(self: *Http, answer: Transport.Answer) std.mem.Allocator.Error![]const u8 {
        if (self.refusal) |text| return text;
        self.refusal = try reasonFrom(self.gpa, answer);
        return self.refusal.?;
    }

    fn probe(self: *Http, io: std.Io) anyerror!u64 {
        if (self.refusal) |_| return Error.SinkUnavailable;
        const answer = try self.call(io, .head);
        return switch (try self.delivery(io, answer)) {
            .delivered => answer.held orelse Error.SinkSaidNothingHeld,
            .refused => Error.SinkUnavailable,
        };
    }

    fn sendFn(ptr: *anyopaque, io: std.Io, record: Record) anyerror!Delivery {
        const self: *Http = @ptrCast(@alignCast(ptr));
        // A session refused for good takes no further call.
        if (self.refusal) |text| return .{ .refused = text };
        // `Record.id` is the offset of the line: log.zig reads it from the
        // line's own start in the file, which is what the far end counts.
        const answer = try self.call(io, .{ .line = .{ .offset = record.id, .bytes = record.line } });
        return self.delivery(io, answer);
    }

    fn flushFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        _ = ptr;
        _ = io;
    }

    fn resumeAtFn(ptr: *anyopaque, io: std.Io) anyerror!?u64 {
        const self: *Http = @ptrCast(@alignCast(ptr));
        return try self.probe(io);
    }

    fn reachFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        const self: *Http = @ptrCast(@alignCast(ptr));
        _ = try self.probe(io);
    }
};

const http_vtable = Sink.VTable{
    .send = Http.sendFn,
    .flush = Http.flushFn,
    .resumeAt = Http.resumeAtFn,
    .reach = Http.reachFn,
};

/// The far end sends `message` for a person and `error` for a program, and
/// promises neither, so a status with no body still reads as something.
fn reasonFrom(gpa: std.mem.Allocator, answer: Transport.Answer) std.mem.Allocator.Error![]u8 {
    const Reason = struct { @"error": ?[]const u8 = null, message: ?[]const u8 = null };

    if (answer.body.len != 0) {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        if (std.json.parseFromSliceLeaky(
            Reason,
            arena.allocator(),
            answer.body,
            .{ .ignore_unknown_fields = true },
        )) |reason| {
            if (reason.message orelse reason.@"error") |said| {
                if (said.len != 0) return gpa.dupe(u8, said);
            }
        } else |_| {}
    }
    return gpa.dupe(u8, statusPhrase(answer.status));
}

fn statusPhrase(status: u16) []const u8 {
    const unnamed = "the sink gave a status with no name";
    const code = std.math.cast(u10, status) orelse return unnamed;
    const named: std.http.Status = @fromBackingInt(@intCast(code));
    return named.phrase() orelse unnamed;
}

const testing = std.testing;
const event = @import("event.zig");

const FakeSink = struct {
    gpa: std.mem.Allocator,
    lines: std.ArrayList([]u8) = .empty,
    ids: std.ArrayList(u64) = .empty,
    flushes: usize = 0,
    answer: Answer = .deliver,
    holds: ?u64 = 0,
    attempts: usize = 0,
    reachable: ?anyerror = null,
    reaches: usize = 0,

    const Answer = union(enum) {
        deliver,
        refuse: []const u8,
        fail: anyerror,
    };

    fn deinit(self: *FakeSink) void {
        for (self.lines.items) |one| self.gpa.free(one);
        self.lines.deinit(self.gpa);
        self.ids.deinit(self.gpa);
    }

    fn sink(self: *FakeSink) Sink {
        return .{ .ptr = self, .vtable = &fake_vtable };
    }

    fn joined(self: *FakeSink) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.gpa);
        for (self.lines.items) |one| {
            try out.appendSlice(self.gpa, one);
            try out.append(self.gpa, '\n');
        }
        return out.toOwnedSlice(self.gpa);
    }

    fn sendFn(ptr: *anyopaque, io: std.Io, record: Record) anyerror!Delivery {
        _ = io;
        const self: *FakeSink = @ptrCast(@alignCast(ptr));
        self.attempts += 1;
        switch (self.answer) {
            .fail => |err| return err,
            .refuse => |why| return .{ .refused = why },
            .deliver => {},
        }
        try self.lines.append(self.gpa, try self.gpa.dupe(u8, record.line));
        try self.ids.append(self.gpa, record.id);
        return .delivered;
    }

    fn flushFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        _ = io;
        const self: *FakeSink = @ptrCast(@alignCast(ptr));
        self.flushes += 1;
    }

    fn resumeAtFn(ptr: *anyopaque, io: std.Io) anyerror!?u64 {
        _ = io;
        const self: *FakeSink = @ptrCast(@alignCast(ptr));
        return self.holds;
    }

    fn reachFn(ptr: *anyopaque, io: std.Io) anyerror!void {
        _ = io;
        const self: *FakeSink = @ptrCast(@alignCast(ptr));
        self.reaches += 1;
        if (self.reachable) |err| return err;
    }

    const fake_vtable = Sink.VTable{
        .send = FakeSink.sendFn,
        .flush = FakeSink.flushFn,
        .resumeAt = FakeSink.resumeAtFn,
        .reach = FakeSink.reachFn,
    };
};

/// `text` must be comptime, or `&.{...}` points into this frame, which is gone once the caller appends it.
fn say(comptime text: []const u8) event.Event {
    return .{ .message = .{ .role = .assistant, .content = &.{.{ .text = text }} } };
}

const TestLog = struct {
    tmp: std.testing.TmpDir,
    backing: *storage.JsonLines,
    store: storage.Storage,
    path: [:0]u8,
    gpa: std.mem.Allocator,

    fn open(gpa: std.mem.Allocator, io: std.Io, name: []const u8) !TestLog {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const dir_path = try @import("log.zig").absoluteDirPath(io, &buffer, tmp.dir);
        const path = try std.fmt.allocPrintSentinel(gpa, "{s}/{s}", .{ dir_path, name }, 0);
        errdefer gpa.free(path);

        const backing = try gpa.create(storage.JsonLines);
        errdefer gpa.destroy(backing);
        backing.* = .{ .log = try @import("log.zig").Log.open(io, path, "01TESTSESSION") };

        return .{
            .tmp = tmp,
            .backing = backing,
            .store = backing.storage(),
            .path = path,
            .gpa = gpa,
        };
    }

    fn deinit(self: *TestLog, io: std.Io) void {
        self.store.close(io);
        self.gpa.destroy(self.backing);
        self.gpa.free(self.path);
        self.tmp.cleanup();
    }

    fn append(self: *TestLog, io: std.Io, ev: event.Event, time_ms: i64) !u64 {
        var locked = try self.store.lock(io);
        defer locked.unlock(io) catch {};
        return locked.append(self.gpa, io, ev, time_ms);
    }
};

test "a log that was shipped verifies at the far end, with its chain intact" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "shipped-source");
    defer source.deinit(io);

    _ = try source.append(io, say("first"), 1000);
    _ = try source.append(io, say("second"), 2000);
    _ = try source.append(io, .{ .session_end = .{ .reason = .finished, .detail = "" } }, 3000);

    var far = std.testing.tmpDir(.{});
    defer far.cleanup();
    var far_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const far_dir = try @import("log.zig").absoluteDirPath(io, &far_buffer, far.dir);
    const drop_path = try std.fmt.allocPrintSentinel(gpa, "{s}/copy.jsonl", .{far_dir}, 0);
    defer gpa.free(drop_path);

    var drop = FileDrop{ .path = drop_path };
    defer drop.close(io);
    var shipper = Shipper{ .sink = drop.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 0), shipper.health.faults);
    try testing.expectEqual(@as(u64, 0), shipper.health.refused);
    try testing.expectEqual(@as(u64, 4), shipper.health.delivered);
    try testing.expectEqual(@as(?u64, null), shipper.health.stalled_at);

    const original = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(original);
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
    defer gpa.free(copy);
    try testing.expectEqualStrings(original, copy);

    var arrived = storage.JsonLines{ .log = try @import("log.zig").Log.open(io, drop_path, "01TESTSESSION") };
    const arrived_store = arrived.storage();
    defer arrived_store.close(io);

    const report = try storage.verify(arrived_store, gpa, io);
    try testing.expectEqual(chain.Verdict.intact, report.verdict);
    try testing.expectEqual(@as(u64, 3), report.events);
    try testing.expectEqual(@as(u64, 3), report.chained);
    try testing.expect(!report.edited());
}

test "an edit made after a log was shipped disagrees with the copy that left" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "shipped-then-edited");
    defer source.deinit(io);
    _ = try source.append(io, say("what really happened"), 1000);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    const shipped = try sink.joined();
    defer gpa.free(shipped);
    try testing.expect(std.mem.indexOf(u8, shipped, "what really happened") != null);

    const original = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(original);
    const header_end = std.mem.indexOfScalar(u8, original, '\n').? + 1;
    const header = original[0 .. header_end - 1];

    var rewritten: std.ArrayList(u8) = .empty;
    defer rewritten.deinit(gpa);
    try rewritten.appendSlice(gpa, original[0..header_end]);
    try rewritten.print(
        gpa,
        "{{\"id\":0,\"time_ms\":1000,\"session\":\"01TESTSESSION\",\"prev\":\"{s}\"," ++
            "\"event\":{{\"message\":{{\"role\":\"assistant\",\"content\":[]}}}}}}\n",
        .{&chain.of(header)},
    );
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source.path, .data = rewritten.items });

    var rewritten_log = storage.JsonLines{
        .log = try @import("log.zig").Log.open(io, source.path, "01TESTSESSION"),
    };
    const rewritten_store = rewritten_log.storage();
    defer rewritten_store.close(io);
    const report = try storage.verify(rewritten_store, gpa, io);
    try testing.expectEqual(chain.Verdict.intact, report.verdict);

    const now = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(now);
    try testing.expect(std.mem.indexOf(u8, now, "what really happened") == null);
    try testing.expect(!std.mem.eql(u8, shipped, now));
}

test "a sink that is down fails nothing, keeps the cursor, and backfills when it returns" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "sink-that-is-down");
    defer source.deinit(io);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };

    _ = try source.append(io, say("before the outage"), 1000);
    shipper.push(gpa, io, source.store);
    try testing.expectEqual(@as(u64, 2), shipper.health.delivered);
    try testing.expect(!shipper.health.wantsSaying());

    sink.answer = .{ .fail = error.ConnectionRefused };
    _ = try source.append(io, say("during the outage"), 2000);
    shipper.push(gpa, io, source.store);
    _ = try source.append(io, say("still during"), 3000);
    shipper.push(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 2), shipper.health.delivered);
    try testing.expect(shipper.health.faults >= 2);
    try testing.expectEqual(@as(?anyerror, error.ConnectionRefused), shipper.health.first_fault);
    try testing.expect(shipper.health.stalled_at != null);
    try testing.expect(shipper.health.wantsSaying());
    const said = try std.fmt.allocPrint(gpa, "{f}", .{&shipper.health});
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "could not be reached") != null);
    try testing.expect(std.mem.indexOf(u8, said, "on this machine and nowhere else") != null);

    sink.answer = .deliver;
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 4), shipper.health.delivered);
    try testing.expectEqual(@as(?u64, null), shipper.health.stalled_at);
    try testing.expect(shipper.health.recovered);

    const shipped = try sink.joined();
    defer gpa.free(shipped);
    try testing.expect(std.mem.indexOf(u8, shipped, "before the outage") != null);
    try testing.expect(std.mem.indexOf(u8, shipped, "during the outage") != null);
    try testing.expect(std.mem.indexOf(u8, shipped, "still during") != null);

    const after = try std.fmt.allocPrint(gpa, "{f}", .{&shipper.health});
    defer gpa.free(after);
    try testing.expect(std.mem.indexOf(u8, after, "there is no gap") != null);
    try testing.expect(std.mem.indexOf(u8, after, "on this machine and nowhere else") == null);
}

test "a record the sink will not carry is counted and stepped over, never retried for ever" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "refused-record");
    defer source.deinit(io);
    _ = try source.append(io, say("one"), 1000);
    _ = try source.append(io, say("two"), 2000);

    var sink = FakeSink{ .gpa = gpa, .answer = .{ .refuse = "too large for one datagram" } };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.push(gpa, io, source.store);

    try testing.expectEqual(@as(usize, 3), sink.attempts);
    try testing.expectEqual(@as(u64, 3), shipper.health.refused);
    try testing.expectEqual(@as(u64, 0), shipper.health.faults);
    try testing.expectEqualStrings("too large for one datagram", shipper.health.first_refusal.?);
    try testing.expect(shipper.health.wantsSaying());

    sink.answer = .deliver;
    _ = try source.append(io, say("three"), 3000);
    shipper.push(gpa, io, source.store);
    try testing.expectEqual(@as(u64, 1), shipper.health.delivered);
    const shipped = try sink.joined();
    defer gpa.free(shipped);
    try testing.expect(std.mem.indexOf(u8, shipped, "three") != null);
}

test "the header line goes first, and it hashes to the digest the chain is anchored to" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "header-first");
    defer source.deinit(io);
    _ = try source.append(io, say("an event"), 1000);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.push(gpa, io, source.store);

    try testing.expectEqual(@as(usize, 2), sink.lines.items.len);
    try testing.expectEqual(@as(u64, 0), sink.ids.items[0]);
    try testing.expect(sink.ids.items[1] != 0);

    var buffer: [storage.max_header_bytes]u8 = undefined;
    const header = try source.store.headerLine(io, &buffer);
    try testing.expectEqualStrings(header, sink.lines.items[0]);
    const anchored = try source.store.verifier(io);
    try testing.expectEqualStrings(&chain.of(header), &anchored.expected);
}

test "a sink that already holds part of the log is not sent it again" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "continued-session");
    defer source.deinit(io);
    _ = try source.append(io, say("first run"), 1000);

    var far = std.testing.tmpDir(.{});
    defer far.cleanup();
    var far_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const far_dir = try @import("log.zig").absoluteDirPath(io, &far_buffer, far.dir);
    const drop_path = try std.fmt.allocPrintSentinel(gpa, "{s}/continued.jsonl", .{far_dir}, 0);
    defer gpa.free(drop_path);

    {
        var drop = FileDrop{ .path = drop_path };
        defer drop.close(io);
        var first = Shipper{ .sink = drop.sink(), .session = "01TESTSESSION" };
        first.finish(gpa, io, source.store);
        try testing.expectEqual(@as(u64, 2), first.health.delivered);
        try testing.expect(!first.health.resent_from_start);
    }

    _ = try source.append(io, say("second run"), 2000);

    {
        var drop = FileDrop{ .path = drop_path };
        defer drop.close(io);
        var second = Shipper{ .sink = drop.sink(), .session = "01TESTSESSION" };
        second.finish(gpa, io, source.store);
        try testing.expectEqual(@as(u64, 1), second.health.delivered);
    }

    const original = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(original);
    const copy = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
    defer gpa.free(copy);
    try testing.expectEqualStrings(original, copy);
}

test "a continued session is sent to a forgetful sink again, and a fresh one is not" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "sink-with-no-memory");
    defer source.deinit(io);
    _ = try source.append(io, say("one"), 1000);
    _ = try source.append(io, say("two"), 2000);

    var sink = FakeSink{ .gpa = gpa, .holds = null };
    defer sink.deinit();
    var shipper = Shipper{
        .sink = sink.sink(),
        .session = "01TESTSESSION",
        .continued = true,
    };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 3), shipper.health.delivered);
    try testing.expect(shipper.health.resent_from_start);
    try testing.expect(shipper.health.wantsSaying());
    const said = try std.fmt.allocPrint(gpa, "{f}", .{&shipper.health});
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "sent again") != null);

    var fresh = try TestLog.open(gpa, io, "fresh-session");
    defer fresh.deinit(io);
    _ = try fresh.append(io, say("the first turn"), 1000);
    var forgetful = FakeSink{ .gpa = gpa, .holds = null };
    defer forgetful.deinit();
    var first_run = Shipper{ .sink = forgetful.sink(), .session = "01TESTSESSION" };
    first_run.finish(gpa, io, fresh.store);

    try testing.expect(!first_run.health.resent_from_start);
    try testing.expect(!first_run.health.wantsSaying());
    try testing.expectEqual(@as(u64, 2), first_run.health.delivered);
}

test "a shipper that has nothing new does not send and does not report a fault" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "nothing-new");
    defer source.deinit(io);
    _ = try source.append(io, say("only one"), 1000);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.push(gpa, io, source.store);
    const after_first = sink.attempts;

    shipper.push(gpa, io, source.store);
    shipper.push(gpa, io, source.store);

    try testing.expectEqual(after_first, sink.attempts);
    try testing.expectEqual(@as(u64, 0), shipper.health.faults);
    try testing.expect(!shipper.health.wantsSaying());
}

test "an empty log ships its header and nothing else" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "empty-log");
    defer source.deinit(io);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 1), shipper.health.delivered);
    try testing.expectEqual(@as(usize, 1), sink.flushes);
    try testing.expect(!shipper.health.wantsSaying());
}

test "the shipper writes nothing to the log it reads" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "read-only-shipper");
    defer source.deinit(io);
    _ = try source.append(io, say("the only event"), 1000);

    var sink = FakeSink{ .gpa = gpa };
    defer sink.deinit();
    var shipper = Shipper{ .sink = sink.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);
    sink.answer = .{ .fail = error.ConnectionRefused };
    _ = try source.append(io, say("a second event"), 2000);
    const after_append = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(after_append);
    shipper.finish(gpa, io, source.store);

    const after = try std.Io.Dir.cwd().readFileAlloc(io, source.path, gpa, .limited(1 << 20));
    defer gpa.free(after);
    try testing.expectEqualStrings(after_append, after);
    var locked = try source.store.lock(io);
    try locked.unlock(io);
}

test "a syslog message is RFC 5424, carries the whole line, and stamps no time of its own" {
    const gpa = testing.allocator;

    const message = try Syslog.frame(gpa, .{
        .session = "01JQAAAAAAAAAAAAAAAAAAAAAA",
        .id = 16,
        .line = "{\"id\":16,\"time_ms\":1000,\"event\":{}}",
        .kind = .event,
    });
    defer gpa.free(message);

    try testing.expectEqualStrings(
        "<85>1 - - chock - 01JQAAAAAAAAAAAAAAAAAAAAAA - {\"id\":16,\"time_ms\":1000,\"event\":{}}",
        message,
    );
    try testing.expectEqual(@as(u8, 85), syslog_priority);
    try testing.expect(std.mem.endsWith(u8, message, "{\"id\":16,\"time_ms\":1000,\"event\":{}}"));

    const anonymous = try Syslog.frame(gpa, .{ .session = "", .id = 0, .line = "{}", .kind = .header });
    defer gpa.free(anonymous);
    try testing.expectEqualStrings("<85>1 - - chock - - - {}", anonymous);
}

test "the syslog sink writes to a real unix datagram socket and reads back what it sent" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try @import("log.zig").absoluteDirPath(io, &buffer, tmp.dir);
    const socket_path = try std.fmt.allocPrint(gpa, "{s}/s", .{dir_path});
    defer gpa.free(socket_path);

    const listener = bindDatagram(socket_path) orelse return error.SkipZigTest;
    defer _ = std.posix.system.close(listener);

    var syslog = Syslog{ .path = socket_path };
    defer syslog.close();
    const sink = syslog.sink();

    const answer = try sink.send(io, .{
        .session = "01JQAAAAAAAAAAAAAAAAAAAAAA",
        .id = 16,
        .line = "{\"id\":16}",
        .kind = .event,
    });
    try testing.expectEqual(Delivery.delivered, answer);
    try sink.flush(io);
    try testing.expectEqual(@as(?u64, null), try sink.resumeAt(io));

    var arrived: [512]u8 = undefined;
    const count = readDatagram(listener, &arrived) orelse return error.SkipZigTest;
    try testing.expectEqualStrings(
        "<85>1 - - chock - 01JQAAAAAAAAAAAAAAAAAAAAAA - {\"id\":16}",
        arrived[0..count],
    );
}

test "a syslog socket nothing is listening on is a fault the shipper survives" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "syslog-not-there");
    defer source.deinit(io);
    _ = try source.append(io, say("an event"), 1000);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try @import("log.zig").absoluteDirPath(io, &buffer, tmp.dir);
    const missing = try std.fmt.allocPrint(gpa, "{s}/nothing-here", .{dir_path});
    defer gpa.free(missing);

    var syslog = Syslog{ .path = missing };
    defer syslog.close();
    var shipper = Shipper{ .sink = syslog.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 0), shipper.health.delivered);
    try testing.expect(shipper.health.faults != 0);
    try testing.expect(shipper.health.wantsSaying());
    try testing.expectEqual(@as(?u64, 0), shipper.health.stalled_at);

    const long = try gpa.alloc(u8, 512);
    defer gpa.free(long);
    @memset(long, 'x');
    var far_too_long = Syslog{ .path = long };
    defer far_too_long.close();
    try testing.expectError(
        error.SyslogPathTooLong,
        far_too_long.sink().send(io, .{ .session = "s", .id = 0, .line = "{}", .kind = .header }),
    );
}

test "a sink is reached for with nothing sent, and a sink that is down says so" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try @import("log.zig").absoluteDirPath(io, &buffer, tmp.dir);

    const drop_path = try std.fmt.allocPrintSentinel(gpa, "{s}/reached.jsonl", .{dir_path}, 0);
    defer gpa.free(drop_path);
    var drop = FileDrop{ .path = drop_path };
    defer drop.close(io);
    try drop.sink().reach(io);

    const after = try std.Io.Dir.cwd().readFileAlloc(io, drop_path, gpa, .limited(1 << 20));
    defer gpa.free(after);
    try testing.expectEqualStrings("", after);

    const missing_drop = try std.fmt.allocPrintSentinel(gpa, "{s}/no-such-dir/copy.jsonl", .{dir_path}, 0);
    defer gpa.free(missing_drop);
    var lost = FileDrop{ .path = missing_drop };
    defer lost.close(io);
    try testing.expectError(error.FileNotFound, lost.sink().reach(io));

    const socket_path = try std.fmt.allocPrint(gpa, "{s}/s", .{dir_path});
    defer gpa.free(socket_path);
    const listener = bindDatagram(socket_path) orelse return error.SkipZigTest;
    defer _ = std.posix.system.close(listener);

    var syslog = Syslog{ .path = socket_path };
    defer syslog.close();
    try syslog.sink().reach(io);
    try testing.expectEqual(Delivery.delivered, try syslog.sink().send(io, .{
        .session = "01TESTSESSION",
        .id = 16,
        .line = "{\"id\":16}",
        .kind = .event,
    }));

    var arrived: [512]u8 = undefined;
    const count = readDatagram(listener, &arrived) orelse return error.SkipZigTest;
    try testing.expectEqualStrings(
        "<85>1 - - chock - 01TESTSESSION - {\"id\":16}",
        arrived[0..count],
    );

    const nothing = try std.fmt.allocPrint(gpa, "{s}/not-a-socket", .{dir_path});
    defer gpa.free(nothing);
    var down = Syslog{ .path = nothing };
    defer down.close();
    try testing.expectError(error.SyslogUnreachable, down.sink().reach(io));
}

fn bindDatagram(path: []const u8) ?std.posix.fd_t {
    var address: std.posix.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= address.path.len) return null;
    @memcpy(address.path[0..path.len], path);

    const made = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.DGRAM, 0);
    if (std.posix.errno(made) != .SUCCESS) return null;
    const handle: std.posix.fd_t = @intCast(made);

    const bound = std.posix.system.bind(
        handle,
        @ptrCast(&address),
        @intCast(@sizeOf(std.posix.sockaddr.un)),
    );
    if (std.posix.errno(bound) != .SUCCESS) {
        _ = std.posix.system.close(handle);
        return null;
    }
    return handle;
}

fn readDatagram(handle: std.posix.fd_t, buffer: []u8) ?usize {
    const rc = std.posix.system.read(handle, buffer.ptr, buffer.len);
    const count: isize = @bitCast(@as(usize, @bitCast(rc)));
    if (count <= 0) return null;
    return @intCast(count);
}
const FakeTransport = struct {
    gpa: std.mem.Allocator,
    script: []const Reply,
    at: usize = 0,
    calls: std.ArrayList(Call) = .empty,

    const Reply = union(enum) { answer: Transport.Answer, fault: anyerror };

    const Call = struct {
        kind: Kind,
        token: []const u8,
        offset: u64 = 0,
        bytes: []const u8 = "",

        const Kind = enum { line, head, seal };
    };

    fn transport(self: *FakeTransport) Transport {
        return .{ .ptr = self, .vtable = &fake_transport_vtable };
    }

    fn deinit(self: *FakeTransport) void {
        self.calls.deinit(self.gpa);
    }

    fn take(self: *FakeTransport) anyerror!Transport.Answer {
        if (self.at == self.script.len) return error.TheScriptRanOut;
        const reply = self.script[self.at];
        self.at += 1;
        return switch (reply) {
            .answer => |one| one,
            .fault => |err| err,
        };
    }

    fn postLineFn(
        ptr: *anyopaque,
        io: std.Io,
        token: []const u8,
        offset: u64,
        line: []const u8,
    ) anyerror!Transport.Answer {
        _ = io;
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        try self.calls.append(self.gpa, .{
            .kind = .line,
            .token = token,
            .offset = offset,
            .bytes = line,
        });
        return self.take();
    }

    fn headFn(ptr: *anyopaque, io: std.Io, token: []const u8) anyerror!Transport.Answer {
        _ = io;
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        try self.calls.append(self.gpa, .{ .kind = .head, .token = token });
        return self.take();
    }

    fn putSealFn(
        ptr: *anyopaque,
        io: std.Io,
        token: []const u8,
        sidecar: []const u8,
    ) anyerror!Transport.Answer {
        _ = io;
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        try self.calls.append(self.gpa, .{ .kind = .seal, .token = token, .bytes = sidecar });
        return self.take();
    }
};

const fake_transport_vtable = Transport.VTable{
    .postLine = FakeTransport.postLineFn,
    .head = FakeTransport.headFn,
    .putSeal = FakeTransport.putSealFn,
};

const FakeTokens = struct {
    held: []const u8 = "first-token",
    after_renewal: []const u8 = "second-token",
    renewals: usize = 0,
    renewal_fails: bool = false,

    fn source(self: *FakeTokens) TokenSource {
        return .{ .ptr = self, .vtable = &fake_tokens_vtable };
    }

    fn bearerFn(ptr: *anyopaque, io: std.Io) anyerror![]const u8 {
        _ = io;
        const self: *FakeTokens = @ptrCast(@alignCast(ptr));
        return self.held;
    }

    fn renewFn(ptr: *anyopaque, io: std.Io) anyerror![]const u8 {
        _ = io;
        const self: *FakeTokens = @ptrCast(@alignCast(ptr));
        self.renewals += 1;
        if (self.renewal_fails) return error.NoTokenToRenew;
        self.held = self.after_renewal;
        return self.held;
    }
};

const fake_tokens_vtable = TokenSource.VTable{
    .bearer = FakeTokens.bearerFn,
    .renew = FakeTokens.renewFn,
};

fn aLine(offset: u64) Record {
    return .{ .session = "01TESTSESSION", .id = offset, .line = "{\"id\":1}", .kind = .event };
}

test "a line is posted at the offset it sits at, and a 200 is a delivery" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{.{ .answer = .{ .status = 200, .body = "{\"held\":9}" } }},
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    try testing.expectEqual(Delivery.delivered, try http.sink().send(testing.io, aLine(4096)));
    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);
    try testing.expectEqual(@as(u64, 4096), fake.calls.items[0].offset);
    try testing.expectEqualStrings("first-token", fake.calls.items[0].token);
    try testing.expectEqualStrings("{\"id\":1}", fake.calls.items[0].bytes);
}

test "a 401 renews once and sends the same line again with the new token" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{
            .{ .answer = .{ .status = 401 } },
            .{ .answer = .{ .status = 200 } },
        },
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    try testing.expectEqual(Delivery.delivered, try http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(@as(usize, 1), tokens.renewals);
    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
    try testing.expectEqualStrings("first-token", fake.calls.items[0].token);
    try testing.expectEqualStrings("second-token", fake.calls.items[1].token);
    try testing.expectEqual(@as(u64, 0), fake.calls.items[1].offset);
}

test "a second 401 is a fault and never a refusal, since it says nothing about the bytes" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{
            .{ .answer = .{ .status = 401 } },
            .{ .answer = .{ .status = 401 } },
        },
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    try testing.expectError(Http.Error.SinkUnauthorized, http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(@as(?[]const u8, null), http.refusedForGood());
}

test "a refusal is kept in the sink's own memory and the session takes no further call" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{
            .{ .answer = .{
                .status = 409,
                .body = "{\"error\":\"owned\",\"message\":\"Another credential writes this session.\"}",
            } },
        },
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    const first = try http.sink().send(testing.io, aLine(0));
    try testing.expectEqualStrings("Another credential writes this session.", first.refused);

    // The body the reason came from is gone, and the slice still reads.
    const again = try http.sink().send(testing.io, aLine(64));
    try testing.expectEqualStrings("Another credential writes this session.", again.refused);
    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);
}

test "a 503 is a fault, and nothing reaches the network until the quiet window ends" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{.{ .answer = .{ .status = 503, .body = "{\"error\":\"unavailable\"}" } }},
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    try testing.expectError(Http.Error.SinkUnavailable, http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);

    try testing.expectError(Http.Error.SinkQuiet, http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);
    try testing.expectEqual(@as(?[]const u8, null), http.refusedForGood());
}

test "a transport that cannot reach the far end is a fault, and a window of zero tries at once" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{
            .{ .fault = error.ConnectionRefused },
            .{ .answer = .{ .status = 200 } },
        },
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
        .quiet_ms = 0,
    };
    defer http.deinit();

    try testing.expectError(error.ConnectionRefused, http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(Delivery.delivered, try http.sink().send(testing.io, aLine(0)));
    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
}

test "a head answer says what the platform holds, and no byte count anchors nothing" {
    var tokens: FakeTokens = .{};
    var counted: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{.{ .answer = .{ .status = 200, .held = 2048 } }},
    };
    defer counted.deinit();

    var holding: Http = .{
        .gpa = testing.allocator,
        .transport = counted.transport(),
        .tokens = tokens.source(),
    };
    defer holding.deinit();

    try testing.expectEqual(@as(?u64, 2048), try holding.sink().resumeAt(testing.io));
    try testing.expectEqual(FakeTransport.Call.Kind.head, counted.calls.items[0].kind);

    var silent: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{.{ .answer = .{ .status = 200 } }},
    };
    defer silent.deinit();

    var guessing: Http = .{
        .gpa = testing.allocator,
        .transport = silent.transport(),
        .tokens = tokens.source(),
    };
    defer guessing.deinit();

    try testing.expectError(Http.Error.SinkSaidNothingHeld, guessing.sink().resumeAt(testing.io));
}

test "a refusal with no reason in it reads as the name of the status" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{.{ .answer = .{ .status = 413 } }},
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    const answer = try http.sink().send(testing.io, aLine(0));
    try testing.expectEqualStrings("Payload Too Large", answer.refused);
}

test "a seal goes to a platform that still takes the session, and nowhere after a refusal" {
    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = testing.allocator,
        .script = &.{
            .{ .answer = .{ .status = 200 } },
            .{ .answer = .{ .status = 409, .body = "{\"message\":\"The bytes differ.\"}" } },
        },
    };
    defer fake.deinit();

    var http: Http = .{
        .gpa = testing.allocator,
        .transport = fake.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    try testing.expectEqual(Delivery.delivered, try http.sendSeal(testing.io, "{\"seal\":1}"));
    try testing.expectEqualStrings("{\"seal\":1}", fake.calls.items[0].bytes);

    const refused = try http.sendSeal(testing.io, "{\"seal\":2}");
    try testing.expectEqualStrings("The bytes differ.", refused.refused);

    const again = try http.sendSeal(testing.io, "{\"seal\":3}");
    try testing.expectEqualStrings("The bytes differ.", again.refused);
    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
}

test "a shipper sends a header and every line at the offset it sits at" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "shipped-http");
    defer source.deinit(io);

    const first = try source.append(io, say("first"), 1000);
    const second = try source.append(io, say("second"), 2000);

    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = gpa,
        .script = &.{
            .{ .answer = .{ .status = 200, .held = 0 } },
            .{ .answer = .{ .status = 200 } },
            .{ .answer = .{ .status = 200 } },
            .{ .answer = .{ .status = 200 } },
        },
    };
    defer fake.deinit();

    var http: Http = .{ .gpa = gpa, .transport = fake.transport(), .tokens = tokens.source() };
    defer http.deinit();

    var shipper = Shipper{ .sink = http.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 3), shipper.health.delivered);
    try testing.expectEqual(@as(u64, 0), shipper.health.faults);
    try testing.expectEqual(@as(usize, 4), fake.calls.items.len);
    try testing.expectEqual(FakeTransport.Call.Kind.head, fake.calls.items[0].kind);
    try testing.expectEqual(@as(u64, 0), fake.calls.items[1].offset);
    try testing.expectEqual(first, fake.calls.items[2].offset);
    try testing.expectEqual(second, fake.calls.items[3].offset);
}

test "a platform that already holds the start of a log is not sent it again" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "resumed-http");
    defer source.deinit(io);

    _ = try source.append(io, say("first"), 1000);
    const second = try source.append(io, say("second"), 2000);

    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = gpa,
        .script = &.{
            .{ .answer = .{ .status = 200, .held = second } },
            .{ .answer = .{ .status = 200 } },
        },
    };
    defer fake.deinit();

    var http: Http = .{ .gpa = gpa, .transport = fake.transport(), .tokens = tokens.source() };
    defer http.deinit();

    var shipper = Shipper{ .sink = http.sink(), .session = "01TESTSESSION", .continued = true };
    shipper.finish(gpa, io, source.store);

    try testing.expectEqual(@as(u64, 1), shipper.health.delivered);
    try testing.expect(!shipper.health.resent_from_start);
    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
    try testing.expectEqual(second, fake.calls.items[1].offset);
}

test "a refusal still reads in the health line after the reply it came from is gone" {
    const gpa = testing.allocator;
    const io = testing.io;

    var source = try TestLog.open(gpa, io, "refused-http");
    defer source.deinit(io);

    _ = try source.append(io, say("first"), 1000);

    var body: [64]u8 = undefined;
    const said = try std.fmt.bufPrint(&body, "{{\"message\":\"{s}\"}}", .{"Another credential writes this session."});

    var tokens: FakeTokens = .{};
    var fake: FakeTransport = .{
        .gpa = gpa,
        .script = &.{
            .{ .answer = .{ .status = 200, .held = 0 } },
            .{ .answer = .{ .status = 409, .body = said } },
        },
    };
    defer fake.deinit();

    var http: Http = .{ .gpa = gpa, .transport = fake.transport(), .tokens = tokens.source() };
    defer http.deinit();

    var shipper = Shipper{ .sink = http.sink(), .session = "01TESTSESSION" };
    shipper.finish(gpa, io, source.store);

    @memset(&body, 0);

    const said_after = try std.fmt.allocPrint(gpa, "{f}", .{&shipper.health});
    defer gpa.free(said_after);
    try testing.expect(std.mem.indexOf(u8, said_after, "Another credential writes this session.") != null);
}
