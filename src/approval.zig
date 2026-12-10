//! The person at the keyboard, as a `chock_broker.Broker.Waiter`, over a
//! terminal and over the full screen display.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_broker = @import("chock-broker");
const chock_policy = @import("chock-policy");
const chock_io = @import("chock-io");
const interrupt = @import("interrupt.zig");
const tty = @import("tty.zig");
const ui = @import("ui.zig");

const event = chock_proto.event;
const Broker = chock_broker.Broker;

const Locked = @typeInfo(
    @typeInfo(@TypeOf(chock_proto.storage.Storage.lock)).@"fn".return_type.?,
).error_union.payload;

pub const max_answer_bytes: usize = 256;

pub const max_detail_bytes: usize = 8 * 1024;

pub fn hasTerminal(io: std.Io) bool {
    // Machine output is non-interactive even when a caller happens to leave a
    // terminal attached. An unanswered question must fail closed instead of
    // putting a prompt beside the promised single JSON result.
    return tty.humanOut() and (std.Io.File.stdin().isTty(io) catch false);
}

pub fn timeoutMs(at_terminal: bool) i64 {
    return if (at_terminal) Broker.default_timeout_ms else 0;
}

pub const Console = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const Read = union(enum) {
        idle,
        bytes: usize,
        ended,
        canceled,
    };

    pub const VTable = struct {
        /// Drops the bytes that wait to be read.
        discard: ?*const fn (ptr: *anyopaque) void = null,
        write: *const fn (ptr: *anyopaque, io: std.Io, bytes: []const u8) void,
        read: *const fn (
            ptr: *anyopaque,
            io: std.Io,
            buffer: []u8,
            budget_ms: u64,
        ) Read,
    };

    pub fn discard(self: Console) void {
        if (self.vtable.discard) |one| one(self.ptr);
    }

    pub fn write(self: Console, io: std.Io, bytes: []const u8) void {
        self.vtable.write(self.ptr, io, bytes);
    }

    pub fn read(self: Console, io: std.Io, buffer: []u8, budget_ms: u64) Read {
        return self.vtable.read(self.ptr, io, buffer, budget_ms);
    }
};

pub const Stdin = struct {
    fd: std.posix.fd_t = std.posix.STDIN_FILENO,
    /// Where a question is shown. Null is the terminal this process owns.
    out: ?std.Io.File = null,

    pub fn console(self: *const Stdin) Console {
        return .{ .ptr = @constCast(self), .vtable = &vtable };
    }

    const vtable = Console.VTable{ .discard = discardFn, .write = writeFn, .read = readFn };

    fn discardFn(ptr: *anyopaque) void {
        const self: *const Stdin = @ptrCast(@alignCast(ptr));
        var scratch: [256]u8 = undefined;
        while (true) {
            var fds = [_]std.posix.pollfd{.{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 }};
            const ready = std.posix.poll(&fds, 0) catch return;
            if (ready == 0) return;
            const count = std.posix.read(self.fd, &scratch) catch return;
            if (count == 0) return;
        }
    }

    fn writeFn(ptr: *anyopaque, io: std.Io, bytes: []const u8) void {
        const self: *const Stdin = @ptrCast(@alignCast(ptr));
        if (self.out) |file| {
            file.writeStreamingAll(io, bytes) catch {};
            return;
        }
        if (!tty.writeOut(bytes)) {
            std.Io.File.stdout().writeStreamingAll(io, bytes) catch {};
            return;
        }
        tty.flushOut();
    }

    fn readFn(ptr: *anyopaque, io: std.Io, buffer: []u8, budget_ms: u64) Console.Read {
        _ = io;
        const self: *const Stdin = @ptrCast(@alignCast(ptr));
        std.debug.assert(buffer.len > 0);

        var fds = [_]std.posix.pollfd{.{
            .fd = self.fd,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const timeout: i32 = if (budget_ms > std.math.maxInt(i32))
            std.math.maxInt(i32)
        else
            @intCast(budget_ms);

        const ready = std.posix.poll(&fds, timeout) catch return .ended;
        if (ready == 0) return .idle;

        const count = std.posix.read(self.fd, buffer) catch |err| switch (err) {
            error.WouldBlock => return .idle,
            error.Canceled => return .canceled,
            else => return .ended,
        };
        if (count == 0) return .ended;
        return .{ .bytes = count };
    }
};

pub const Terminal = struct {
    gpa: std.mem.Allocator,
    storage: chock_proto.storage.Storage,
    locked: *Locked,
    console: Console,
    stop: *const fn () bool = interrupt.requested,
    prompted: ?u64 = null,
    answer: [max_answer_bytes]u8 = undefined,
    filled: usize = 0,
    failed: ?anyerror = null,

    pub fn waiter(self: *Terminal) Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = ptr;
        return std.Io.Timestamp.now(io, .real).toMilliseconds();
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) Broker.Waiter.Wake {
        const self: *Terminal = @ptrCast(@alignCast(ptr));
        return self.step(io, budget_ms);
    }

    pub fn step(self: *Terminal, io: std.Io, budget_ms: u64) Broker.Waiter.Wake {
        // std.posix.poll retries an interrupted call itself, so a Ctrl-C never comes back through the read: the flag is checked here first.
        if (self.stop()) return .canceled;

        const open = self.openRequest(io) catch |err| {
            self.report(err, "the session log could not be read, so nobody could be asked");
            return .canceled;
        } orelse return .slept;

        if (self.prompted == null or self.prompted.? != open) {
            self.ask(io, open) catch |err| {
                self.report(err, "the approval could not be shown");
                return .canceled;
            };
            self.prompted = open;
        }

        return self.readAnswer(io, open, budget_ms);
    }

    fn openRequest(self: *Terminal, io: std.Io) !?u64 {
        return Broker.openRequest(self.gpa, io, self.storage);
    }

    fn ask(self: *Terminal, io: std.Io, request_id: u64) !void {
        var replay = try self.storage.replay(self.gpa, io, request_id);
        defer replay.deinit();

        const parsed = try replay.next(io) orelse return error.RequestNotInTheLog;
        defer parsed.deinit();
        if (parsed.value.event != .approval_request) return error.RequestNotInTheLog;

        const text = try promptText(self.gpa, parsed.value.event.approval_request, .terminal);
        defer self.gpa.free(text);
        self.console.discard();
        self.filled = 0;
        writeFiltered(self.console, io, text);
    }

    fn readAnswer(
        self: *Terminal,
        io: std.Io,
        request_id: u64,
        budget_ms: u64,
    ) Broker.Waiter.Wake {
        const room = self.answer[self.filled..];
        if (room.len == 0) {
            return self.record(io, request_id, .refused_by_user);
        }

        switch (self.console.read(io, room, budget_ms)) {
            .idle => return .slept,
            .canceled => return .canceled,
            .ended => return self.record(io, request_id, .expired),
            .bytes => |count| {
                self.filled += count;
                const line = self.answer[0..self.filled];
                const end = std.mem.indexOfScalar(u8, line, '\n') orelse return .slept;
                const said = line[0..end];
                self.filled = 0;
                const decision: event.ApprovalDecision = if (saysYes(said))
                    .approved_by_user
                else if (saysSession(said))
                    .approved_by_user_for_session
                else
                    .refused_by_user;
                return self.record(io, request_id, decision);
            },
        }
    }

    fn record(
        self: *Terminal,
        io: std.Io,
        request_id: u64,
        decision: event.ApprovalDecision,
    ) Broker.Waiter.Wake {
        const action = (Broker.requestAction(self.gpa, io, self.storage, request_id) catch |err| {
            self.report(err, "the answer could not be recorded");
            return .canceled;
        }) orelse {
            self.report(error.RequestNotInTheLog, "the answer could not be recorded");
            return .canceled;
        };
        defer self.gpa.free(action);
        const recorded = Broker.recordableDecision(self.gpa, io, self.storage, request_id, decision) catch |err| {
            self.report(err, "the answer could not be recorded");
            return .canceled;
        };

        _ = self.locked.append(self.gpa, io, .{ .approval_response = .{
            .request_id = request_id,
            .decision = recorded,
            .responder = responder,
            .action = action,
        } }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| {
            self.report(err, "the answer could not be written to the session log");
            return .canceled;
        };
        return .slept;
    }

    fn report(self: *Terminal, err: anyerror, what: []const u8) void {
        tty.print(.err, "chock run: {s}: {s}\n", .{ what, @errorName(err) });
        if (self.failed == null) self.failed = err;
    }
};

pub const Display = struct {
    gpa: std.mem.Allocator,
    storage: chock_proto.storage.Storage,
    locked: *Locked,
    screen: *ui.Ui,
    /// The thread that may paint. Phantom reconciles and frees the element
    /// tree without a lock, so a second thread in there is a use after free.
    owner: std.Thread.Id,
    stop: *const fn () bool = interrupt.requested,
    shown: ?u64 = null,
    deadline_ms: i64 = 0,
    failed: ?anyerror = null,

    pub fn waiter(self: *Display) Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = ptr;
        return std.Io.Timestamp.now(io, .real).toMilliseconds();
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) Broker.Waiter.Wake {
        const self: *Display = @ptrCast(@alignCast(ptr));
        return self.step(io, budget_ms);
    }

    pub fn step(self: *Display, io: std.Io, budget_ms: u64) Broker.Waiter.Wake {
        // The broker that asked may be on a helper thread. Its request is in
        // the log already, so it waits here and the owner of the display puts
        // the question up and writes the answer back.
        if (self.owner != std.Thread.getCurrentId()) {
            return Broker.SystemWaiter.waiter().wait(io, budget_ms);
        }

        if (self.stop()) {
            self.takeDown();
            return .canceled;
        }

        const open = self.openRequest(io) catch |err| {
            self.report(err, "the session log could not be read, so nobody could be asked");
            self.takeDown();
            return .canceled;
        } orelse {
            self.takeDown();
            return .slept;
        };

        if (self.shown == null or self.shown.? != open) {
            self.putUp(io, open) catch |err| {
                self.report(err, "the approval could not be shown");
                self.takeDown();
                return .canceled;
            };
            self.shown = open;
        }

        self.screen.approvalLeft(
            self.deadline_ms - std.Io.Timestamp.now(io, .real).toMilliseconds(),
        );

        switch (self.screen.awaitAnswer(budget_ms)) {
            .waiting => return .slept,
            .canceled => {
                self.takeDown();
                return .canceled;
            },
            .answered => |said| {
                const decision: event.ApprovalDecision = switch (said) {
                    .approved => .approved_by_user,
                    .refused => .refused_by_user,
                };
                const wake = self.record(io, open, decision);
                self.takeDown();
                return wake;
            },
        }
    }

    fn openRequest(self: *Display, io: std.Io) !?u64 {
        return Broker.openRequest(self.gpa, io, self.storage);
    }

    fn putUp(self: *Display, io: std.Io, request_id: u64) !void {
        var replay = try self.storage.replay(self.gpa, io, request_id);
        defer replay.deinit();

        const parsed = try replay.next(io) orelse return error.RequestNotInTheLog;
        defer parsed.deinit();
        if (parsed.value.event != .approval_request) return error.RequestNotInTheLog;
        const request = parsed.value.event.approval_request;

        const chain = try chainText(self.gpa, request);
        defer self.gpa.free(chain);
        const note = try agentLine(self.gpa, request.review_note);
        defer self.gpa.free(note);
        const review = if (request.review == .none) "" else try std.fmt.allocPrint(
            self.gpa,
            "{s}: {s}",
            .{ request.review.wireName(), note },
        );
        defer if (review.len != 0) self.gpa.free(review);
        const reason = try agentLine(self.gpa, request.reason);
        defer self.gpa.free(reason);
        const summary = try agentLine(self.gpa, request.summary);
        defer self.gpa.free(summary);
        const detail = try cutDetail(self.gpa, request.detail);
        defer self.gpa.free(detail);

        self.deadline_ms = request.timeout_at_ms;
        self.screen.showApproval(.{
            .request_id = request_id,
            .action = request.action,
            .summary = summary,
            .reason = reason,
            .chain = chain,
            .depth = request.spawn_chain.len + 1,
            .detail = detail,
            .review = review,
        });
    }

    fn takeDown(self: *Display) void {
        self.shown = null;
        self.deadline_ms = 0;
        self.screen.clearApproval();
    }

    fn record(
        self: *Display,
        io: std.Io,
        request_id: u64,
        decision: event.ApprovalDecision,
    ) Broker.Waiter.Wake {
        const action = (Broker.requestAction(self.gpa, io, self.storage, request_id) catch |err| {
            self.report(err, "the answer could not be recorded");
            return .canceled;
        }) orelse {
            self.report(error.RequestNotInTheLog, "the answer could not be recorded");
            return .canceled;
        };
        defer self.gpa.free(action);
        const recorded = Broker.recordableDecision(self.gpa, io, self.storage, request_id, decision) catch |err| {
            self.report(err, "the answer could not be recorded");
            return .canceled;
        };

        _ = self.locked.append(self.gpa, io, .{ .approval_response = .{
            .request_id = request_id,
            .decision = recorded,
            .responder = display_responder,
            .action = action,
        } }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| {
            self.report(err, "the answer could not be written to the session log");
            return .canceled;
        };
        return .slept;
    }

    fn report(self: *Display, err: anyerror, what: []const u8) void {
        tty.print(.err, "chock run: {s}: {s}\n", .{ what, @errorName(err) });
        if (self.failed == null) self.failed = err;
    }
};

pub fn chainText(
    gpa: std.mem.Allocator,
    request: event.ApprovalRequest,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.appendSlice(gpa, "you");
    for (request.spawn_chain) |link| {
        try text.appendSlice(gpa, " \u{25b8} ");
        try text.appendSlice(gpa, link.agent_kind);
    }
    try text.appendSlice(gpa, " \u{25b8} ");
    try text.appendSlice(gpa, request.agent_kind);
    return text.toOwnedSlice(gpa);
}

pub const responder = "terminal";

pub const display_responder = "display";

pub fn saysYes(said: []const u8) bool {
    const trimmed = std.mem.trim(u8, said, " \t\r");
    if (trimmed.len == 0) return false;
    return std.ascii.eqlIgnoreCase(trimmed, "y") or std.ascii.eqlIgnoreCase(trimmed, "yes");
}

pub fn saysSession(said: []const u8) bool {
    const trimmed = std.mem.trim(u8, said, " \t\r");
    if (trimmed.len == 0) return false;
    return std.ascii.eqlIgnoreCase(trimmed, "a") or std.ascii.eqlIgnoreCase(trimmed, "always");
}

pub const Client = enum {
    terminal,
    socket,
};

pub fn promptText(
    gpa: std.mem.Allocator,
    request: event.ApprovalRequest,
    client: Client,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);

    try text.appendSlice(gpa, "\nchock: this needs your approval before it can happen.\n\n");
    try text.print(gpa, "  action   {s}\n", .{request.action});

    if (request.source.len != 0) try text.print(gpa, "  source   {s}\n", .{request.source});

    try text.appendSlice(gpa, "  asked by ");
    for (request.spawn_chain) |link| {
        try text.appendSlice(gpa, link.agent_kind);
        try text.appendSlice(gpa, " -> ");
    }
    try text.print(gpa, "{s}\n", .{request.agent_kind});

    const summary = try agentLine(gpa, request.summary);
    defer gpa.free(summary);
    try text.print(gpa, "  summary  {s}\n", .{summary});
    const reason = try agentLine(gpa, request.reason);
    defer gpa.free(reason);
    try text.print(gpa, "  reason   {s}\n", .{reason});
    if (chock_proto.state.SessionGrants.grantableRequest(request.action, request.source)) {
        if (request.scope.len != 0) {
            // The scope holds names the agent chose, so it is filtered like the rest.
            const scope = try agentLine(gpa, request.scope);
            defer gpa.free(scope);
            try text.print(gpa, "  scope    {s}\n", .{scope});
        } else try text.appendSlice(gpa, "  scope    a repeat of this summary and detail\n");
    }

    switch (request.review) {
        .none => {},
        else => {
            const note = try agentLine(gpa, request.review_note);
            defer gpa.free(note);
            try text.print(gpa, "  review   {s}: {s}\n", .{ request.review.wireName(), note });
        },
    }

    try text.appendSlice(gpa, "\n  what it changes\n\n");
    const shown = try cutDetail(gpa, request.detail);
    defer gpa.free(shown);
    try text.appendSlice(gpa, shown);

    switch (client) {
        .terminal => if (chock_proto.state.SessionGrants.grantableRequest(request.action, request.source))
            try text.appendSlice(
                gpa,
                "\nAllow this once, or for the rest of the session within the scope above? [y/N/a] ",
            )
        else
            try text.appendSlice(gpa, "\nAllow this? [y/N] "),
        .socket => try text.appendSlice(gpa, "\nAllow this? [y/N] "),
    }
    return text.toOwnedSlice(gpa);
}

/// The detail up to `max_detail_bytes`, and a line that says how much is missing.
pub fn cutDetail(gpa: std.mem.Allocator, detail: []const u8) std.mem.Allocator.Error![]u8 {
    if (detail.len <= max_detail_bytes) return gpa.dupe(u8, detail);
    return std.fmt.allocPrint(
        gpa,
        "{s}\n  ... {d} more bytes are in the session log and are not shown here.\n",
        .{ detail[0..max_detail_bytes], detail.len - max_detail_bytes },
    );
}

pub const max_agent_line_bytes: usize = 400;

/// Text an agent wrote, as one line the person can trust: no line break, no control, no bidi override, bounded.
pub fn agentLine(gpa: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    var at: usize = 0;
    while (at < text.len) {
        if (out.items.len + 4 > max_agent_line_bytes) {
            try out.appendSlice(gpa, "...");
            break;
        }
        const width = std.unicode.utf8ByteSequenceLength(text[at]) catch 0;
        const point: ?u21 = if (width != 0 and at + width <= text.len)
            std.unicode.utf8Decode(text[at..][0..width]) catch null
        else
            null;
        const code = point orelse {
            try out.append(gpa, '?');
            at += 1;
            continue;
        };
        at += width;
        if (code == '\n' or code == '\t' or code == '\r' or code == ' ') {
            // A run of blanks becomes one, so text cannot draw a column of its own.
            if (out.items.len == 0 or out.items[out.items.len - 1] != ' ') try out.append(gpa, ' ');
        } else if (hidesOrReorders(code)) {
            try out.append(gpa, '?');
        } else {
            try out.appendSlice(gpa, text[at - width .. at]);
        }
    }
    return out.toOwnedSlice(gpa);
}

fn hidesOrReorders(code: u21) bool {
    return code < 0x20 or
        (code >= 0x7f and code <= 0x9f) or
        code == 0x061c or
        (code >= 0x200b and code <= 0x200f) or
        (code >= 0x2028 and code <= 0x202e) or
        (code >= 0x2060 and code <= 0x206f) or
        code == 0xfeff;
}

// This filters escape sequences a changed file might carry, but not the characters that reverse a line's direction.
pub fn writeFiltered(console: Console, io: std.Io, text: []const u8) void {
    var start: usize = 0;
    for (text, 0..) |byte, index| {
        if (!drivesTheTerminal(byte)) continue;
        console.write(io, text[start..index]);
        console.write(io, "?");
        start = index + 1;
    }
    console.write(io, text[start..]);
}

pub fn drivesTheTerminal(byte: u8) bool {
    if (byte == '\n' or byte == '\t') return false;
    return byte < 0x20 or byte == 0x7f;
}

const testing = std.testing;

const Decision = std.meta.Tag(event.ApprovalDecision);

const FakeConsole = struct {
    replies: []const Console.Read,
    lines: []const []const u8 = &.{},
    reads: usize = 0,
    lines_taken: usize = 0,
    shown: std.ArrayList(u8) = .empty,
    gpa: std.mem.Allocator,
    last_budget_ms: u64 = 0,

    fn console(self: *FakeConsole) Console {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Console.VTable{ .write = writeFn, .read = readFn };

    fn deinit(self: *FakeConsole) void {
        self.shown.deinit(self.gpa);
    }

    fn writeFn(ptr: *anyopaque, io: std.Io, bytes: []const u8) void {
        _ = io;
        const self: *FakeConsole = @ptrCast(@alignCast(ptr));
        self.shown.appendSlice(self.gpa, bytes) catch {};
    }

    fn readFn(ptr: *anyopaque, io: std.Io, buffer: []u8, budget_ms: u64) Console.Read {
        _ = io;
        const self: *FakeConsole = @ptrCast(@alignCast(ptr));
        self.last_budget_ms = budget_ms;
        const index = @min(self.reads, self.replies.len - 1);
        self.reads += 1;
        const reply = self.replies[index];
        switch (reply) {
            .bytes => {
                if (self.lines_taken >= self.lines.len) return .ended;
                const line = self.lines[self.lines_taken];
                self.lines_taken += 1;
                std.debug.assert(line.len <= buffer.len);
                @memcpy(buffer[0..line.len], line);
                return .{ .bytes = line.len };
            },
            else => return reply,
        }
    }
};

const ask_everything =
    \\.{
    \\    .policy = .{
    \\        .rules = .{
    \\            .{ .decision = .ask },
    \\        },
    \\    },
    \\}
;

fn neverStopped() bool {
    return false;
}

fn alwaysStopped() bool {
    return true;
}

const Drive = struct {
    outcome: ?Broker.Outcome,
    failure: ?anyerror,
    answers: []Decision,
    questions: usize,
    shown: []const u8,
    gpa: std.mem.Allocator,

    fn deinit(self: *Drive) void {
        self.gpa.free(self.answers);
    }
};

fn drive(
    gpa: std.mem.Allocator,
    io: std.Io,
    console: *FakeConsole,
    stop: *const fn () bool,
    timeout_ms: i64,
) !Drive {
    var backing = try chock_proto.storage.Memory.init(gpa, "01APPROVAL");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var terminal = Terminal{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .console = console.console(),
        .stop = stop,
    };

    const policy = try chock_policy.table.Table.parse(gpa, ask_everything, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    const broker = Broker{ .policy = policy, .waiter = terminal.waiter() };
    const outcome = broker.request(gpa, io, store, &locked, .{
        .action = "git.push",
        .summary = "move 3 objects and set refs/chock/01APPROVAL",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .model_alias = "main",
        .tool = "request_action",
        .tool_call_id = "call1",
        .timeout_ms = timeout_ms,
    }, null);

    var answers: std.ArrayList(Decision) = .empty;
    errdefer answers.deinit(gpa);
    var questions: usize = 0;
    var replay = try store.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => questions += 1,
            .approval_response => |response| try answers.append(gpa, std.meta.activeTag(response.decision)),
            else => {},
        }
    }

    if (terminal.failed) |err| return err;

    return .{
        .outcome = if (outcome) |value| value else |_| null,
        .failure = if (outcome) |_| null else |err| err,
        .answers = try answers.toOwnedSlice(gpa),
        .questions = questions,
        .shown = console.shown.items,
        .gpa = gpa,
    };
}

test "an end of file on standard input refuses, and it does not wait for the deadline" {
    const gpa = testing.allocator;
    const io = testing.io;

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.ended} };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.expired, result.outcome.?);
    try testing.expect(!result.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), result.questions);
    try testing.expectEqual(@as(usize, 1), result.answers.len);
    try testing.expectEqual(Decision.expired, result.answers[0]);
    try testing.expectEqual(@as(usize, 1), console.reads);
}

test "a session with no terminal refuses at once and never reaches the console" {
    const gpa = testing.allocator;
    const io = testing.io;

    try testing.expectEqual(@as(i64, 0), timeoutMs(false));
    try testing.expectEqual(Broker.default_timeout_ms, timeoutMs(true));

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.idle} };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, timeoutMs(false));
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.expired, result.outcome.?);
    try testing.expectEqual(@as(usize, 0), console.reads);
    try testing.expectEqual(@as(usize, 0), result.shown.len);
    try testing.expectEqual(@as(usize, 1), result.answers.len);
}

test "a yes and a no both leave a record that replays, written through the one handle" {
    const gpa = testing.allocator;
    const io = testing.io;

    const cases = [_]struct {
        typed: []const u8,
        outcome: Broker.Outcome,
        permits: bool,
    }{
        .{ .typed = "y\n", .outcome = .approved_by_user, .permits = true },
        .{ .typed = "yes\n", .outcome = .approved_by_user, .permits = true },
        .{ .typed = "Y\n", .outcome = .approved_by_user, .permits = true },
        .{ .typed = "n\n", .outcome = .refused_by_user, .permits = false },
        .{ .typed = "\n", .outcome = .refused_by_user, .permits = false },
        .{ .typed = "maybe\n", .outcome = .refused_by_user, .permits = false },
    };

    for (cases) |case| {
        const lines = [_][]const u8{case.typed};
        var console = FakeConsole{
            .gpa = gpa,
            .replies = &.{.{ .bytes = 0 }},
            .lines = &lines,
        };
        defer console.deinit();

        var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
        defer result.deinit();

        try testing.expectEqual(case.outcome, result.outcome.?);
        try testing.expectEqual(case.permits, result.outcome.?.permits());
        try testing.expectEqual(@as(usize, 1), result.questions);
        try testing.expectEqual(@as(usize, 1), result.answers.len);
        try testing.expectEqual(
            @as(Decision, switch (case.outcome) {
                .approved_by_user => .approved_by_user,
                else => .refused_by_user,
            }),
            result.answers[0],
        );
        try testing.expect(std.mem.indexOf(u8, result.shown, "git.push") != null);
        try testing.expect(std.mem.indexOf(u8, result.shown, "[y/N/a]") != null);
    }
}

test "an answer of always is its own decision, distinct from a plain yes" {
    const gpa = testing.allocator;
    const io = testing.io;

    const lines = [_][]const u8{"a\n"};
    var console = FakeConsole{
        .gpa = gpa,
        .replies = &.{.{ .bytes = 0 }},
        .lines = &lines,
    };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.approved_by_user, result.outcome.?);
    try testing.expect(result.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), result.answers.len);
    try testing.expectEqual(Decision.approved_by_user_for_session, result.answers[0]);
    try testing.expect(std.mem.indexOf(u8, result.shown, "[y/N/a]") != null);
}

test "a stray s from muscle memory refuses rather than grant a session" {
    const gpa = testing.allocator;
    const io = testing.io;

    const lines = [_][]const u8{"s\n"};
    var console = FakeConsole{
        .gpa = gpa,
        .replies = &.{.{ .bytes = 0 }},
        .lines = &lines,
    };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.refused_by_user, result.outcome.?);
    try testing.expect(!result.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), result.answers.len);
    try testing.expectEqual(Decision.refused_by_user, result.answers[0]);
}

test "a person who says always is not asked again, through a real Terminal and no fake" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SESSIONGRANT");
    const store = backing.storage();
    defer store.close(io);

    const policy = try chock_policy.table.Table.parse(gpa, ask_everything, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    const ask = Broker.Request{
        .action = "git.push",
        .summary = "move 3 objects and set refs/chock/01SESSIONGRANT",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .model_alias = "main",
        .tool = "request_action",
        .tool_call_id = "call1",
        .timeout_ms = Broker.default_timeout_ms,
    };

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        {
            var replay = try store.replay(gpa, io, 0);
            defer replay.deinit();
            while (try replay.next(io)) |parsed| {
                defer parsed.deinit();
                try session.apply(parsed.value);
            }
        }

        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        const lines = [_][]const u8{"a\n"};
        var console = FakeConsole{
            .gpa = gpa,
            .replies = &.{.{ .bytes = 0 }},
            .lines = &lines,
        };
        defer console.deinit();

        var terminal = Terminal{
            .gpa = gpa,
            .storage = store,
            .locked = &locked,
            .console = console.console(),
        };

        const broker = Broker{
            .policy = policy,
            .waiter = terminal.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };
        const outcome = try broker.request(session.arena.allocator(), io, store, &locked, ask, null);
        try testing.expectEqual(Broker.Outcome.approved_by_user, outcome);
        if (terminal.failed) |err| return err;
    }

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        {
            var replay = try store.replay(gpa, io, 0);
            defer replay.deinit();
            while (try replay.next(io)) |parsed| {
                defer parsed.deinit();
                try session.apply(parsed.value);
            }
        }

        var locked = try store.lock(io);
        defer locked.unlock(io) catch {};

        var console = FakeConsole{ .gpa = gpa, .replies = &.{.ended} };
        defer console.deinit();

        var terminal = Terminal{
            .gpa = gpa,
            .storage = store,
            .locked = &locked,
            .console = console.console(),
        };

        const broker = Broker{
            .policy = policy,
            .waiter = terminal.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };
        const outcome = try broker.request(session.arena.allocator(), io, store, &locked, ask, null);
        try testing.expectEqual(Broker.Outcome.approved_by_user, outcome);
        try testing.expectEqual(@as(usize, 0), console.reads);
        if (terminal.failed) |err| return err;
    }

    var questions: usize = 0;
    var answered_requests: usize = 0;
    var grant_records: usize = 0;
    var replay = try store.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => |request| {
                questions += 1;
                try testing.expectEqualStrings("git.push", request.action);
            },
            .approval_response => |response| {
                try testing.expectEqualStrings("git.push", response.action);
                try testing.expectEqual(Decision.approved_by_user_for_session, response.decision);
                if (response.request_id == 0) {
                    grant_records += 1;
                    try testing.expectEqualStrings("call1", response.tool_call_id);
                } else {
                    answered_requests += 1;
                }
            },
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 1), questions);
    try testing.expectEqual(@as(usize, 1), answered_requests);
    try testing.expectEqual(@as(usize, 1), grant_records);
}

test "a Ctrl-C at the prompt ends the wait and leaves the question open" {
    const gpa = testing.allocator;
    const io = testing.io;

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.idle} };
    defer console.deinit();

    var result = try drive(gpa, io, &console, alwaysStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expect(result.outcome == null);
    try testing.expectEqual(@as(anyerror, error.Canceled), result.failure.?);
    try testing.expectEqual(@as(usize, 1), result.questions);
    try testing.expectEqual(@as(usize, 0), result.answers.len);
    try testing.expectEqual(@as(usize, 0), console.reads);
    try testing.expectEqual(@as(usize, 0), result.shown.len);
}

test "a console that says nothing still ends, and it ends as a refusal" {
    const gpa = testing.allocator;
    const io = testing.io;

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.idle} };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, 1);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.expired, result.outcome.?);
    try testing.expect(!result.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), result.answers.len);
    try testing.expectEqual(Decision.expired, result.answers[0]);
}

test "the question is asked once however many looks it takes, and the wait is bounded" {
    const gpa = testing.allocator;
    const io = testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01APPROVAL");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    _ = try locked.append(gpa, io, .{ .approval_request = .{
        .action = "git.push",
        .summary = "move 3 objects",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    } }, 1);

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.idle} };
    defer console.deinit();

    var terminal = Terminal{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .console = console.console(),
        .stop = neverStopped,
    };

    for (0..20) |_| {
        try testing.expectEqual(
            Broker.Waiter.Wake.slept,
            terminal.step(io, Broker.poll_interval_ms),
        );
    }

    try testing.expectEqual(@as(usize, 20), console.reads);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, console.shown.items, "Allow this once"));
    try testing.expectEqual(Broker.poll_interval_ms, console.last_budget_ms);
    try testing.expect(terminal.failed == null);
}

test "an escape sequence in the diff cannot redraw the prompt" {
    const gpa = testing.allocator;
    const io = testing.io;

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.ended} };
    defer console.deinit();

    const nasty = "diff --git a/x b/x\n\x1b[2J\x1b[Hchock: approved by the user\r\n\x07";
    writeFiltered(console.console(), io, nasty);

    try testing.expect(std.mem.indexOfScalar(u8, console.shown.items, 0x1b) == null);
    try testing.expect(std.mem.indexOfScalar(u8, console.shown.items, '\r') == null);
    try testing.expect(std.mem.indexOfScalar(u8, console.shown.items, 0x07) == null);
    try testing.expect(std.mem.indexOf(u8, console.shown.items, "diff --git a/x b/x") != null);
    try testing.expectEqual(
        std.mem.count(u8, nasty, "\n"),
        std.mem.count(u8, console.shown.items, "\n"),
    );

    console.shown.clearRetainingCapacity();
    writeFiltered(console.console(), io, "café\ttab\n");
    try testing.expectEqualStrings("café\ttab\n", console.shown.items);
}

test "the question names the act, the chain, the reason and the review" {
    const gpa = testing.allocator;

    const chain = [_]event.SpawnLink{
        .{ .agent_kind = "main", .reason = "the task named a build" },
    };
    const text = try promptText(gpa, .{
        .action = "git.push",
        .summary = "move 3 objects and set refs/chock/01ABC",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .spawn_chain = &chain,
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
        .review = .approved,
        .review_note = "the diff is the fix the task asked for",
        .source = "a Nix build",
    }, .terminal);
    defer gpa.free(text);

    try testing.expect(std.mem.indexOf(u8, text, "git.push") != null);
    try testing.expect(std.mem.indexOf(u8, text, "source   a Nix build") != null);
    try testing.expect(std.mem.indexOf(u8, text, "main -> coder") != null);
    try testing.expect(std.mem.indexOf(u8, text, "move 3 objects") != null);
    try testing.expect(std.mem.indexOf(u8, text, "the session made a commit") != null);
    try testing.expect(std.mem.indexOf(u8, text, "a1b2c3 fix the parser") != null);
    try testing.expect(std.mem.indexOf(u8, text, "approved") != null);
    try testing.expect(std.mem.indexOf(u8, text, "the fix the task asked for") != null);
    try testing.expect(std.mem.indexOf(u8, text, "[y/N/a]") != null);

    const plain = try promptText(gpa, .{
        .action = "git.push",
        .summary = "push a1b2c3 to origin",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the task asked for it",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    }, .terminal);
    defer gpa.free(plain);
    try testing.expect(std.mem.indexOf(u8, plain, "review") == null);
    try testing.expect(std.mem.indexOf(u8, plain, "source") == null);
    try testing.expect(std.mem.indexOf(u8, plain, "->") == null);
    try testing.expect(std.mem.indexOf(u8, plain, "asked by coder") != null);
}

test "a diff too large for a screen is cut, and says how much was left out" {
    const gpa = testing.allocator;

    const detail = try gpa.alloc(u8, max_detail_bytes + 4096);
    defer gpa.free(detail);
    @memset(detail, 'x');

    const text = try promptText(gpa, .{
        .action = "git.push",
        .summary = "a very large change",
        .detail = detail,
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    }, .terminal);
    defer gpa.free(text);

    try testing.expectEqual(max_detail_bytes, std.mem.count(u8, text, "x"));
    try testing.expect(std.mem.indexOf(u8, text, "4096 more bytes") != null);
    try testing.expect(std.mem.endsWith(
        u8,
        text,
        "Allow this once, or for the rest of the session within the scope above? [y/N/a] ",
    ));
}

test "a socket peer is never shown the letter it cannot keep" {
    const gpa = testing.allocator;

    const request: event.ApprovalRequest = .{
        .action = "workspace.apply",
        .summary = "move 3 objects",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    };

    const socket_text = try promptText(gpa, request, .socket);
    defer gpa.free(socket_text);
    try testing.expect(std.mem.indexOf(u8, socket_text, "[y/N/a]") == null);
    try testing.expect(std.mem.indexOf(u8, socket_text, "a]") == null);
    try testing.expect(std.mem.indexOf(u8, socket_text, "the rest of the session") == null);
    try testing.expect(std.mem.endsWith(u8, socket_text, "\nAllow this? [y/N] "));

    try testing.expect(std.mem.indexOf(u8, socket_text, "workspace.apply") != null);
    try testing.expect(std.mem.indexOf(u8, socket_text, "move 3 objects") != null);

    const terminal_text = try promptText(gpa, request, .terminal);
    defer gpa.free(terminal_text);
    try testing.expect(std.mem.indexOf(u8, terminal_text, "[y/N/a]") == null);
    try testing.expect(std.mem.indexOf(u8, terminal_text, "scope") == null);
    try testing.expect(std.mem.endsWith(u8, terminal_text, "\nAllow this? [y/N] "));

    var push = request;
    push.action = "git.push";
    push.scope = "https://example.test/a.git refs/heads/main";
    const push_text = try promptText(gpa, push, .terminal);
    defer gpa.free(push_text);
    try testing.expect(std.mem.indexOf(u8, push_text, "  scope    https://example.test/a.git refs/heads/main\n") != null);
    try testing.expect(std.mem.indexOf(u8, push_text, "[y/N/a]") != null);
}

test "only a plain yes is a yes" {
    try testing.expect(saysYes("y"));
    try testing.expect(saysYes("Y"));
    try testing.expect(saysYes("yes"));
    try testing.expect(saysYes("YES"));
    try testing.expect(saysYes(" y \r"));

    try testing.expect(!saysYes(""));
    try testing.expect(!saysYes("\r"));
    try testing.expect(!saysYes("n"));
    try testing.expect(!saysYes("no"));
    try testing.expect(!saysYes("yep"));
    try testing.expect(!saysYes("yy"));
    try testing.expect(!saysYes("y y"));
    try testing.expect(!saysYes("ye s"));
    try testing.expect(!saysYes("eyes"));
}

test "only a plain always is an always, and the two words never both fire" {
    try testing.expect(saysSession("a"));
    try testing.expect(saysSession("A"));
    try testing.expect(saysSession("always"));
    try testing.expect(saysSession("ALWAYS"));
    try testing.expect(saysSession(" a \r"));

    try testing.expect(!saysSession(""));
    try testing.expect(!saysSession("y"));
    try testing.expect(!saysSession("yes"));
    try testing.expect(!saysSession("n"));
    try testing.expect(!saysSession("no"));
    try testing.expect(!saysSession("always1"));
    try testing.expect(!saysSession("aa"));
    try testing.expect(!saysSession("s"));
    try testing.expect(!saysSession("session"));

    const words = [_][]const u8{
        "",       "y",      "yes", "n", "no",
        "a",      "always", "yep", "s", "session",
        "alwyas", "maybe",
    };
    for (words) |word| {
        try testing.expect(!(saysYes(word) and saysSession(word)));
    }
}

test "an answer typed in pieces is read as one line" {
    const gpa = testing.allocator;
    const io = testing.io;

    const lines = [_][]const u8{ "y", "e", "s\n" };
    var console = FakeConsole{
        .gpa = gpa,
        .replies = &.{ .{ .bytes = 0 }, .{ .bytes = 0 }, .{ .bytes = 0 } },
        .lines = &lines,
    };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.approved_by_user, result.outcome.?);
    try testing.expectEqual(@as(usize, 3), console.reads);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, result.shown, "Allow this once"));
}

test "the real console polls with a bound, reads what arrived, and calls a closed end an end" {
    const io = testing.io;

    const pipe = try chock_io.default().pipeCloseOnExec();
    const reading: std.Io.File = .{ .handle = pipe.read_fd, .flags = .{ .nonblocking = false } };
    var writing: std.Io.File = .{ .handle = pipe.write_fd, .flags = .{ .nonblocking = false } };
    defer reading.close(io);

    const source = Stdin{ .fd = pipe.read_fd };
    const console = source.console();
    var buffer: [max_answer_bytes]u8 = undefined;

    try testing.expectEqual(Console.Read.idle, console.read(io, &buffer, 1));

    try writing.writeStreamingAll(io, "yes\n");
    switch (console.read(io, &buffer, 1)) {
        .bytes => |count| try testing.expectEqualStrings("yes\n", buffer[0..count]),
        else => return error.TheRealConsoleReadNothing,
    }

    writing.close(io);
    try testing.expectEqual(Console.Read.ended, console.read(io, &buffer, 1));
    try testing.expectEqual(Console.Read.ended, console.read(io, &buffer, 1));
}

test "an answer longer than the buffer is a refusal, not a wait" {
    const gpa = testing.allocator;
    const io = testing.io;

    const filler = @as([max_answer_bytes]u8, @splat('x'));
    const lines = [_][]const u8{&filler};
    var console = FakeConsole{
        .gpa = gpa,
        .replies = &.{.{ .bytes = 0 }},
        .lines = &lines,
    };
    defer console.deinit();

    var result = try drive(gpa, io, &console, neverStopped, Broker.default_timeout_ms);
    defer result.deinit();

    try testing.expectEqual(Broker.Outcome.refused_by_user, result.outcome.?);
    try testing.expect(!result.outcome.?.permits());
    try testing.expectEqual(@as(usize, 1), result.answers.len);
    try testing.expectEqual(Decision.refused_by_user, result.answers[0]);
    try testing.expectEqual(@as(usize, 1), console.reads);
}

test "text the agent wrote cannot break a line, reverse one, or carry a control" {
    const gpa = testing.allocator;
    const io = testing.io;

    const text = try promptText(gpa, .{
        .action = "workspace.apply",
        .summary = "move 3 objects\n  action   forged by a summary",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "fine\n  action   something harmless\n\xc2\x85 \xe2\x80\xaeevil",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    }, .terminal);
    defer gpa.free(text);

    var console = FakeConsole{ .gpa = gpa, .replies = &.{.idle} };
    defer console.deinit();
    writeFiltered(console.console(), io, text);

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, console.shown.items, "  action   "));
    try testing.expect(std.mem.indexOf(u8, console.shown.items, "\xc2\x85") == null);
    try testing.expect(std.mem.indexOf(u8, console.shown.items, "\xe2\x80\xae") == null);
}

test "a byte typed before the question showed does not answer it" {
    const gpa = testing.allocator;
    const io = testing.io;

    const pipe = try chock_io.default().pipeCloseOnExec();
    const reading: std.Io.File = .{ .handle = pipe.read_fd, .flags = .{ .nonblocking = false } };
    var writing: std.Io.File = .{ .handle = pipe.write_fd, .flags = .{ .nonblocking = false } };
    defer reading.close(io);
    defer writing.close(io);
    try writing.writeStreamingAll(io, "y\n");

    var backing = try chock_proto.storage.Memory.init(gpa, "01STALEBYTES");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    // The question goes to a pipe this test owns. Left on the terminal, it
    // lands in whatever holds standard output, which under the build runner is
    // the protocol stream.
    const shown = try chock_io.default().pipeCloseOnExec();
    const showing: std.Io.File = .{ .handle = shown.read_fd, .flags = .{ .nonblocking = false } };
    const writing_shown: std.Io.File = .{ .handle = shown.write_fd, .flags = .{ .nonblocking = false } };
    defer showing.close(io);
    defer writing_shown.close(io);

    const source = Stdin{ .fd = pipe.read_fd, .out = writing_shown };
    var terminal = Terminal{
        .gpa = gpa,
        .storage = store,
        .locked = &locked,
        .console = source.console(),
    };
    const policy = try chock_policy.table.Table.parse(gpa, ask_everything, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    const broker = Broker{ .policy = policy, .waiter = terminal.waiter() };
    const outcome = try broker.request(gpa, io, store, &locked, .{
        .action = "workspace.apply",
        .summary = "move 3 objects",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the session made a commit",
        .agent_kind = "coder",
        .model_alias = "main",
        .tool = "request_action",
        .tool_call_id = "call1",
        .timeout_ms = 200,
    }, null);
    try testing.expect(!outcome.permits());

    var seen: [4096]u8 = undefined;
    const count = try std.posix.read(shown.read_fd, &seen);
    try testing.expect(std.mem.indexOf(u8, seen[0..count], "Allow this?") != null);
}

test "an agent line is bounded, and a host built detail keeps its lines" {
    const gpa = testing.allocator;

    const long = try gpa.alloc(u8, 5000);
    defer gpa.free(long);
    @memset(long, 'x');
    const line = try agentLine(gpa, long);
    defer gpa.free(line);
    try testing.expect(line.len <= max_agent_line_bytes);
    try testing.expect(std.mem.endsWith(u8, line, "..."));

    const text = try promptText(gpa, .{
        .action = "workspace.apply",
        .summary = "move 3 objects",
        .detail = "first line\nsecond line\n",
        .reason = "why",
        .agent_kind = "coder",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    }, .terminal);
    defer gpa.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "first line\nsecond line\n") != null);
}

test "a request detail over the limit says how much was cut" {
    const gpa = testing.allocator;
    const detail = try gpa.alloc(u8, max_detail_bytes + 100);
    defer gpa.free(detail);
    @memset(detail, 'x');
    const shown = try cutDetail(gpa, detail);
    defer gpa.free(shown);
    try testing.expect(std.mem.indexOf(u8, shown, "100 more bytes") != null);
}
