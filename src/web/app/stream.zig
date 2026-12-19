//! Following a live session: the event stream, the presence of other people, and the poll a client without EventSource falls back to.
//!
//! These are methods of `App.State`, in `src/web/app.zig`, so each one takes
//! the state and reaches its fields. The state keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");
const chock_proto = @import("chock-proto");
const chock_ui = @import("chock-ui");

const app_mod = @import("../app.zig");
const App = app_mod.App;
const State = App.State;
const event = app_mod.event;

const interface = State.interface;
const open = State.open;

pub fn presenceStrip(self: *State, ctx: *phantom.BuildContext) phantom.Widget {
    const colors = phantom.ColorScheme.tokyoNight();
    var summary: []const u8 = if (self.presence_failed)
        "Collaborator presence is temporarily unavailable."
    else
        "Checking who is here…";
    if (self.presence_json) |json| {
        const rows = std.json.parseFromSliceLeaky([]const chock_proto.control.SessionPresenceRow, ctx.arena, json, .{
            .ignore_unknown_fields = true,
        }) catch &.{};
        if (rows.len == 0) {
            summary = "No collaborators are online.";
        } else {
            var names: std.ArrayList([]const u8) = .empty;
            for (rows) |row| {
                const label = if (row.display_name.len != 0)
                    row.display_name
                else
                    row.identity_id[0..@min(row.identity_id.len, 8)];
                names.append(ctx.arena, label) catch continue;
            }
            const joined = std.mem.join(ctx.arena, ", ", names.items) catch "";
            summary = std.fmt.allocPrint(ctx.arena, "Here now: {s}", .{joined}) catch "Collaborators are online.";
        }
    }
    return ctx.new(phantom.Padding{
        .insets = .{ .top = 4, .bottom = 8 },
        .child = ctx.new(phantom.Text{
            .text = summary,
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget();
}

/// Follow one session's events from the start of its log.
///
/// A stream and not a poll: the page has no timer of its own, so
/// something has to push. The whole log comes first, which is what fills
/// the transcript, and then each new event as it is written.
pub fn listen(self: *State, session: []const u8) void {
    self.closeStream();
    const ui = self.ui orelse return;

    self.refreshPresence();
    self.presence_poll = self.base.scheduler().every(
        self.base.gpa(),
        15 * std.time.ns_per_s,
        self,
        presenceTick,
    ) catch null;

    if (self.poll_events) {
        self.pollOnce();
        self.poll = self.base.scheduler().every(
            self.base.gpa(),
            std.time.ns_per_s,
            self,
            pollTick,
        ) catch null;
        return;
    }

    var room: [1024]u8 = undefined;
    const url = std.fmt.bufPrint(
        &room,
        "/api/events?session={s}&after=0{s}",
        .{ session, self.reaching.?.eventsProject() },
    ) catch return;

    self.stream = self.base.element.owner.platform.openEventSource(
        url,
        &.{"refused"},
        .{ .ctx = self, .on_event = onStreamEvent },
    ) orelse {
        ui.say(.chock, "this page cannot open an event stream");
        ui.endLine();
        return;
    };
}

pub fn closeStream(self: *State) void {
    if (self.poll) |running| self.base.scheduler().cancel(running);
    self.poll = null;
    if (self.presence_poll) |running| self.base.scheduler().cancel(running);
    self.presence_poll = null;
    self.clearPresence();
    if (self.stream) |running| {
        self.stream = null;
        self.base.element.owner.platform.closeEventSource(running);
    }
}

pub fn clearPresence(self: *State) void {
    if (self.presence_json) |json| self.base.gpa().free(json);
    self.presence_json = null;
    self.presence_failed = false;
}

pub fn failPresence(self: *State) void {
    if (self.presence_json) |json| self.base.gpa().free(json);
    self.presence_json = null;
    if (!self.presence_failed) {
        self.presence_failed = true;
        repaint(self);
    }
}

pub fn refreshPresence(self: *State) void {
    const session = self.opened orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const arena = room.allocator();
    self.reaching.?.touchSessionPresence(arena, session) catch {
        self.failPresence();
        return;
    };
    const people = self.reaching.?.sessionPresence(arena, session) catch {
        self.failPresence();
        return;
    };
    const json = std.json.Stringify.valueAlloc(arena, people, .{}) catch {
        self.failPresence();
        return;
    };
    const kept = self.base.gpa().dupe(u8, json) catch {
        self.failPresence();
        return;
    };
    if (self.presence_json) |old| self.base.gpa().free(old);
    self.presence_json = kept;
    if (self.presence_failed) {
        self.presence_failed = false;
    }
    repaint(self);
}

pub fn presenceTick(ctx: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ctx));
    self.refreshPresence();
}

pub fn pollTick(ctx: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ctx));
    self.pollOnce();
}

/// Native hosts do not provide the browser's EventSource hook. Read
/// only the tail that has not been drawn yet; the server closes this
/// response, so a temporarily unreachable host cannot strand a frame.
pub fn pollOnce(self: *State) void {
    const ui = self.ui orelse return;
    const session = self.opened orelse return;

    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const entries = self.reaching.?.source().events(
        room.allocator(),
        session,
        self.seen,
    ) catch {
        if (!self.poll_failed) {
            ui.say(.chock, self.reaching.?.source().whyLast() orelse
                "the daemon did not answer");
            ui.endLine();
            self.poll_failed = true;
            repaint(self);
        }
        return;
    };

    self.poll_failed = false;
    for (entries) |entry| {
        if (entry.at != 0 and entry.at <= self.seen) continue;
        self.seen = entry.at;
        self.trackQuestion(entry.at, entry.ev);
        ui.replay(entry.at, entry.ev);
    }
    if (entries.len != 0) repaint(self);
}

pub fn onStreamEvent(ctx: *anyopaque, got: phantom.ServerEvent) void {
    const self: *State = @ptrCast(@alignCast(ctx));
    const ui = self.ui orelse return;

    switch (got) {
        .open, .reconnecting => {},
        .closed => {
            ui.say(.chock, "the daemon stopped sending events");
            ui.endLine();
        },
        .message => |said| {
            if (std.mem.eql(u8, said.type, "refused")) {
                ui.say(.chock, said.data);
                ui.endLine();
            } else {
                // The offset is the stream's own id: an event read back
                // out of a log carries zero in its own `id` field.
                self.replayOne(ui, said.data, std.fmt.parseInt(
                    u64,
                    said.last_event_id,
                    10,
                ) catch 0);
            }
        },
    }
    repaint(self);
}

/// One line of the log, drawn the way a native run draws it.
///
/// The arena goes away at the end of this: the interface copies every
/// string it keeps, so nothing here has to outlive the parse.
pub fn replayOne(self: *State, ui: *chock_ui.Ui, line: []const u8, at: u64) void {
    // The first line of a log says what it is and carries no event.
    if (std.mem.eql(u8, line, chock_proto.storage.header_line)) return;

    // A browser reopens a dropped stream by itself and the daemon starts
    // again from the top, so an event already drawn is dropped.
    if (at != 0 and at <= self.seen) return;

    var room = std.heap.ArenaAllocator.init(self.base.element.owner.gpa);
    defer room.deinit();

    const envelope = std.json.parseFromSliceLeaky(
        event.Envelope,
        room.allocator(),
        line,
        .{ .allocate = .alloc_always, .ignore_unknown_fields = true },
    ) catch {
        ui.say(.chock, "an event could not be read");
        ui.endLine();
        return;
    };
    self.seen = at;
    self.trackQuestion(at, envelope.event);
    ui.replay(at, envelope.event);
}

pub fn trackQuestion(self: *State, id: u64, ev: event.Event) void {
    switch (ev) {
        .agent_question => self.pending_question_id = id,
        .agent_answer => |answer| {
            if (self.pending_question_id == answer.request_id) self.pending_question_id = null;
        },
        .session_end => self.pending_question_id = null,
        else => {},
    }
}

pub fn repaint(ctx: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ctx));
    phantom.stateful.markNeedsBuild(self);
}
