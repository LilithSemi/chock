//! Sharing one session: who may enter it, what role they get, and the worker credential a client host needs.
//!
//! These are methods of `App.State`, in `src/web/app.zig`, so each one takes
//! the state and reaches its fields. The state keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");
const chock_proto = @import("chock-proto");

const app_mod = @import("../app.zig");
const App = app_mod.App;
const State = App.State;
const web_source = app_mod.web_source;
const ShareAction = State.ShareAction;
const AclRemoveAction = State.AclRemoveAction;

const duplicateSessionPerson = State.duplicateSessionPerson;
const repaint = State.repaint;

pub fn shareView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.share_people_loaded) self.loadSharePeople(ctx.arena);
    if (self.isShareOwner() and !self.session_acl_loaded) self.loadSessionAcl(ctx.arena);
    const colors = phantom.ColorScheme.tokyoNight();
    const session_id = self.opened orelse "";
    const export_url = try std.fmt.allocPrint(ctx.arena, "/api/export/session?session={s}", .{session_id});
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(12, 8),
            .on_tap = onShareBack,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Back to session" }).widget(),
        }).widget(),
        ctx.new(phantom.Padding{
            .insets = .{ .left = 12 },
            .child = ctx.new(phantom.Text{
                .text = "Share session",
                .size = 28,
                .color = colors.fg,
            }).widget(),
        }).widget(),
        ctx.new(phantom.Link{
            .url = export_url,
            .child = ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(12, 8),
                .child = ctx.new(phantom.Text{ .text = "Export transcript" }).widget(),
            }).widget(),
        }).widget(),
        ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(12, 8),
            .on_tap = onCancelSession,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Cancel turn" }).widget(),
        }).widget(),
    }) })).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 12 },
        .child = ctx.new(phantom.Text{
            .text = "Choose an identity that has signed in to this daemon. Editors can prompt and approve; viewers can read.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget()) catch {};
    if (self.isShareOwner()) {
        children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 16, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = "Session access rules", .size = 20, .color = colors.fg }).widget() }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Explicit session grants and denies. Capabilities: session_view, session_prompt, session_approve, session_share.", .wrap = true, .color = colors.fg_muted }).widget()) catch {};
        inline for (.{
            .{ "chock-session-acl-principal-kind", "identity, team, or everyone", &self.acl_principal_kind },
            .{ "chock-session-acl-principal-id", "Principal UUID (blank for everyone)", &self.acl_principal_id },
            .{ "chock-session-acl-capability", "session_view, session_prompt, session_approve, or session_share", &self.acl_capability },
            .{ "chock-session-acl-effect", "allow or deny", &self.acl_effect },
        }) |field| children.append(ctx.arena, ctx.new(phantom.TextField{ .id = field[0], .placeholder = field[1], .controller = field[2], .ctx = self }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8, .bottom = 8 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onSetSessionAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Save session rule" }).widget() }).widget() }).widget()) catch {};
        if (self.session_acl_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = self.session_acl_message, .wrap = true, .color = if (self.session_acl_failed) colors.red else colors.green }).widget()) catch {};
        if (self.session_acl_failed) {
            children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Session rules could not be loaded or changed. You may not manage this session.", .wrap = true, .color = colors.red }).widget()) catch {};
        } else if (self.session_acl_json) |json| {
            const rules = std.json.parseFromSliceLeaky([]const web_source.Web.AclRecord, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
            if (rules.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = "No explicit session rules.", .color = colors.fg_muted }).widget()) catch {};
            for (rules) |row| {
                const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s} {s}", .{ row.rule.capability, row.rule.effect, row.rule.principal_kind, row.rule.principal_id });
                const remove_action = ctx.new(AclRemoveAction{ .state = self, .rule_id = row.id });
                children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                    ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                    ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onRemoveSessionAcl, .ctx = remove_action, .child = ctx.new(phantom.Text{ .text = "Remove" }).widget() }).widget(),
                }) })).widget()) catch {};
            }
        }
        if (self.worker_credential) |credential| {
            const instructions = try std.fmt.allocPrint(ctx.arena, "One-time credential for a client worker, scoped to this session and expiring at {d} ms. On the machine with the project checkout, run chock worker --server <daemon-origin> --session <session-id> --project <checkout> with CHOCK_WORKER_TOKEN set to this credential. Treat it like a password; do not put it in shell history or source control.", .{self.worker_credential_expires_ms});
            children.append(ctx.arena, ctx.new(phantom.Text{ .text = instructions, .wrap = true, .color = colors.fg_muted }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = credential, .wrap = true, .color = colors.fg }).widget() }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onClearWorkerCredential, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Hide credential" }).widget() }).widget()) catch {};
        } else {
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 12, .bottom = 12 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onCreateWorkerCredential, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Create client-worker credential" }).widget() }).widget() }).widget()) catch {};
        }
    }
    if (self.share_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{
        .text = self.share_message,
        .wrap = true,
        .color = if (self.share_people_failed) colors.red else colors.green,
    }).widget()) catch {};
    if (self.share_people_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "People could not be loaded. Only the session owner can manage membership.",
            .wrap = true,
            .color = colors.red,
        }).widget()) catch {};
    } else if (self.share_people.len == 0) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "No signed-in identities are available yet.",
            .color = colors.fg_muted,
        }).widget()) catch {};
    }
    var action_index: usize = 0;
    for (self.share_people, 0..) |person, person_index| {
        const name = if (person.display_name.len != 0) person.display_name else person.identity_id;
        const label = if (person.email.len != 0)
            try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s}", .{
                name, person.email, person.role orelse "not a member",
            })
        else
            try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}", .{
                name, person.role orelse "not a member",
            });
        var row_children: std.ArrayList(phantom.Widget) = .empty;
        row_children.append(ctx.arena, ctx.new(phantom.Expanded(.{
            .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget(),
        })).widget()) catch {};
        if (person.role == null or !std.mem.eql(u8, person.role.?, "owner")) {
            const editor_action = &self.share_actions[action_index];
            action_index += 1;
            row_children.append(ctx.arena, ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(8, 6),
                .on_tap = onShareRole,
                .ctx = editor_action,
                .child = ctx.new(phantom.Text{ .text = "Editor" }).widget(),
            }).widget()) catch {};
            const viewer_action = &self.share_actions[action_index];
            action_index += 1;
            row_children.append(ctx.arena, ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(8, 6),
                .on_tap = onShareRole,
                .ctx = viewer_action,
                .child = ctx.new(phantom.Text{ .text = "Viewer" }).widget(),
            }).widget()) catch {};
            if (person.role != null) {
                const remove_action = &self.share_actions[action_index];
                action_index += 1;
                row_children.append(ctx.arena, ctx.new(phantom.Button{
                    .variant = .secondary,
                    .padding = .symmetric(8, 6),
                    .on_tap = onShareRole,
                    .ctx = remove_action,
                    .child = ctx.new(phantom.Text{ .text = "Remove access" }).widget(),
                }).widget()) catch {};
            }
        }
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 8 },
            .child = ctx.new(phantom.Row(.{ .children = row_children.items })).widget(),
        }).widget()) catch {};
        _ = person_index;
    }
    return ctx.new(phantom.Padding{
        .insets = .all(24),
        .child = ctx.new(phantom.ScrollView{
            .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
        }).widget(),
    }).widget();
}

pub fn loadSharePeople(self: *State, arena: std.mem.Allocator) void {
    const gpa = self.base.gpa();
    self.clearSharePeople();
    const session = self.opened orelse {
        self.share_people_failed = true;
        self.share_people_loaded = true;
        return;
    };
    const fetched = self.reaching.?.sessionPeople(arena, session) catch {
        self.share_people_failed = true;
        self.share_message = self.reaching.?.lastError() orelse "People could not be loaded.";
        self.share_people_loaded = true;
        return;
    };
    self.share_people = gpa.alloc(chock_proto.control.SessionPersonRow, fetched.len) catch {
        self.share_people_failed = true;
        self.share_people_loaded = true;
        return;
    };
    @memset(self.share_people, .{ .identity_id = "", .display_name = "", .email = "", .role = null });
    var action_count: usize = 0;
    for (fetched, self.share_people) |one, *copy| {
        copy.* = duplicateSessionPerson(gpa, one) catch {
            self.share_people_failed = true;
            self.clearSharePeople();
            self.share_people_loaded = true;
            return;
        };
        if (copy.role == null or !std.mem.eql(u8, copy.role.?, "owner"))
            action_count += if (copy.role == null) 2 else 3;
    }
    self.share_actions = gpa.alloc(ShareAction, action_count) catch {
        self.share_people_failed = true;
        self.clearSharePeople();
        self.share_people_loaded = true;
        return;
    };
    var at: usize = 0;
    for (self.share_people, 0..) |person, person_index| {
        if (person.role != null and std.mem.eql(u8, person.role.?, "owner")) continue;
        self.share_actions[at] = .{ .state = self, .person_index = person_index, .role = "editor" };
        self.share_actions[at + 1] = .{ .state = self, .person_index = person_index, .role = "viewer" };
        at += 2;
        if (person.role != null) {
            self.share_actions[at] = .{ .state = self, .person_index = person_index, .role = "remove" };
            at += 1;
        }
    }
    self.share_people_failed = false;
    self.share_people_loaded = true;
}

pub fn clearSharePeople(self: *State) void {
    const gpa = self.base.gpa();
    for (self.share_people) |person| {
        if (person.identity_id.len != 0) gpa.free(person.identity_id);
        if (person.display_name.len != 0) gpa.free(person.display_name);
        if (person.email.len != 0) gpa.free(person.email);
        if (person.role) |role| gpa.free(role);
    }
    if (self.share_people.len != 0) gpa.free(self.share_people);
    self.share_people = &.{};
    if (self.share_actions.len != 0) gpa.free(self.share_actions);
    self.share_actions = &.{};
}

pub fn onShareBack(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.share_open = false;
    self.clearWorkerCredential();
    self.clearSessionAcl();
    self.session_acl_loaded = false;
    self.session_acl_failed = false;
    self.session_acl_message = "";
    repaint(self);
}

pub fn onCancelSession(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const session = self.opened orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.cancelSession(room.allocator(), session) catch {
        self.share_people_failed = true;
        self.share_message = self.reaching.?.lastError() orelse "The running turn could not be canceled.";
        repaint(self);
        return;
    };
    self.share_people_failed = false;
    self.share_message = "Cancellation requested. The worker will stop at its next safe point.";
    repaint(self);
}

pub fn loadSessionAcl(self: *State, arena: std.mem.Allocator) void {
    self.clearSessionAcl();
    const session = self.opened orelse return;
    const rules = self.reaching.?.aclRules(arena, "session", session) catch {
        self.session_acl_failed = true;
        self.session_acl_loaded = true;
        return;
    };
    self.session_acl_json = std.json.Stringify.valueAlloc(self.base.gpa(), rules, .{}) catch {
        self.session_acl_failed = true;
        self.session_acl_loaded = true;
        return;
    };
    self.session_acl_failed = false;
    self.session_acl_loaded = true;
}

pub fn clearSessionAcl(self: *State) void {
    if (self.session_acl_json) |json| self.base.gpa().free(json);
    self.session_acl_json = null;
}

pub fn onSetSessionAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const session = self.opened orelse return;
    const kind = std.mem.trim(u8, self.acl_principal_kind.text(), " \t\r\n");
    const principal_id = std.mem.trim(u8, self.acl_principal_id.text(), " \t\r\n");
    const capability = std.mem.trim(u8, self.acl_capability.text(), " \t\r\n");
    const effect = std.mem.trim(u8, self.acl_effect.text(), " \t\r\n");
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setAclRule(room.allocator(), "session", session, kind, principal_id, capability, effect) catch {
        self.session_acl_failed = true;
        self.session_acl_message = "The session rule could not be saved; check the UUIDs, capability, and effect.";
        repaint(self);
        return;
    };
    self.session_acl_failed = false;
    self.session_acl_loaded = false;
    self.session_acl_message = "Session access rule saved.";
    self.acl_principal_id.setText("") catch {};
    repaint(self);
}

pub fn onRemoveSessionAcl(ptr: *anyopaque) void {
    const action: *AclRemoveAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.removeAclRule(room.allocator(), action.rule_id) catch {
        self.session_acl_failed = true;
        self.session_acl_message = "The session rule could not be removed; you may not manage this session.";
        repaint(self);
        return;
    };
    self.session_acl_failed = false;
    self.session_acl_loaded = false;
    self.session_acl_message = "Session access rule removed.";
    repaint(self);
}

pub fn isShareOwner(self: *const State) bool {
    for (self.share_people) |person| {
        if (person.role) |role| if (std.mem.eql(u8, role, "owner")) return true;
    }
    return false;
}

pub fn clearWorkerCredential(self: *State) void {
    if (self.worker_credential) |credential| {
        std.crypto.secureZero(u8, credential);
        self.base.gpa().free(credential);
        self.worker_credential = null;
    }
    self.worker_credential_expires_ms = 0;
}

pub fn onClearWorkerCredential(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const credential = self.worker_credential orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.revokeWorkerCredential(room.allocator(), credential) catch {
        self.share_people_failed = true;
        self.share_message = self.reaching.?.lastError() orelse "The worker credential could not be revoked; it remains valid until expiry.";
        repaint(self);
        return;
    };
    self.clearWorkerCredential();
    self.share_message = "Worker credential revoked and cleared from this screen.";
    self.share_people_failed = false;
    repaint(self);
}

pub fn onCreateWorkerCredential(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const session = self.opened orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const issued = self.reaching.?.createWorkerCredential(room.allocator(), session) catch {
        self.share_people_failed = true;
        self.share_message = self.reaching.?.lastError() orelse "The worker credential could not be created.";
        repaint(self);
        return;
    };
    self.clearWorkerCredential();
    self.worker_credential = self.base.gpa().dupe(u8, issued.token) catch {
        self.share_message = "The worker credential was issued but could not be held for display. It will expire in 24 hours.";
        repaint(self);
        return;
    };
    self.worker_credential_expires_ms = issued.expires_ms;
    self.share_people_failed = false;
    self.share_message = "Worker credential created. It is shown once below.";
    repaint(self);
}

pub fn onShareRole(ptr: *anyopaque) void {
    const action: *ShareAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const session = self.opened orelse return;
    const identity_id = self.share_people[action.person_index].identity_id;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.shareSession(room.allocator(), session, identity_id, action.role) catch {
        self.share_people_failed = true;
        self.share_message = self.reaching.?.lastError() orelse "Membership could not be updated.";
        repaint(self);
        return;
    };
    self.share_people_failed = false;
    self.share_message = "Session membership updated.";
    self.share_people_loaded = false;
    repaint(self);
}
