//! The people and teams an instance holds, as the browser edits them.
//!
//! These are methods of `App.State`, in `src/web/app.zig`, so each one takes
//! the state and reaches its fields. The state keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");
const chock_proto = @import("chock-proto");

const app_mod = @import("../app.zig");
const App = app_mod.App;
const State = App.State;
const TeamPersonAction = State.TeamPersonAction;
const TeamInviteAction = State.TeamInviteAction;
const TeamAction = State.TeamAction;
const PersonAction = State.PersonAction;
const AclRemoveAction = State.AclRemoveAction;

const repaint = State.repaint;

pub fn peopleView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.people_loaded) self.loadPeople(ctx.arena);
    const colors = phantom.ColorScheme.tokyoNight();
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(12, 8),
            .on_tap = onPeopleBack,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Sessions" }).widget(),
        }).widget(),
        ctx.new(phantom.Padding{
            .insets = .{ .left = 12 },
            .child = ctx.new(phantom.Text{ .text = "People", .size = 28, .color = colors.fg }).widget(),
        }).widget(),
    }) })).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 12 },
        .child = ctx.new(phantom.Text{
            .text = "People who can use this service. Access is controlled by teams and ACL rules.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget()) catch {};
    if (self.people_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{
        .text = self.people_message,
        .wrap = true,
        .color = if (self.people_failed) colors.red else colors.green,
    }).widget()) catch {};
    if (self.people_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "The directory is available to instance administrators only.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
    } else if (self.people_json) |json| {
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 4, .bottom = 12 },
            .child = ctx.new(phantom.Link{
                .url = "/api/export/instance",
                .child = ctx.new(phantom.Button{
                    .variant = .secondary,
                    .padding = .symmetric(12, 8),
                    .child = ctx.new(phantom.Text{ .text = "Export instance data" }).widget(),
                }).widget(),
            }).widget(),
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .bottom = 12 },
            .child = ctx.new(phantom.Text{
                .text = "Downloads people and provider configuration, project metadata, complete session transcripts, teams, memberships, invitations, session sharing, and ACL rules. Session metadata may include daemon project paths. Workspace files, repository source URLs, invitation tokens, and provider credentials are excluded.",
                .wrap = true,
                .color = colors.fg_muted,
            }).widget(),
        }).widget()) catch {};
        const people = std.json.parseFromSliceLeaky([]const chock_proto.control.PersonRow, ctx.arena, json, .{
            .ignore_unknown_fields = true,
        }) catch &.{};
        if (self.local_accounts_enabled) {
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .top = 8, .bottom = 8 },
                .child = ctx.new(phantom.Text{ .text = "Create local account", .size = 20, .color = colors.fg }).widget(),
            }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.TextField{
                .id = "chock-local-account-username",
                .placeholder = "Username",
                .controller = &self.local_account_username,
                .ctx = self,
            }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.TextField{
                .id = "chock-local-account-password",
                .placeholder = "Temporary password (at least 12 characters)",
                .obscure = true,
                .controller = &self.local_account_password,
                .ctx = self,
            }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .top = 8, .bottom = 16 },
                .child = ctx.new(phantom.Button{
                    .variant = .primary,
                    .padding = .symmetric(14, 8),
                    .on_tap = onCreateLocalAccount,
                    .ctx = self,
                    .child = ctx.new(phantom.Text{ .text = "Create account" }).widget(),
                }).widget(),
            }).widget()) catch {};
        }
        if (people.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "No one has signed in yet.",
            .color = colors.fg_muted,
        }).widget()) catch {};
        for (people, 0..) |person, index| {
            const label = if (person.display_name.len == 0)
                person.identity_id
            else if (person.email.len == 0)
                person.display_name
            else
                try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}", .{ person.display_name, person.email });
            const detail = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s}", .{ label, person.instance_role, person.identity_id });
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .top = 6, .bottom = 6 },
                .child = ctx.new(phantom.Text{ .text = detail, .wrap = true, .color = colors.fg }).widget(),
            }).widget()) catch {};
            if (index < self.people_actions.len) children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .bottom = 8 },
                .child = ctx.new(phantom.Button{
                    .variant = .secondary,
                    .padding = .symmetric(10, 6),
                    .on_tap = onRevokePersonSessions,
                    .ctx = &self.people_actions[index],
                    .child = ctx.new(phantom.Text{ .text = "Revoke active sessions" }).widget(),
                }).widget(),
            }).widget()) catch {};
            if (index < self.people_actions.len) children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .bottom = 8 },
                .child = ctx.new(phantom.Button{
                    .variant = .secondary,
                    .padding = .symmetric(10, 6),
                    .on_tap = onSetInstanceAdmin,
                    .ctx = &self.people_actions[index],
                    .child = ctx.new(phantom.Text{
                        .text = if (std.mem.eql(u8, person.instance_role, "instance_admin"))
                            "Remove instance administrator"
                        else
                            "Grant instance administrator",
                    }).widget(),
                }).widget(),
            }).widget()) catch {};
            if (index < self.people_actions.len and person.local_account) {
                const action = &self.people_actions[index];
                children.append(ctx.arena, ctx.new(phantom.Text{
                    .text = if (person.local_account_disabled) "Local account · disabled" else "Local account · enabled",
                    .color = if (person.local_account_disabled) colors.red else colors.fg_muted,
                }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.Padding{
                    .insets = .{ .top = 4, .bottom = 6 },
                    .child = ctx.new(phantom.Button{
                        .variant = .secondary,
                        .padding = .symmetric(10, 6),
                        .on_tap = onSetLocalAccountEnabled,
                        .ctx = action,
                        .child = ctx.new(phantom.Text{
                            .text = if (person.local_account_disabled) "Re-enable local account" else "Disable local account",
                        }).widget(),
                    }).widget(),
                }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.TextField{
                    .id = try std.fmt.allocPrint(ctx.arena, "chock-reset-local-password-{s}", .{person.identity_id}),
                    .placeholder = "Set temporary password (at least 12 characters)",
                    .obscure = true,
                    .controller = &action.password,
                    .ctx = action,
                }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.Padding{
                    .insets = .{ .bottom = 12 },
                    .child = ctx.new(phantom.Button{
                        .variant = .secondary,
                        .padding = .symmetric(10, 6),
                        .on_tap = onResetLocalPassword,
                        .ctx = action,
                        .child = ctx.new(phantom.Text{ .text = "Reset local password" }).widget(),
                    }).widget(),
                }).widget()) catch {};
            }
        }
    }
    return ctx.new(phantom.Padding{
        .insets = .all(24),
        .child = ctx.new(phantom.ScrollView{
            .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
        }).widget(),
    }).widget();
}

pub fn loadPeople(self: *State, arena: std.mem.Allocator) void {
    self.clearPeople();
    const people = self.reaching.?.people(arena) catch {
        self.people_failed = true;
        self.people_loaded = true;
        self.people_message = self.reaching.?.lastError() orelse "The people directory could not be loaded.";
        return;
    };
    self.people_json = std.json.Stringify.valueAlloc(self.base.gpa(), people, .{}) catch {
        self.people_failed = true;
        self.people_loaded = true;
        return;
    };
    self.local_accounts_enabled = false;
    for (people) |person| self.local_accounts_enabled = self.local_accounts_enabled or person.local_account;
    const gpa = self.base.gpa();
    self.people_actions = gpa.alloc(PersonAction, people.len) catch &.{};
    for (people, self.people_actions) |person, *action| {
        action.* = .{
            .state = self,
            .identity_id = gpa.dupe(u8, person.identity_id) catch "",
            .instance_admin = std.mem.eql(u8, person.instance_role, "instance_admin"),
            .local_account = person.local_account,
            .local_account_disabled = person.local_account_disabled,
        };
    }
    self.people_failed = false;
    self.people_loaded = true;
}

pub fn clearPeople(self: *State) void {
    const gpa = self.base.gpa();
    if (self.people_json) |json| gpa.free(json);
    for (self.people_actions) |*action| {
        action.password.setText("") catch {};
        if (action.identity_id.len != 0) gpa.free(action.identity_id);
    }
    if (self.people_actions.len != 0) gpa.free(self.people_actions);
    self.people_actions = &.{};
    self.people_json = null;
}

pub fn loadTeams(self: *State, arena: std.mem.Allocator) void {
    self.clearTeams();
    const fetched = self.reaching.?.teams(arena) catch {
        self.teams_failed = true;
        self.teams_loaded = true;
        self.team_message = self.reaching.?.lastError() orelse "Teams could not be loaded.";
        return;
    };
    const gpa = self.base.gpa();
    self.team_rows = gpa.alloc(chock_proto.control.TeamRow, fetched.len) catch {
        self.teams_failed = true;
        self.teams_loaded = true;
        return;
    };
    @memset(self.team_rows, .{ .id = "", .name = "", .role = "" });
    self.team_actions = gpa.alloc(TeamAction, fetched.len) catch {
        self.clearTeams();
        self.teams_failed = true;
        self.teams_loaded = true;
        return;
    };
    for (fetched, self.team_rows, self.team_actions) |row, *copy, *action| {
        const id = gpa.dupe(u8, row.id) catch {
            self.clearTeams();
            self.teams_failed = true;
            self.teams_loaded = true;
            return;
        };
        const name = gpa.dupe(u8, row.name) catch {
            gpa.free(id);
            self.clearTeams();
            self.teams_failed = true;
            self.teams_loaded = true;
            return;
        };
        const role = gpa.dupe(u8, row.role) catch {
            gpa.free(id);
            gpa.free(name);
            self.clearTeams();
            self.teams_failed = true;
            self.teams_loaded = true;
            return;
        };
        copy.* = .{ .id = id, .name = name, .role = role };
        action.* = .{ .state = self, .team_id = copy.id };
    }
    self.teams_failed = false;
    self.teams_loaded = true;
}

pub fn loadTeamPeople(self: *State, arena: std.mem.Allocator) void {
    self.clearTeamPeople();
    const people = self.reaching.?.teamPeople(arena, self.selected_team.?) catch {
        self.team_people_failed = true;
        self.team_people_loaded = true;
        self.team_message = self.reaching.?.lastError() orelse "Team members could not be loaded.";
        return;
    };
    const gpa = self.base.gpa();
    self.team_people = gpa.alloc(chock_proto.control.TeamPersonRow, people.len) catch {
        self.team_people_failed = true;
        self.team_people_loaded = true;
        return;
    };
    @memset(self.team_people, .{ .identity_id = "", .display_name = "", .email = "", .role = null });
    self.team_person_actions = gpa.alloc(TeamPersonAction, people.len) catch {
        self.team_people_failed = true;
        self.team_people_loaded = true;
        return;
    };
    for (people, self.team_people, self.team_person_actions) |person, *copy, *action| {
        const identity_id = gpa.dupe(u8, person.identity_id) catch {
            self.clearTeamPeople();
            self.team_people_failed = true;
            self.team_people_loaded = true;
            return;
        };
        const display_name = gpa.dupe(u8, person.display_name) catch {
            gpa.free(identity_id);
            self.clearTeamPeople();
            self.team_people_failed = true;
            self.team_people_loaded = true;
            return;
        };
        const email = gpa.dupe(u8, person.email) catch {
            gpa.free(identity_id);
            gpa.free(display_name);
            self.clearTeamPeople();
            self.team_people_failed = true;
            self.team_people_loaded = true;
            return;
        };
        const role = if (person.role) |value| gpa.dupe(u8, value) catch {
            gpa.free(identity_id);
            gpa.free(display_name);
            gpa.free(email);
            self.clearTeamPeople();
            self.team_people_failed = true;
            self.team_people_loaded = true;
            return;
        } else null;
        copy.* = .{ .identity_id = identity_id, .display_name = display_name, .email = email, .role = role };
        action.* = .{ .state = self, .team_id = self.selected_team.?, .identity_id = copy.identity_id };
    }
    self.team_people_failed = false;
    self.team_people_loaded = true;
}

pub fn loadTeamAcl(self: *State, arena: std.mem.Allocator) void {
    self.clearTeamAcl();
    const rows = self.reaching.?.aclRules(arena, "team", self.selected_team.?) catch {
        self.team_acl_failed = true;
        self.team_acl_loaded = true;
        return;
    };
    self.team_acl_json = std.json.Stringify.valueAlloc(self.base.gpa(), rows, .{}) catch {
        self.team_acl_failed = true;
        self.team_acl_loaded = true;
        return;
    };
    self.team_acl_failed = false;
    self.team_acl_loaded = true;
}

pub fn loadTeamInvites(self: *State, arena: std.mem.Allocator) void {
    self.clearTeamInvites();
    const rows = self.reaching.?.teamInvitations(arena, self.selected_team.?) catch {
        self.team_invites_failed = true;
        self.team_invites_loaded = true;
        return;
    };
    self.team_invites_json = std.json.Stringify.valueAlloc(self.base.gpa(), rows, .{}) catch {
        self.team_invites_failed = true;
        self.team_invites_loaded = true;
        return;
    };
    self.team_invites_failed = false;
    self.team_invites_loaded = true;
}

pub fn currentTeamIsOwner(self: *State) bool {
    const selected = self.selected_team orelse return false;
    for (self.team_rows) |team| {
        if (std.mem.eql(u8, team.id, selected)) return std.mem.eql(u8, team.role, "owner");
    }
    return false;
}

pub fn clearTeamAcl(self: *State) void {
    if (self.team_acl_json) |json| self.base.gpa().free(json);
    self.team_acl_json = null;
}

pub fn clearTeamInvites(self: *State) void {
    if (self.team_invites_json) |json| self.base.gpa().free(json);
    self.team_invites_json = null;
}

pub fn clearCreatedTeamInvite(self: *State) void {
    if (self.created_team_invite_token) |token| {
        std.crypto.secureZero(u8, token);
        self.base.gpa().free(token);
    }
    self.created_team_invite_token = null;
}

pub fn clearTeamPeople(self: *State) void {
    const gpa = self.base.gpa();
    for (self.team_people) |person| {
        if (person.identity_id.len != 0) gpa.free(person.identity_id);
        if (person.display_name.len != 0) gpa.free(person.display_name);
        if (person.email.len != 0) gpa.free(person.email);
        if (person.role) |role| gpa.free(role);
    }
    if (self.team_people.len != 0) gpa.free(self.team_people);
    if (self.team_person_actions.len != 0) gpa.free(self.team_person_actions);
    self.team_people = &.{};
    self.team_person_actions = &.{};
}

pub fn clearTeams(self: *State) void {
    const gpa = self.base.gpa();
    self.clearTeamPeople();
    for (self.team_rows) |team| {
        if (team.id.len != 0) gpa.free(team.id);
        if (team.name.len != 0) gpa.free(team.name);
        if (team.role.len != 0) gpa.free(team.role);
    }
    if (self.team_rows.len != 0) gpa.free(self.team_rows);
    if (self.team_actions.len != 0) gpa.free(self.team_actions);
    self.team_rows = &.{};
    self.team_actions = &.{};
}

pub fn onTeamsBack(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.teams_open = false;
    self.clearCreatedTeamInvite();
    if (self.ui) |ui| ui.showSessions();
    repaint(self);
}

pub fn onPeopleBack(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.people_open = false;
    self.people_loaded = false;
    self.clearPeople();
    if (self.ui) |ui| ui.showSessions();
    repaint(self);
}

pub fn onRevokePersonSessions(ptr: *anyopaque) void {
    const action: *PersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var temp = std.heap.ArenaAllocator.init(self.base.gpa());
    defer temp.deinit();
    const revoked = self.reaching.?.revokePersonSessions(temp.allocator(), action.identity_id) catch {
        self.people_message = self.reaching.?.lastError() orelse "Credentials could not be revoked.";
        repaint(self);
        return;
    };
    self.people_message = std.fmt.allocPrint(self.base.gpa(), "Revoked {d} active credentials. Account disabling is a separate action.", .{revoked}) catch "Active credentials revoked.";
    repaint(self);
}

pub fn onResetLocalPassword(ptr: *anyopaque) void {
    const action: *PersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const password = action.password.text();
    if (password.len < 12 or password.len > 1024) {
        self.people_message = "Choose a temporary password between 12 and 1024 characters.";
        repaint(self);
        return;
    }
    var temp = std.heap.ArenaAllocator.init(self.base.gpa());
    defer temp.deinit();
    self.reaching.?.resetLocalAccountPassword(temp.allocator(), action.identity_id, password) catch {
        action.password.setText("") catch {};
        self.people_message = self.reaching.?.lastError() orelse "The local password could not be reset.";
        self.people_failed = true;
        repaint(self);
        return;
    };
    action.password.setText("") catch {};
    self.people_message = "Password reset; the account owner must sign in again with the temporary password.";
    repaint(self);
}

pub fn onSetLocalAccountEnabled(ptr: *anyopaque) void {
    const action: *PersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const enabled = action.local_account_disabled;
    var temp = std.heap.ArenaAllocator.init(self.base.gpa());
    defer temp.deinit();
    self.reaching.?.setLocalAccountEnabled(temp.allocator(), action.identity_id, enabled) catch {
        self.people_message = self.reaching.?.lastError() orelse "The local account status could not be changed.";
        self.people_failed = true;
        repaint(self);
        return;
    };
    self.people_message = if (enabled)
        "Local account re-enabled. Its owner must sign in again; previous credentials remain revoked."
    else
        "Local account disabled and all active credentials revoked. Its identity and history were retained.";
    self.people_loaded = false;
    repaint(self);
}

pub fn onSetInstanceAdmin(ptr: *anyopaque) void {
    const action: *PersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const promote = !action.instance_admin;
    var temp = std.heap.ArenaAllocator.init(self.base.gpa());
    defer temp.deinit();
    self.reaching.?.setInstanceRole(temp.allocator(), action.identity_id, promote) catch {
        self.people_message = self.reaching.?.lastError() orelse "The instance role could not be changed.";
        self.people_failed = true;
        repaint(self);
        return;
    };
    self.people_message = if (promote)
        "Instance administrator granted. This role can manage accounts, access, and service-wide data; keep at least one trusted administrator."
    else
        "Instance administrator removed. The identity and its history were retained.";
    self.people_loaded = false;
    repaint(self);
}

pub fn onCreateLocalAccount(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const username = self.local_account_username.text();
    const password = self.local_account_password.text();
    self.local_account_password.setText("") catch {};
    if (std.mem.trim(u8, username, " \t\r\n").len == 0 or password.len == 0) {
        self.people_message = "Enter a username and a temporary password.";
        repaint(self);
        return;
    }
    var temp = std.heap.ArenaAllocator.init(self.base.gpa());
    defer temp.deinit();
    const identity = self.reaching.?.createLocalAccount(temp.allocator(), username, password) catch {
        self.people_message = self.reaching.?.lastError() orelse "The local account could not be created.";
        repaint(self);
        return;
    };
    self.local_account_username.setText("") catch {};
    self.people_message = std.fmt.allocPrint(self.base.gpa(), "Local account created ({s}). Add it to teams or ACL rules to grant access.", .{identity}) catch "Local account created.";
    self.people_loaded = false;
    self.loadPeople(temp.allocator());
    repaint(self);
}

pub fn onSelectTeam(ptr: *anyopaque) void {
    const action: *TeamAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const gpa = self.base.gpa();
    if (self.selected_team) |old| gpa.free(old);
    self.selected_team = gpa.dupe(u8, action.team_id) catch null;
    self.clearTeamPeople();
    self.clearTeamAcl();
    self.clearTeamInvites();
    self.clearCreatedTeamInvite();
    self.team_people_loaded = false;
    self.team_people_failed = false;
    self.team_acl_loaded = false;
    self.team_acl_failed = false;
    self.team_invites_loaded = false;
    self.team_invites_failed = false;
    repaint(self);
}

pub fn onCreateTeamInvite(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const team_id = self.selected_team orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const invite = self.reaching.?.createTeamInvitation(room.allocator(), team_id, "member") catch {
        self.team_message = self.reaching.?.lastError() orelse "The invitation could not be created.";
        repaint(self);
        return;
    };
    self.clearCreatedTeamInvite();
    self.created_team_invite_token = self.base.gpa().dupe(u8, invite.token) catch null;
    self.team_invites_loaded = false;
    self.team_message = "Invitation created. Copy its token now; it will not be shown again.";
    repaint(self);
}

pub fn onHideTeamInvite(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.clearCreatedTeamInvite();
    repaint(self);
}

pub fn onRedeemTeamInvite(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const token = std.mem.trim(u8, self.team_invite_token_input.text(), " \t\r\n");
    if (token.len == 0) return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.redeemTeamInvitation(room.allocator(), token) catch {
        self.team_message = self.reaching.?.lastError() orelse "The invitation could not be redeemed.";
        repaint(self);
        return;
    };
    self.team_invite_token_input.setText("") catch {};
    self.teams_loaded = false;
    self.team_message = "Invitation redeemed; the team is now available in your list.";
    repaint(self);
}

pub fn onRevokeTeamInvite(ptr: *anyopaque) void {
    const action: *TeamInviteAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.revokeTeamInvitation(room.allocator(), action.team_id, action.invitation_id) catch {
        self.team_message = self.reaching.?.lastError() orelse "The invitation could not be revoked.";
        repaint(self);
        return;
    };
    self.team_message = "Unused invitation revoked.";
    self.team_invites_loaded = false;
    repaint(self);
}

pub fn onCreateTeam(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    _ = self.reaching.?.createTeam(room.allocator(), self.team_name.text()) catch {
        self.teams_failed = true;
        self.team_message = self.reaching.?.lastError() orelse "The team could not be created.";
        repaint(self);
        return;
    };
    self.teams_failed = false;
    self.team_message = "Team created.";
    self.teams_loaded = false;
    self.team_name.setText("") catch {};
    repaint(self);
}

pub fn onAddListedTeamPerson(ptr: *anyopaque) void {
    const action: *TeamPersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setTeamMember(room.allocator(), action.team_id, action.identity_id, "member") catch {
        self.team_people_failed = true;
        self.team_message = self.reaching.?.lastError() orelse "Membership could not be updated.";
        repaint(self);
        return;
    };
    self.team_people_failed = false;
    self.team_message = "Team membership updated.";
    self.team_people_loaded = false;
    repaint(self);
}

pub fn onRemoveTeamPerson(ptr: *anyopaque) void {
    const action: *TeamPersonAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setTeamMember(room.allocator(), action.team_id, action.identity_id, "remove") catch {
        self.team_people_failed = true;
        self.team_message = self.reaching.?.lastError() orelse "Membership could not be removed.";
        repaint(self);
        return;
    };
    self.team_people_failed = false;
    self.team_message = "Team membership removed.";
    self.team_people_loaded = false;
    repaint(self);
}

pub fn onSetTeamAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const team_id = self.selected_team orelse return;
    const kind = std.mem.trim(u8, self.acl_principal_kind.text(), " \t\r\n");
    const principal_id = std.mem.trim(u8, self.acl_principal_id.text(), " \t\r\n");
    const effect = std.mem.trim(u8, self.acl_effect.text(), " \t\r\n");
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setAclRule(room.allocator(), "team", team_id, kind, principal_id, "team_manage", effect) catch {
        self.team_acl_failed = true;
        self.team_message = self.reaching.?.lastError() orelse "The team rule could not be saved.";
        repaint(self);
        return;
    };
    self.team_acl_failed = false;
    self.team_message = "Team access rule saved.";
    self.team_acl_loaded = false;
    self.acl_principal_id.setText("") catch {};
    repaint(self);
}

pub fn onRemoveTeamAcl(ptr: *anyopaque) void {
    const action: *AclRemoveAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.removeAclRule(room.allocator(), action.rule_id) catch {
        self.team_acl_failed = true;
        self.team_message = self.reaching.?.lastError() orelse "The team rule could not be removed.";
        repaint(self);
        return;
    };
    self.team_acl_failed = false;
    self.team_message = "Team access rule removed.";
    self.team_acl_loaded = false;
    repaint(self);
}
