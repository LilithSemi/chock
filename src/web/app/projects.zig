//! The projects a browser registers, launches a session in, and sets the rules above.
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
const ProjectStatusAction = State.ProjectStatusAction;
const ProjectLaunchAction = State.ProjectLaunchAction;
const ProjectAclAction = State.ProjectAclAction;
const AclRemoveAction = State.AclRemoveAction;

const open = State.open;
const repaint = State.repaint;
const showSessionInLocation = State.showSessionInLocation;

pub fn projectsView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.projects_loaded) {
        const fetched = self.reaching.?.projects(ctx.arena) catch {
            self.projects_failed = true;
            self.projects_loaded = true;
            return self.projectsView(ctx);
        };
        self.clearProjectRows();
        self.project_rows = self.base.gpa().alloc(chock_proto.control.ProjectRow, fetched.len) catch {
            self.projects_failed = true;
            self.projects_loaded = true;
            return self.projectsView(ctx);
        };
        @memset(self.project_rows, .{ .id = "", .root = "", .source_kind = "", .source_locator = "", .name = "", .status = "" });
        for (fetched, self.project_rows) |row, *owned| {
            owned.* = duplicateProjectRow(self.base.gpa(), row) catch {
                self.clearProjectRows();
                self.projects_failed = true;
                self.projects_loaded = true;
                return self.projectsView(ctx);
            };
        }
        self.projects_failed = false;
        self.projects_loaded = true;
    }
    if (self.project_acl_open) return self.projectAclView(ctx);

    const colors = phantom.ColorScheme.tokyoNight();
    const export_url = "/api/export/account";
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(12, 8),
            .on_tap = onProjectsBack,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Sessions" }).widget(),
        }).widget(),
        ctx.new(phantom.Padding{
            .insets = .{ .left = 12 },
            .child = ctx.new(phantom.Text{
                .text = "Projects",
                .size = 28,
                .color = colors.fg,
            }).widget(),
        }).widget(),
    }) })).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 12 },
        .child = ctx.new(phantom.Link{
            .url = export_url,
            .child = ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(12, 8),
                .child = ctx.new(phantom.Text{ .text = "Export accessible data" }).widget(),
            }).widget(),
        }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 12 },
        .child = ctx.new(phantom.Text{
            .text = "Export accessible project metadata and complete session transcripts as JSON. Project files, provider credentials, and identity-provider credentials are not included.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .bottom = 12 },
        .child = ctx.new(phantom.Text{
            .text = "Register a local directory (instance admins) or provision from an HTTPS Git host allowed by the daemon operator. Clones are stored in the daemon's managed project directory.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Name", .color = colors.fg }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.TextField{
        .id = "chock-project-name",
        .placeholder = "Project name",
        .controller = &self.project_name,
        .ctx = self,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Directory", .color = colors.fg }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.TextField{
        .id = "chock-project-root",
        .placeholder = "/absolute/path/to/project",
        .controller = &self.project_root,
        .ctx = self,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 12 },
        .child = ctx.new(phantom.Button{
            .variant = .primary,
            .padding = .symmetric(16, 10),
            .on_tap = onRegisterProject,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "New project" }).widget(),
        }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 24, .bottom = 8 },
        .child = ctx.new(phantom.Text{ .text = "Provision from Git", .size = 20, .color = colors.fg }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.TextField{
        .id = "chock-project-repository-url",
        .placeholder = "https://code.example/team/project.git",
        .controller = &self.project_repository_url,
        .ctx = self,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8 },
        .child = ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(16, 10),
            .on_tap = onCloneGitProject,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Clone repository" }).widget(),
        }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 24, .bottom = 8 },
        .child = ctx.new(phantom.Text{ .text = "Import a local session", .size = 20, .color = colors.fg }).widget(),
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Text{
        .text = "For a session created by chock on this daemon, copy its ID from `chock sessions` and the registered project's exact directory. Import makes you its owner so you can share it; the session log stays in place.",
        .wrap = true,
        .color = colors.fg_muted,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.TextField{
        .id = "chock-import-session-project",
        .placeholder = "Registered project directory",
        .controller = &self.project_import_root,
        .ctx = self,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.TextField{
        .id = "chock-import-session-id",
        .placeholder = "Existing session ID",
        .controller = &self.project_import_session,
        .ctx = self,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8 },
        .child = ctx.new(phantom.Button{
            .variant = .secondary,
            .padding = .symmetric(16, 10),
            .on_tap = onImportExistingSession,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Import existing session" }).widget(),
        }).widget(),
    }).widget()) catch {};
    if (self.project_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{
        .text = self.project_message,
        .wrap = true,
        .color = if (self.projects_failed) colors.red else colors.green,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 24, .bottom = 8 },
        .child = ctx.new(phantom.Text{ .text = "Registered projects", .size = 20, .color = colors.fg }).widget(),
    }).widget()) catch {};
    if (self.project_rows.len == 0) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = if (self.projects_failed) "Projects could not be loaded." else "No projects registered yet.",
            .color = if (self.projects_failed) colors.red else colors.fg_muted,
        }).widget()) catch {};
    }
    for (self.project_rows) |project| {
        const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}\n{s}  ·  {s}", .{
            project.name, project.status, project.root, project.id,
        });
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 6, .bottom = 6 },
            .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget(),
        }).widget()) catch {};
        const acl_action = ctx.new(ProjectAclAction{ .state = self, .project_id = project.id });
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .left = 12, .bottom = 8 },
            .child = ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(10, 6),
                .on_tap = onOpenProjectAcl,
                .ctx = acl_action,
                .child = ctx.new(phantom.Text{ .text = "Access rules" }).widget(),
            }).widget(),
        }).widget()) catch {};
        if (project.status.len == 0 or std.mem.eql(u8, project.status, "ready")) {
            const daemon_launch = ctx.new(ProjectLaunchAction{
                .state = self,
                .project_root = project.root,
                .placement = .daemon,
            });
            const client_launch = ctx.new(ProjectLaunchAction{
                .state = self,
                .project_root = project.root,
                .placement = .client,
            });
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .left = 12, .bottom = 12 },
                .child = ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                    ctx.new(phantom.Button{
                        .variant = .primary,
                        .padding = .symmetric(12, 8),
                        .on_tap = onLaunchProjectSession,
                        .ctx = daemon_launch,
                        .child = ctx.new(phantom.Text{ .text = "New daemon session" }).widget(),
                    }).widget(),
                    ctx.new(phantom.Padding{
                        .insets = .{ .left = 8 },
                        .child = ctx.new(phantom.Button{
                            .variant = .secondary,
                            .padding = .symmetric(12, 8),
                            .on_tap = onLaunchProjectSession,
                            .ctx = client_launch,
                            .child = ctx.new(phantom.Text{ .text = "New client session" }).widget(),
                        }).widget(),
                    }).widget(),
                }) })).widget(),
            }).widget()) catch {};
        } else {
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .left = 12, .bottom = 12 },
                .child = ctx.new(phantom.Text{ .text = "Archived projects cannot start new sessions; existing sessions and files are retained.", .wrap = true, .color = colors.fg_muted }).widget(),
            }).widget()) catch {};
        }
        if (project.can_manage) {
            const status_action = ctx.new(ProjectStatusAction{
                .state = self,
                .project_id = project.id,
                .archive = std.mem.eql(u8, project.status, "ready"),
            });
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .left = 12, .bottom = 12 },
                .child = ctx.new(phantom.Button{
                    .variant = .secondary,
                    .padding = .symmetric(10, 6),
                    .on_tap = onChangeProjectStatus,
                    .ctx = status_action,
                    .child = ctx.new(phantom.Text{ .text = if (std.mem.eql(u8, project.status, "ready")) "Archive project" else "Restore project" }).widget(),
                }).widget(),
            }).widget()) catch {};
        }
        if (project.source_kind.len != 0) {
            const source = try std.fmt.allocPrint(ctx.arena, "Source: {s}  {s}", .{
                project.source_kind, project.source_locator,
            });
            children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .left = 12, .bottom = 8 },
                .child = ctx.new(phantom.Text{ .text = source, .wrap = true, .color = colors.fg_muted }).widget(),
            }).widget()) catch {};
        }
    }
    return ctx.new(phantom.Padding{
        .insets = .all(24),
        .child = ctx.new(phantom.ScrollView{
            .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
        }).widget(),
    }).widget();
}

pub fn projectAclView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.project_acl_loaded) self.loadProjectAcl(ctx.arena);
    const colors = phantom.ColorScheme.tokyoNight();
    const project_id = self.selected_project orelse "";
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onCloseProjectAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Back to Projects" }).widget() }).widget(),
        ctx.new(phantom.Padding{ .insets = .{ .left = 12 }, .child = ctx.new(phantom.Text{ .text = "Project access rules", .size = 28, .color = colors.fg }).widget() }).widget(),
    }) })).widget()) catch {};
    const intro = try std.fmt.allocPrint(ctx.arena, "Rules for project {s}. Project rules also apply to its sessions; a matching deny overrides a session role or grant.", .{project_id});
    children.append(ctx.arena, ctx.new(phantom.Text{ .text = intro, .wrap = true, .color = colors.fg_muted }).widget()) catch {};
    inline for (.{
        .{ "chock-project-acl-principal-kind", "identity, team, or everyone", &self.acl_principal_kind },
        .{ "chock-project-acl-principal-id", "Principal UUID (blank for everyone)", &self.acl_principal_id },
        .{ "chock-project-acl-capability", "Capability, e.g. project_view or session_prompt", &self.acl_capability },
        .{ "chock-project-acl-effect", "allow or deny", &self.acl_effect },
    }) |field| {
        children.append(ctx.arena, ctx.new(phantom.TextField{ .id = field[0], .placeholder = field[1], .controller = field[2], .ctx = self }).widget()) catch {};
    }
    children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8, .bottom = 12 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onSetProjectAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Save project rule" }).widget() }).widget() }).widget()) catch {};
    if (self.project_acl_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = self.project_acl_message, .wrap = true, .color = if (self.project_acl_failed) colors.red else colors.green }).widget()) catch {};
    if (self.project_acl_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Project rules could not be loaded or changed. You may not manage this project.", .wrap = true, .color = colors.red }).widget()) catch {};
    } else if (self.project_acl_json) |json| {
        const rules = std.json.parseFromSliceLeaky([]const web_source.Web.AclRecord, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
        if (rules.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = "No explicit project rules.", .color = colors.fg_muted }).widget()) catch {};
        for (rules) |row| {
            const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s} {s}", .{ row.rule.capability, row.rule.effect, row.rule.principal_kind, row.rule.principal_id });
            const remove_action = ctx.new(AclRemoveAction{ .state = self, .rule_id = row.id });
            children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onRemoveProjectAcl, .ctx = remove_action, .child = ctx.new(phantom.Text{ .text = "Remove" }).widget() }).widget(),
            }) })).widget()) catch {};
        }
    }
    return ctx.new(phantom.Padding{ .insets = .all(24), .child = ctx.new(phantom.ScrollView{ .child = ctx.new(phantom.Column(.{ .children = children.items })).widget() }).widget() }).widget();
}

pub fn loadProjectAcl(self: *State, arena: std.mem.Allocator) void {
    self.clearProjectAcl();
    const project_id = self.selected_project orelse return;
    const rules = self.reaching.?.aclRules(arena, "project", project_id) catch {
        self.project_acl_failed = true;
        self.project_acl_loaded = true;
        return;
    };
    self.project_acl_json = std.json.Stringify.valueAlloc(self.base.gpa(), rules, .{}) catch {
        self.project_acl_failed = true;
        self.project_acl_loaded = true;
        return;
    };
    self.project_acl_failed = false;
    self.project_acl_loaded = true;
}

pub fn clearProjectAcl(self: *State) void {
    if (self.project_acl_json) |json| self.base.gpa().free(json);
    self.project_acl_json = null;
}

pub fn onOpenProjectAcl(ptr: *anyopaque) void {
    const action: *ProjectAclAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    if (self.selected_project) |old| self.base.gpa().free(old);
    self.selected_project = self.base.gpa().dupe(u8, action.project_id) catch null;
    self.clearProjectAcl();
    self.project_acl_open = self.selected_project != null;
    self.project_acl_loaded = false;
    self.project_acl_failed = false;
    self.project_acl_message = "";
    repaint(self);
}

pub fn onLaunchProjectSession(ptr: *anyopaque) void {
    const action: *ProjectLaunchAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    const ui = self.ui orelse return;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const id = self.reaching.?.createInProject(
        room.allocator(),
        action.placement,
        action.project_root,
    ) catch {
        ui.say(.chock, self.reaching.?.lastError() orelse "the session could not be created in this project");
        ui.endLine();
        repaint(self);
        return;
    };
    self.open(ui, id);
    self.showSessionInLocation(id);
    ui.beginInput();
}

pub fn onChangeProjectStatus(ptr: *anyopaque) void {
    const action: *ProjectStatusAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setProjectArchived(room.allocator(), action.project_id, action.archive) catch {
        self.projects_failed = true;
        self.project_message = self.reaching.?.lastError() orelse "The project status could not be changed.";
        repaint(self);
        return;
    };
    self.projects_failed = false;
    self.project_message = if (action.archive)
        "Project archived. Its files and existing sessions were retained."
    else
        "Project restored.";
    self.projects_loaded = false;
    repaint(self);
}

pub fn onCloseProjectAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.project_acl_open = false;
    self.project_acl_loaded = false;
    self.project_acl_failed = false;
    self.project_acl_message = "";
    self.clearProjectAcl();
    repaint(self);
}

pub fn onSetProjectAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const project_id = self.selected_project orelse return;
    const kind = std.mem.trim(u8, self.acl_principal_kind.text(), " \t\r\n");
    const principal_id = std.mem.trim(u8, self.acl_principal_id.text(), " \t\r\n");
    const capability = std.mem.trim(u8, self.acl_capability.text(), " \t\r\n");
    const effect = std.mem.trim(u8, self.acl_effect.text(), " \t\r\n");
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setAclRule(room.allocator(), "project", project_id, kind, principal_id, capability, effect) catch {
        self.project_acl_failed = true;
        self.project_acl_message = "The project rule could not be saved; check the UUIDs, capability, and effect.";
        repaint(self);
        return;
    };
    self.project_acl_failed = false;
    self.project_acl_loaded = false;
    self.project_acl_message = "Project access rule saved.";
    self.acl_principal_id.setText("") catch {};
    repaint(self);
}

pub fn onRemoveProjectAcl(ptr: *anyopaque) void {
    const action: *AclRemoveAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.removeAclRule(room.allocator(), action.rule_id) catch {
        self.project_acl_failed = true;
        self.project_acl_message = "The project rule could not be removed; you may not manage this project.";
        repaint(self);
        return;
    };
    self.project_acl_failed = false;
    self.project_acl_loaded = false;
    self.project_acl_message = "Project access rule removed.";
    repaint(self);
}

pub fn onProjectsBack(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.projects_open = false;
    self.project_acl_open = false;
    self.projects_loaded = false;
    self.clearProjectRows();
    if (self.ui) |ui| ui.showSessions();
    repaint(self);
}

pub fn duplicateProjectRow(gpa: std.mem.Allocator, row: chock_proto.control.ProjectRow) std.mem.Allocator.Error!chock_proto.control.ProjectRow {
    const id = try gpa.dupe(u8, row.id);
    errdefer gpa.free(id);
    const root = try gpa.dupe(u8, row.root);
    errdefer gpa.free(root);
    const source_kind = try gpa.dupe(u8, row.source_kind);
    errdefer gpa.free(source_kind);
    const source_locator = try gpa.dupe(u8, row.source_locator);
    errdefer gpa.free(source_locator);
    const name = try gpa.dupe(u8, row.name);
    errdefer gpa.free(name);
    const status = try gpa.dupe(u8, row.status);
    return .{ .id = id, .root = root, .source_kind = source_kind, .source_locator = source_locator, .name = name, .sessions = row.sessions, .status = status, .can_manage = row.can_manage };
}

pub fn clearProjectRows(self: *State) void {
    const gpa = self.base.gpa();
    for (self.project_rows) |row| {
        gpa.free(row.id);
        gpa.free(row.root);
        gpa.free(row.source_kind);
        gpa.free(row.source_locator);
        gpa.free(row.name);
        gpa.free(row.status);
    }
    if (self.project_rows.len != 0) gpa.free(self.project_rows);
    self.project_rows = &.{};
}

pub fn onRegisterProject(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const name = self.project_name.text();
    const root = self.project_root.text();
    var room = std.heap.ArenaAllocator.init(self.base.element.owner.gpa);
    defer room.deinit();
    _ = self.reaching.?.createProject(room.allocator(), name, root) catch {
        self.projects_failed = true;
        self.project_message = self.reaching.?.lastError() orelse "The project could not be registered.";
        repaint(self);
        return;
    };
    self.projects_failed = false;
    self.project_message = "Project registered.";
    self.projects_loaded = false;
    self.project_name.setText("") catch {};
    self.project_root.setText("") catch {};
    repaint(self);
}

pub fn onImportExistingSession(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const project_root = std.mem.trim(u8, self.project_import_root.text(), " \t\r\n");
    const session_id = std.mem.trim(u8, self.project_import_session.text(), " \t\r\n");
    if (project_root.len == 0 or session_id.len == 0) {
        self.projects_failed = true;
        self.project_message = "Enter the registered project directory and the existing session ID.";
        repaint(self);
        return;
    }
    var room = std.heap.ArenaAllocator.init(self.base.element.owner.gpa);
    defer room.deinit();
    self.reaching.?.registerExistingSession(room.allocator(), project_root, session_id) catch {
        self.projects_failed = true;
        self.project_message = self.reaching.?.lastError() orelse "The existing session could not be imported.";
        repaint(self);
        return;
    };
    self.projects_failed = false;
    self.project_message = "Session imported. You are its owner and can now share it.";
    self.projects_loaded = false;
    self.project_import_session.setText("") catch {};
    repaint(self);
}

pub fn onCloneGitProject(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    var room = std.heap.ArenaAllocator.init(self.base.element.owner.gpa);
    defer room.deinit();
    _ = self.reaching.?.createGitProject(
        room.allocator(),
        self.project_name.text(),
        self.project_repository_url.text(),
    ) catch {
        self.projects_failed = true;
        self.project_message = self.reaching.?.lastError() orelse "The repository could not be provisioned.";
        repaint(self);
        return;
    };
    self.projects_failed = false;
    self.project_message = "Project cloned and registered.";
    self.projects_loaded = false;
    self.project_name.setText("") catch {};
    self.project_repository_url.setText("") catch {};
    repaint(self);
}
