//! The page a person uses: the interface the terminal and the window draw, fed
//! from `chock serve`.
//!
//! The app-owned routes share `chock-ui`'s responsive navigation scaffold;
//! sessions use the same `Ui` and event replay as a native run. This file wires
//! the shell, route state, daemon source, and live event stream together.
//!
//! Stateful, because the interface outlives a frame and only a `State` can ask
//! for the next one.

const std = @import("std");
const phantom = @import("phantom");
const chock_ui = @import("chock-ui");
const chock_proto = @import("chock-proto");
pub const event = chock_proto.event;

pub const web_source = @import("source.zig");
const web_host = @import("host.zig");

/// A scroll view at least as tall as the viewport, so the card inside it can be
/// centred while taller content still scrolls.
pub fn fillViewport(view: phantom.ScrollView) phantom.ScrollView {
    var filled = view;
    filled.fill_viewport = true;
    return filled;
}

pub const App = struct {
    /// Empty in a browser, where the page's own host is the API host. Native
    /// clients name the `chock serve` host explicitly (without a scheme).
    api_host: []const u8 = "",
    /// Browsers have EventSource. Native clients follow the same log through
    /// the bounded `/api/lines` endpoint instead.
    poll_events: bool = false,

    pub fn widget(self: *const App) phantom.Widget {
        return phantom.stateful.statefulWidget(App, self);
    }

    pub const State = struct {
        const app_stream = @import("app/stream.zig");
        pub const presenceStrip = app_stream.presenceStrip;
        pub const listen = app_stream.listen;
        pub const closeStream = app_stream.closeStream;
        pub const clearPresence = app_stream.clearPresence;
        pub const failPresence = app_stream.failPresence;
        pub const refreshPresence = app_stream.refreshPresence;
        pub const presenceTick = app_stream.presenceTick;
        pub const pollTick = app_stream.pollTick;
        pub const pollOnce = app_stream.pollOnce;
        pub const onStreamEvent = app_stream.onStreamEvent;
        pub const replayOne = app_stream.replayOne;
        pub const trackQuestion = app_stream.trackQuestion;
        pub const repaint = app_stream.repaint;

        const app_projects = @import("app/projects.zig");
        pub const projectsView = app_projects.projectsView;
        pub const projectAclView = app_projects.projectAclView;
        pub const loadProjectAcl = app_projects.loadProjectAcl;
        pub const clearProjectAcl = app_projects.clearProjectAcl;
        pub const onOpenProjectAcl = app_projects.onOpenProjectAcl;
        pub const onLaunchProjectSession = app_projects.onLaunchProjectSession;
        pub const onChangeProjectStatus = app_projects.onChangeProjectStatus;
        pub const onCloseProjectAcl = app_projects.onCloseProjectAcl;
        pub const onSetProjectAcl = app_projects.onSetProjectAcl;
        pub const onRemoveProjectAcl = app_projects.onRemoveProjectAcl;
        pub const onProjectsBack = app_projects.onProjectsBack;
        pub const duplicateProjectRow = app_projects.duplicateProjectRow;
        pub const clearProjectRows = app_projects.clearProjectRows;
        pub const onRegisterProject = app_projects.onRegisterProject;
        pub const onImportExistingSession = app_projects.onImportExistingSession;
        pub const onCloneGitProject = app_projects.onCloneGitProject;

        const app_sharing = @import("app/sharing.zig");
        pub const shareView = app_sharing.shareView;
        pub const loadSharePeople = app_sharing.loadSharePeople;
        pub const clearSharePeople = app_sharing.clearSharePeople;
        pub const onShareBack = app_sharing.onShareBack;
        pub const onCancelSession = app_sharing.onCancelSession;
        pub const loadSessionAcl = app_sharing.loadSessionAcl;
        pub const clearSessionAcl = app_sharing.clearSessionAcl;
        pub const onSetSessionAcl = app_sharing.onSetSessionAcl;
        pub const onRemoveSessionAcl = app_sharing.onRemoveSessionAcl;
        pub const isShareOwner = app_sharing.isShareOwner;
        pub const clearWorkerCredential = app_sharing.clearWorkerCredential;
        pub const onClearWorkerCredential = app_sharing.onClearWorkerCredential;
        pub const onCreateWorkerCredential = app_sharing.onCreateWorkerCredential;
        pub const onShareRole = app_sharing.onShareRole;

        const app_providers = @import("app/providers.zig");
        pub const providersView = app_providers.providersView;
        pub const providerAclView = app_providers.providerAclView;
        pub const loadProviderAcl = app_providers.loadProviderAcl;
        pub const clearProviderAcl = app_providers.clearProviderAcl;
        pub const onOpenProviderAcl = app_providers.onOpenProviderAcl;
        pub const onCloseProviderAcl = app_providers.onCloseProviderAcl;
        pub const onSetProviderAcl = app_providers.onSetProviderAcl;
        pub const onRemoveProviderAcl = app_providers.onRemoveProviderAcl;
        pub const loadProviders = app_providers.loadProviders;
        pub const clearProviders = app_providers.clearProviders;
        pub const onProvidersOpen = app_providers.onProvidersOpen;
        pub const onProvidersBack = app_providers.onProvidersBack;
        pub const onProviderCreate = app_providers.onProviderCreate;
        pub const onProviderRemove = app_providers.onProviderRemove;

        const app_people = @import("app/people.zig");
        pub const peopleView = app_people.peopleView;
        pub const loadPeople = app_people.loadPeople;
        pub const clearPeople = app_people.clearPeople;
        pub const loadTeams = app_people.loadTeams;
        pub const loadTeamPeople = app_people.loadTeamPeople;
        pub const loadTeamAcl = app_people.loadTeamAcl;
        pub const loadTeamInvites = app_people.loadTeamInvites;
        pub const currentTeamIsOwner = app_people.currentTeamIsOwner;
        pub const clearTeamAcl = app_people.clearTeamAcl;
        pub const clearTeamInvites = app_people.clearTeamInvites;
        pub const clearCreatedTeamInvite = app_people.clearCreatedTeamInvite;
        pub const clearTeamPeople = app_people.clearTeamPeople;
        pub const clearTeams = app_people.clearTeams;
        pub const onTeamsBack = app_people.onTeamsBack;
        pub const onPeopleBack = app_people.onPeopleBack;
        pub const onRevokePersonSessions = app_people.onRevokePersonSessions;
        pub const onResetLocalPassword = app_people.onResetLocalPassword;
        pub const onSetLocalAccountEnabled = app_people.onSetLocalAccountEnabled;
        pub const onSetInstanceAdmin = app_people.onSetInstanceAdmin;
        pub const onCreateLocalAccount = app_people.onCreateLocalAccount;
        pub const onSelectTeam = app_people.onSelectTeam;
        pub const onCreateTeamInvite = app_people.onCreateTeamInvite;
        pub const onHideTeamInvite = app_people.onHideTeamInvite;
        pub const onRedeemTeamInvite = app_people.onRedeemTeamInvite;
        pub const onRevokeTeamInvite = app_people.onRevokeTeamInvite;
        pub const onCreateTeam = app_people.onCreateTeam;
        pub const onAddListedTeamPerson = app_people.onAddListedTeamPerson;
        pub const onRemoveTeamPerson = app_people.onRemoveTeamPerson;
        pub const onSetTeamAcl = app_people.onSetTeamAcl;
        pub const onRemoveTeamAcl = app_people.onRemoveTeamAcl;

        const app_auth = @import("app/auth.zig");
        pub const isAccountSettingsPath = app_auth.isAccountSettingsPath;
        pub const accountSettingsView = app_auth.accountSettingsView;
        pub const authEntryPath = app_auth.authEntryPath;
        pub const keepAuthStatus = app_auth.keepAuthStatus;
        pub const authEntryView = app_auth.authEntryView;
        pub const onSetupLocalMode = app_auth.onSetupLocalMode;
        pub const onSetupOidcMode = app_auth.onSetupOidcMode;
        pub const onGoToSetup = app_auth.onGoToSetup;
        pub const onOpenAccountSettings = app_auth.onOpenAccountSettings;
        pub const onReturnFromAccountSettings = app_auth.onReturnFromAccountSettings;
        pub const onChangeLocalPassword = app_auth.onChangeLocalPassword;
        pub const onContinueToIdentityProvider = app_auth.onContinueToIdentityProvider;
        pub const onContinueToSignIn = app_auth.onContinueToSignIn;
        pub const onContinueToDaemon = app_auth.onContinueToDaemon;
        pub const openAuthPage = app_auth.openAuthPage;
        pub const authFailureMessage = app_auth.authFailureMessage;
        pub const submitLocalAuth = app_auth.submitLocalAuth;
        pub const onServiceLocalSetup = app_auth.onServiceLocalSetup;
        pub const onServiceLocalLogin = app_auth.onServiceLocalLogin;
        pub const onServiceOidcSetup = app_auth.onServiceOidcSetup;
        pub const selectDestination = app_auth.selectDestination;

        pub const Destination = enum { sessions, projects, teams, people, providers };

        base: phantom.StateBase = .{},
        reaching: ?web_source.Web = null,
        from_host: ?web_host.Web = null,
        ui: ?*chock_ui.Ui = null,
        auth_status: ?web_source.Web.AuthStatus = null,
        auth_status_mode: ?[]u8 = null,
        auth_status_loaded: bool = false,
        auth_failed: bool = false,
        auth_oidc_configured: bool = false,
        setup_oidc_mode: bool = false,
        auth_message: []const u8 = "",
        auth_username: phantom.TextFieldController = .{},
        auth_password: phantom.TextFieldController = .{},
        setup_token: phantom.TextFieldController = .{},
        account_current_password: phantom.TextFieldController = .{},
        account_new_password: phantom.TextFieldController = .{},
        account_confirm_password: phantom.TextFieldController = .{},
        account_message: []const u8 = "",
        account_failed: bool = false,
        account_status_loaded: bool = false,
        account_status_mode: ?[]u8 = null,
        oidc_provider: phantom.TextFieldController = .{},
        oidc_issuer: phantom.TextFieldController = .{},
        oidc_discovery_url: phantom.TextFieldController = .{},
        oidc_client_id: phantom.TextFieldController = .{},
        oidc_client_secret: phantom.TextFieldController = .{},
        oidc_admin_subject: phantom.TextFieldController = .{},
        /// The session being read, owned, because the row it came from is
        /// rebuilt every frame.
        opened: ?[]u8 = null,
        /// The stream carrying that session's events, closed when another
        /// session is opened.
        stream: ?phantom.EventSource = null,
        poll: ?phantom.Scheduler.Handle = null,
        presence_poll: ?phantom.Scheduler.Handle = null,
        presence_json: ?[]u8 = null,
        presence_failed: bool = false,
        api_host: []const u8 = "",
        poll_events: bool = false,
        poll_failed: bool = false,
        projects_open: bool = false,
        projects_loaded: bool = false,
        projects_failed: bool = false,
        project_rows: []chock_proto.control.ProjectRow = &.{},
        project_name: phantom.TextFieldController = .{},
        project_root: phantom.TextFieldController = .{},
        project_repository_url: phantom.TextFieldController = .{},
        project_import_root: phantom.TextFieldController = .{},
        project_import_session: phantom.TextFieldController = .{},
        project_message: []const u8 = "",
        project_acl_open: bool = false,
        selected_project: ?[]u8 = null,
        project_acl_json: ?[]u8 = null,
        project_acl_loaded: bool = false,
        project_acl_failed: bool = false,
        project_acl_message: []const u8 = "",
        teams_open: bool = false,
        teams_loaded: bool = false,
        teams_failed: bool = false,
        team_rows: []chock_proto.control.TeamRow = &.{},
        team_actions: []TeamAction = &.{},
        team_name: phantom.TextFieldController = .{},
        team_invite_token_input: phantom.TextFieldController = .{},
        selected_team: ?[]u8 = null,
        team_people_loaded: bool = false,
        team_people_failed: bool = false,
        team_people: []chock_proto.control.TeamPersonRow = &.{},
        team_person_actions: []TeamPersonAction = &.{},
        team_invites_json: ?[]u8 = null,
        team_invites_loaded: bool = false,
        team_invites_failed: bool = false,
        created_team_invite_token: ?[]u8 = null,
        team_acl_json: ?[]u8 = null,
        team_acl_loaded: bool = false,
        team_acl_failed: bool = false,
        acl_principal_kind: phantom.TextFieldController = .{},
        acl_principal_id: phantom.TextFieldController = .{},
        acl_effect: phantom.TextFieldController = .{},
        acl_capability: phantom.TextFieldController = .{},
        team_message: []const u8 = "",
        people_open: bool = false,
        people_loaded: bool = false,
        people_failed: bool = false,
        people_json: ?[]u8 = null,
        people_actions: []PersonAction = &.{},
        people_message: []const u8 = "",
        local_accounts_enabled: bool = false,
        local_account_username: phantom.TextFieldController = .{},
        local_account_password: phantom.TextFieldController = .{},
        providers_open: bool = false,
        providers_loaded: bool = false,
        providers_failed: bool = false,
        providers_json: ?[]u8 = null,
        providers_message: []const u8 = "",
        provider_name: phantom.TextFieldController = .{},
        provider_kind: phantom.TextFieldController = .{},
        provider_scope: phantom.TextFieldController = .{},
        provider_scope_id: phantom.TextFieldController = .{},
        provider_configuration: phantom.TextFieldController = .{},
        provider_credential_ref: phantom.TextFieldController = .{},
        provider_acl_open: bool = false,
        selected_provider: ?[]u8 = null,
        provider_acl_json: ?[]u8 = null,
        provider_acl_loaded: bool = false,
        provider_acl_failed: bool = false,
        provider_acl_message: []const u8 = "",
        share_open: bool = false,
        pending_question_id: ?u64 = null,
        share_people_loaded: bool = false,
        share_people_failed: bool = false,
        share_people: []chock_proto.control.SessionPersonRow = &.{},
        share_actions: []ShareAction = &.{},
        share_message: []const u8 = "",
        session_acl_json: ?[]u8 = null,
        session_acl_loaded: bool = false,
        session_acl_failed: bool = false,
        session_acl_message: []const u8 = "",
        worker_credential: ?[]u8 = null,
        worker_credential_expires_ms: i64 = 0,
        /// The offset of the newest event drawn.
        ///
        /// A browser reopens a dropped stream by itself and the daemon starts
        /// again from the top, so without this the whole transcript appears a
        /// second time after any hiccup.
        seen: u64 = 0,

        var origin_buffer: [512]u8 = undefined;
        pub var location_buffer: [512]u8 = undefined;

        /// What the address bar says when a session is open. Under phantom's
        /// default strategy this lands in the fragment, so the daemon never sees
        /// it and a reload comes back to the same session.
        const session_path = "/s/";

        pub const ShareAction = struct {
            state: *State,
            person_index: usize,
            role: []const u8,
        };

        pub const TeamAction = struct { state: *State, team_id: []const u8 };
        pub const PersonAction = struct {
            state: *State,
            identity_id: []const u8,
            instance_admin: bool = false,
            local_account: bool = false,
            local_account_disabled: bool = false,
            password: phantom.TextFieldController = .{},
        };
        pub const ProjectAclAction = struct { state: *State, project_id: []const u8 };
        pub const ProjectStatusAction = struct { state: *State, project_id: []const u8, archive: bool };
        pub const ProjectLaunchAction = struct {
            state: *State,
            project_root: []const u8,
            placement: chock_ui.source.Placement,
        };
        pub const ProviderAction = struct { state: *State, provider_id: []const u8 };
        pub const TeamPersonAction = struct { state: *State, team_id: []const u8, identity_id: []const u8 };
        pub const TeamInviteAction = struct { state: *State, team_id: []const u8, invitation_id: []const u8 };
        pub const AclRemoveAction = struct { state: *State, rule_id: []const u8 };

        pub fn initState(self: *State, config: *const App) !void {
            self.api_host = config.api_host;
            self.poll_events = config.poll_events;
        }

        pub fn didUpdateWidget(self: *State, config: *const App) !void {
            self.api_host = config.api_host;
            self.poll_events = config.poll_events;
        }

        pub fn dispose(self: *State) void {
            const gpa = self.base.element.owner.gpa;
            self.closeStream();
            if (self.ui) |one| one.deinit();
            if (self.opened) |one| gpa.free(one);
            self.clearSharePeople();
            self.clearSessionAcl();
            self.clearProjectRows();
            self.clearWorkerCredential();
            self.clearTeams();
            self.clearTeamInvites();
            self.clearCreatedTeamInvite();
            self.clearTeamAcl();
            self.clearProjectAcl();
            self.clearPeople();
            if (self.selected_project) |project_id| gpa.free(project_id);
            self.clearProviders();
            self.clearProviderAcl();
            if (self.selected_provider) |provider_id| gpa.free(provider_id);
            if (self.selected_team) |team_id| gpa.free(team_id);
            if (self.reaching) |*one| one.deinit();
            if (self.auth_status_mode) |mode| gpa.free(mode);
            if (self.account_status_mode) |mode| gpa.free(mode);
        }

        pub fn build(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
            const ui = self.interface() orelse
                return ctx.new(phantom.Text{ .text = "out of memory" }).widget();

            if (self.isAccountSettingsPath()) return self.accountSettingsView(ctx);

            // Authentication and first-run setup are entry pages, not views in
            // the signed-in application shell. Keep them focused and avoid
            // constructing project/session navigation before authentication.
            if (self.authEntryPath()) |path| {
                return self.authEntryView(ctx, std.mem.eql(u8, path, "/setup"));
            }

            return chock_ui.Ui.rootWithBody(ctx, ui, .{
                .ctx = self,
                .build = buildApplicationBody,
            });
        }

        pub fn buildApplicationBody(ptr: ?*anyopaque, ctx: *phantom.BuildContext) phantom.Widget {
            const self: *State = @ptrCast(@alignCast(ptr.?));
            const body = self.buildRoute(ctx) catch ctx.new(phantom.Text{
                .text = "The application view could not be built.",
                .color = phantom.ColorScheme.tokyoNight().red,
            }).widget();
            var children: std.ArrayList(phantom.Widget) = .empty;
            children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{
                    .text = "Chock",
                    .size = 20,
                    .color = phantom.ColorScheme.tokyoNight().fg,
                }).widget() })).widget(),
                ctx.new(phantom.Button{
                    .id = "account-settings",
                    .variant = .secondary,
                    .on_tap = onOpenAccountSettings,
                    .ctx = self,
                    .child = ctx.new(phantom.Text{ .text = "Account settings" }).widget(),
                }).widget(),
            }) })).widget()) catch {};
            if (self.opened != null) children.append(ctx.arena, self.presenceStrip(ctx)) catch {};
            children.append(ctx.arena, ctx.new(phantom.Expanded(.{ .child = body })).widget()) catch {};
            return ctx.new(phantom.Column(.{ .children = children.items })).widget();
        }

        pub fn buildRoute(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
            const ui = self.interface() orelse
                return ctx.new(phantom.Text{ .text = "out of memory" }).widget();

            // The service entry routes are pages of this same Phantom app,
            // not a second HTML implementation. The server redirects an
            // authenticated browser to `/`, while first-run and signed-out
            // browsers arrive here and build their forms as Phantom widgets.
            if (self.authEntryPath()) |path| {
                return self.authEntryView(ctx, std.mem.eql(u8, path, "/setup"));
            }

            self.followCreate(ctx.arena, ui);
            self.followPick(ui);
            self.followSubmit(ctx.arena, ui);
            if (ui.takeSessionsRequest()) {
                self.selectDestination(.sessions);
            }
            if (ui.takeProjectsRequest()) {
                self.selectDestination(.projects);
                self.projects_loaded = false;
                self.project_message = "";
            }
            if (ui.takeTeamsRequest()) {
                self.selectDestination(.teams);
                self.teams_loaded = false;
                self.team_message = "";
            }
            if (ui.takePeopleRequest()) {
                self.selectDestination(.people);
                self.people_loaded = false;
                self.people_message = "";
            }
            if (ui.takeProvidersRequest()) {
                self.selectDestination(.providers);
                self.providers_loaded = false;
                self.providers_message = "";
            }
            if (self.providers_open) return self.providersView(ctx);
            if (self.projects_open) return self.projectsView(ctx);
            if (self.teams_open) return self.teamsView(ctx);
            if (self.people_open) return self.peopleView(ctx);
            if (ui.takeShareRequest() and self.opened != null) {
                self.share_open = true;
                self.share_people_loaded = false;
                self.share_message = "";
            }
            if (self.share_open) return self.shareView(ctx);
            return chock_ui.Ui.rootOf(ctx, ui);
        }

        pub fn teamsView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
            if (!self.teams_loaded) self.loadTeams(ctx.arena);
            if (self.selected_team != null and !self.team_people_loaded) self.loadTeamPeople(ctx.arena);
            if (self.selected_team != null and !self.team_invites_loaded) self.loadTeamInvites(ctx.arena);
            if (self.selected_team != null and !self.team_acl_loaded) self.loadTeamAcl(ctx.arena);
            const colors = phantom.ColorScheme.tokyoNight();
            var children: std.ArrayList(phantom.Widget) = .empty;
            children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onTeamsBack, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Sessions" }).widget() }).widget(),
                ctx.new(phantom.Padding{ .insets = .{ .left = 12 }, .child = ctx.new(phantom.Text{ .text = "Teams", .size = 28, .color = colors.fg }).widget() }).widget(),
                ctx.new(phantom.Padding{ .insets = .{ .left = 12 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onProvidersOpen, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Providers" }).widget() }).widget() }).widget(),
            }) })).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8, .bottom = 12 }, .child = ctx.new(phantom.Text{ .text = "Teams organize people for shared access. Team and identity UUIDs are stable IDs; names are for display.", .wrap = true, .color = colors.fg_muted }).widget() }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.TextField{ .id = "chock-team-invite-token", .placeholder = "Invitation token to join a team", .controller = &self.team_invite_token_input, .ctx = self }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 6 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(14, 8), .on_tap = onRedeemTeamInvite, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Redeem team invitation" }).widget() }).widget() }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.TextField{ .id = "chock-team-name", .placeholder = "Team name", .controller = &self.team_name, .ctx = self }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(16, 10), .on_tap = onCreateTeam, .ctx = self, .child = ctx.new(phantom.Text{ .text = "New team" }).widget() }).widget() }).widget()) catch {};
            if (self.team_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = self.team_message, .wrap = true, .color = if (self.teams_failed or self.team_people_failed or self.team_acl_failed) colors.red else colors.green }).widget()) catch {};
            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 20, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = "Your teams", .size = 20, .color = colors.fg }).widget() }).widget()) catch {};
            if (self.team_rows.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = if (self.teams_failed) "Teams could not be loaded." else "No teams yet.", .color = if (self.teams_failed) colors.red else colors.fg_muted }).widget()) catch {};
            for (self.team_rows, 0..) |team, index| {
                const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s}", .{ team.name, team.role, team.id });
                const action = &self.team_actions[index];
                children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 4, .bottom = 4 }, .child = ctx.new(phantom.Button{ .variant = if (self.selected_team != null and std.mem.eql(u8, self.selected_team.?, team.id)) .primary else .secondary, .padding = .symmetric(12, 8), .on_tap = onSelectTeam, .ctx = action, .child = ctx.new(phantom.Text{ .text = label, .wrap = true }).widget() }).widget() }).widget()) catch {};
            }
            if (self.selected_team) |team_id| {
                children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 20, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = "Team members", .size = 20, .color = colors.fg }).widget() }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Invitations grant a team role only after the recipient signs in with this daemon's configured identity provider. Join links are bearer invitations: anyone who gets the token can redeem it before expiry.", .wrap = true, .color = colors.fg_muted }).widget()) catch {};
                if (self.team_people_failed) {
                    children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Only a team owner can view or change membership.", .color = colors.red }).widget()) catch {};
                } else {
                    for (self.team_people, 0..) |person, person_index| {
                        const label = if (person.display_name.len == 0) person.identity_id else if (person.email.len == 0) person.display_name else try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}", .{ person.display_name, person.email });
                        const detail = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}", .{ label, person.role orelse "Not a member" });
                        children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 4, .bottom = 4 }, .child = ctx.new(phantom.Text{ .text = detail, .wrap = true, .color = colors.fg }).widget() }).widget()) catch {};
                        if (person.role == null) {
                            const action = &self.team_person_actions[person_index];
                            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .bottom = 8 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onAddListedTeamPerson, .ctx = action, .child = ctx.new(phantom.Text{ .text = "Add to team" }).widget() }).widget() }).widget()) catch {};
                        } else if (!std.mem.eql(u8, person.role.?, "owner")) {
                            const action = &self.team_person_actions[person_index];
                            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .bottom = 8 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onRemoveTeamPerson, .ctx = action, .child = ctx.new(phantom.Text{ .text = "Remove from team" }).widget() }).widget() }).widget()) catch {};
                        }
                    }
                }
                if (self.currentTeamIsOwner()) {
                    children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 14, .bottom = 6 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onCreateTeamInvite, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Create 7-day member invitation" }).widget() }).widget() }).widget()) catch {};
                    if (self.created_team_invite_token) |invite_token| {
                        const invite_label = try std.fmt.allocPrint(ctx.arena, "Copy this one-time invitation token now: {s}", .{invite_token});
                        children.append(ctx.arena, ctx.new(phantom.Text{ .text = invite_label, .wrap = true, .color = colors.green }).widget()) catch {};
                        children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 4, .bottom = 8 }, .child = ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(10, 6), .on_tap = onHideTeamInvite, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Hide invitation token" }).widget() }).widget() }).widget()) catch {};
                    }
                    if (self.team_invites_failed) {
                        children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Team invitations could not be loaded.", .color = colors.red }).widget()) catch {};
                    } else if (self.team_invites_json) |json| {
                        const invitations = std.json.parseFromSliceLeaky([]const web_source.Web.TeamInvitationRow, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
                        for (invitations) |invitation| {
                            const status = if (invitation.redeemed) "redeemed" else if (invitation.revoked) "revoked" else if (invitation.expired) "expired" else "pending";
                            const label = try std.fmt.allocPrint(ctx.arena, "{s} invite  ·  {s}  ·  expires {d}", .{ invitation.role, status, invitation.expires_ms });
                            const row_children = if (!invitation.redeemed and !invitation.revoked and !invitation.expired) blk: {
                                const action = ctx.new(TeamInviteAction{ .state = self, .team_id = team_id, .invitation_id = invitation.id });
                                break :blk ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                                    ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                                    ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onRevokeTeamInvite, .ctx = action, .child = ctx.new(phantom.Text{ .text = "Revoke" }).widget() }).widget(),
                                }) })).widget();
                            } else ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg_muted }).widget();
                            children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 4, .bottom = 4 }, .child = row_children }).widget()) catch {};
                        }
                    }
                }
                children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 20, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = "Team access rules", .size = 20, .color = colors.fg }).widget() }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Grant or deny team management to an identity or another team. Enter UUIDs for identity/team principals; everyone uses a blank ID.", .wrap = true, .color = colors.fg_muted }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.TextField{ .id = "chock-acl-principal-kind", .placeholder = "identity, team, or everyone", .controller = &self.acl_principal_kind, .ctx = self }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.TextField{ .id = "chock-acl-principal-id", .placeholder = "Principal UUID (blank for everyone)", .controller = &self.acl_principal_id, .ctx = self }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.TextField{ .id = "chock-acl-effect", .placeholder = "allow or deny", .controller = &self.acl_effect, .ctx = self }).widget()) catch {};
                children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onSetTeamAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Save team rule" }).widget() }).widget() }).widget()) catch {};
                if (self.team_acl_failed) {
                    children.append(ctx.arena, ctx.new(phantom.Text{ .text = "ACL rules could not be loaded. You may not manage this team.", .color = colors.red }).widget()) catch {};
                } else if (self.team_acl_json) |json| {
                    const rules = std.json.parseFromSliceLeaky([]const web_source.Web.AclRecord, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
                    if (rules.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = "No explicit team rules.", .color = colors.fg_muted }).widget()) catch {};
                    for (rules) |row| {
                        const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s} {s}  ·  {s}", .{ row.rule.capability, row.rule.effect, row.rule.principal_kind, row.rule.principal_id, row.id });
                        const rule_action = ctx.new(AclRemoveAction{ .state = self, .rule_id = row.id });
                        const row_children = ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                            ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                            ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onRemoveTeamAcl, .ctx = rule_action, .child = ctx.new(phantom.Text{ .text = "Remove" }).widget() }).widget(),
                        }) })).widget();
                        children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 4, .bottom = 4 }, .child = row_children }).widget()) catch {};
                    }
                }
            }
            return ctx.new(phantom.Padding{ .insets = .all(24), .child = ctx.new(phantom.ScrollView{ .child = ctx.new(phantom.Column(.{ .children = children.items })).widget() }).widget() }).widget();
        }

        pub fn duplicateSessionPerson(
            gpa: std.mem.Allocator,
            person: chock_proto.control.SessionPersonRow,
        ) std.mem.Allocator.Error!chock_proto.control.SessionPersonRow {
            const identity_id = try gpa.dupe(u8, person.identity_id);
            errdefer gpa.free(identity_id);
            const display_name = try gpa.dupe(u8, person.display_name);
            errdefer gpa.free(display_name);
            const email = try gpa.dupe(u8, person.email);
            errdefer gpa.free(email);
            const role = if (person.role) |value| try gpa.dupe(u8, value) else null;
            return .{ .identity_id = identity_id, .display_name = display_name, .email = email, .role = role };
        }

        /// The interface, made on the first build.
        ///
        /// Not made in `initState`: the owner's `io` is still `std.Io.failing`
        /// then, and a source built on that copy reads a dead network forever.
        pub fn interface(self: *State) ?*chock_ui.Ui {
            if (self.ui) |one| return one;

            const owner = self.base.element.owner;
            const origin = if (self.api_host.len != 0)
                self.api_host
            else
                owner.platform.readHost(&origin_buffer) orelse "";
            self.reaching = web_source.Web.init(owner.gpa, owner, origin);
            self.from_host = .{
                .state = self,
                .repaint = repaint,
                .reaching = &self.reaching.?,
                .io = owner.io,
            };

            const one = chock_ui.Ui.init(owner.gpa, owner.io, self.from_host.?.host()) catch
                return null;
            one.setClock(one, chock_ui.Ui.realNowMs, 0);
            self.ui = one;

            var status_room = std.heap.ArenaAllocator.init(owner.gpa);
            defer status_room.deinit();
            const fetched_status = self.reaching.?.authStatus(status_room.allocator()) catch null;
            if (fetched_status) |found| self.keepAuthStatus(found) catch {};
            self.auth_status_loaded = self.auth_status != null;
            const service_mode = if (self.auth_status) |status|
                std.mem.eql(u8, status.mode, "local") or std.mem.eql(u8, status.mode, "oidc")
            else
                false;

            // A link or a reload names the session it was looking at. With
            // nothing named, the first thing shown is the list of them, the same
            // picker a person opens in a terminal.
            // NavigationScaffold keeps this beside a wide view and in the
            // drawer on a compact one, without putting picker rows into the
            // transcript.
            if (self.authEntryPath() == null) {
                const named = self.namedSession();
                if (named) |id| self.open(one, id);
                if (service_mode and named == null) {
                    self.projects_open = true;
                } else {
                    one.showSessions();
                }
            }
            return one;
        }

        /// The session the address bar names, or null when it names none.
        pub fn namedSession(self: *State) ?[]const u8 {
            const said = self.base.element.owner.platform.readLocation(&location_buffer) orelse
                return null;
            if (!std.mem.startsWith(u8, said, session_path)) return null;
            const remainder = said[session_path.len..];
            const id = remainder[0 .. std.mem.indexOfScalar(u8, remainder, '?') orelse remainder.len];
            if (id.len == 0 or id.len > 64) return null;
            for (id) |one| if (!std.ascii.isAlphanumeric(one)) return null;
            return id;
        }

        /// Take up whatever the picker chose, and say so in the address bar.
        pub fn followPick(self: *State, ui: *chock_ui.Ui) void {
            const chosen = ui.taken orelse return;
            ui.taken = null;
            self.open(ui, chosen);

            self.showSessionInLocation(chosen);
        }

        pub fn showSessionInLocation(self: *State, id: []const u8) void {
            var room: [4096 + 128]u8 = undefined;
            const project = if (self.reaching) |*web| web.locationProject() else "";
            const said = std.fmt.bufPrint(&room, session_path ++ "{s}{s}", .{ id, project }) catch return;
            // A push and not a replace: the list is where the back button goes.
            self.base.element.owner.platform.writeLocation(said, .push);
        }

        pub fn followCreate(self: *State, arena: std.mem.Allocator, ui: *chock_ui.Ui) void {
            const placement = ui.takeNewSessionPlacement() orelse return;

            const source = self.reaching.?.source();
            const id = source.createPlaced(arena, placement) catch {
                ui.say(.chock, source.whyLast() orelse "the session was not created");
                ui.endLine();
                return;
            };
            if (id.len == 0) {
                ui.say(.chock, "the session source cannot create sessions");
                ui.endLine();
                return;
            }
            self.open(ui, id);
            self.showSessionInLocation(id);
            ui.beginInput();
        }

        /// Read one session, whether a person picked it or a link named it.
        pub fn open(self: *State, ui: *chock_ui.Ui, id: []const u8) void {
            const gpa = self.base.element.owner.gpa;
            self.clearWorkerCredential();
            const kept = gpa.dupe(u8, id) catch return;
            if (self.opened) |one| gpa.free(one);
            self.opened = kept;
            ui.clearTranscript();
            ui.current_session = kept;
            self.poll_failed = false;
            self.reaching.?.watch(kept);
            self.seen = 0;
            self.pending_question_id = null;
            self.listen(kept);
        }

        /// Send whatever a person typed.
        pub fn followSubmit(self: *State, arena: std.mem.Allocator, ui: *chock_ui.Ui) void {
            if (!ui.submitted) return;
            defer ui.beginInput();

            const session = self.opened orelse return;
            if (self.pending_question_id) |request_id| {
                const answer = std.mem.trim(u8, ui.typed.items, " \t\r\n");
                if (answer.len == 0) return;
                self.reaching.?.answerAgentQuestion(arena, session, request_id, answer) catch {
                    ui.say(.chock, self.reaching.?.source().whyLast() orelse "the answer was not sent");
                    ui.endLine();
                    return;
                };
                self.pending_question_id = null;
                return;
            }
            if (ui.takeForkRequest()) |at| {
                self.forkSession(arena, ui, session, at);
                return;
            }
            if (ui.takeReviewRequest()) |request| {
                self.workspaceReview(arena, ui, session, request);
                return;
            }
            switch (chock_ui.ui.answerFor(ui.typed.items)) {
                .nothing => {},
                .command => |command| switch (command) {
                    .fork => self.forkSession(arena, ui, session, null),
                    .review => self.workspaceReview(arena, ui, session, .open),
                    // These commands act on a loop this page is not inside.
                    else => {
                        ui.say(.chock, "that command only works where the session is running");
                        ui.endLine();
                    },
                },
                // Not drawn here: the daemon writes the message to the log and
                // the stream brings it back, so saying it now would show it
                // twice.
                .message => |words| {
                    self.reaching.?.source().prompt(session, words) catch {
                        ui.say(.chock, self.reaching.?.source().whyLast() orelse
                            "the message was not sent");
                        ui.endLine();
                    };
                },
            }
        }

        pub fn workspaceReview(
            self: *State,
            arena: std.mem.Allocator,
            ui: *chock_ui.Ui,
            session: []const u8,
            request: chock_ui.Ui.ReviewRequest,
        ) void {
            const source = self.reaching.?.source();
            switch (request) {
                .open => {
                    const review = source.review(arena, session) catch {
                        ui.say(.chock, source.whyLast() orelse "the workspace review could not be opened");
                        ui.endLine();
                        return;
                    };
                    ui.showReview(review);
                },
                .apply => {
                    const selection = ui.reviewSelection(arena) catch return;
                    source.select(session, selection) catch {
                        ui.say(.chock, source.whyLast() orelse "the workspace selection was not created");
                        ui.endLine();
                        return;
                    };
                    ui.say(.chock, "the selected result was created without moving your branch");
                    ui.endLine();
                },
                .undo => {
                    source.undoSelection(session) catch {
                        ui.say(.chock, source.whyLast() orelse "the selected result was not removed");
                        ui.endLine();
                        return;
                    };
                    ui.say(.chock, "the selected result was removed; your branch was not changed");
                    ui.endLine();
                },
            }
        }

        pub fn forkSession(
            self: *State,
            arena: std.mem.Allocator,
            ui: *chock_ui.Ui,
            session: []const u8,
            at: ?u64,
        ) void {
            const child = self.reaching.?.source().fork(arena, session, at) catch {
                ui.say(.chock, self.reaching.?.source().whyLast() orelse
                    "the session was not forked");
                ui.endLine();
                return;
            };
            self.open(ui, child);
            self.showSessionInLocation(child);
        }
    };
};

test "application destinations are exclusive and leave shared-session views" {
    var state: App.State = .{
        .projects_open = true,
        .teams_open = true,
        .people_open = true,
        .providers_open = true,
        .share_open = true,
    };

    state.selectDestination(.projects);
    try std.testing.expect(state.projects_open);
    try std.testing.expect(!state.teams_open);
    try std.testing.expect(!state.people_open);
    try std.testing.expect(!state.providers_open);
    try std.testing.expect(!state.share_open);

    state.selectDestination(.people);
    try std.testing.expect(!state.projects_open);
    try std.testing.expect(!state.teams_open);
    try std.testing.expect(state.people_open);
    try std.testing.expect(!state.providers_open);
    try std.testing.expect(!state.share_open);

    state.selectDestination(.sessions);
    try std.testing.expect(!state.projects_open);
    try std.testing.expect(!state.teams_open);
    try std.testing.expect(!state.people_open);
    try std.testing.expect(!state.providers_open);
    try std.testing.expect(!state.share_open);
}

test "setup mode choices keep their widget slice alive through mount" {
    var state: App.State = .{
        .auth_status = .{ .mode = "local", .setup = true },
        .auth_status_loaded = true,
    };
    var sink = phantom.FaultSink{};
    var owner = phantom.BuildOwner{ .gpa = std.testing.allocator, .sink = &sink };
    defer owner.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var bctx = phantom.BuildContext{ .arena = arena.allocator(), .owner = &owner };

    // authEntryView returns before Widget.mount consumes its tree. This is the
    // lifetime boundary that requires multi-child slices to use the frame arena.
    const root = try state.authEntryView(&bctx, true);
    const mounted = try root.mount(&bctx, null);
    defer mounted.deinit(std.testing.allocator);
    try std.testing.expect(sink.ok());
}

const AuthEntryFixture = struct {
    setup_route: bool = true,
    setup: bool = true,
    mode: []const u8 = "local",

    pub const State = struct {
        base: phantom.StateBase = .{},
        setup_route: bool = true,
        auth: App.State = .{
            .auth_status = .{ .mode = "local", .setup = true },
            .auth_status_loaded = true,
            .setup_oidc_mode = true,
        },

        pub fn initState(self: *State, fixture: *const AuthEntryFixture) !void {
            self.auth.base.element = self.base.element;
            self.setup_route = fixture.setup_route;
            self.auth.auth_status = .{ .mode = fixture.mode, .setup = fixture.setup };
        }

        pub fn build(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
            return self.auth.authEntryView(ctx, self.setup_route);
        }

        pub fn dispose(self: *State) void {
            self.auth.dispose();
        }
    };

    pub fn widget(self: *const AuthEntryFixture) phantom.Widget {
        return phantom.stateful.statefulWidget(AuthEntryFixture, self);
    }
};

test "the set up service button opens the setup route in the current tab" {
    const fixture = AuthEntryFixture{ .setup_route = false };
    var mounted = try phantom.testing.mount(std.testing.allocator, fixture.widget());
    defer mounted.deinit();
    try mounted.pump();

    const NavigationSpy = struct {
        url: []const u8 = "",
        mode: ?phantom.OpenMode = null,
        pub fn open(ctx: *anyopaque, url: []const u8, mode: phantom.OpenMode) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.url = url;
            self.mode = mode;
            return true;
        }
    };
    var navigation = NavigationSpy{};
    mounted.owner.platform = .{ .ctx = &navigation, .open_url = NavigationSpy.open };

    const ButtonFinder = struct {
        fn find(el: *phantom.Element, ordinal: *usize) ?*phantom.Element {
            if (std.mem.eql(u8, el.type_name, @typeName(phantom.Button))) {
                if (ordinal.* == 2) return el;
                ordinal.* += 1;
            }
            if (el.child) |child| if (find(child, ordinal)) |found| return found;
            for (el.children.items) |child| if (find(child, ordinal)) |found| return found;
            return null;
        }
    };
    var ordinal: usize = 0;
    const button = ButtonFinder.find(mounted.root, &ordinal) orelse return error.FinderMatchedNothing;
    const render = button.renderObject() orelse return error.NoRenderObject;
    mounted.tapAt(.{
        .x = render.origin.x + render.size.width / 2,
        .y = render.origin.y + render.size.height / 2,
    });

    try std.testing.expectEqualStrings("/setup", navigation.url);
    try std.testing.expectEqual(phantom.OpenMode.same_tab, navigation.mode.?);
}

test "the identity-provider button performs a same-tab navigation" {
    const fixture = AuthEntryFixture{ .setup_route = false, .setup = false, .mode = "oidc" };
    var mounted = try phantom.testing.mount(std.testing.allocator, fixture.widget());
    defer mounted.deinit();
    try mounted.pump();

    const OpenSpy = struct {
        url: []const u8 = "",
        mode: ?phantom.OpenMode = null,
        pub fn open(ctx: *anyopaque, url: []const u8, mode: phantom.OpenMode) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.url = url;
            self.mode = mode;
            return true;
        }
    };
    var opened = OpenSpy{};
    mounted.owner.platform = .{ .ctx = &opened, .open_url = OpenSpy.open };

    const ButtonFinder = struct {
        fn find(el: *phantom.Element) ?*phantom.Element {
            if (std.mem.eql(u8, el.type_name, @typeName(phantom.Button))) return el;
            if (el.child) |child| if (find(child)) |found| return found;
            for (el.children.items) |child| if (find(child)) |found| return found;
            return null;
        }
    };
    const button = ButtonFinder.find(mounted.root) orelse return error.FinderMatchedNothing;
    const render = button.renderObject() orelse return error.NoRenderObject;
    mounted.tapAt(.{
        .x = render.origin.x + render.size.width / 2,
        .y = render.origin.y + render.size.height / 2,
    });

    try std.testing.expectEqualStrings("/auth/login", opened.url);
    try std.testing.expectEqual(phantom.OpenMode.same_tab, opened.mode.?);
}

test "tapping the setup account choice updates the auth page" {
    const fixture = AuthEntryFixture{};
    var mounted = try phantom.testing.mount(std.testing.allocator, fixture.widget());
    defer mounted.deinit();
    try mounted.pump();

    const first_button = try mounted.stateOf(phantom.testing.find.byType(AuthEntryFixture), AuthEntryFixture.State);
    try std.testing.expect(first_button.auth.setup_oidc_mode);
    const ButtonFinder = struct {
        fn find(el: *phantom.Element) ?*phantom.Element {
            if (std.mem.eql(u8, el.type_name, @typeName(phantom.Button))) return el;
            if (el.child) |child| if (find(child)) |found| return found;
            for (el.children.items) |child| if (find(child)) |found| return found;
            return null;
        }
    };
    const button_element = ButtonFinder.find(mounted.root) orelse return error.FinderMatchedNothing;
    const button_ro = button_element.renderObject() orelse return error.NoRenderObject;
    mounted.tapAt(.{
        .x = button_ro.origin.x + button_ro.size.width / 2,
        .y = button_ro.origin.y + button_ro.size.height / 2,
    });

    const rebuilt = try mounted.stateOf(phantom.testing.find.byType(AuthEntryFixture), AuthEntryFixture.State);
    try std.testing.expect(!rebuilt.auth.setup_oidc_mode);
}
