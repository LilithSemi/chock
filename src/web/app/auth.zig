//! Signing in and the account settings page: the local password, the identity provider, and where a signed-in browser goes next.
//!
//! These are methods of `App.State`, in `src/web/app.zig`, so each one takes
//! the state and reaches its fields. The state keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");

const app_mod = @import("../app.zig");
const App = app_mod.App;
const State = App.State;
const web_source = app_mod.web_source;
const fillViewport = app_mod.fillViewport;
const Destination = State.Destination;

const clearWorkerCredential = State.clearWorkerCredential;
const open = State.open;
const repaint = State.repaint;

pub fn isAccountSettingsPath(self: *State) bool {
    const said = self.base.element.owner.platform.readLocation(&State.location_buffer) orelse return false;
    const path = said[0 .. std.mem.indexOfScalar(u8, said, '?') orelse said.len];
    return std.mem.eql(u8, path, "/account");
}

pub fn accountSettingsView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    const colors = phantom.ColorScheme.tokyoNight();
    var mode: ?web_source.Web.AuthStatus = null;
    if (!self.account_status_loaded) {
        self.account_status_loaded = true;
        if (self.reaching) |*reaching| {
            const status = reaching.authStatus(ctx.arena) catch blk: {
                self.account_failed = true;
                self.account_message = reaching.lastError() orelse "The service account settings could not be loaded.";
                break :blk null;
            };
            if (status) |found| {
                self.account_status_mode = self.base.gpa().dupe(u8, found.mode) catch null;
                if (self.account_status_mode == null) {
                    self.account_failed = true;
                    self.account_message = "The service account settings could not be retained.";
                } else {
                    self.account_failed = false;
                    self.account_message = "";
                }
            }
        }
    }
    if (self.account_status_mode) |account_mode|
        mode = .{ .mode = account_mode, .setup = false };
    var children: std.ArrayList(phantom.Widget) = .empty;
    try children.append(ctx.arena, ctx.new(phantom.Text{
        .text = "Account settings",
        .size = 30,
        .color = colors.fg,
    }).widget());
    try children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 16 },
        .child = ctx.new(phantom.Text{
            .text = "Manage the credentials for your Chock service account.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget());
    if (self.account_message.len != 0) {
        try children.append(ctx.arena, ctx.new(phantom.Text{
            .text = self.account_message,
            .wrap = true,
            .color = if (self.account_failed) colors.red else colors.green,
        }).widget());
    }
    if (mode) |status| {
        if (std.mem.eql(u8, status.mode, "local")) {
            inline for (.{
                .{ "chock-account-current-password", "Current password", &self.account_current_password },
                .{ "chock-account-new-password", "New password (12 or more characters)", &self.account_new_password },
                .{ "chock-account-confirm-password", "Confirm new password", &self.account_confirm_password },
            }) |field| {
                try children.append(ctx.arena, ctx.new(phantom.Padding{
                    .insets = .{ .bottom = 10 },
                    .child = ctx.new(phantom.TextField{
                        .id = field[0],
                        .placeholder = field[1],
                        .controller = field[2],
                        .obscure = true,
                        .ctx = self,
                    }).widget(),
                }).widget());
            }
            try children.append(ctx.arena, ctx.new(phantom.Text{
                .text = "Changing your password keeps this device signed in and signs out your other active sessions.",
                .wrap = true,
                .color = colors.fg_muted,
            }).widget());
            try children.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .top = 12, .bottom = 12 },
                .child = ctx.new(phantom.Button{
                    .id = "change-account-password",
                    .variant = .primary,
                    .on_tap = onChangeLocalPassword,
                    .ctx = self,
                    .child = ctx.new(phantom.Text{ .text = "Change password" }).widget(),
                }).widget(),
            }).widget());
        } else if (std.mem.eql(u8, status.mode, "oidc")) {
            try children.append(ctx.arena, ctx.new(phantom.Text{
                .text = "Your password and recovery options are managed by the configured identity provider.",
                .wrap = true,
                .color = colors.fg_muted,
            }).widget());
        } else {
            try children.append(ctx.arena, ctx.new(phantom.Text{
                .text = "This Chock installation does not use service-managed accounts.",
                .wrap = true,
                .color = colors.fg_muted,
            }).widget());
        }
    } else if (self.account_message.len == 0) {
        try children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "The service account settings could not be loaded.",
            .wrap = true,
            .color = colors.red,
        }).widget());
    }
    try children.append(ctx.arena, ctx.new(phantom.Button{
        .variant = .secondary,
        .on_tap = onReturnFromAccountSettings,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Back to Chock" }).widget(),
    }).widget());
    return ctx.new(phantom.Padding{
        .insets = .all(24),
        .child = ctx.new(phantom.Center(.{ .child = ctx.new(phantom.SizedBox{
            .width = 480,
            .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
        }).widget() })).widget(),
    }).widget();
}

pub fn authEntryPath(self: *State) ?[]const u8 {
    const said = self.base.element.owner.platform.readLocation(&State.location_buffer) orelse return null;
    const path = said[0 .. std.mem.indexOfScalar(u8, said, '?') orelse said.len];
    if (std.mem.eql(u8, path, "/setup") or std.mem.eql(u8, path, "/auth/login")) return path;
    return null;
}

pub fn keepAuthStatus(self: *State, status: web_source.Web.AuthStatus) error{OutOfMemory}!void {
    const kept = try self.base.gpa().dupe(u8, status.mode);
    if (self.auth_status_mode) |old| self.base.gpa().free(old);
    self.auth_status_mode = kept;
    self.auth_status = .{ .mode = kept, .setup = status.setup };
}

pub fn authEntryView(self: *State, ctx: *phantom.BuildContext, setup_route: bool) anyerror!phantom.Widget {
    if (!self.auth_status_loaded) {
        self.auth_status_loaded = true;
        const status = self.reaching.?.authStatus(ctx.arena) catch blk: {
            self.auth_failed = true;
            self.auth_message = self.reaching.?.lastError() orelse "The service could not be reached.";
            break :blk null;
        };
        if (status) |found| self.keepAuthStatus(found) catch {
            self.auth_failed = true;
            self.auth_message = "The service authentication status could not be retained.";
        };
    }
    const colors = phantom.ColorScheme.tokyoNight();
    var children: std.ArrayList(phantom.Widget) = .empty;
    const setup = self.auth_status != null and self.auth_status.?.setup;
    children.append(ctx.arena, ctx.new(phantom.Text{
        .text = if (setup)
            "Set up Chock service"
        else if (self.auth_status != null and std.mem.eql(u8, self.auth_status.?.mode, "single-user"))
            "Sign-in is not configured"
        else
            "Sign in to Chock",
        .size = 32,
        .color = colors.fg,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 20 },
        .child = ctx.new(phantom.Text{
            .text = if (setup)
                "Choose how people will sign in. You can use Chock-managed accounts or connect an OpenID Connect provider."
            else
                "Sign in with your Chock service account.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget(),
    }).widget()) catch {};

    if (setup) {
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .bottom = 16 },
            .child = ctx.new(phantom.Column(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Button{
                    .variant = if (self.setup_oidc_mode) .secondary else .primary,
                    .padding = .symmetric(16, 10),
                    .on_tap = onSetupLocalMode,
                    .ctx = self,
                    .child = ctx.new(phantom.Text{ .text = "Use Chock-managed accounts" }).widget(),
                }).widget(),
                ctx.new(phantom.Padding{
                    .insets = .{ .top = 8 },
                    .child = ctx.new(phantom.Button{
                        .variant = if (self.setup_oidc_mode) .primary else .secondary,
                        .padding = .symmetric(16, 10),
                        .on_tap = onSetupOidcMode,
                        .ctx = self,
                        .child = ctx.new(phantom.Text{ .text = "Connect an identity provider" }).widget(),
                    }).widget(),
                }).widget(),
            }) })).widget(),
        }).widget()) catch {};
    }

    if (self.auth_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = self.auth_message,
            .wrap = true,
            .color = colors.red,
        }).widget()) catch {};
    } else if (self.auth_oidc_configured) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "The identity provider configuration was accepted. Continue to sign in with the provider.",
            .wrap = true,
            .color = colors.green,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 12 },
            .child = ctx.new(phantom.Button{
                .variant = .primary,
                .padding = .symmetric(16, 10),
                .on_tap = onContinueToIdentityProvider,
                .ctx = self,
                .child = ctx.new(phantom.Text{ .text = "Continue to identity provider" }).widget(),
            }).widget(),
        }).widget()) catch {};
    } else if (self.auth_status != null and std.mem.eql(u8, self.auth_status.?.mode, "single-user")) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "This daemon serves its owner directly and does not use service accounts.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .primary,
            .padding = .symmetric(16, 10),
            .on_tap = onContinueToDaemon,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Continue" }).widget(),
        }).widget()) catch {};
    } else if (setup_route and !setup) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "Initial setup has already been completed. Continue to sign in.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .primary,
            .padding = .symmetric(16, 10),
            .on_tap = onContinueToSignIn,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Continue to sign in" }).widget(),
        }).widget()) catch {};
    } else if (!setup_route and setup) {
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "The service needs its first administrator before anyone can sign in.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .primary,
            .padding = .symmetric(16, 10),
            .on_tap = onGoToSetup,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Set up service" }).widget(),
        }).widget()) catch {};
    } else if (setup and !self.setup_oidc_mode) {
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 8 },
            .child = ctx.new(phantom.Text{ .text = "Create your administrator account", .size = 22, .color = colors.fg }).widget(),
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "Setup token: copy it from the terminal where chock serve printed it at start.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-setup-token",
            .placeholder = "Setup token",
            .obscure = true,
            .controller = &self.setup_token,
            .ctx = self,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-initial-admin-username",
            .placeholder = "Administrator username",
            .controller = &self.auth_username,
            .ctx = self,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-initial-admin-password",
            .placeholder = "Password (at least 12 characters)",
            .obscure = true,
            .controller = &self.auth_password,
            .ctx = self,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 18 },
            .child = ctx.new(phantom.Button{
                .variant = .primary,
                .padding = .symmetric(16, 10),
                .on_tap = onServiceLocalSetup,
                .ctx = self,
                .child = ctx.new(phantom.Text{ .text = "Create administrator" }).widget(),
            }).widget(),
        }).widget()) catch {};
    } else if (setup and self.setup_oidc_mode) {
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 8 },
            .child = ctx.new(phantom.Text{ .text = "Connect an identity provider", .size = 22, .color = colors.fg }).widget(),
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "Supported providers: generic, Kanidm, Authentik, and Authelia. Configure the public service URL before enabling OIDC.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Text{
            .text = "Setup token: copy it from the terminal where chock serve printed it at start.",
            .wrap = true,
            .color = colors.fg_muted,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-setup-token",
            .placeholder = "Setup token",
            .obscure = true,
            .controller = &self.setup_token,
            .ctx = self,
        }).widget()) catch {};
        inline for (.{
            .{ "chock-oidc-provider", "Provider (generic, kanidm, authentik, or authelia)", &self.oidc_provider },
            .{ "chock-oidc-issuer", "Issuer URL", &self.oidc_issuer },
            .{ "chock-oidc-discovery", "Discovery URL (optional)", &self.oidc_discovery_url },
            .{ "chock-oidc-client-id", "Client ID", &self.oidc_client_id },
            .{ "chock-oidc-client-secret", "Client secret (if required)", &self.oidc_client_secret },
            .{ "chock-oidc-admin-subject", "Initial administrator subject (sub)", &self.oidc_admin_subject },
        }) |field| {
            children.append(ctx.arena, ctx.new(phantom.TextField{
                .id = field[0],
                .placeholder = field[1],
                .text = if (std.mem.eql(u8, field[0], "chock-oidc-provider")) "kanidm" else "",
                .controller = field[2],
                .ctx = self,
                .obscure = std.mem.eql(u8, field[0], "chock-oidc-client-secret"),
            }).widget()) catch {};
        }
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 18 },
            .child = ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(16, 10),
                .on_tap = onServiceOidcSetup,
                .ctx = self,
                .child = ctx.new(phantom.Text{ .text = "Validate and enable OIDC" }).widget(),
            }).widget(),
        }).widget()) catch {};
    } else if (self.auth_status != null and std.mem.eql(u8, self.auth_status.?.mode, "local")) {
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-login-username",
            .placeholder = "Username",
            .controller = &self.auth_username,
            .ctx = self,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.TextField{
            .id = "chock-login-password",
            .placeholder = "Password",
            .obscure = true,
            .controller = &self.auth_password,
            .ctx = self,
        }).widget()) catch {};
        children.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .{ .top = 8, .bottom = 12 },
            .child = ctx.new(phantom.Button{
                .variant = .primary,
                .padding = .symmetric(16, 10),
                .on_tap = onServiceLocalLogin,
                .ctx = self,
                .child = ctx.new(phantom.Text{ .text = "Sign in" }).widget(),
            }).widget(),
        }).widget()) catch {};
    } else if (self.auth_status != null and std.mem.eql(u8, self.auth_status.?.mode, "oidc")) {
        children.append(ctx.arena, ctx.new(phantom.Button{
            .variant = .primary,
            .padding = .symmetric(16, 10),
            .on_tap = onContinueToIdentityProvider,
            .ctx = self,
            .child = ctx.new(phantom.Text{ .text = "Continue with identity provider" }).widget(),
        }).widget()) catch {};
    }
    if (self.auth_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8, .bottom = 8 },
        .child = ctx.new(phantom.Text{
            .text = self.auth_message,
            .wrap = true,
            .color = if (self.auth_failed) colors.red else colors.green,
        }).widget(),
    }).widget()) catch {};
    return ctx.new(phantom.Align{
        .alignment = .top_center,
        .child = ctx.new(fillViewport(.{
            .child = ctx.new(phantom.Align{
                .alignment = .center,
                .child = ctx.new(phantom.SizedBox{
                    .width = 560,
                    .child = ctx.new(phantom.DecoratedBox{
                        .color = colors.bg_medium,
                        .border_color = colors.fg_dim,
                        .border_width = 1,
                        .radius = 12,
                        .child = ctx.new(phantom.Padding{
                            .insets = .symmetric(24, 28),
                            .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
                        }).widget(),
                    }).widget(),
                }).widget(),
            }).widget(),
        })).widget(),
    }).widget();
}

pub fn onSetupLocalMode(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.setup_oidc_mode = false;
    self.auth_message = "";
    repaint(self);
}

pub fn onSetupOidcMode(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.setup_oidc_mode = true;
    self.auth_message = "";
    repaint(self);
}

pub fn onGoToSetup(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    // This is a document-level entry route. Navigate through the web
    // host so the browser loads the setup endpoint even if the
    // current app shell cannot rebuild its route after history changes.
    self.openAuthPage("/setup");
}

pub fn onOpenAccountSettings(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.account_failed = false;
    self.account_message = "";
    self.account_status_loaded = false;
    if (self.account_status_mode) |old| self.base.gpa().free(old);
    self.account_status_mode = null;
    self.openAuthPage("/account");
}

pub fn onReturnFromAccountSettings(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.openAuthPage("/");
}

pub fn onChangeLocalPassword(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    if (!std.mem.eql(u8, self.account_new_password.text(), self.account_confirm_password.text())) {
        self.account_failed = true;
        self.account_message = "The new password and confirmation do not match.";
        repaint(self);
        return;
    }
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.changeLocalPassword(room.allocator(), .{
        .current_password = self.account_current_password.text(),
        .new_password = self.account_new_password.text(),
    }) catch {
        self.account_failed = true;
        self.account_message = self.reaching.?.lastError() orelse "The password could not be changed.";
        self.account_current_password.setText("") catch {};
        repaint(self);
        return;
    };
    self.account_failed = false;
    self.account_message = "Password changed. Other active devices have been signed out.";
    self.account_current_password.setText("") catch {};
    self.account_new_password.setText("") catch {};
    self.account_confirm_password.setText("") catch {};
    repaint(self);
}

pub fn onContinueToIdentityProvider(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.openAuthPage("/auth/login");
}

pub fn onContinueToSignIn(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.openAuthPage("/auth/login");
}

pub fn onContinueToDaemon(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.openAuthPage("/");
}

pub fn openAuthPage(self: *State, path: []const u8) void {
    if (self.base.element.owner.platform.openUrl(path, .same_tab)) return;
    self.auth_failed = true;
    self.auth_message = "This page could not open the requested sign-in screen.";
    repaint(self);
}

pub fn authFailureMessage(self: *State, fallback: []const u8) []const u8 {
    const reason = self.reaching.?.lastError() orelse return fallback;
    if (std.mem.indexOf(u8, reason, "request origin is not allowed") != null) {
        return "This browser address does not match chock serve's --external-url. Restart chock serve with the public URL you opened in this browser; keep --host as the bind address.";
    }
    return reason;
}

pub fn submitLocalAuth(self: *State, setup: bool) void {
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    const credentials = web_source.Web.LocalCredentials{
        .username = self.auth_username.text(),
        .password = self.auth_password.text(),
    };
    if (setup)
        self.reaching.?.localSetup(room.allocator(), credentials, self.setup_token.text()) catch {
            self.auth_failed = true;
            self.auth_message = self.authFailureMessage("Administrator setup was refused.");
            self.auth_password.setText("") catch {};
            repaint(self);
            return;
        }
    else
        self.reaching.?.localLogin(room.allocator(), credentials) catch {
            self.auth_failed = true;
            self.auth_message = self.authFailureMessage("Sign-in was refused.");
            self.auth_password.setText("") catch {};
            repaint(self);
            return;
        };
    self.auth_failed = false;
    self.auth_message = "Signed in. Opening Chock…";
    self.auth_password.setText("") catch {};
    self.selectDestination(.projects);
    self.projects_loaded = false;
    self.base.element.owner.platform.writeLocation("/", .replace);
    repaint(self);
}

pub fn onServiceLocalSetup(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.submitLocalAuth(true);
}

pub fn onServiceLocalLogin(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.submitLocalAuth(false);
}

pub fn onServiceOidcSetup(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.oidcSetup(room.allocator(), .{
        .provider = self.oidc_provider.text(),
        .issuer = self.oidc_issuer.text(),
        .discovery_url = if (self.oidc_discovery_url.text().len == 0) null else self.oidc_discovery_url.text(),
        .client_id = self.oidc_client_id.text(),
        .client_secret = if (self.oidc_client_secret.text().len == 0) null else self.oidc_client_secret.text(),
        .admin_subject = self.oidc_admin_subject.text(),
    }, self.setup_token.text()) catch {
        self.auth_failed = true;
        self.auth_message = self.authFailureMessage("OpenID Connect configuration was refused.");
        self.oidc_client_secret.setText("") catch {};
        repaint(self);
        return;
    };
    self.auth_failed = false;
    self.auth_oidc_configured = true;
    self.auth_message = "Identity provider configuration accepted.";
    self.oidc_client_secret.setText("") catch {};
    repaint(self);
}

pub fn selectDestination(self: *State, destination: Destination) void {
    if (self.share_open) self.clearWorkerCredential();
    self.projects_open = destination == .projects;
    self.teams_open = destination == .teams;
    self.people_open = destination == .people;
    self.providers_open = destination == .providers;
    self.share_open = false;
}
