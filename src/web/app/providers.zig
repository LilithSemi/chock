//! The language model providers an instance offers, and who may use each one.
//!
//! These are methods of `App.State`, in `src/web/app.zig`, so each one takes
//! the state and reaches its fields. The state keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");

const app_mod = @import("../app.zig");
const App = app_mod.App;
const State = App.State;
const web_source = app_mod.web_source;
const ProviderAction = State.ProviderAction;
const AclRemoveAction = State.AclRemoveAction;

const repaint = State.repaint;

pub fn providersView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.providers_loaded) self.loadProviders(ctx.arena);
    if (self.provider_acl_open) return self.providerAclView(ctx);
    const colors = phantom.ColorScheme.tokyoNight();
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onProvidersBack, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Back to Teams" }).widget() }).widget(),
        ctx.new(phantom.Padding{ .insets = .{ .left = 12 }, .child = ctx.new(phantom.Text{ .text = "LLM Providers", .size = 28, .color = colors.fg }).widget() }).widget(),
    }) })).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Provider records are scoped to a user, team, or instance. Enter only an opaque secret://UUID or env://NAME reference; never paste an API key here.", .wrap = true, .color = colors.fg_muted }).widget()) catch {};
    inline for (.{
        .{ "chock-provider-name", "Name", &self.provider_name },
        .{ "chock-provider-kind", "anthropic, aiand, openai, or openai-compat", &self.provider_kind },
        .{ "chock-provider-scope", "user, team, or instance", &self.provider_scope },
        .{ "chock-provider-scope-id", "Team UUID (blank for your user scope or instance)", &self.provider_scope_id },
        .{ "chock-provider-config", "Non-secret JSON with model, e.g. {\"model\":\"your-model-id\",\"base_url\":\"https://api.openai.com/v1\"}", &self.provider_configuration },
        .{ "chock-provider-credential-ref", "secret://UUID or env://NAME", &self.provider_credential_ref },
    }) |field| {
        children.append(ctx.arena, ctx.new(phantom.TextField{ .id = field[0], .placeholder = field[1], .controller = field[2], .ctx = self }).widget()) catch {};
    }
    children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onProviderCreate, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Add provider" }).widget() }).widget() }).widget()) catch {};
    if (self.providers_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = self.providers_message, .wrap = true, .color = if (self.providers_failed) colors.red else colors.green }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 20, .bottom = 8 }, .child = ctx.new(phantom.Text{ .text = "Providers you can use or manage", .size = 20, .color = colors.fg }).widget() }).widget()) catch {};
    if (self.providers_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Provider list could not be loaded.", .color = colors.red }).widget()) catch {};
    } else if (self.providers_json) |json| {
        const providers = std.json.parseFromSliceLeaky([]const web_source.Web.ProviderRow, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
        if (providers.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = "No providers are available yet.", .color = colors.fg_muted }).widget()) catch {};
        for (providers) |provider| {
            const scope = if (provider.scope_id) |id| try std.fmt.allocPrint(ctx.arena, "{s} · {s}", .{ provider.scope_kind, id }) else provider.scope_kind;
            const label = try std.fmt.allocPrint(ctx.arena, "{s} · {s} · {s} · credential {s}", .{ provider.name, provider.provider_kind, scope, if (provider.has_credential) "configured" else "missing" });
            const action = ctx.new(ProviderAction{ .state = self, .provider_id = provider.id });
            children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onOpenProviderAcl, .ctx = action, .child = ctx.new(phantom.Text{ .text = "Access" }).widget() }).widget(),
                ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onProviderRemove, .ctx = action, .child = ctx.new(phantom.Text{ .text = "Remove" }).widget() }).widget(),
            }) })).widget()) catch {};
        }
    }
    return ctx.new(phantom.Padding{ .insets = .all(24), .child = ctx.new(phantom.ScrollView{ .child = ctx.new(phantom.Column(.{ .children = children.items })).widget() }).widget() }).widget();
}

pub fn providerAclView(self: *State, ctx: *phantom.BuildContext) anyerror!phantom.Widget {
    if (!self.provider_acl_loaded) self.loadProviderAcl(ctx.arena);
    const colors = phantom.ColorScheme.tokyoNight();
    const provider_id = self.selected_provider orelse "";
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
        ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(12, 8), .on_tap = onCloseProviderAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Back to Providers" }).widget() }).widget(),
        ctx.new(phantom.Padding{ .insets = .{ .left = 12 }, .child = ctx.new(phantom.Text{ .text = "Provider access rules", .size = 28, .color = colors.fg }).widget() }).widget(),
    }) })).widget()) catch {};
    const intro = try std.fmt.allocPrint(ctx.arena, "Rules for provider {s}. Use provider_use to allow a person or team to select it; provider_manage controls configuration changes.", .{provider_id});
    children.append(ctx.arena, ctx.new(phantom.Text{ .text = intro, .wrap = true, .color = colors.fg_muted }).widget()) catch {};
    inline for (.{
        .{ "chock-provider-acl-principal-kind", "identity, team, or everyone", &self.acl_principal_kind },
        .{ "chock-provider-acl-principal-id", "Principal UUID (blank for everyone)", &self.acl_principal_id },
        .{ "chock-provider-acl-capability", "provider_use or provider_manage", &self.acl_capability },
        .{ "chock-provider-acl-effect", "allow or deny", &self.acl_effect },
    }) |field| {
        children.append(ctx.arena, ctx.new(phantom.TextField{ .id = field[0], .placeholder = field[1], .controller = field[2], .ctx = self }).widget()) catch {};
    }
    children.append(ctx.arena, ctx.new(phantom.Padding{ .insets = .{ .top = 8, .bottom = 12 }, .child = ctx.new(phantom.Button{ .variant = .primary, .padding = .symmetric(14, 8), .on_tap = onSetProviderAcl, .ctx = self, .child = ctx.new(phantom.Text{ .text = "Save provider rule" }).widget() }).widget() }).widget()) catch {};
    if (self.provider_acl_message.len != 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = self.provider_acl_message, .wrap = true, .color = if (self.provider_acl_failed) colors.red else colors.green }).widget()) catch {};
    if (self.provider_acl_failed) {
        children.append(ctx.arena, ctx.new(phantom.Text{ .text = "Provider rules could not be loaded or changed. You may not manage this provider.", .wrap = true, .color = colors.red }).widget()) catch {};
    } else if (self.provider_acl_json) |json| {
        const rules = std.json.parseFromSliceLeaky([]const web_source.Web.AclRecord, ctx.arena, json, .{ .ignore_unknown_fields = true }) catch &.{};
        if (rules.len == 0) children.append(ctx.arena, ctx.new(phantom.Text{ .text = "No explicit provider rules.", .color = colors.fg_muted }).widget()) catch {};
        for (rules) |row| {
            const label = try std.fmt.allocPrint(ctx.arena, "{s}  ·  {s}  ·  {s} {s}", .{ row.rule.capability, row.rule.effect, row.rule.principal_kind, row.rule.principal_id });
            const remove_action = ctx.new(AclRemoveAction{ .state = self, .rule_id = row.id });
            children.append(ctx.arena, ctx.new(phantom.Row(.{ .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Expanded(.{ .child = ctx.new(phantom.Text{ .text = label, .wrap = true, .color = colors.fg }).widget() })).widget(),
                ctx.new(phantom.Button{ .variant = .secondary, .padding = .symmetric(8, 6), .on_tap = onRemoveProviderAcl, .ctx = remove_action, .child = ctx.new(phantom.Text{ .text = "Remove" }).widget() }).widget(),
            }) })).widget()) catch {};
        }
    }
    return ctx.new(phantom.Padding{ .insets = .all(24), .child = ctx.new(phantom.ScrollView{ .child = ctx.new(phantom.Column(.{ .children = children.items })).widget() }).widget() }).widget();
}

pub fn loadProviderAcl(self: *State, arena: std.mem.Allocator) void {
    self.clearProviderAcl();
    const provider_id = self.selected_provider orelse return;
    const rules = self.reaching.?.aclRules(arena, "provider", provider_id) catch {
        self.provider_acl_failed = true;
        self.provider_acl_loaded = true;
        return;
    };
    self.provider_acl_json = std.json.Stringify.valueAlloc(self.base.gpa(), rules, .{}) catch {
        self.provider_acl_failed = true;
        self.provider_acl_loaded = true;
        return;
    };
    self.provider_acl_failed = false;
    self.provider_acl_loaded = true;
}

pub fn clearProviderAcl(self: *State) void {
    if (self.provider_acl_json) |json| self.base.gpa().free(json);
    self.provider_acl_json = null;
}

pub fn onOpenProviderAcl(ptr: *anyopaque) void {
    const action: *ProviderAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    if (self.selected_provider) |old| self.base.gpa().free(old);
    self.selected_provider = self.base.gpa().dupe(u8, action.provider_id) catch null;
    self.clearProviderAcl();
    self.provider_acl_open = self.selected_provider != null;
    self.provider_acl_loaded = false;
    self.provider_acl_failed = false;
    self.provider_acl_message = "";
    repaint(self);
}

pub fn onCloseProviderAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.provider_acl_open = false;
    self.provider_acl_loaded = false;
    self.provider_acl_failed = false;
    self.provider_acl_message = "";
    self.clearProviderAcl();
    repaint(self);
}

pub fn onSetProviderAcl(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    const provider_id = self.selected_provider orelse return;
    const kind = std.mem.trim(u8, self.acl_principal_kind.text(), " \t\r\n");
    const principal_id = std.mem.trim(u8, self.acl_principal_id.text(), " \t\r\n");
    const capability = std.mem.trim(u8, self.acl_capability.text(), " \t\r\n");
    const effect = std.mem.trim(u8, self.acl_effect.text(), " \t\r\n");
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.setAclRule(room.allocator(), "provider", provider_id, kind, principal_id, capability, effect) catch {
        self.provider_acl_failed = true;
        self.provider_acl_message = "The provider rule could not be saved; check the UUIDs, capability, and effect.";
        repaint(self);
        return;
    };
    self.provider_acl_failed = false;
    self.provider_acl_loaded = false;
    self.provider_acl_message = "Provider access rule saved.";
    self.acl_principal_id.setText("") catch {};
    repaint(self);
}

pub fn onRemoveProviderAcl(ptr: *anyopaque) void {
    const action: *AclRemoveAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.removeAclRule(room.allocator(), action.rule_id) catch {
        self.provider_acl_failed = true;
        self.provider_acl_message = "The provider rule could not be removed; you may not manage this provider.";
        repaint(self);
        return;
    };
    self.provider_acl_failed = false;
    self.provider_acl_loaded = false;
    self.provider_acl_message = "Provider access rule removed.";
    repaint(self);
}

pub fn loadProviders(self: *State, arena: std.mem.Allocator) void {
    self.clearProviders();
    const rows = self.reaching.?.providers(arena) catch {
        self.providers_failed = true;
        self.providers_loaded = true;
        self.providers_message = self.reaching.?.lastError() orelse "Provider list could not be loaded.";
        return;
    };
    self.providers_json = std.json.Stringify.valueAlloc(self.base.gpa(), rows, .{}) catch {
        self.providers_failed = true;
        self.providers_loaded = true;
        return;
    };
    self.providers_failed = false;
    self.providers_loaded = true;
}

pub fn clearProviders(self: *State) void {
    if (self.providers_json) |json| self.base.gpa().free(json);
    self.providers_json = null;
}

pub fn onProvidersOpen(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.providers_open = true;
    self.providers_loaded = false;
    self.providers_message = "";
    repaint(self);
}

pub fn onProvidersBack(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    self.providers_open = false;
    self.provider_acl_open = false;
    self.providers_loaded = false;
    repaint(self);
}

pub fn onProviderCreate(ptr: *anyopaque) void {
    const self: *State = @ptrCast(@alignCast(ptr));
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    _ = self.reaching.?.createProvider(
        room.allocator(),
        self.provider_name.text(),
        self.provider_kind.text(),
        self.provider_scope.text(),
        self.provider_scope_id.text(),
        self.provider_configuration.text(),
        self.provider_credential_ref.text(),
    ) catch {
        self.providers_failed = true;
        self.providers_message = self.reaching.?.lastError() orelse "Provider could not be created.";
        repaint(self);
        return;
    };
    self.providers_failed = false;
    self.providers_message = "Provider created.";
    self.providers_loaded = false;
    self.provider_name.setText("") catch {};
    repaint(self);
}

pub fn onProviderRemove(ptr: *anyopaque) void {
    const action: *ProviderAction = @ptrCast(@alignCast(ptr));
    const self = action.state;
    var room = std.heap.ArenaAllocator.init(self.base.gpa());
    defer room.deinit();
    self.reaching.?.removeProvider(room.allocator(), action.provider_id) catch {
        self.providers_failed = true;
        self.providers_message = self.reaching.?.lastError() orelse "Provider could not be removed.";
        repaint(self);
        return;
    };
    self.providers_failed = false;
    self.providers_message = "Provider removed.";
    self.providers_loaded = false;
    repaint(self);
}
