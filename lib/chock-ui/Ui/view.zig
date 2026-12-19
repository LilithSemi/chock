//! What the widget tree builds for a frame: the scaffold, the navigation, the body, and the bands they sit in.
//!
//! These are methods of `Ui`, in `lib/chock-ui/Ui.zig`, so each one takes the
//! `Ui` and reaches its fields. The struct keeps an alias for every one.

const std = @import("std");
const phantom = @import("phantom");

const layout = @import("../layout.zig");
const model = @import("../model.zig");
const start = @import("../start.zig");

const ui_mod = @import("../Ui.zig");
const Ui = ui_mod.Ui;
const onNavigationPlan = Ui.onNavigationPlan;
const onNavigationSessions = Ui.onNavigationSessions;
const onNavigationPeople = Ui.onNavigationPeople;
const onNavigationProviders = Ui.onNavigationProviders;
const onSessionKey = Ui.onSessionKey;
const onFirstKey = Ui.onFirstKey;
const onNavigationTeams = Ui.onNavigationTeams;
const onQuestionFocus = Ui.onQuestionFocus;
const onApprovalFocus = Ui.onApprovalFocus;
const onFirstTap = Ui.onFirstTap;
const onNavigationProjects = Ui.onNavigationProjects;
const onPickerTap = Ui.onPickerTap;
const max_picker_taps = Ui.max_picker_taps;
const onNavigationNewClient = Ui.onNavigationNewClient;
const onQuestionKey = Ui.onQuestionKey;
const row = Ui.row;
const Screen = ui_mod.Screen;
const onApprovalKey = Ui.onApprovalKey;
const onNavigationNew = Ui.onNavigationNew;
const onNavigationRetry = Ui.onNavigationRetry;
const plainRow = Ui.plainRow;

pub fn draw(self: *Ui) void {
    if (self.replaying) return;
    if (!self.running) return;
    self.noteStopping();
    if (self.paint()) return;

    self.running = false;
    self.host.requestStop();
}

pub fn followSize(self: *Ui) void {
    if (self.fixed_size) return;
    self.host.followSize();
}

pub fn paint(self: *Ui) bool {
    return self.paintWaiting(0);
}

const look_ms = ui_mod.Ui.look_ms;

pub fn lookWait(budget_ms: u64) u32 {
    return @intCast(@min(budget_ms, @as(u64, look_ms)));
}

pub fn paintWaiting(self: *Ui, wait_ms: u32) bool {
    const scrolls: u32 = @intCast(self.host.scrollCount());
    if (scrolls != self.seen_scrolls) {
        self.seen_scrolls = scrolls;
        self.host.invalidate();
    }

    self.followSize();

    if (self.screen) |one| phantom.markNeedsBuild(one);
    const carry_on = self.host.step(wait_ms);
    self.host.flushOut();
    return carry_on;
}

const navigation_breakpoint: f32 = 720;
const navigation_width = ui_mod.Ui.navigation_width;
const app_bar_height: f32 = 56;

pub fn composerHeight(measure: layout.Measure) f32 {
    return 3 * measure.height();
}

pub fn view(self: *Ui, ctx: *phantom.BuildContext) phantom.Widget {
    // The first screen takes the whole window. The application navigation
    // belongs to a session, and no session is open behind it.
    if (self.firstScreenOpen()) return self.bodyView(ctx);
    return self.scaffoldView(ctx);
}

pub fn scaffoldView(self: *Ui, ctx: *phantom.BuildContext) phantom.Widget {
    return rootWithBody(ctx, self, .{ .ctx = self, .build = buildBody });
}

/// Build the shared application navigation around a caller-owned route.
/// The caller's builder is retained by Phantom's scaffold and must point
/// at state that outlives the scaffold.
pub fn rootWithBody(
    ctx: *phantom.BuildContext,
    self: *Ui,
    body: phantom.NavigationScaffold.Builder,
) phantom.Widget {
    const colors = phantom.ColorScheme.tokyoNight();
    const scaffold = ctx.new(phantom.NavigationScaffold{
        .body = body,
        .navigation = .{ .ctx = self, .build = buildNavigation },
        .title = .{ .ctx = self, .build = buildTitle },
        .breakpoint = navigation_breakpoint,
        .navigation_width = navigation_width,
        .app_bar_height = app_bar_height,
    });
    return ctx.new(phantom.DecoratedBox{
        .color = colors.bg,
        .child = scaffold.widget(),
    }).widget();
}

pub fn buildBody(ptr: ?*anyopaque, ctx: *phantom.BuildContext) phantom.Widget {
    const self: *Ui = @ptrCast(@alignCast(ptr.?));
    return self.bodyView(ctx);
}

pub fn buildNavigation(ptr: ?*anyopaque, ctx: *phantom.BuildContext) phantom.Widget {
    const self: *Ui = @ptrCast(@alignCast(ptr.?));
    return self.navigationView(ctx);
}

pub fn buildTitle(_: ?*anyopaque, ctx: *phantom.BuildContext) phantom.Widget {
    const theme = phantom.Theme.of(ctx);
    return ctx.new(phantom.Text{
        .text = "Chock",
        .font = theme.body_bold_font,
        .size = 20,
        .color = theme.colors.fg_primary,
    }).widget();
}

pub fn navigationView(self: *Ui, ctx: *phantom.BuildContext) phantom.Widget {
    const theme = phantom.Theme.of(ctx);
    const colors = phantom.ColorScheme.tokyoNight();

    const heading = ctx.new(phantom.Padding{
        .insets = .{ .left = 4, .top = 4, .right = 4, .bottom = 12 },
        .child = ctx.new(phantom.Text{
            .text = "Chock",
            .font = theme.heading_font,
            .size = 22,
            .color = theme.accent,
        }).widget(),
    }).widget();

    const new_session = ctx.new(phantom.Button{
        .variant = .primary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationNew,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "New session" }).widget(),
    }).widget();
    const new_client_session = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationNewClient,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "New client-hosted session" }).widget(),
    }).widget();

    const projects = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationProjects,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Projects" }).widget(),
    }).widget();

    const teams = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationTeams,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Teams" }).widget(),
    }).widget();
    const providers = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationProviders,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Providers" }).widget(),
    }).widget();
    const people = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationPeople,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "People" }).widget(),
    }).widget();

    const sessions = ctx.new(phantom.Button{
        .variant = if (self.sidebar == .plan) .secondary else .primary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationSessions,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Sessions" }).widget(),
    }).widget();
    const plan = ctx.new(phantom.Button{
        .variant = if (self.sidebar == .plan) .primary else .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationPlan,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "Plan" }).widget(),
    }).widget();
    const choices = ctx.new(phantom.Row(.{
        .children = ctx.newSlice(phantom.Widget, &.{
            ctx.new(phantom.Expanded(.{ .child = sessions })).widget(),
            ctx.new(phantom.Expanded(.{
                .child = ctx.new(phantom.Padding{
                    .insets = .{ .left = 8 },
                    .child = plan,
                }).widget(),
            })).widget(),
        }),
    })).widget();

    const rows = self.navigationRows(ctx, colors, navigation_width - 24);
    var navigation_children: std.ArrayList(phantom.Widget) = .empty;
    navigation_children.append(ctx.arena, heading) catch {};
    navigation_children.append(ctx.arena, projects) catch {};
    navigation_children.append(ctx.arena, teams) catch {};
    navigation_children.append(ctx.arena, people) catch {};
    navigation_children.append(ctx.arena, providers) catch {};
    navigation_children.append(ctx.arena, new_session) catch {};
    navigation_children.append(ctx.arena, new_client_session) catch {};
    navigation_children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 8 },
        .child = ctx.new(phantom.Text{ .text = "" }).widget(),
    }).widget()) catch {};
    navigation_children.append(ctx.arena, choices) catch {};
    navigation_children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .top = 12 },
        .child = ctx.new(phantom.Text{ .text = "" }).widget(),
    }).widget()) catch {};
    navigation_children.appendSlice(ctx.arena, rows) catch {};
    const content = ctx.new(phantom.Padding{
        .insets = .all(12),
        .child = ctx.new(phantom.ScrollView{
            .child = ctx.new(phantom.Column(.{
                .children = navigation_children.items,
            })).widget(),
        }).widget(),
    }).widget();
    return ctx.new(phantom.DecoratedBox{
        .color = colors.bg_dark,
        .child = content,
    }).widget();
}

pub fn navigationRows(
    self: *Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
    item_width: f32,
) []const phantom.Widget {
    if (self.sidebar == .plan) {
        const said = model.planRows(ctx.arena, self.plan, std.math.maxInt(u16)) catch return &.{};
        var items: std.ArrayList(phantom.Widget) = .empty;
        for (said) |one| {
            const text = ctx.new(phantom.Text{
                .text = one.text,
                .wrap = true,
                .color = switch (one.tone) {
                    .title => colors.blue_light,
                    .now => colors.green,
                    .step => colors.fg,
                    .aside => colors.fg_muted,
                },
            }).widget();
            items.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .symmetric(8, 6),
                .child = text,
            }).widget()) catch return items.items;
        }
        return items.items;
    }

    const offered = self.picker orelse &[_]model.Resumable{};
    var items: std.ArrayList(phantom.Widget) = .empty;
    const theme = phantom.Theme.of(ctx);
    if (offered.len == 0) {
        items.append(ctx.arena, ctx.new(phantom.Padding{
            .insets = .all(8),
            .child = ctx.new(phantom.Text{
                .text = if (self.sessions_failed)
                    "Sessions could not be loaded. Check the server address and try again."
                else
                    "No sessions found.",
                .wrap = true,
                .color = if (self.sessions_failed) colors.red else colors.fg_muted,
            }).widget(),
        }).widget()) catch return items.items;
        if (self.sessions_failed) {
            items.append(ctx.arena, ctx.new(phantom.Button{
                .variant = .secondary,
                .padding = .symmetric(12, 8),
                .on_tap = onNavigationRetry,
                .ctx = self,
                .child = ctx.new(phantom.Text{ .text = "Retry" }).widget(),
            }).widget()) catch return items.items;
        }
        return items.items;
    }
    for (offered, 0..) |one, at| {
        if (self.opensGroup(at)) {
            items.append(ctx.arena, ctx.new(phantom.Padding{
                .insets = .{ .left = 8, .top = 12, .right = 8, .bottom = 4 },
                .child = ctx.new(phantom.Text{
                    .text = one.group,
                    .font = theme.body_bold_font,
                    .color = colors.fg_muted,
                    .wrap = true,
                }).widget(),
            }).widget()) catch return items.items;
        }

        const chosen = at == self.picked;
        const label = ctx.new(phantom.Text{
            .text = one.words,
            .wrap = true,
            .color = if (one.refusal.len != 0)
                colors.red
            else if (chosen)
                colors.blue_light
            else
                colors.fg,
        }).widget();
        const card = ctx.new(phantom.SizedBox{
            .width = item_width,
            .child = ctx.new(phantom.DecoratedBox{
                .color = if (chosen) colors.bg_medium else null,
                .radius = 6,
                .child = ctx.new(phantom.Padding{
                    .insets = .symmetric(8, 8),
                    .child = label,
                }).widget(),
            }).widget(),
        }).widget();
        if (one.refusal.len != 0 or at >= max_picker_taps) {
            items.append(ctx.arena, card) catch return items.items;
            continue;
        }
        self.picker_taps[at] = .{ .ui = self, .index = at };
        items.append(ctx.arena, ctx.new(phantom.GestureDetector{
            .child = card,
            .on_tap = onPickerTap,
            .ctx = &self.picker_taps[at],
        }).widget()) catch return items.items;
    }
    return items.items;
}

pub fn bodyView(self: *Ui, ctx: *phantom.BuildContext) phantom.Widget {
    const colors = phantom.ColorScheme.tokyoNight();
    const measure = self.resize(ctx);
    if (self.firstScreenOpen()) return self.firstScreenView(ctx, colors);
    if (self.current_session.len == 0 and
        phantom.MediaQuery.of(ctx).size.width < navigation_breakpoint)
    {
        return self.sessionLandingView(ctx, colors);
    }
    const parts = contentSplit(self.rows, self.panelRows());
    const composer_height = composerHeight(measure);

    var regions: std.ArrayList(phantom.Widget) = .empty;
    if (parts.header != 0) {
        regions.append(ctx.arena, band(
            ctx,
            measure,
            parts.header,
            colors.bg_dark,
            self.headerRows(ctx, colors),
        )) catch {};
    }
    regions.append(ctx.arena, self.middleRegions(
        ctx,
        measure,
        parts.transcript,
        colors,
    )) catch {};
    if (parts.approval != 0) {
        const approving = self.approval != null;
        regions.append(ctx.arena, ctx.new(phantom.Focus{
            .child = band(
                ctx,
                measure,
                parts.approval,
                colors.bg_medium,
                if (approving)
                    self.approvalRegion(ctx, parts.approval, colors)
                else
                    self.questionRegion(ctx, parts.approval, colors),
            ),
            .on_key = if (approving) onApprovalKey else onQuestionKey,
            .on_focus_change = if (approving) onApprovalFocus else onQuestionFocus,
            .ctx = self,
        }).widget()) catch {};
    }
    regions.append(ctx.arena, ctx.new(phantom.SizedBox{
        .height = composer_height,
        .child = ctx.new(phantom.DecoratedBox{
            .color = colors.bg_dark,
            .child = ctx.new(phantom.Padding{
                .insets = .symmetric(8, 8),
                .child = ctx.new(phantom.Column(.{
                    .children = self.inputRows(ctx, colors),
                })).widget(),
            }).widget(),
        }).widget(),
    }).widget()) catch {};

    const screen = ctx.new(phantom.Column(.{ .children = regions.items })).widget();
    return ctx.new(phantom.KeyboardListener{
        .child = screen,
        .on_key = onSessionKey,
        .ctx = self,
    }).widget();
}

pub fn firstScreenView(
    self: *Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const arena = ctx.arena;
    var lines: std.ArrayList(phantom.Widget) = .empty;
    lines.append(arena, plainRow(ctx, "chock", colors.blue_light)) catch {};
    lines.append(arena, plainRow(ctx, "", colors.fg)) catch {};

    // The box a person types into. It is drawn with a decoration and not
    // with box characters, because the bundled faces have no glyph for the
    // corners and a cell backend makes its own from the border.
    const media = phantom.MediaQuery.of(ctx);
    const room = @max(0, media.size.width - media.view_padding.left - media.view_padding.right);
    const frame_width = @min(@max(room - 32, 0), 520);
    lines.append(arena, ctx.new(phantom.SizedBox{
        .width = frame_width,
        .child = ctx.new(phantom.DecoratedBox{
            .radius = 8,
            .border_color = colors.fg_dim,
            .border_width = 1,
            .child = ctx.new(phantom.Padding{
                .insets = .symmetric(12, 10),
                .child = plainRow(ctx, ">", colors.fg_muted),
            }).widget(),
        }).widget(),
    }).widget()) catch {};
    lines.append(arena, plainRow(ctx, "", colors.fg)) catch {};

    const rows = self.first_rows orelse &[_]start.Row{};
    for (rows, 0..) |one, at| {
        const chosen = at == self.first_picked;
        const words = if (one.kind == .workspace and one.sessions != 0)
            std.fmt.allocPrint(arena, "{s}{s}  {d}", .{
                if (chosen) "> " else "  ",
                one.text,
                one.sessions,
            }) catch one.text
        else
            std.fmt.allocPrint(arena, "{s}{s}", .{
                if (chosen) "> " else "  ",
                one.text,
            }) catch one.text;
        const drawn = row(ctx, self.measure, words, if (chosen)
            colors.blue_light
        else if (one.current)
            colors.fg
        else
            colors.fg_muted);
        if (at >= max_picker_taps) {
            lines.append(arena, drawn) catch {};
            continue;
        }
        self.first_taps[at] = .{ .ui = self, .index = at };
        lines.append(arena, ctx.new(phantom.GestureDetector{
            .child = drawn,
            .on_tap = onFirstTap,
            .ctx = &self.first_taps[at],
        }).widget()) catch {};
    }

    lines.append(arena, plainRow(ctx, "", colors.fg)) catch {};
    const edge = model.edgeText(arena, self.facts) catch "";
    lines.append(arena, plainRow(ctx, edge, colors.fg_dim)) catch {};

    return ctx.new(phantom.KeyboardListener{
        .child = ctx.new(phantom.DecoratedBox{
            .color = colors.bg,
            .child = ctx.new(phantom.Padding{
                .insets = .all(16),
                .child = ctx.new(phantom.Column(.{ .children = lines.items })).widget(),
            }).widget(),
        }).widget(),
        .on_key = onFirstKey,
        .ctx = self,
    }).widget();
}

pub fn sessionLandingView(
    self: *Ui,
    ctx: *phantom.BuildContext,
    colors: phantom.ColorScheme,
) phantom.Widget {
    const theme = phantom.Theme.of(ctx);
    const title = ctx.new(phantom.Text{
        .text = "Sessions",
        .font = theme.heading_font,
        .size = 28,
        .color = theme.colors.fg_primary,
    }).widget();
    const new_session = ctx.new(phantom.Button{
        .variant = .primary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationNew,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "New session" }).widget(),
    }).widget();
    const new_client_session = ctx.new(phantom.Button{
        .variant = .secondary,
        .padding = .symmetric(12, 8),
        .on_tap = onNavigationNewClient,
        .ctx = self,
        .child = ctx.new(phantom.Text{ .text = "New client session" }).widget(),
    }).widget();
    const rows = self.navigationRows(ctx, colors, @max(0, self.width - 32));
    var children: std.ArrayList(phantom.Widget) = .empty;
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .bottom = 12 },
        .child = title,
    }).widget()) catch {};
    children.append(ctx.arena, ctx.new(phantom.Padding{
        .insets = .{ .bottom = 16 },
        .child = ctx.new(phantom.Row(.{
            .children = ctx.newSlice(phantom.Widget, &.{
                ctx.new(phantom.Expanded(.{ .child = new_session })).widget(),
                ctx.new(phantom.Expanded(.{
                    .child = ctx.new(phantom.Padding{
                        .insets = .{ .left = 8 },
                        .child = new_client_session,
                    }).widget(),
                })).widget(),
            }),
        })).widget(),
    }).widget()) catch {};
    children.appendSlice(ctx.arena, rows) catch {};
    return ctx.new(phantom.DecoratedBox{
        .color = colors.bg,
        .child = ctx.new(phantom.ScrollView{
            .child = ctx.new(phantom.Padding{
                .insets = .all(16),
                .child = ctx.new(phantom.Column(.{ .children = children.items })).widget(),
            }).widget(),
        }).widget(),
    }).widget();
}

pub fn contentSplit(rows: u16, wanted: u16) layout.Split {
    const asked = @min(wanted, rows);
    return .{
        .header = 0,
        .transcript = rows - asked,
        .approval = asked,
        .input = 0,
    };
}

pub fn resize(self: *Ui, ctx: *phantom.BuildContext) layout.Measure {
    const measure = layout.Measure.of(ctx);
    self.measure = measure;
    const media = phantom.MediaQuery.of(ctx);
    var width = media.size.width;
    var height = media.size.height;
    const safe = media.view_padding;
    if (width >= navigation_breakpoint) {
        width = @max(0, width - navigation_width - safe.right);
        height = @max(0, height - safe.top - safe.bottom);
    } else {
        width = @max(0, width - safe.left - safe.right);
        height = @max(0, height - app_bar_height - safe.top - safe.bottom);
    }
    self.rows = measure.rowsIn(@max(0, height - composerHeight(measure)));
    self.width = width;
    if (self.sessions_open) self.sidebar = .sessions;
    return measure;
}

pub fn band(
    ctx: *phantom.BuildContext,
    measure: layout.Measure,
    rows: u16,
    color: phantom.Color,
    contents: []const phantom.Widget,
) phantom.Widget {
    const inside = ctx.new(phantom.Column(.{ .children = contents })).widget();
    const painted = ctx.new(phantom.DecoratedBox{ .color = color, .child = inside }).widget();
    return ctx.new(phantom.SizedBox{
        .height = bandHeight(measure, rows),
        .child = painted,
    }).widget();
}

pub fn bandHeight(measure: layout.Measure, rows: u16) f32 {
    return @as(f32, @floatFromInt(rows)) * measure.height();
}

pub fn rootOf(ctx: *phantom.BuildContext, self: *Ui) phantom.Widget {
    return phantom.StatefulWidget(Screen, ctx.new(Screen{ .ui = self }));
}

/// The conversation component without the application scaffold. Native
/// and web applications use `rootOf`; detailed transcript tests use this
/// entry so navigation chrome cannot change message semantics snapshots.
pub fn bodyRootOf(ctx: *phantom.BuildContext, self: *Ui) phantom.Widget {
    return phantom.StatefulWidget(Screen, ctx.new(Screen{ .ui = self, .scaffold = false }));
}
