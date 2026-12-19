//! The LLM providers an instance, a team, or one person configures. A record
//! holds where the credential is, never the credential.

const std = @import("std");
const quarry = @import("quarry");

const state = @import("../state.zig");
const Database = state.Database;
const LlmProvider = state.LlmProvider;
const ProviderScope = state.ProviderScope;
const Rule = state.Rule;
const sql = @import("sql.zig");
const isUuid = sql.isUuid;
const textParam = sql.textParam;
const nullableTextParam = sql.nullableTextParam;
const integerColumn = sql.integerColumn;
const randomUuid = sql.randomUuid;
const aclRuleId = @import("acl.zig").aclRuleId;

fn validProviderKind(value: []const u8) bool {
    return std.mem.eql(u8, value, "anthropic") or std.mem.eql(u8, value, "aiand") or
        std.mem.eql(u8, value, "openai") or std.mem.eql(u8, value, "openai-compat");
}

fn validCredentialRef(value: []const u8) bool {
    if (std.mem.startsWith(u8, value, "secret://")) return isUuid(value[9..]);
    if (!std.mem.startsWith(u8, value, "env://")) return false;
    const name = value[6..];
    if (name.len == 0 or name.len > 128 or
        !(std.ascii.isAlphabetic(name[0]) or name[0] == '_')) return false;
    for (name[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_') return false;
    }
    return true;
}

fn configurationHasNoSecrets(value: std.json.Value) bool {
    return switch (value) {
        .object => |object| blk: {
            var iterator = object.iterator();
            while (iterator.next()) |entry| {
                if (secretLikeConfigKey(entry.key_ptr.*) or !configurationHasNoSecrets(entry.value_ptr.*))
                    break :blk false;
            }
            break :blk true;
        },
        .array => |array| blk: {
            for (array.items) |child| if (!configurationHasNoSecrets(child)) break :blk false;
            break :blk true;
        },
        else => true,
    };
}

fn secretLikeConfigKey(key: []const u8) bool {
    var lowered: [128]u8 = undefined;
    if (key.len > lowered.len) return true;
    for (key, 0..) |byte, index| lowered[index] = std.ascii.toLower(byte);
    const normalized = lowered[0..key.len];
    for ([_][]const u8{ "api_key", "apikey", "secret", "password", "token", "credential", "authorization" }) |needle| {
        if (std.mem.indexOf(u8, normalized, needle) != null) return true;
    }
    return false;
}

pub fn create(
    self: *Database,
    io: std.Io,
    actor_identity_id: []const u8,
    name_input: []const u8,
    provider_kind: []const u8,
    scope_kind: ProviderScope,
    scope_id_input: []const u8,
    configuration: []const u8,
    credential_ref: []const u8,
    created_ms: i64,
) (quarry.Error || std.Io.RandomSecureError || error{ InvalidProvider, UnexpectedResult })![36]u8 {
    const name = std.mem.trim(u8, name_input, " \t\r\n");
    if (!isUuid(actor_identity_id) or name.len == 0 or name.len > 96 or
        !validProviderKind(provider_kind) or configuration.len == 0 or configuration.len > 16 * 1024 or
        !validCredentialRef(credential_ref)) return error.InvalidProvider;
    var config_arena = std.heap.ArenaAllocator.init(self.gpa);
    defer config_arena.deinit();
    const parsed_config = std.json.parseFromSliceLeaky(std.json.Value, config_arena.allocator(), configuration, .{}) catch
        return error.InvalidProvider;
    if (parsed_config != .object or !configurationHasNoSecrets(parsed_config)) return error.InvalidProvider;

    const scope_id: ?[]const u8 = switch (scope_kind) {
        .instance => if (scope_id_input.len == 0) null else return error.InvalidProvider,
        .user => if (std.mem.eql(u8, scope_id_input, actor_identity_id)) scope_id_input else return error.InvalidProvider,
        .team => if (isUuid(scope_id_input)) scope_id_input else return error.InvalidProvider,
    };
    if (scope_kind == .instance) {
        if (!try self.isInstanceAdmin(actor_identity_id)) return error.InvalidProvider;
    } else if (scope_kind == .team and !try self.canManageTeam(scope_id.?, actor_identity_id)) {
        return error.InvalidProvider;
    }

    const id = try randomUuid(io);
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};
    var created_buffer: [24]u8 = undefined;
    const created_text = std.fmt.bufPrint(&created_buffer, "{d}", .{created_ms}) catch unreachable;
    const types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.text_type, self.text_type, self.text_type, self.text_type,
        self.int_type,
    };
    const insert = try connection.prepare(
        "INSERT INTO llm_providers (id, name, provider_kind, scope_kind, scope_id, configuration, credential_ref, created_by_identity_id, created_ms) " ++
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        &types,
        null,
    );
    const params = [_]quarry.Param{
        textParam(self.text_type, &id),
        textParam(self.text_type, name),
        textParam(self.text_type, provider_kind),
        textParam(self.text_type, @tagName(scope_kind)),
        nullableTextParam(self.text_type, scope_id),
        textParam(self.text_type, configuration),
        textParam(self.text_type, credential_ref),
        textParam(self.text_type, actor_identity_id),
        .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
    };
    var cursor = try connection.execute(insert, &params, null);
    try cursor.finish();

    const manager_rule: Rule = .{
        .resource_kind = "provider",
        .resource_id = &id,
        .principal_kind = .identity,
        .principal_id = actor_identity_id,
        .capability = .provider_manage,
        .effect = .allow,
    };
    const use_rule: Rule = .{
        .resource_kind = "provider",
        .resource_id = &id,
        .principal_kind = if (scope_kind == .team) .team else .identity,
        .principal_id = if (scope_kind == .team) scope_id.? else actor_identity_id,
        .capability = .provider_use,
        .effect = .allow,
    };
    const acl_types = [_]quarry.TypeId{
        self.text_type, self.text_type, self.text_type,
        self.text_type, self.text_type, self.text_type,
        self.int_type,
    };
    const acl_insert = try connection.prepare(
        "INSERT INTO acl_rules (id, resource_kind, resource_id, principal_kind, principal_id, capability, effect, created_by_identity_id, created_ms) " ++
            "VALUES ($1, 'provider', $2, $3, $4, $5, 'allow', $6, $7)",
        &acl_types,
        null,
    );
    for ([_]Rule{ manager_rule, use_rule }) |rule| {
        const rule_id = aclRuleId(rule);
        const acl_params = [_]quarry.Param{
            textParam(self.text_type, &rule_id),
            textParam(self.text_type, &id),
            textParam(self.text_type, @tagName(rule.principal_kind)),
            textParam(self.text_type, rule.principal_id),
            textParam(self.text_type, @tagName(rule.capability)),
            textParam(self.text_type, actor_identity_id),
            .{ .type_id = self.int_type, .format = .text, .bytes = created_text },
        };
        var acl_cursor = try connection.execute(acl_insert, &acl_params, null);
        try acl_cursor.finish();
    }
    try connection.commit();
    return id;
}

/// List only providers the identity is authorized to use or manage. No
/// credential material is returned, only its opaque reference.
pub fn list(
    self: *Database,
    arena: std.mem.Allocator,
    identity_id: []const u8,
) (quarry.Error || error{ UnexpectedResult, InvalidAclState })![]const LlmProvider {
    if (!isUuid(identity_id)) return &.{};
    const connection = try self.pool.acquire();
    var connection_held = true;
    defer if (connection_held) self.pool.release(connection);
    const statement = try connection.prepare(
        "SELECT id, name, provider_kind, scope_kind, scope_id, configuration, CAST(created_ms AS TEXT) " ++
            "FROM llm_providers ORDER BY scope_kind, scope_id, name, id",
        &.{},
        null,
    );
    var cursor = try connection.execute(statement, &.{}, null);
    var all: std.ArrayList(LlmProvider) = .empty;
    while (try cursor.next()) |row| {
        const id_text = row.get(0) orelse return error.UnexpectedResult;
        if (!isUuid(id_text)) return error.UnexpectedResult;
        var id: [36]u8 = undefined;
        @memcpy(&id, id_text);
        try all.append(arena, .{
            .id = id,
            .name = try arena.dupe(u8, row.get(1) orelse return error.UnexpectedResult),
            .provider_kind = try arena.dupe(u8, row.get(2) orelse return error.UnexpectedResult),
            .scope_kind = std.meta.stringToEnum(ProviderScope, row.get(3) orelse return error.UnexpectedResult) orelse return error.UnexpectedResult,
            .scope_id = if (row.get(4)) |value| try arena.dupe(u8, value) else null,
            .configuration = try arena.dupe(u8, row.get(5) orelse return error.UnexpectedResult),
            .has_credential = true,
            .is_default = false,
            .created_ms = integerColumn(row, 6) orelse return error.UnexpectedResult,
        });
    }
    try cursor.finish();
    self.pool.release(connection);
    connection_held = false;
    for (all.items, 0..) |*provider, index| {
        provider.is_default = true;
        for (all.items, 0..) |other, other_index| {
            if (index == other_index or provider.scope_kind != other.scope_kind or
                !std.mem.eql(u8, provider.scope_id orelse "", other.scope_id orelse "")) continue;
            if (other.created_ms > provider.created_ms or
                (other.created_ms == provider.created_ms and std.mem.order(u8, &other.id, &provider.id) == .gt))
            {
                provider.is_default = false;
                break;
            }
        }
    }
    var visible: std.ArrayList(LlmProvider) = .empty;
    for (all.items) |provider| {
        if (try self.authorize(identity_id, "provider", &provider.id, .provider_use) or
            try self.authorize(identity_id, "provider", &provider.id, .provider_manage))
            try visible.append(arena, provider);
    }
    return visible.items;
}

pub fn default(
    self: *Database,
    arena: std.mem.Allocator,
    identity_id: []const u8,
) (quarry.Error || error{ UnexpectedResult, InvalidAclState })!?LlmProvider {
    const providers = try self.listLlmProviders(arena, identity_id);
    var selected: ?LlmProvider = null;
    for (providers) |provider| {
        if (!provider.is_default) continue;
        const rank: u8 = switch (provider.scope_kind) {
            .user => 0,
            .team => 1,
            .instance => 2,
        };
        const selected_rank: u8 = if (selected) |current| switch (current.scope_kind) {
            .user => 0,
            .team => 1,
            .instance => 2,
        } else 255;
        if (rank < selected_rank or
            (rank == selected_rank and rank == 1 and std.mem.order(u8, provider.scope_id orelse "", selected.?.scope_id orelse "") == .lt))
            selected = provider;
    }
    return selected;
}

/// Resolve a provider's credential reference only after the caller has
/// selected an authorized provider. Public provider listings never expose it.
pub fn credentialRef(
    self: *Database,
    arena: std.mem.Allocator,
    provider_id: []const u8,
) (quarry.Error || error{ InvalidProvider, UnexpectedResult })![]const u8 {
    if (!isUuid(provider_id)) return error.InvalidProvider;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    const types = [_]quarry.TypeId{self.text_type};
    const statement = try connection.prepare(
        "SELECT credential_ref FROM llm_providers WHERE id = $1",
        &types,
        null,
    );
    const params = [_]quarry.Param{textParam(self.text_type, provider_id)};
    var cursor = try connection.execute(statement, &params, null);
    const row = (try cursor.next()) orelse return error.InvalidProvider;
    const reference = try arena.dupe(u8, row.get(0) orelse return error.UnexpectedResult);
    if (try cursor.next() != null) return error.UnexpectedResult;
    try cursor.finish();
    return reference;
}

pub fn remove(
    self: *Database,
    actor_identity_id: []const u8,
    provider_id: []const u8,
) (quarry.Error || error{ InvalidProvider, InvalidAclState, NotProviderManager, UnexpectedResult })!bool {
    if (!isUuid(provider_id)) return error.InvalidProvider;
    if (!try self.authorize(actor_identity_id, "provider", provider_id, .provider_manage)) return error.NotProviderManager;
    const connection = try self.pool.acquire();
    defer self.pool.release(connection);
    try connection.begin(.read_committed);
    errdefer connection.rollback() catch {};
    const types = [_]quarry.TypeId{self.text_type};
    const delete_rules = try connection.prepare("DELETE FROM acl_rules WHERE resource_kind = 'provider' AND resource_id = $1", &types, null);
    const params = [_]quarry.Param{textParam(self.text_type, provider_id)};
    var rules_cursor = try connection.execute(delete_rules, &params, null);
    try rules_cursor.finish();
    const delete_provider = try connection.prepare("DELETE FROM llm_providers WHERE id = $1", &types, null);
    var provider_cursor = try connection.execute(delete_provider, &params, null);
    try provider_cursor.finish();
    const removed = (provider_cursor.rowsAffected() orelse return error.UnexpectedResult) == 1;
    try connection.commit();
    return removed;
}
