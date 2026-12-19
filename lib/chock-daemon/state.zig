//! Persistent multi-user state owned by `chock daemon`.
//!
//! Session transcripts remain Chock logs: they are ordered, hash chained, and
//! already replayable. SQL holds the facts a log cannot own by itself: external
//! identities, who may enter a session, and which machine currently executes
//! it.

const std = @import("std");
const quarry = @import("quarry");

const sql = @import("state/sql.zig");
const providers = @import("state/providers.zig");
const oidc = @import("state/oidc.zig");
const accounts = @import("state/accounts.zig");
const teams = @import("state/teams.zig");
const acl = @import("state/acl.zig");
const logins = @import("state/logins.zig");
const projects = @import("state/projects.zig");
const sessions = @import("state/sessions.zig");
const schema = @import("state/schema.zig");

pub const schema_v1 = schema.schema_v1;
pub const initialize = schema.initialize;

pub const textParam = sql.textParam;
pub const nullableTextParam = sql.nullableTextParam;
pub const integerColumn = sql.integerColumn;
pub const randomUuid = sql.randomUuid;
pub const uuidText = sql.uuidText;
pub const isUuid = sql.isUuid;
pub const validSessionToken = sql.validSessionToken;
pub const hexDigest = sql.hexDigest;

pub const Provider = oidc.Provider;
pub const RoleDecision = oidc.RoleDecision;
pub const Oidc = oidc.Oidc;
pub const isSecureWebBaseUrl = oidc.isSecureWebBaseUrl;
pub const isWebBaseUrl = oidc.isWebBaseUrl;
pub const oidcAuthorizationUrl = oidc.authorizationUrl;
pub const oidcExchangeCode = oidc.exchangeCode;
pub const verifyOidcIdToken = oidc.verifyIdToken;

pub const SessionPlacement = enum { client, daemon };
pub const SessionHostLease = struct { generation: u64, expires_ms: i64 };
pub const MemberRole = enum { owner, editor, viewer };
pub const TeamRole = enum { owner, manager, member };
pub const ProviderScope = enum { instance, user, team };
pub const PrincipalKind = enum { everyone, identity, team };
pub const Effect = enum { allow, deny };

pub const Capability = enum {
    team_manage,
    project_view,
    project_manage,
    session_view,
    session_prompt,
    session_approve,
    session_share,
    provider_use,
    provider_manage,
};

pub const Rule = struct {
    resource_kind: []const u8,
    resource_id: []const u8,
    principal_kind: PrincipalKind,
    principal_id: []const u8 = "",
    capability: Capability,
    effect: Effect,
};

pub const AclRecord = struct {
    id: [36]u8,
    rule: Rule,
};

pub const Actor = struct {
    identity_id: []const u8,
    team_ids: []const []const u8 = &.{},
    instance_admin: bool = false,
};

/// Durable account row produced only after the caller has verified an OIDC
/// ID token. IDs are random UUIDs; the issuer and subject remain the unique
/// external key and are never reconstructed from an email address.
pub const Identity = struct {
    id: [36]u8,
    instance_role: []const u8,
};

pub const LocalAccount = struct {
    username: []const u8,
    password: []const u8,
};

pub const LoginSession = struct {
    /// Opaque bearer for an HttpOnly cookie. The database stores only its hash.
    token: [43]u8,
    expires_ms: i64,
};

pub const SessionIdentity = struct {
    id: [36]u8,
    instance_role: []const u8,
    /// Non-empty only for a bearer restricted to this one client-hosted
    /// session. Kept inline so resolving a credential adds no owned slice.
    worker_session: [128]u8 = undefined,
    worker_session_len: u8 = 0,

    pub fn workerScope(self: *const SessionIdentity) ?[]const u8 {
        if (self.worker_session_len == 0) return null;
        return self.worker_session[0..self.worker_session_len];
    }
};

pub const Project = struct {
    id: [36]u8,
    name: []const u8,
    root: []const u8,
    source_kind: []const u8,
    source_locator: []const u8,
    status: []const u8,
};

pub const SessionMember = struct {
    identity_id: []const u8,
    role: MemberRole,
};

pub const SessionPerson = struct {
    identity_id: []const u8,
    display_name: []const u8 = "",
    email: []const u8 = "",
    role: ?MemberRole = null,
};

pub const SessionPresence = struct {
    identity_id: []const u8,
    display_name: []const u8 = "",
    last_seen_ms: i64,
};

pub const session_presence_ttl_ms: i64 = 60_000;

pub const Team = struct {
    id: [36]u8,
    name: []const u8,
    role: TeamRole,
};

/// Invitation metadata is safe to list: it contains no bearer or token digest.
pub const TeamInvitation = struct {
    id: [36]u8,
    role: TeamRole,
    created_ms: i64,
    expires_ms: i64,
    revoked: bool,
    redeemed: bool,
    expired: bool,
};

pub const CreatedTeamInvitation = struct {
    id: [36]u8,
    token: [43]u8,
    expires_ms: i64,
};

pub const TeamPerson = struct {
    identity_id: []const u8,
    display_name: []const u8 = "",
    email: []const u8 = "",
    role: ?TeamRole = null,
};

pub const DirectoryPerson = struct {
    identity_id: []const u8,
    display_name: []const u8 = "",
    email: []const u8 = "",
    instance_role: []const u8,
    local_account: bool = false,
    local_account_disabled: bool = false,
};

pub const InstanceTeamExport = struct {
    id: []const u8,
    name: []const u8,
    created_by_identity_id: []const u8,
    created_ms: i64,
};

pub const InstanceTeamMemberExport = struct {
    team_id: []const u8,
    identity_id: []const u8,
    role: []const u8,
    added_ms: i64,
};

/// Invitation export includes lifecycle metadata only, never the invitation
/// bearer or its stored digest.
pub const InstanceInvitationExport = struct {
    id: []const u8,
    team_id: []const u8,
    role: []const u8,
    created_by_identity_id: []const u8,
    created_ms: i64,
    expires_ms: i64,
    revoked_ms: ?i64,
    redeemed_by_identity_id: ?[]const u8,
    redeemed_ms: ?i64,
};

pub const InstanceSessionMemberExport = struct {
    session_id: []const u8,
    identity_id: []const u8,
    role: []const u8,
    added_by_identity_id: []const u8,
    added_ms: i64,
};

pub const InstanceAclExport = struct {
    id: []const u8,
    resource_kind: []const u8,
    resource_id: []const u8,
    principal_kind: []const u8,
    principal_id: ?[]const u8,
    capability: []const u8,
    effect: []const u8,
    created_by_identity_id: []const u8,
    created_ms: i64,
};

pub const InstanceAccessExport = struct {
    teams: []const InstanceTeamExport,
    team_members: []const InstanceTeamMemberExport,
    invitations: []const InstanceInvitationExport,
    session_members: []const InstanceSessionMemberExport,
    acl_rules: []const InstanceAclExport,
};

/// A provider record contains non-secret configuration and a reference to a
/// separately managed credential. Credential material never enters Quarry.
pub const LlmProvider = struct {
    id: [36]u8,
    name: []const u8,
    provider_kind: []const u8,
    scope_kind: ProviderScope,
    scope_id: ?[]const u8,
    configuration: []const u8,
    has_credential: bool,
    is_default: bool,
    created_ms: i64,
};

/// from depending on a particular SQL driver.
pub const Database = struct {
    gpa: std.mem.Allocator,
    pool: *quarry.Pool,
    text_type: quarry.TypeId,
    int_type: quarry.TypeId,

    pub const LocalSetupState = enum { available, local, configured_elsewhere };

    /// Report whether first-run service configuration is still available.
    /// Existing OIDC identities also close local setup, preventing a mixed
    /// authentication mode from being enabled by a later request.
    pub fn localSetupState(self: *Database) (quarry.Error || error{UnexpectedResult})!LocalSetupState {
        const connection = try self.pool.acquire();
        defer self.pool.release(connection);
        var cursor = try connection.exec(
            "SELECT (SELECT auth_mode FROM service_config WHERE id = 1), EXISTS (SELECT 1 FROM identities LIMIT 1)",
            null,
        );
        defer cursor.finish() catch {};
        const row = (try cursor.next()) orelse return error.UnexpectedResult;
        if (row.get(0)) |auth_mode| {
            if (std.mem.eql(u8, auth_mode, "local")) return .local;
            return .configured_elsewhere;
        }
        const has_identity = row.get(1) orelse return error.UnexpectedResult;
        return if (std.mem.eql(u8, has_identity, "t") or std.mem.eql(u8, has_identity, "1"))
            .configured_elsewhere
        else
            .available;
    }

    /// How the pool behind a database is sized and waited on. The values are the
    /// ones `chock daemon` used before they could be given, so a caller that
    /// passes `.{}` gets what the command line has always had.
    pub const OpenOptions = struct {
        pool_min: usize = 1,
        pool_max: usize = 10,
        idle_timeout_ms: u64 = 5 * std.time.ms_per_min,
        acquire_timeout_ms: u64 = 5 * std.time.ms_per_s,
    };

    pub fn open(
        gpa: std.mem.Allocator,
        io: std.Io,
        url: []const u8,
        environ: *const std.process.Environ.Map,
        now_ms: i64,
        options: OpenOptions,
    ) (quarry.Error || error{UnsupportedDatabaseScheme})!Database {
        const parameter_types = sql.parameterTypes(url) orelse return error.UnsupportedDatabaseScheme;
        const pool = try quarry.Pool.init(gpa, io, url, .{ .environ = environ }, .{
            .min = options.pool_min,
            .max = options.pool_max,
            .idle_timeout_ms = options.idle_timeout_ms,
            .acquire_timeout_ms = options.acquire_timeout_ms,
        });
        errdefer pool.deinit();
        const connection = try pool.acquire();
        defer pool.release(connection);
        if (std.mem.startsWith(u8, url, "sqlite:")) {
            // Quarry's embedded SQLite image keeps sqlite_schema on page 1.
            // Chock's normalized multi-user schema exceeds a 4 KiB catalog
            // page, so select an 8 KiB page size before the first migration.
            var page_size = try connection.exec("PRAGMA page_size = 8192", null);
            try page_size.finish();
        }
        try initialize(connection, now_ms);
        return .{
            .gpa = gpa,
            .pool = pool,
            .text_type = parameter_types.text,
            .int_type = parameter_types.int,
        };
    }

    pub fn close(self: *Database) void {
        self.pool.deinit();
        self.* = undefined;
    }

    pub fn ping(self: *Database) quarry.Error!void {
        const connection = try self.pool.acquire();
        defer self.pool.release(connection);
        return connection.ping();
    }

    /// Local accounts and the identity a sign-in resolves to.
    pub const resolveIdentity = accounts.resolveIdentity;
    pub const createInitialLocalAdmin = accounts.createInitialLocalAdmin;
    pub const authenticateLocalAccount = accounts.authenticateLocalAccount;
    pub const createLocalAccount = accounts.createLocalAccount;
    pub const resetLocalAccountPassword = accounts.resetLocalAccountPassword;
    pub const changeLocalAccountPassword = accounts.changeLocalAccountPassword;
    pub const setLocalAccountDisabled = accounts.setLocalAccountDisabled;
    pub const isInstanceAdmin = accounts.isInstanceAdmin;
    pub const exportInstanceAccess = accounts.exportInstanceAccess;
    pub const listPeople = accounts.listPeople;
    pub const setInstanceAdmin = accounts.setInstanceAdmin;

    /// Teams, their invitations, and who belongs to one.
    pub const createTeam = teams.createTeam;
    pub const createTeamInvitation = teams.createTeamInvitation;
    pub const redeemTeamInvitation = teams.redeemTeamInvitation;
    pub const listTeamInvitations = teams.listTeamInvitations;
    pub const revokeTeamInvitation = teams.revokeTeamInvitation;
    pub const canManageTeam = teams.canManageTeam;
    pub const listTeams = teams.listTeams;
    pub const setTeamMember = teams.setTeamMember;
    pub const removeTeamMember = teams.removeTeamMember;
    pub const listTeamPeople = teams.listTeamPeople;

    /// The LLM providers an instance, a team, or one person configures.
    pub const createLlmProvider = providers.create;
    pub const listLlmProviders = providers.list;
    pub const defaultLlmProvider = providers.default;
    pub const llmProviderCredentialRef = providers.credentialRef;
    pub const removeLlmProvider = providers.remove;

    /// The access control list.
    pub const authorize = acl.authorize;
    pub const listAclRules = acl.listAclRules;
    pub const setAclRule = acl.setAclRule;
    pub const removeAclRule = acl.removeAclRule;

    /// Login sessions and what a token may reach.
    pub const createLoginSession = logins.createLoginSession;
    pub const createWorkerLoginSession = logins.createWorkerLoginSession;
    pub const resolveLoginSession = logins.resolveLoginSession;
    pub const revokeLoginSession = logins.revokeLoginSession;
    pub const revokeIdentitySessions = logins.revokeIdentitySessions;
    pub const authorizeLoginSession = logins.authorizeLoginSession;
    pub const authorizeSession = logins.authorizeSession;

    /// The projects a daemon knows.
    pub const registerLocalProject = projects.registerLocalProject;
    pub const registerGitProject = projects.registerGitProject;
    pub const listProjects = projects.listProjects;
    pub const setProjectArchived = projects.setProjectArchived;
    pub const projectAcceptsNewSessions = projects.projectAcceptsNewSessions;

    /// Session records: who owns one, which machine runs it, who may watch.
    pub const registerSession = sessions.registerSession;
    pub const unregisterSession = sessions.unregisterSession;
    pub const sessionBelongsToProject = sessions.sessionBelongsToProject;
    pub const sessionPlacement = sessions.sessionPlacement;
    pub const isClientSessionOwner = sessions.isClientSessionOwner;
    pub const beginClientTurn = sessions.beginClientTurn;
    pub const finishClientTurn = sessions.finishClientTurn;
    pub const finishClientTurnAndFenceHost = sessions.finishClientTurnAndFenceHost;
    pub const clientTurnActive = sessions.clientTurnActive;
    pub const projectRootForSession = sessions.projectRootForSession;
    pub const claimSessionHost = sessions.claimSessionHost;
    pub const releaseSessionHost = sessions.releaseSessionHost;
    pub const sessionHostMatches = sessions.sessionHostMatches;
    pub const setSessionMember = sessions.setSessionMember;
    pub const removeSessionMember = sessions.removeSessionMember;
    pub const listSessionMembers = sessions.listSessionMembers;
    pub const listSessionPeople = sessions.listSessionPeople;
    pub const touchSessionPresence = sessions.touchSessionPresence;
    pub const listSessionPresence = sessions.listSessionPresence;
};

test "Database owns a ready connection" {
    var server = try quarry.sqlite.testing.Server.start(std.testing.allocator, std.testing.io, .{});
    defer server.deinit();
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var database = try Database.open(std.testing.allocator, std.testing.io, server.url, &env, 42, .{});
    defer database.close();
    try database.ping();
}

// Quarry's isolated PostgreSQL server makes this test self-contained when
// native PostgreSQL tools are installed, and it skips otherwise.
test "PostgreSQL persists identities teams shared sessions and revocation" {
    const gpa = std.testing.allocator;
    var server = quarry.postgres.testing.Server.start(gpa, std.testing.io, .{}) catch |err| switch (err) {
        error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    const database_url = server.url;
    var database = try Database.open(gpa, std.testing.io, database_url, &environ, 1, .{});
    defer database.close();
    const now_ms = std.Io.Timestamp.now(std.testing.io, .real).toMilliseconds();
    const issuer = try std.fmt.allocPrint(gpa, "https://id.example/postgres-test-{d}", .{now_ms});
    defer gpa.free(issuer);
    const admin = try database.resolveIdentity(gpa, std.testing.io, issuer, .{
        .subject = "admin",
        .email = "admin@example.test",
        .payload = "{}",
    }, "Admin", .admin, now_ms);
    defer gpa.free(admin.instance_role);
    const member = try database.resolveIdentity(gpa, std.testing.io, issuer, .{
        .subject = "member",
        .email = "member@example.test",
        .payload = "{}",
    }, "Member", .keep, now_ms + 1);
    defer gpa.free(member.instance_role);

    const team_id = try database.createTeam(std.testing.io, &admin.id, "PostgreSQL team", now_ms + 2);
    try database.setTeamMember(&team_id, &admin.id, &member.id, .member, now_ms + 3);
    var people_arena = std.heap.ArenaAllocator.init(gpa);
    defer people_arena.deinit();
    const people = try database.listTeamPeople(people_arena.allocator(), &team_id, &admin.id);
    try std.testing.expectEqual(@as(usize, 2), people.len);
    const directory = try database.listPeople(people_arena.allocator(), &admin.id);
    try std.testing.expectEqual(@as(usize, 2), directory.len);

    const root = try std.fmt.allocPrint(gpa, "/tmp/chock-postgres-{d}", .{now_ms});
    defer gpa.free(root);
    _ = try database.registerLocalProject(std.testing.io, &admin.id, "PostgreSQL project", root, now_ms + 4);
    var session_buffer: [32]u8 = undefined;
    const session_id = try std.fmt.bufPrint(&session_buffer, "pg{d}", .{now_ms});
    try database.registerSession(&admin.id, root, session_id, .client, now_ms + 5);
    try database.setSessionMember(session_id, &admin.id, &member.id, .viewer, now_ms + 6);
    try std.testing.expect(try database.authorizeSession(&member.id, session_id, .session_view));
    try std.testing.expect(!try database.authorizeSession(&member.id, session_id, .session_prompt));

    const login = try database.createLoginSession(std.testing.io, &member.id, now_ms + 7, now_ms + 60_007);
    const resolved = (try database.resolveLoginSession(gpa, &login.token, now_ms + 8)).?;
    defer gpa.free(resolved.instance_role);
    try std.testing.expectEqualStrings(&member.id, &resolved.id);
    try database.revokeLoginSession(&login.token, now_ms + 9);
    try std.testing.expect((try database.resolveLoginSession(gpa, &login.token, now_ms + 10)) == null);
}

test {
    std.testing.refAllDecls(@This());
}
