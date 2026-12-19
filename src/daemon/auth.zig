//! Who a request is, and what they may be. The local sign-in, the OIDC
//! exchange, the people and teams an instance holds, and the rules above them.

const std = @import("std");
const oauth = @import("oauth-core");
const control = @import("chock-proto").control;
const daemon_state = @import("chock-daemon").state;

const oidc_transport = @import("../oidc_transport.zig");
const service_oidc_config = @import("../service_oidc_config.zig");
const telemetry = @import("chock-telemetry");
const daemon_cmd = @import("../daemon.zig");
const Daemon = daemon_cmd.Daemon;
const PendingOidcAttempt = daemon_cmd.PendingOidcAttempt;
const LocalCredentials = daemon_cmd.LocalCredentials;
const OidcBeginInput = daemon_cmd.OidcBeginInput;
const OidcExchangeInput = daemon_cmd.OidcExchangeInput;
const OidcSetupInput = daemon_cmd.OidcSetupInput;
const TeamCreateInput = daemon_cmd.TeamCreateInput;
const TeamInvitationCreateReply = daemon_cmd.TeamInvitationCreateReply;
const evictOidcSlot = daemon_cmd.evictOidcSlot;
const fail = daemon_cmd.fail;
const say = daemon_cmd.say;
const login_session_ms = daemon_cmd.login_session_ms;
const max_oidc_callback_url = daemon_cmd.max_oidc_callback_url;
const max_pending_oidc_anonymous = daemon_cmd.max_pending_oidc_anonymous;
const max_pending_oidc_attempts = daemon_cmd.max_pending_oidc_attempts;
const max_pending_oidc_per_client = daemon_cmd.max_pending_oidc_per_client;
const oidc_attempt_seconds = daemon_cmd.oidc_attempt_seconds;
const team_invitation_lifetime_ms = daemon_cmd.team_invitation_lifetime_ms;

const testing = std.testing;

pub const AuthAssertion = struct {
    issuer: []const u8,
    subject: []const u8,
    email: ?[]const u8 = null,
    display_name: ?[]const u8 = null,
    /// The values the configured admin claim held in the verified ID token.
    claim_values: []const []const u8 = &.{},
};

pub fn cloneOidcConfig(gpa: std.mem.Allocator, input: service_oidc_config.Config) !service_oidc_config.Config {
    var owned: service_oidc_config.Config = .{
        .provider = input.provider,
        .issuer = try gpa.dupe(u8, input.issuer),
        .discovery_url = null,
        .client_id = "",
        .client_secret = null,
        .admin_subject = "",
    };
    errdefer owned.deinit(gpa);
    owned.discovery_url = if (input.discovery_url) |url| try gpa.dupe(u8, url) else null;
    owned.client_id = try gpa.dupe(u8, input.client_id);
    owned.client_secret = if (input.client_secret) |secret| try gpa.dupe(u8, secret) else null;
    owned.admin_subject = try gpa.dupe(u8, input.admin_subject);
    owned.admin_claim = if (input.admin_claim) |claim| try gpa.dupe(u8, claim) else null;
    owned.admin_values = try service_oidc_config.dupeValues(gpa, input.admin_values);
    owned.session_max_age = input.session_max_age;
    return owned;
}

pub fn handleAuthStatus(daemon: *Daemon, writer: *std.Io.Writer) void {
    if (daemon.oidc != null) {
        writer.writeAll(control.ok_prefix ++ "oidc\n") catch {};
        return;
    }
    const database = if (daemon.database) |*value| value else {
        writer.writeAll(control.ok_prefix ++ "single-user\n") catch {};
        return;
    };
    const state = database.localSetupState() catch {
        fail(writer, "the authentication state could not be read");
        return;
    };
    if (state == .available) {
        writer.writeAll(control.ok_prefix ++ "setup-required\n") catch {};
    } else if (state == .local) {
        writer.writeAll(control.ok_prefix ++ "local\n") catch {};
    } else {
        writer.writeAll(control.ok_prefix ++ "configured\n") catch {};
    }
}

pub fn handleAuthOidcSetup(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.AuthOidcSetup,
) void {
    daemon.oidc_mutex.lockUncancelable(daemon.io);
    defer daemon.oidc_mutex.unlock(daemon.io);
    if (daemon.oidc != null or daemon.oidc_config_path.len == 0) {
        fail(writer, "OIDC setup is already configured or unavailable");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "service authentication requires a database");
        return;
    };
    const setup_state = database.localSetupState() catch {
        fail(writer, "the service setup state could not be read");
        return;
    };
    if (setup_state != .available) {
        fail(writer, "initial service setup has already been completed");
        return;
    }

    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.configuration) catch {
        fail(writer, "the OIDC configuration was malformed");
        return;
    };
    if (decoded_len > service_oidc_config.max_config_bytes) {
        fail(writer, "the OIDC configuration is too large");
        return;
    }
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the OIDC configuration could not be read");
        return;
    };
    decoder.decode(decoded, one.configuration) catch {
        fail(writer, "the OIDC configuration was malformed");
        return;
    };
    const input = std.json.parseFromSliceLeaky(OidcSetupInput, arena, decoded, .{}) catch {
        fail(writer, "the OIDC configuration was malformed");
        return;
    };
    input.validate() catch {
        fail(writer, "the OIDC configuration was invalid");
        return;
    };
    const config: daemon_state.Oidc = .{
        .provider = input.provider,
        .issuer = input.issuer,
        .client_id = input.client_id,
        .client_secret = input.client_secret,
        .discovery_url = input.discovery_url,
        .admin_claim = input.admin_claim,
        .admin_values = input.admin_values,
        .session_max_age = input.session_max_age,
    };
    var transport = oidc_transport.init(daemon.io, daemon.env.get("SSL_CERT_FILE"));
    const metadata = config.discover(daemon.arena, transport.transport()) catch {
        fail(writer, "OIDC discovery failed or returned a different issuer");
        return;
    };
    const owned = cloneOidcConfig(daemon.gpa, input) catch {
        fail(writer, "the OIDC configuration could not be retained");
        return;
    };
    service_oidc_config.save(daemon.gpa, daemon.io, daemon.oidc_config_path, input) catch {
        var uncommitted = owned;
        uncommitted.deinit(daemon.gpa);
        fail(writer, "the private OIDC configuration could not be saved");
        return;
    };
    daemon.persisted_oidc_config = owned;
    daemon.oidc = .{
        .provider = owned.provider,
        .issuer = owned.issuer,
        .client_id = owned.client_id,
        .client_secret = owned.client_secret,
        .discovery_url = owned.discovery_url,
        .admin_claim = owned.admin_claim,
        .admin_values = owned.admin_values,
        .session_max_age = owned.session_max_age,
    };
    daemon.oidc_admin_subject = owned.admin_subject;
    daemon.oidc_metadata = metadata;
    writer.writeAll(control.ok_prefix ++ "configured\n") catch {};
}

pub fn handleAuthLocal(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.AuthLocalCredentials,
    setup: bool,
) void {
    if (setup) daemon.oidc_mutex.lockUncancelable(daemon.io);
    defer if (setup) daemon.oidc_mutex.unlock(daemon.io);
    if (daemon.oidc != null) {
        fail(writer, "local authentication is disabled when OIDC is configured");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the service database is not available");
        return;
    };
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.credentials) catch {
        fail(writer, "the local credentials were malformed");
        return;
    };
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the local credentials could not be read");
        return;
    };
    decoder.decode(decoded, one.credentials) catch {
        fail(writer, "the local credentials were malformed");
        return;
    };
    const credentials = std.json.parseFromSliceLeaky(LocalCredentials, arena, decoded, .{}) catch {
        fail(writer, "the local credentials were malformed");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const identity = if (setup)
        database.createInitialLocalAdmin(daemon.gpa, daemon.io, credentials.username, credentials.password, now_ms) catch {
            fail(writer, "initial account setup was refused");
            return;
        }
    else
        (database.authenticateLocalAccount(daemon.gpa, daemon.io, credentials.username, credentials.password) catch {
            fail(writer, "account authentication failed");
            return;
        }) orelse {
            fail(writer, "account authentication failed");
            return;
        };
    defer daemon.gpa.free(identity.instance_role);
    const expires_ms = std.math.add(i64, now_ms, login_session_ms) catch {
        fail(writer, "the login session expiry overflowed");
        return;
    };
    const session = database.createLoginSession(daemon.io, &identity.id, now_ms, expires_ms) catch {
        fail(writer, "the login session could not be created");
        return;
    };
    telemetry.event("chock.auth.login.succeeded", .info, &.{.{
        .key = "auth.mode",
        .value = .{ .string = "local" },
    }});
    writer.print(control.ok_prefix ++ "{s}\t{s}\t{s}\t{d}\n", .{
        &identity.id, identity.instance_role, &session.token, session.expires_ms,
    }) catch {};
}

pub fn handleAuthOidcBegin(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.AuthOidcBegin,
    peer: ?std.posix.uid_t,
) void {
    const oidc = daemon.oidc orelse {
        fail(writer, "the daemon has no OIDC provider configured");
        return;
    };
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.input) catch {
        fail(writer, "the OIDC setup was malformed");
        return;
    };
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the OIDC setup could not be read");
        return;
    };
    decoder.decode(decoded, one.input) catch {
        fail(writer, "the OIDC setup was malformed");
        return;
    };
    const input = std.json.parseFromSliceLeaky(OidcBeginInput, arena, decoded, .{}) catch {
        fail(writer, "the OIDC setup was malformed");
        return;
    };
    if (input.redirect_uri.len == 0 or input.redirect_uri.len > max_oidc_callback_url or
        !daemon_state.isWebBaseUrl(input.redirect_uri, input.allow_http) or
        std.mem.indexOfAny(u8, input.redirect_uri, "\t\r\n\x00") != null)
    {
        fail(writer, "the OIDC redirect URI was invalid");
        return;
    }

    var attempt = oauth.Attempt.init(daemon.io);
    defer attempt.wipe();
    const metadata = daemon.oidc_metadata orelse {
        fail(writer, "OIDC metadata is not available");
        return;
    };
    const url = daemon_state.oidcAuthorizationUrl(oidc, arena, metadata, &attempt, input.redirect_uri) catch {
        fail(writer, "the OIDC authorization URL could not be created");
        return;
    };

    // A valid login session proves the caller is signed in already. Nobody can forge one by flooding.
    const credentialed = input.token.len > 0 and hasLoginSession(daemon, arena, input.token);
    const now = std.Io.Clock.real.now(daemon.io).toSeconds();
    daemon.oidc_mutex.lockUncancelable(daemon.io);
    defer daemon.oidc_mutex.unlock(daemon.io);
    // The gateway names the browser it serves. Only an owner socket reaches this verb, so the daemon trusts that name, and a peer without one is keyed by its uid.
    const peer_uid = peer orelse std.math.maxInt(std.posix.uid_t);
    const client = if (input.client.len > 0)
        std.hash.Wyhash.hash(1, input.client)
    else
        std.hash.Wyhash.hash(2, std.mem.asBytes(&peer_uid));
    const index = claimOidcSlot(daemon, now, client, credentialed) orelse {
        fail(writer, "too many sign-in attempts are pending");
        return;
    };
    var pending: PendingOidcAttempt = .{
        .attempt = attempt,
        .expires = now + oidc_attempt_seconds,
        .callback_url = @splat(0),
        .callback_url_len = input.redirect_uri.len,
        .client = client,
        .credentialed = credentialed,
    };
    @memcpy(pending.callback_url[0..input.redirect_uri.len], input.redirect_uri);
    daemon.pending_oidc[index] = pending;
    writer.print(control.ok_prefix ++ "{s}\t{s}\n", .{ url, &attempt.state }) catch {};
}

pub fn hasLoginSession(daemon: *Daemon, arena: std.mem.Allocator, token: []const u8) bool {
    const database = if (daemon.database) |*value| value else return false;
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const found = database.resolveLoginSession(arena, token, now_ms) catch return false;
    const session = found orelse return false;
    arena.free(session.instance_role);
    return true;
}

/// Picks a free slot for a new sign-in attempt, or null. The caller holds `oidc_mutex`.
/// An attempt without a login session may fill `max_pending_oidc_anonymous` slots, so the rest stay free for one with a session.
pub fn claimOidcSlot(daemon: *Daemon, now: i64, client: u64, credentialed: bool) ?usize {
    var available: ?usize = null;
    var held: usize = 0;
    var anonymous: usize = 0;
    var oldest: ?usize = null;
    var oldest_any: ?usize = null;
    for (&daemon.pending_oidc, 0..) |*entry, index| {
        if (entry.* != null and entry.*.?.expires <= now) {
            entry.*.?.wipe();
            entry.* = null;
        }
        const pending = entry.* orelse {
            if (available == null) available = index;
            continue;
        };
        if (pending.credentialed) continue;
        anonymous += 1;
        if (oldest_any == null or pending.expires < daemon.pending_oidc[oldest_any.?].?.expires) oldest_any = index;
        if (pending.client != client) continue;
        held += 1;
        if (oldest == null or pending.expires < daemon.pending_oidc[oldest.?].?.expires) oldest = index;
    }
    if (credentialed) return available orelse evictOidcSlot(daemon, oldest_any);
    if (held >= max_pending_oidc_per_client) return evictOidcSlot(daemon, oldest);
    if (anonymous >= max_pending_oidc_anonymous) return evictOidcSlot(daemon, oldest_any);
    return available orelse evictOidcSlot(daemon, oldest_any);
}

/// Provider credentials, OAuth attempts, and tokens stay inside the daemon.
/// The gateway forwards only the callback request target and its state cookie.
pub fn handleAuthOidcExchange(
    daemon: *Daemon,
    arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    one: control.Request.AuthOidcExchange,
) void {
    const oidc = daemon.oidc orelse {
        fail(writer, "the daemon has no OIDC provider configured");
        return;
    };
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(one.exchange) catch {
        fail(writer, "the OIDC callback was malformed");
        return;
    };
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the OIDC callback could not be read");
        return;
    };
    decoder.decode(decoded, one.exchange) catch {
        fail(writer, "the OIDC callback was malformed");
        return;
    };
    const input = std.json.parseFromSliceLeaky(OidcExchangeInput, arena, decoded, .{}) catch {
        fail(writer, "the OIDC callback was malformed");
        return;
    };
    if (input.target.len == 0 or input.target.len > 8192 or input.cookie_state.len != oauth.pkce.state_len or
        std.mem.indexOfAny(u8, input.target, "\r\n\x00") != null)
    {
        fail(writer, "the OIDC callback was invalid");
        return;
    }

    const now = std.Io.Clock.real.now(daemon.io).toSeconds();
    var pending_attempt: ?PendingOidcAttempt = null;
    daemon.oidc_mutex.lockUncancelable(daemon.io);
    for (&daemon.pending_oidc) |*entry| {
        if (entry.*) |*pending| {
            if (pending.expires > now and std.crypto.timing_safe.eql(
                [oauth.pkce.state_len]u8,
                pending.attempt.state,
                input.cookie_state[0..oauth.pkce.state_len].*,
            )) {
                pending_attempt = pending.*;
                pending.wipe();
                entry.* = null;
                break;
            }
        }
    }
    daemon.oidc_mutex.unlock(daemon.io);
    var pending = pending_attempt orelse {
        fail(writer, "the OIDC sign-in attempt is invalid or expired");
        return;
    };
    defer pending.wipe();

    const callback = oauth.parseCallback(arena, input.target, "/auth/callback", &pending.attempt) catch {
        fail(writer, "the OIDC callback state or code was invalid");
        return;
    };

    var transport = oidc_transport.init(daemon.io, daemon.env.get("SSL_CERT_FILE"));
    const metadata = daemon.oidc_metadata orelse {
        fail(writer, "OIDC metadata is not available");
        return;
    };
    var tokens = daemon_state.oidcExchangeCode(
        oidc,
        daemon.gpa,
        transport.transport(),
        metadata,
        callback.code(),
        &pending.attempt,
        pending.callback_url[0..pending.callback_url_len],
    ) catch {
        fail(writer, "the OIDC token exchange failed");
        return;
    };
    defer tokens.deinit();
    const id_token = tokens.value().id_token orelse {
        fail(writer, "the identity provider returned no ID token");
        return;
    };
    const now_seconds = std.Io.Clock.real.now(daemon.io).toSeconds();
    const verified = daemon_state.verifyOidcIdToken(
        oidc,
        arena,
        transport.transport(),
        metadata,
        id_token,
        &pending.attempt,
        now_seconds,
    ) catch {
        fail(writer, "the OIDC ID token could not be verified");
        return;
    };
    const Profile = struct { name: ?[]const u8 = null };
    const profile = std.json.parseFromSliceLeaky(Profile, arena, verified.payload, .{ .ignore_unknown_fields = true }) catch Profile{};
    const claim_values = oidc.claimValues(arena, verified.payload) catch {
        fail(writer, "the verified identity could not be read");
        return;
    };
    const assertion = std.json.Stringify.valueAlloc(arena, .{
        .issuer = oidc.issuer,
        .subject = verified.subject,
        .email = verified.email,
        .display_name = profile.name,
        .claim_values = claim_values,
    }, .{ .emit_null_optional_fields = false }) catch {
        fail(writer, "the verified identity could not be encoded");
        return;
    };
    const encoded = arena.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(assertion.len)) catch {
        fail(writer, "the verified identity could not be encoded");
        return;
    };
    const body = std.base64.url_safe_no_pad.Encoder.encode(encoded, assertion);
    handleAuthLogin(daemon, arena, writer, body);
}

pub fn handleAuthLogin(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, encoded_assertion: []const u8) void {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const decoded_len = decoder.calcSizeForSlice(encoded_assertion) catch {
        fail(writer, "the OIDC assertion was malformed");
        return;
    };
    const decoded = arena.alloc(u8, decoded_len) catch {
        fail(writer, "the OIDC assertion could not be read");
        return;
    };
    decoder.decode(decoded, encoded_assertion) catch {
        fail(writer, "the OIDC assertion was malformed");
        return;
    };
    const assertion = std.json.parseFromSliceLeaky(AuthAssertion, arena, decoded, .{
        .ignore_unknown_fields = true,
    }) catch {
        fail(writer, "the OIDC assertion was malformed");
        return;
    };
    const oidc = daemon.oidc orelse {
        fail(writer, "the daemon has no OIDC provider configured");
        return;
    };
    if (!std.mem.eql(u8, assertion.issuer, oidc.issuer)) {
        fail(writer, "the OIDC assertion issuer does not match daemon configuration");
        return;
    }
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    var role = oidc.roleForClaim(assertion.claim_values);
    if (daemon.oidc_admin_subject) |subject| {
        if (std.mem.eql(u8, subject, assertion.subject)) role = .admin;
    }
    const identity = database.resolveIdentity(daemon.gpa, daemon.io, assertion.issuer, .{
        .subject = assertion.subject,
        .email = assertion.email,
        .payload = decoded,
    }, assertion.display_name, role, now_ms) catch {
        fail(writer, "the verified identity could not be recorded");
        return;
    };
    defer daemon.gpa.free(identity.instance_role);
    const lifetime_ms: i64 = if (oidc.session_max_age) |seconds|
        @as(i64, seconds) * std.time.ms_per_s
    else
        login_session_ms;
    const expires_ms = std.math.add(i64, now_ms, lifetime_ms) catch {
        fail(writer, "the login session expiry overflowed");
        return;
    };
    const session = database.createLoginSession(daemon.io, &identity.id, now_ms, expires_ms) catch {
        fail(writer, "the login session could not be created");
        return;
    };
    telemetry.event("chock.auth.login.succeeded", .info, &.{.{
        .key = "auth.mode",
        .value = .{ .string = "oidc" },
    }});
    writer.print(control.ok_prefix ++ "{s}\t{s}\t{s}\t{d}\n", .{
        &identity.id,
        identity.instance_role,
        &session.token,
        session.expires_ms,
    }) catch return;
}

pub fn handleAuthSession(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthSession) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const session = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(session.instance_role);
    writer.print(control.ok_prefix ++ "{s}\t{s}\n", .{ &session.id, session.instance_role }) catch return;
}

pub fn handleAuthPeople(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthPeople) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(principal.instance_role);
    if (std.mem.eql(u8, one.action, "promote") or std.mem.eql(u8, one.action, "demote")) {
        const make_admin = std.mem.eql(u8, one.action, "promote");
        database.setInstanceAdmin(&principal.id, one.identity, make_admin) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may change instance roles"
            else if (err == error.LastInstanceAdministrator)
                "the last instance administrator cannot be demoted"
            else
                "the instance role could not be changed");
            return;
        };
        writer.writeAll(if (make_admin) control.ok_prefix ++ "instance_admin\n" else control.ok_prefix ++ "member\n") catch {};
        return;
    }
    if (std.mem.eql(u8, one.action, "change-local-password")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const decoded_len = decoder.calcSizeForSlice(one.identity) catch {
            fail(writer, "the password change was malformed");
            return;
        };
        const decoded = arena.alloc(u8, decoded_len) catch {
            fail(writer, "the password change could not be read");
            return;
        };
        decoder.decode(decoded, one.identity) catch {
            fail(writer, "the password change was malformed");
            return;
        };
        const change = std.json.parseFromSliceLeaky(struct {
            current_password: []const u8,
            new_password: []const u8,
        }, arena, decoded, .{}) catch {
            fail(writer, "current_password and new_password are required");
            return;
        };
        database.changeLocalAccountPassword(
            daemon.gpa,
            daemon.io,
            &principal.id,
            one.token,
            change.current_password,
            change.new_password,
            now_ms,
        ) catch |err| {
            fail(writer, if (err == error.InvalidCurrentPassword)
                "the current password is incorrect"
            else if (err == error.LocalAuthDisabled)
                "password changes are only available for Chock-managed accounts"
            else if (err == error.InvalidSessionToken)
                "the browser login session is invalid or expired"
            else if (err == error.InvalidLocalAccount)
                "the new password must be 12–1024 characters"
            else
                "the local password could not be changed");
            return;
        };
        writer.writeAll(control.ok_prefix ++ "password-changed\n") catch {};
        return;
    }
    if (std.mem.eql(u8, one.action, "create-local")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const decoded_len = decoder.calcSizeForSlice(one.identity) catch {
            fail(writer, "the local account details were malformed");
            return;
        };
        const decoded = arena.alloc(u8, decoded_len) catch {
            fail(writer, "the local account details could not be read");
            return;
        };
        decoder.decode(decoded, one.identity) catch {
            fail(writer, "the local account details were malformed");
            return;
        };
        const account = std.json.parseFromSliceLeaky(daemon_state.LocalAccount, arena, decoded, .{}) catch {
            fail(writer, "username and password are required");
            return;
        };
        const created = database.createLocalAccount(
            daemon.gpa,
            daemon.io,
            &principal.id,
            account.username,
            account.password,
            now_ms,
        ) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may create local accounts"
            else if (err == error.LocalAuthDisabled)
                "service-managed accounts are not enabled"
            else if (err == error.AccountAlreadyExists)
                "that username is already in use"
            else
                "the local account could not be created");
            return;
        };
        writer.print(control.ok_prefix ++ "{s}\n", .{&created}) catch {};
        return;
    }
    if (std.mem.eql(u8, one.action, "reset-local-password")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const decoded_len = decoder.calcSizeForSlice(one.identity) catch {
            fail(writer, "the local account reset was malformed");
            return;
        };
        const decoded = arena.alloc(u8, decoded_len) catch {
            fail(writer, "the local account reset could not be read");
            return;
        };
        decoder.decode(decoded, one.identity) catch {
            fail(writer, "the local account reset was malformed");
            return;
        };
        const reset = std.json.parseFromSliceLeaky(struct {
            identity_id: []const u8,
            password: []const u8,
        }, arena, decoded, .{}) catch {
            fail(writer, "identity_id and password are required");
            return;
        };
        database.resetLocalAccountPassword(
            daemon.gpa,
            daemon.io,
            &principal.id,
            reset.identity_id,
            reset.password,
        ) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may reset local passwords"
            else if (err == error.LocalAuthDisabled)
                "service-managed accounts are not enabled"
            else
                "the local password could not be reset");
            return;
        };
        writer.writeAll(control.ok_prefix ++ "reset\n") catch {};
        return;
    }
    if (std.mem.eql(u8, one.action, "disable-local") or std.mem.eql(u8, one.action, "enable-local")) {
        const disabled = std.mem.eql(u8, one.action, "disable-local");
        database.setLocalAccountDisabled(&principal.id, one.identity, disabled, now_ms) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may change local account status"
            else if (err == error.LocalAuthDisabled)
                "service-managed accounts are not enabled"
            else if (err == error.LastLocalAdministrator)
                "the last enabled local administrator cannot be disabled"
            else
                "the local account status could not be changed");
            return;
        };
        writer.writeAll(if (disabled) control.ok_prefix ++ "disabled\n" else control.ok_prefix ++ "enabled\n") catch {};
        return;
    }
    if (std.mem.eql(u8, one.action, "revoke-sessions")) {
        const revoked = database.revokeIdentitySessions(&principal.id, one.identity, now_ms) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may revoke credentials"
            else
                "the person's credentials could not be revoked");
            return;
        };
        writer.print(control.ok_prefix ++ "{d}\n", .{revoked}) catch {};
        return;
    }
    if (!std.mem.eql(u8, one.action, "list")) {
        fail(writer, "unknown people action");
        return;
    }
    const people = database.listPeople(arena, &principal.id) catch |err| {
        fail(writer, if (err == error.NotInstanceAdmin)
            "only an instance administrator may view the people directory"
        else
            "the people directory could not be read");
        return;
    };
    const rows = arena.alloc(control.PersonRow, people.len) catch {
        fail(writer, "the people directory could not be encoded");
        return;
    };
    for (people, rows) |person, *row| row.* = .{
        .identity_id = person.identity_id,
        .display_name = person.display_name,
        .email = person.email,
        .instance_role = person.instance_role,
        .local_account = person.local_account,
        .local_account_disabled = person.local_account_disabled,
    };
    const payload = std.json.Stringify.valueAlloc(arena, rows, .{}) catch {
        fail(writer, "the people directory could not be encoded");
        return;
    };
    say(writer, .{ .record = .{ .id = 0, .payload = payload } });
}

pub fn handleAuthLogout(daemon: *Daemon, writer: *std.Io.Writer, one: control.Request.AuthLogout) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    database.revokeLoginSession(one.token, now_ms) catch {
        fail(writer, "the login session could not be revoked");
        return;
    };
    say(writer, .{ .ok = "logged out" });
}

pub fn handleAuthAuthorize(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthAuthorize) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const capability = std.meta.stringToEnum(daemon_state.Capability, one.capability) orelse {
        fail(writer, "the requested capability is unknown");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const decision = database.authorizeLoginSession(
        arena,
        one.token,
        now_ms,
        one.resource_kind,
        one.resource_id,
        capability,
    ) catch {
        fail(writer, "the authorization decision could not be read");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    say(writer, .{ .ok = if (decision) "allow" else "deny" });
}

pub const TeamInviteRow = struct {
    id: []const u8,
    role: []const u8,
    created_ms: i64,
    expires_ms: i64,
    revoked: bool,
    redeemed: bool,
    expired: bool,
};

pub fn handleAuthTeam(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthTeam) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(principal.instance_role);

    if (std.mem.eql(u8, one.action, "export-instance-access")) {
        const snapshot = database.exportInstanceAccess(arena, &principal.id) catch |err| {
            fail(writer, if (err == error.NotInstanceAdmin)
                "only an instance administrator may export access configuration"
            else
                "the instance access configuration could not be exported");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = snapshot } });
        return;
    }

    if (std.mem.eql(u8, one.action, "list")) {
        const teams = database.listTeams(arena, &principal.id) catch {
            fail(writer, "the team list could not be read");
            return;
        };
        const rows = arena.alloc(control.TeamRow, teams.len) catch {
            fail(writer, "the team list could not be encoded");
            return;
        };
        for (teams, rows) |*team, *row| row.* = .{
            .id = &team.id,
            .name = team.name,
            .role = @tagName(team.role),
        };
        const json = std.json.Stringify.valueAlloc(arena, rows, .{}) catch {
            fail(writer, "the team list could not be encoded");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
        return;
    }
    if (std.mem.eql(u8, one.action, "create")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const decoded_len = decoder.calcSizeForSlice(one.payload) catch {
            fail(writer, "team details were malformed");
            return;
        };
        const decoded = arena.alloc(u8, decoded_len) catch {
            fail(writer, "team details could not be read");
            return;
        };
        decoder.decode(decoded, one.payload) catch {
            fail(writer, "team details were malformed");
            return;
        };
        const input = std.json.parseFromSliceLeaky(TeamCreateInput, arena, decoded, .{}) catch {
            fail(writer, "team details need a name");
            return;
        };
        const id = database.createTeam(daemon.io, &principal.id, input.name, now_ms) catch {
            fail(writer, "the team could not be created");
            return;
        };
        telemetry.event("chock.team.created", .info, &.{});
        writer.print(control.ok_prefix ++ "{s}\n", .{&id}) catch return;
        return;
    }
    if (std.mem.eql(u8, one.action, "create-invite")) {
        const role = std.meta.stringToEnum(daemon_state.TeamRole, one.role) orelse {
            fail(writer, "the invitation role is invalid");
            return;
        };
        const expires_ms = std.math.add(i64, now_ms, team_invitation_lifetime_ms) catch {
            fail(writer, "the invitation expiry overflowed");
            return;
        };
        const invitation = database.createTeamInvitation(
            daemon.io,
            &principal.id,
            one.team,
            role,
            now_ms,
            expires_ms,
        ) catch |err| {
            fail(writer, if (err == error.NotTeamOwner)
                "only a team owner may create invitations"
            else
                "the invitation could not be created");
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "invitation.role", .value = .{ .string = @tagName(role) } },
        };
        telemetry.event("chock.team.invitation.created", .info, &attributes);
        const payload = std.json.Stringify.valueAlloc(arena, TeamInvitationCreateReply{
            .id = &invitation.id,
            .token = &invitation.token,
            .expires_ms = invitation.expires_ms,
        }, .{}) catch {
            fail(writer, "the invitation response could not be encoded");
            return;
        };
        say(writer, .{ .ok = payload });
        return;
    }
    if (std.mem.eql(u8, one.action, "list-invites")) {
        const invitations = database.listTeamInvitations(arena, one.team, &principal.id, now_ms) catch |err| {
            fail(writer, if (err == error.NotTeamOwner)
                "only a team owner may view invitations"
            else
                "the team invitations could not be read");
            return;
        };
        const rows = arena.alloc(TeamInviteRow, invitations.len) catch {
            fail(writer, "the invitation list could not be encoded");
            return;
        };
        for (invitations, rows) |*invitation, *row| row.* = .{
            .id = &invitation.id,
            .role = @tagName(invitation.role),
            .created_ms = invitation.created_ms,
            .expires_ms = invitation.expires_ms,
            .revoked = invitation.revoked,
            .redeemed = invitation.redeemed,
            .expired = invitation.expired,
        };
        const payload = std.json.Stringify.valueAlloc(arena, rows, .{}) catch {
            fail(writer, "the invitation list could not be encoded");
            return;
        };
        say(writer, .{ .ok = payload });
        return;
    }
    if (std.mem.eql(u8, one.action, "redeem-invite")) {
        database.redeemTeamInvitation(one.identity, &principal.id, now_ms) catch {
            fail(writer, "the invitation is invalid, expired, revoked, or already used");
            return;
        };
        telemetry.event("chock.team.invitation.redeemed", .info, &.{});
        say(writer, .{ .ok = "invitation redeemed" });
        return;
    }
    if (std.mem.eql(u8, one.action, "revoke-invite")) {
        database.revokeTeamInvitation(&principal.id, one.team, one.identity, now_ms) catch |err| {
            fail(writer, if (err == error.NotTeamOwner)
                "only a team owner may revoke invitations"
            else
                "the invitation could not be revoked");
            return;
        };
        telemetry.event("chock.team.invitation.revoked", .info, &.{});
        say(writer, .{ .ok = "invitation revoked" });
        return;
    }
    if (std.mem.eql(u8, one.action, "people")) {
        const people = database.listTeamPeople(arena, one.team, &principal.id) catch |err| {
            fail(writer, if (err == error.NotTeamOwner)
                "only a team owner may view its available people"
            else
                "the team people could not be read");
            return;
        };
        const rows = arena.alloc(control.TeamPersonRow, people.len) catch {
            fail(writer, "the team people response could not be encoded");
            return;
        };
        for (people, rows) |person, *row| row.* = .{
            .identity_id = person.identity_id,
            .display_name = person.display_name,
            .email = person.email,
            .role = if (person.role) |role| @tagName(role) else null,
        };
        const json = std.json.Stringify.valueAlloc(arena, rows, .{}) catch {
            fail(writer, "the team people response could not be encoded");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
        return;
    }
    if (std.mem.eql(u8, one.action, "member")) {
        if (std.mem.eql(u8, one.role, "remove")) {
            database.removeTeamMember(one.team, &principal.id, one.identity) catch |err| {
                fail(writer, if (err == error.NotTeamOwner)
                    "only a team owner may change members"
                else
                    "the team membership could not be removed");
                return;
            };
            const attributes = [_]telemetry.Attribute{
                .{ .key = "membership.resource", .value = .{ .string = "team" } },
                .{ .key = "membership.action", .value = .{ .string = "removed" } },
                .{ .key = "membership.role", .value = .{ .string = "none" } },
            };
            telemetry.event("chock.membership.changed", .info, &attributes);
            say(writer, .{ .ok = "member removed" });
            return;
        }
        const role = std.meta.stringToEnum(daemon_state.TeamRole, one.role) orelse {
            fail(writer, "the team member role is unknown");
            return;
        };
        database.setTeamMember(one.team, &principal.id, one.identity, role, now_ms) catch |err| {
            fail(writer, if (err == error.NotTeamOwner)
                "only a team owner may change members"
            else
                "the team membership could not be updated");
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "membership.resource", .value = .{ .string = "team" } },
            .{ .key = "membership.action", .value = .{ .string = "updated" } },
            .{ .key = "membership.role", .value = .{ .string = @tagName(role) } },
        };
        telemetry.event("chock.membership.changed", .info, &attributes);
        say(writer, .{ .ok = "member updated" });
        return;
    }
    fail(writer, "the team action is unknown");
}

pub const AclInput = struct {
    resource_kind: []const u8,
    resource_id: []const u8,
    principal_kind: daemon_state.PrincipalKind,
    principal_id: []const u8 = "",
    capability: daemon_state.Capability,
    effect: daemon_state.Effect,
};

pub fn handleAuthAcl(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthAcl) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(principal.instance_role);

    if (std.mem.eql(u8, one.action, "list")) {
        const rules = database.listAclRules(arena, &principal.id, one.resource_kind, one.resource_id) catch {
            fail(writer, "only a resource manager may list its ACL rules");
            return;
        };
        const json = std.json.Stringify.valueAlloc(arena, rules, .{}) catch {
            fail(writer, "ACL rules could not be encoded");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
        return;
    }
    if (std.mem.eql(u8, one.action, "set")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const size = decoder.calcSizeForSlice(one.payload) catch {
            fail(writer, "ACL rule details were malformed");
            return;
        };
        const decoded = arena.alloc(u8, size) catch {
            fail(writer, "ACL rule details could not be read");
            return;
        };
        decoder.decode(decoded, one.payload) catch {
            fail(writer, "ACL rule details were malformed");
            return;
        };
        const input = std.json.parseFromSliceLeaky(AclInput, arena, decoded, .{}) catch {
            fail(writer, "ACL rule details were invalid");
            return;
        };
        const id = database.setAclRule(&principal.id, .{
            .resource_kind = input.resource_kind,
            .resource_id = input.resource_id,
            .principal_kind = input.principal_kind,
            .principal_id = input.principal_id,
            .capability = input.capability,
            .effect = input.effect,
        }, now_ms) catch {
            fail(writer, "the ACL rule could not be set; check resource permissions and UUIDs");
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "access.resource_kind", .value = .{ .string = input.resource_kind } },
            .{ .key = "access.capability", .value = .{ .string = @tagName(input.capability) } },
            .{ .key = "access.effect", .value = .{ .string = @tagName(input.effect) } },
        };
        telemetry.event("chock.access_rule.created", .info, &attributes);
        writer.print(control.ok_prefix ++ "{s}\n", .{&id}) catch return;
        return;
    }
    if (std.mem.eql(u8, one.action, "remove")) {
        const removed = database.removeAclRule(&principal.id, one.rule_id) catch {
            fail(writer, "only a resource manager may remove that ACL rule");
            return;
        };
        if (removed) telemetry.event("chock.access_rule.removed", .info, &.{});
        say(writer, .{ .ok = if (removed) "rule removed" else "rule not found" });
        return;
    }
    fail(writer, "the ACL action is unknown");
}

pub const ProviderInput = struct {
    name: []const u8,
    provider_kind: []const u8,
    scope_kind: daemon_state.ProviderScope,
    scope_id: []const u8 = "",
    configuration: []const u8,
    credential_ref: []const u8,
};

pub const ProviderRow = struct {
    id: []const u8,
    name: []const u8,
    provider_kind: []const u8,
    scope_kind: daemon_state.ProviderScope,
    scope_id: ?[]const u8,
    configuration: []const u8,
    has_credential: bool,
};

pub fn handleAuthProvider(daemon: *Daemon, arena: std.mem.Allocator, writer: *std.Io.Writer, one: control.Request.AuthProvider) void {
    const database = if (daemon.database) |*value| value else {
        fail(writer, "the daemon database is not available");
        return;
    };
    const now_ms = std.Io.Timestamp.now(daemon.io, .real).toMilliseconds();
    const principal = database.resolveLoginSession(arena, one.token, now_ms) catch {
        fail(writer, "the login session could not be checked");
        return;
    } orelse {
        fail(writer, "the login session is invalid or expired");
        return;
    };
    defer arena.free(principal.instance_role);

    if (std.mem.eql(u8, one.action, "list")) {
        const providers = database.listLlmProviders(arena, &principal.id) catch {
            fail(writer, "providers could not be listed");
            return;
        };
        const rows = arena.alloc(ProviderRow, providers.len) catch {
            fail(writer, "provider rows could not be encoded");
            return;
        };
        for (providers, rows) |provider, *row| row.* = .{
            .id = &provider.id,
            .name = provider.name,
            .provider_kind = provider.provider_kind,
            .scope_kind = provider.scope_kind,
            .scope_id = provider.scope_id,
            .configuration = provider.configuration,
            .has_credential = provider.has_credential,
        };
        const json = std.json.Stringify.valueAlloc(arena, rows, .{}) catch {
            fail(writer, "provider rows could not be encoded");
            return;
        };
        say(writer, .{ .record = .{ .id = 0, .payload = json } });
        return;
    }
    if (std.mem.eql(u8, one.action, "create")) {
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const size = decoder.calcSizeForSlice(one.payload) catch {
            fail(writer, "provider details were malformed");
            return;
        };
        const decoded = arena.alloc(u8, size) catch {
            fail(writer, "provider details could not be read");
            return;
        };
        decoder.decode(decoded, one.payload) catch {
            fail(writer, "provider details were malformed");
            return;
        };
        const input = std.json.parseFromSliceLeaky(ProviderInput, arena, decoded, .{}) catch {
            fail(writer, "provider details were invalid");
            return;
        };
        const id = database.createLlmProvider(
            daemon.io,
            &principal.id,
            input.name,
            input.provider_kind,
            input.scope_kind,
            if (input.scope_kind == .user and input.scope_id.len == 0) &principal.id else input.scope_id,
            input.configuration,
            input.credential_ref,
            now_ms,
        ) catch {
            fail(writer, "provider creation was refused; check scope ownership and credential reference format");
            return;
        };
        const attributes = [_]telemetry.Attribute{
            .{ .key = "provider.scope", .value = .{ .string = @tagName(input.scope_kind) } },
        };
        telemetry.event("chock.provider.created", .info, &attributes);
        writer.print(control.ok_prefix ++ "{s}\n", .{&id}) catch return;
        return;
    }
    if (std.mem.eql(u8, one.action, "remove")) {
        const removed = database.removeLlmProvider(&principal.id, one.provider_id) catch {
            fail(writer, "only a provider manager may remove that provider");
            return;
        };
        if (removed) telemetry.event("chock.provider.removed", .info, &.{});
        say(writer, .{ .ok = if (removed) "provider removed" else "provider not found" });
        return;
    }
    fail(writer, "the provider action is unknown");
}

test "failed sign-ins that nobody finished do not stop the next sign-in" {
    const gpa = testing.allocator;
    const io = testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon: Daemon = .{
        .gpa = gpa,
        .io = io,
        .exe_path = "chock",
        .env = &env,
        .oidc = .{ .provider = .generic, .issuer = "https://auth.example", .client_id = "chock" },
        .oidc_metadata = .{
            .issuer = "https://auth.example",
            .authorization_endpoint = "https://auth.example/authorize",
            .token_endpoint = "https://auth.example/token",
            .jwks_uri = "https://auth.example/jwks",
        },
    };
    defer daemon.deinit();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const encoder = std.base64.url_safe_no_pad.Encoder;
    const flood_body = "{\"redirect_uri\":\"https://chock.example/auth/callback\",\"client\":\"flood\"}";
    const flood = try arena.alloc(u8, encoder.calcSize(flood_body.len));
    _ = encoder.encode(flood, flood_body);
    const person_body = "{\"redirect_uri\":\"https://chock.example/auth/callback\",\"client\":\"person\"}";
    const person = try arena.alloc(u8, encoder.calcSize(person_body.len));
    _ = encoder.encode(person, person_body);

    for (0..max_pending_oidc_attempts + 1) |_| {
        var out: std.Io.Writer.Allocating = .init(arena);
        handleAuthOidcBegin(&daemon, arena, &out.writer, .{ .input = flood }, null);
        const said = out.written();
        if (!std.mem.startsWith(u8, said, control.ok_prefix)) {
            try testing.expectEqualStrings(control.ok_prefix, said);
            return error.SignInRefused;
        }
    }

    var out: std.Io.Writer.Allocating = .init(arena);
    handleAuthOidcBegin(&daemon, arena, &out.writer, .{ .input = person }, null);
    try testing.expect(std.mem.startsWith(u8, out.written(), control.ok_prefix));

    var held: usize = 0;
    for (daemon.pending_oidc) |entry| {
        if (entry != null) held += 1;
    }
    try testing.expectEqual(max_pending_oidc_per_client + 1, held);
}

test "a sign-in without a client name is keyed by the uid of its peer" {
    const gpa = testing.allocator;
    const io = testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon: Daemon = .{
        .gpa = gpa,
        .io = io,
        .exe_path = "chock",
        .env = &env,
        .oidc = .{ .provider = .generic, .issuer = "https://auth.example", .client_id = "chock" },
        .oidc_metadata = .{
            .issuer = "https://auth.example",
            .authorization_endpoint = "https://auth.example/authorize",
            .token_endpoint = "https://auth.example/token",
            .jwks_uri = "https://auth.example/jwks",
        },
    };
    defer daemon.deinit();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const encoder = std.base64.url_safe_no_pad.Encoder;
    const body = "{\"redirect_uri\":\"https://chock.example/auth/callback\"}";
    const input = try arena.alloc(u8, encoder.calcSize(body.len));
    _ = encoder.encode(input, body);

    for (0..max_pending_oidc_per_client + 1) |_| {
        var out: std.Io.Writer.Allocating = .init(arena);
        handleAuthOidcBegin(&daemon, arena, &out.writer, .{ .input = input }, 1000);
        try testing.expect(std.mem.startsWith(u8, out.written(), control.ok_prefix));
    }
    var out: std.Io.Writer.Allocating = .init(arena);
    handleAuthOidcBegin(&daemon, arena, &out.writer, .{ .input = input }, 1001);
    try testing.expect(std.mem.startsWith(u8, out.written(), control.ok_prefix));

    var held: usize = 0;
    for (daemon.pending_oidc) |entry| {
        if (entry != null) held += 1;
    }
    try testing.expectEqual(max_pending_oidc_per_client + 1, held);
}

test "a flood from many addresses cannot keep out a new sign-in, with or without a session" {
    const io = testing.io;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    var daemon: Daemon = .{ .gpa = testing.allocator, .io = io, .exe_path = "chock", .env = &env };
    defer daemon.deinit();

    const now: i64 = 1000;
    var client: u64 = 0;
    while (client < 500) : (client += 1) {
        const index = claimOidcSlot(&daemon, now, client, false) orelse return error.FloodRefused;
        daemon.pending_oidc[index] = .{
            .attempt = oauth.Attempt.init(io),
            .expires = now + oidc_attempt_seconds + @as(i64, @intCast(client)),
            .callback_url = @splat(0),
            .callback_url_len = 0,
            .client = client,
            .credentialed = false,
        };
    }

    var taken: usize = 0;
    for (daemon.pending_oidc) |entry| {
        if (entry != null) taken += 1;
    }
    try testing.expectEqual(max_pending_oidc_anonymous, taken);

    const session_index = claimOidcSlot(&daemon, now, 999_999, true) orelse return error.NoSlotForASession;
    try testing.expect(daemon.pending_oidc[session_index] == null);

    var oldest: usize = 0;
    var oldest_expires: i64 = std.math.maxInt(i64);
    for (daemon.pending_oidc, 0..) |entry, index| {
        const one = entry orelse continue;
        if (one.expires < oldest_expires) {
            oldest = index;
            oldest_expires = one.expires;
        }
    }
    const person_index = claimOidcSlot(&daemon, now, 888_888, false) orelse return error.PersonRefused;
    try testing.expectEqual(oldest, person_index);
}
