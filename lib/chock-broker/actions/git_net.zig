//! The git and network actions the broker performs once a decision permits
//! them. A push goes out over the wire, so the host it reaches is gated first.

const std = @import("std");
const actions_mod = @import("../actions.zig");
const chock_workspace = @import("chock-workspace");
const chock_net = @import("chock-net");
const Action = actions_mod.Action;
const Broker = @import("../Broker.zig");
const Context = actions_mod.Context;
const DescribeError = actions_mod.DescribeError;
const Diagnostic = diagnostic.Diagnostic;
const Error = actions_mod.Error;
const GitBranchDelete = actions_mod.GitBranchDelete;
const GitCommit = actions_mod.GitCommit;
const PerformError = actions_mod.PerformError;
const PushSendError = actions_mod.PushSendError;
const RemotePlace = actions_mod.RemotePlace;
const Resolver = actions_mod.Resolver;
const Result = actions_mod.Result;
const TestProject = actions_mod.TestProject;
const TestSession = actions_mod.TestSession;
const WorkspaceApply = actions_mod.WorkspaceApply;
const askAndAnswer = actions_mod.askAndAnswer;
const checkObjectId = actions_mod.checkObjectId;
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const commitAll = actions_mod.commitAll;
const commitTracked = actions_mod.commitTracked;
const default_fetch_bytes = actions_mod.default_fetch_bytes;
const describeChange = actions_mod.describeChange;
const diagnostic = @import("../diagnostic.zig");
const expectChangeAgrees = actions_mod.expectChangeAgrees;
const expectRemoteAt = actions_mod.expectRemoteAt;
const faultText = actions_mod.faultText;
const git = chock_workspace.git;
const git_write = @import("../git_write.zig");
const hasUnsafeUrlByte = actions_mod.hasUnsafeUrlByte;
const indentedList = actions_mod.indentedList;
const integrate = @import("../integrate.zig");
const isFileUrl = actions_mod.isFileUrl;
const makeRemote = actions_mod.makeRemote;
const max_ip_text = actions_mod.max_ip_text;
const network = @import("../network.zig");
const not_pinned = actions_mod.not_pinned;
const objectPath = actions_mod.objectPath;
const perform = actions_mod.perform;
const projectObjectPath = actions_mod.projectObjectPath;
const pushOf = actions_mod.pushOf;
const refusedAct = actions_mod.refusedAct;
const run = actions_mod.run;
const testAsk = actions_mod.testAsk;
const uriPort = actions_mod.uriPort;
const user_agent = actions_mod.user_agent;
const why_no_credential = actions_mod.why_no_credential;
const writeFileAbsolute = actions_mod.writeFileAbsolute;
const writeInProject = actions_mod.writeInProject;
const ziggit = @import("ziggit");
const ziggit_revwalk = @import("ziggit-revwalk");

const testing = std.testing;

pub const GitPush = struct {
    repository: []const u8,
    remote: []const u8,
    remote_url: []const u8,
    remote_ref: []const u8,
    old_id: []const u8,
    new_id: []const u8,
    commits: []const u8,
    /// Without this a push the remote cannot fast forward is refused.
    force: bool = false,
};

pub const NetFetch = struct {
    host: []const u8,
    url: []const u8,
    method: Method = .get,
    max_bytes: usize = default_fetch_bytes,

    pub const Method = enum {
        get,
        head,

        pub fn wireName(self: Method) []const u8 {
            return switch (self) {
                .get => "GET",
                .head => "HEAD",
            };
        }
    };
};

pub fn readRef(
    arena: std.mem.Allocator,
    repo: *ziggit.Repository,
    ref: []const u8,
    diag: ?*?Diagnostic,
) DescribeError![]u8 {
    var fault: ?ziggit.Diagnostic = null;
    defer if (fault) |*it| it.deinit(arena);
    const id = repo.refs.resolve(ref, &fault) catch |err| switch (err) {
        error.RefNotFound, error.InvalidRefName => return arena.dupe(u8, ""),
        else => return integrate.refused(arena, diag, ref, err, &fault),
    };
    var hex: [ziggit.Oid.max_formatted_length]u8 = undefined;
    return arena.dupe(u8, id.toHex(&hex));
}

pub fn objectIdOfPath(arena: std.mem.Allocator, entry_path: []const u8) (std.mem.Allocator.Error || error{NotAnObject})![]const u8 {
    // Two chars, a separator, the rest: 41 bytes for SHA-1, 65 for SHA-256.
    if (entry_path.len != 41 and entry_path.len != 65) return error.NotAnObject;
    if (entry_path[2] != std.fs.path.sep) return error.NotAnObject;

    const id = try arena.alloc(u8, entry_path.len - 1);
    errdefer arena.free(id);
    @memcpy(id[0..2], entry_path[0..2]);
    @memcpy(id[2..], entry_path[3..]);
    checkObjectId(id) catch {
        arena.free(id);
        return error.NotAnObject;
    };
    return id;
}

pub fn branchText(gpa: std.mem.Allocator, a: WorkspaceApply) std.mem.Allocator.Error![]u8 {
    return switch (a.integration) {
        .move => |m| std.fmt.allocPrint(gpa,
            \\
            \\your branch: {s}, and this apply moves it
            \\  how: {s}
            \\  that branch is at: {s}
            \\  that branch moves to: {s}
            \\  {s}
            \\  this was built and tested before you were asked, and it applies with no conflict
            \\
        , .{
            m.branch,
            m.landing.wireName(),
            m.at,
            m.to,
            m.landing.promise(),
        }),
        .park => |p| if (p.wanted == null) std.fmt.allocPrint(gpa,
            \\
            \\your branch: no branch of yours moves
            \\  why: {s}
            \\  read the work with `git log {s}`, and take it with `git merge {s}`
            \\
        , .{ p.why.sentence(), a.ref, a.ref }) else std.fmt.allocPrint(gpa,
            \\
            \\your branch: no branch of yours moves
            \\  this apply would take the {s}, and it does not happen, because {s}
            \\  the work still lands at {s}, and you take it with `git merge {s}`
            \\
        , .{ p.wanted.?.wireName(), p.why.sentence(), a.ref, a.ref }),
    };
}

/// Empty when the `workspace` block carries no copying bind.
pub fn copiesText(gpa: std.mem.Allocator, copies: []const []const u8) std.mem.Allocator.Error![]u8 {
    if (copies.len == 0) return gpa.dupe(u8, "");
    const listed = try indentedList(gpa, copies);
    defer gpa.free(listed);
    return std.fmt.allocPrint(
        gpa,
        "files copied back over your own, {d} of them:\n{s}",
        .{ copies.len, listed },
    );
}

pub fn performGitCommit(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    a: GitCommit,
    diag: ?*?Diagnostic,
) PerformError!Result {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var repo = try integrate.openRepository(arena, io, a.repository, .{}, diag);
    defer repo.deinit();

    const seconds: i64 = @intCast(@divFloor(std.Io.Timestamp.now(io, .real).nanoseconds, std.time.ns_per_s));
    const id = git_write.commit(arena, io, &repo, .{
        .paths = a.paths,
        .message = a.message,
        .when = seconds,
        .signing = ctx.signing,
    }) catch |err| return refusedAct(gpa, diag, whyNoCommit(err), err);

    return .{ .git_commit = .{ .commit_id = try std.fmt.allocPrint(gpa, "{f}", .{id}) } };
}

pub fn whyNoCommit(err: anyerror) []const u8 {
    return switch (err) {
        error.NoCommitterIdentity => "this repository sets no user.name and user.email, so a " ++
            "commit has nobody to record as its author",
        error.NothingToCommit => "the paths the approval named hold nothing that is not " ++
            "committed already",
        error.IndexNotClean => "this repository holds staged work the approval did not cover, " ++
            "and a commit of the named paths would carry it",
        error.CasMismatch => "the branch moved while the commit was being written",
        else => "the commit could not be written",
    };
}

/// A push goes through ziggit and starts no git process, because `git push` runs
/// the repository's own pre-push hook. A local target is opened directly, so its
/// hooks do not run either. The approval names the url, so its host is the
/// approved host, and `gateHost` checks where that host resolves.
pub fn performGitPush(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    a: GitPush,
    diag: ?*?Diagnostic,
) PerformError!Result {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var repo = try integrate.openRepository(arena, io, a.repository, .{}, diag);
    defer repo.deinit();

    const old = ziggit.Oid.parse(repo.format, a.old_id) catch |err|
        return refusedAct(gpa, diag, "the approved old id is not an object id", err);
    const new = ziggit.Oid.parse(repo.format, a.new_id) catch |err|
        return refusedAct(gpa, diag, "the approved new id is not an object id", err);

    const kind = ziggit.classifyUrl(a.remote_url);
    if (isFileUrl(a.remote_url)) {
        return refusedAct(gpa, diag, "chock does not push to a file:// url", error.UrlNotUsable);
    }
    switch (kind) {
        .git_daemon => return refusedAct(gpa, diag, "the git daemon has no authentication, so chock does not push to it", error.UrlNotUsable),
        .unknown => return refusedAct(gpa, diag, "chock pushes over a local path, http, https and ssh, and this url names another scheme", error.UrlNotUsable),
        .local, .http, .https, .ssh => {},
    }

    // Without force the remote must be able to fast forward, and nothing is sent
    // until it can. A new ref has no old commit to be an ancestor.
    if (!a.force and !old.isZero()) {
        const descends = ziggit_revwalk.isAncestor(arena, &repo, old, new, null) catch |err|
            return refusedAct(gpa, diag, "the history could not be read to check for a fast forward", err);
        if (!descends) {
            return refusedAct(gpa, diag, "the remote cannot fast forward to the new commit, and the approval is not a forced push", error.NonFastForward);
        }
    }

    const updates = [_]ziggit.PushUpdate{.{ .name = a.remote_ref, .new = new, .expected_old = old }};
    const sent = switch (kind) {
        .local => |path| pushToPath(gpa, io, &repo, path, &updates, diag),
        .http, .https, .ssh => pushOverNetwork(gpa, io, ctx, &repo, a.remote_url, kind, &updates, diag),
        .git_daemon, .unknown => unreachable,
    };
    var report = sent catch |err| switch (err) {
        error.LeaseNotHeld => return remoteMoved(gpa, a, diag),
        else => |refused| return refused,
    };
    defer report.deinit();

    if (!report.ok()) return pushRefused(gpa, report, diag);
    return .{ .git_push = .{
        .remote_ref = try gpa.dupe(u8, a.remote_ref),
        .new_id = try gpa.dupe(u8, a.new_id),
    } };
}

pub fn pushToPath(
    gpa: std.mem.Allocator,
    io: std.Io,
    repo: *ziggit.Repository,
    path: []const u8,
    updates: []const ziggit.PushUpdate,
    diag: ?*?Diagnostic,
) PushSendError!ziggit.PushReport {
    var fault: ?ziggit.Diagnostic = null;
    defer if (fault) |*held| held.deinit(gpa);
    return ziggit.pushLocal(gpa, io, &repo.odb, repo.format, path, updates, .{}, &fault) catch |err| switch (err) {
        error.LeaseNotHeld => error.LeaseNotHeld,
        error.OutOfMemory => error.OutOfMemory,
        else => refusedAct(gpa, diag, faultText(fault, "the push could not be written to the target"), err),
    };
}

pub fn pushOverNetwork(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    repo: *ziggit.Repository,
    url: []const u8,
    kind: ziggit.UrlKind,
    updates: []const ziggit.PushUpdate,
    diag: ?*?Diagnostic,
) PushSendError!ziggit.PushReport {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const place = remotePlace(arena, url, kind) orelse return error.UrlNotUsable;
    // The socket goes only where `gateHost` checked, so nothing resolves the
    // name a second time between the check and the dial. `addresses` lives on
    // this frame, which outlives every transport opened below.
    var addresses: [Resolver.max_addresses]Resolver.Address = undefined;
    const found = try gateHost(gpa, io, ctx, place.host, place.port, &addresses, diag);

    var fault: ?ziggit.Diagnostic = null;
    defer if (fault) |*held| held.deinit(gpa);
    const sent = switch (kind) {
        .http, .https => blk: {
            // No redirect is followed. A redirect reaches a host nothing
            // checked, and zero refuses the first one rather than reporting it,
            // which is what a push wants.
            var http = ziggit.Http.open(gpa, io, url, .{
                .service = .receive_pack,
                .credentials = ctx.credentials,
                .credentials_ctx = ctx.credentials_ctx,
                .follow_redirects = 0,
                .addresses = addresses[0..found],
            }) catch |err|
                return refusedAct(gpa, diag, "the remote could not be reached", err);
            defer http.deinit();
            break :blk ziggit.push(gpa, &repo.odb, repo.format, http.transport(), updates, &fault);
        },
        .ssh => blk: {
            var policy = ziggit.SshPolicy.init(gpa, .{
                .home = ctx.env.get("HOME"),
                .user = ctx.env.get("USER"),
                .agent_socket = ctx.env.get("SSH_AUTH_SOCK"),
            }, &fault) catch |err|
                return refusedAct(gpa, diag, "the ssh host key policy could not be set up", err);
            defer policy.deinit(gpa);
            var ssh = ziggit.Ssh.open(gpa, io, url, .{
                .service = .receive_pack,
                .credentials = ziggit.SshPolicy.credentials,
                .credentials_ctx = &policy,
                .addresses = addresses[0..found],
            }, policy.options(&fault)) catch |err|
                return refusedAct(gpa, diag, "the remote could not be reached", err);
            defer ssh.deinit();
            break :blk ziggit.push(gpa, &repo.odb, repo.format, ssh.transport(), updates, &fault);
        },
        .local, .git_daemon, .unknown => unreachable,
    };
    return sent catch |err| switch (err) {
        error.LeaseNotHeld => error.LeaseNotHeld,
        error.OutOfMemory => error.OutOfMemory,
        error.AuthRequired => refusedAct(gpa, diag, why_no_credential, err),
        else => refusedAct(gpa, diag, faultText(fault, "the push could not be sent"), err),
    };
}

/// Null when the url names no host.
pub fn remotePlace(arena: std.mem.Allocator, url: []const u8, kind: ziggit.UrlKind) ?RemotePlace {
    if (std.mem.indexOf(u8, url, "://") == null) {
        // user@host:path
        const colon = std.mem.indexOfScalar(u8, url, ':') orelse return null;
        const at = if (std.mem.lastIndexOfScalar(u8, url[0..colon], '@')) |i| i + 1 else 0;
        if (colon == at) return null;
        return .{ .host = url[at..colon], .port = 22 };
    }
    const uri = std.Uri.parse(url) catch return null;
    const component = uri.host orelse return null;
    const host = component.toRawMaybeAlloc(arena) catch return null;
    if (host.len == 0) return null;
    return .{ .host = host, .port = uri.port orelse switch (kind) {
        .https => 443,
        .ssh => 22,
        else => 80,
    } };
}

pub fn remoteMoved(gpa: std.mem.Allocator, a: GitPush, diag: ?*?Diagnostic) PerformError {
    if (diagnostic.wants(diag)) {
        const text = std.fmt.allocPrint(
            gpa,
            "{s} on {s} is no longer at {s}, which the approval named, so nothing was pushed",
            .{ a.remote_ref, a.remote, a.old_id },
        ) catch return error.OutOfMemory;
        _ = diagnostic.note(diag, .{ .git_refused_the_act = text });
    }
    return error.GitFailed;
}

pub fn pushRefused(gpa: std.mem.Allocator, report: ziggit.PushReport, diag: ?*?Diagnostic) PerformError {
    if (!diagnostic.wants(diag)) return error.GitFailed;
    const text = if (!report.unpacked)
        std.fmt.allocPrint(gpa, "the remote could not store the pack: {s}", .{report.unpack_detail orelse "no reason given"})
    else for (report.refs) |ref| {
        if (!ref.accepted) break std.fmt.allocPrint(
            gpa,
            "the remote refused {s}: {s}",
            .{ ref.name, ref.reason orelse "no reason given" },
        );
    } else gpa.dupe(u8, "the remote refused the push");
    _ = diagnostic.note(diag, .{ .git_refused_the_act = text catch return error.OutOfMemory });
    return error.GitFailed;
}

pub fn performGitBranchDelete(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    a: GitBranchDelete,
    diag: ?*?Diagnostic,
) PerformError!Result {
    _ = ctx;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var repo = try integrate.openRepository(arena, io, a.repository, .{}, diag);
    defer repo.deinit();

    const branch_ref = try std.fmt.allocPrint(arena, "refs/heads/{s}", .{a.branch});
    const approved = ziggit.Oid.parse(repo.format, a.points_at) catch |err|
        return refusedAct(gpa, diag, "the approved id is not an object id", err);

    // The delete carries the id the approval named, so a branch somebody moved is
    // refused by the compare and swap itself.
    repo.refs.delete(branch_ref, approved, null) catch |err| switch (err) {
        error.CasMismatch => return branchMoved(gpa, &repo, branch_ref, a, diag),
        error.RefNotFound => return refusedAct(gpa, diag, "there is no such branch", err),
        else => return refusedAct(gpa, diag, "the branch could not be deleted", err),
    };
    return .{ .git_branch_delete = .{ .deleted_id = try gpa.dupe(u8, a.points_at) } };
}

/// Always refuses. It names where the branch stands now against what the approval
/// said, so the person reads which of the two moved.
pub fn branchMoved(
    gpa: std.mem.Allocator,
    repo: *ziggit.Repository,
    branch_ref: []const u8,
    a: GitBranchDelete,
    diag: ?*?Diagnostic,
) PerformError!Result {
    if (!diagnostic.wants(diag)) return error.GitFailed;
    var owned: Diagnostic = .{ .branch_moved = .{ .branch = "", .at = "", .approved = "" } };
    errdefer owned.deinit(gpa);
    const names = &owned.branch_moved;
    const oid = repo.refs.resolve(branch_ref, null) catch null;
    names.at = if (oid) |held|
        try std.fmt.allocPrint(gpa, "{f}", .{held})
    else
        try gpa.dupe(u8, "another commit");
    names.branch = try gpa.dupe(u8, a.branch);
    names.approved = try gpa.dupe(u8, a.points_at);
    _ = diagnostic.note(diag, owned);
    return error.GitFailed;
}

/// A rule about a host must not become a handle on 127.0.0.1 or 169.254.169.254.
pub fn gateHost(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    host: []const u8,
    port: u16,
    addresses: *[Resolver.max_addresses]Resolver.Address,
    diag: ?*?Diagnostic,
) PerformError!usize {
    const found = ctx.resolver.lookup(io, host, addresses) catch |err| {
        if (diagnostic.wants(diag)) {
            const about = Diagnostic.NetHost{ .host = try gpa.dupe(u8, host), .port = port };
            _ = diagnostic.note(diag, switch (err) {
                error.NotResolved => .{ .net_host_not_resolved = about },
                error.TooManyAddresses => .{ .net_address_not_permitted = about },
            });
        }
        return switch (err) {
            error.NotResolved => error.FetchFailed,
            error.TooManyAddresses => error.AddressNotPermitted,
        };
    };
    for (addresses[0..found]) |address| {
        if (ctx.reachable(address)) continue;
        if (diagnostic.wants(diag)) {
            _ = diagnostic.note(diag, .{ .net_address_not_permitted = .{
                .host = try gpa.dupe(u8, host),
                .port = port,
            } });
        }
        return error.AddressNotPermitted;
    }
    return found;
}

pub fn performNetFetch(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    a: NetFetch,
    diag: ?*?Diagnostic,
) PerformError!Result {
    if (hasUnsafeUrlByte(a.url)) return error.UrlNotUsable;
    const uri = std.Uri.parse(a.url) catch return error.UrlNotUsable;
    if (!std.mem.eql(u8, uri.scheme, "http") and !std.mem.eql(u8, uri.scheme, "https")) {
        _ = diagnostic.note(diag, .{ .scheme_not_fetchable = uri.scheme });
        return error.UrlNotUsable;
    }

    const host_component = uri.host orelse return error.UrlNotUsable;
    // `toRawMaybeAlloc` allocates only when it must; its result wants an arena, never a lone free.
    var host_arena_state = std.heap.ArenaAllocator.init(gpa);
    defer host_arena_state.deinit();
    const host = try host_component.toRawMaybeAlloc(host_arena_state.allocator());
    if (!std.mem.eql(u8, host, a.host)) {
        if (diagnostic.wants(diag)) {
            _ = diagnostic.note(diag, .{ .host_not_approved = .{
                .approved = a.host,
                .named = try gpa.dupe(u8, host),
            } });
        }
        return error.HostNotApproved;
    }

    const port = uriPort(uri);
    var addresses: [Resolver.max_addresses]Resolver.Address = undefined;
    const found = try gateHost(gpa, io, ctx, host, port, &addresses, diag);

    var proxy: ?chock_net.HttpProxy = if (ctx.fetch_proxy) |endpoint| route: {
        if (found == 0) return error.FetchFailed;
        var address = addresses[0];
        address.setPort(port);
        break :route chock_net.HttpProxy.initPinned(gpa, uri, endpoint, address) catch return error.FetchFailed;
    } else null;
    defer if (proxy) |*route| route.deinit();
    const fetch_io = if (proxy) |*route| route.io() else io;
    var client: std.http.Client = .{ .allocator = gpa, .io = fetch_io };
    defer client.deinit();

    const protocol = std.http.Client.Protocol.fromUri(uri) orelse return error.UrlNotUsable;
    const pinned = if (proxy == null)
        try pinnedConnection(gpa, io, &client, host, addresses[0..found], port, protocol)
    else
        null;

    var request = client.request(switch (a.method) {
        .get => .GET,
        .head => .HEAD,
    }, uri, .{
        .keep_alive = false,
        // `not_allowed` would turn a 302 into an error and lose the `Location`.
        .redirect_behavior = .unhandled,
        .connection = pinned,
        .headers = .{
            .user_agent = .{ .override = user_agent },
            // `std.http.Client` turns URL user info into an `Authorization` header.
            .authorization = .omit,
        },
    }) catch {
        // `Client.deinit` asserts no connection is out; there's no `Request.deinit` to return it.
        if (pinned) |connection| client.connection_pool.release(connection, io);
        return error.FetchFailed;
    };
    defer request.deinit();

    request.sendBodiless() catch return error.FetchFailed;

    var redirect_buffer: [4 * 1024]u8 = undefined;
    var response = request.receiveHead(&redirect_buffer) catch |err| switch (err) {
        error.HttpContentEncodingUnsupported => return error.ResponseEncodingNotReadable,
        else => return error.FetchFailed,
    };

    // `head.location` points into the read buffer the body writes over.
    const location = try gpa.dupe(u8, response.head.location orelse "");
    errdefer gpa.free(location);

    // Read before either reader is taken: both invalidate the head strings.
    const encoding = response.head.content_encoding;
    // A HEAD answer carries no body regardless of its encoding header.
    const has_body = a.method != .head;

    const decompress_buffer: []u8 = if (!has_body) &.{} else switch (encoding) {
        .identity => &.{},
        .gzip, .deflate => try gpa.alloc(u8, std.compress.flate.max_window_len),
        // Refused here so a future zstd/compress reply hits this, not `Decompress.init`'s `unreachable`.
        .zstd, .compress => return error.ResponseEncodingNotReadable,
    };
    defer gpa.free(decompress_buffer);

    var transfer_buffer: [4 * 1024]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const body_reader = if (has_body)
        response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer)
    else
        response.reader(&transfer_buffer);
    const body = body_reader.allocRemaining(gpa, .limited(a.max_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return error.ResponseTooLarge,
        error.ReadFailed => return error.FetchFailed,
    };

    return .{ .net_fetch = .{
        .status = @backingInt(response.head.status),
        .body = body,
        .location = location,
    } };
}

/// Pins the checked address, closing the DNS rebinding window a second resolve would open.
///
pub fn pinnedConnection(
    gpa: std.mem.Allocator,
    io: std.Io,
    client: *std.http.Client,
    host: []const u8,
    checked: []const Resolver.Address,
    port: u16,
    protocol: std.http.Client.Protocol,
) PerformError!?*std.http.Client.Connection {
    if (std.Io.net.IpAddress.parse(host, port)) |_| return not_pinned else |_| {}

    var text: [max_ip_text]u8 = undefined;
    const pinned_host = pinnedHost(checked, &text) orelse return not_pinned;

    if (protocol == .tls) {
        // `Connection.Tls.create` asserts the time is set, so the bundle is made before `Client.request`.
        var bundle: std.crypto.Certificate.Bundle = .empty;
        const now = std.Io.Clock.real.now(io);
        bundle.rescan(gpa, io, now) catch {
            bundle.deinit(gpa);
            return error.FetchFailed;
        };
        client.ca_bundle = bundle;
        client.now = now;
    }

    return client.connectTcpOptions(.{
        .host = pinned_host,
        .port = port,
        .protocol = protocol,
        // The certificate is checked against this, and the pool is keyed on it.
        .proxied_host = std.Io.net.HostName.init(host) catch return error.FetchFailed,
        .proxied_port = port,
    }) catch return error.FetchFailed;
}

pub fn pinnedHost(checked: []const Resolver.Address, text: *[max_ip_text]u8) ?std.Io.net.HostName {
    for (checked) |address| switch (address) {
        .ip4 => |ip4| {
            const written = std.fmt.bufPrint(text, "{d}.{d}.{d}.{d}", .{
                ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3],
            }) catch return null;
            return std.Io.net.HostName.init(written) catch return null;
        },
        .ip6 => |ip6| {
            var writer = std.Io.Writer.fixed(text);
            ip6.format(&writer) catch return null;
            const formatted = writer.buffered();
            const close = std.mem.indexOfScalar(u8, formatted, ']') orelse return null;
            if (formatted.len == 0 or formatted[0] != '[' or close <= 1) return null;
            // HostName's public constructor admits DNS names only. Its network
            // lookup also accepts numeric IPv6, so use that already-validated
            // address text directly and avoid a second DNS lookup.
            return .{ .bytes = formatted[1..close] };
        },
    };
    return null;
}

/// Streams the scratch object from one descriptor, opened without following a link, into a
/// partial file beside its place in the project store. The bytes in that file are then inflated
/// and hashed, and the file takes the object's name only if the hash is that name. An object the
/// project holds already stays as it is.
pub fn copyVerifiedObject(
    io: std.Io,
    source: []const u8,
    target: []const u8,
    id: []const u8,
) !void {
    // NONBLOCK keeps a FIFO from blocking the open, and the descriptor is checked after it.
    const fd = try std.posix.openat(std.posix.AT.FDCWD, source, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    }, 0);
    var file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    defer file.close(io);
    const opened = try file.stat(io);
    if (opened.kind != .file) return error.ObjectNotAFile;

    const store = std.Io.Dir.cwd();
    if (std.fs.path.dirname(target)) |parent| try store.createDirPath(io, parent);

    // A named file and not `createFileAtomic`: the unnamed file that one makes is readable only
    // where `O_TMPFILE` is, so reading the bytes back to check them answers `NotOpenForReading`
    // on Darwin.
    var pick: u64 = undefined;
    io.random(std.mem.asBytes(&pick));
    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const partial = std.fmt.bufPrint(&name_buffer, "{s}.{x}.part", .{ target, pick }) catch
        return error.ObjectCopyFailed;

    var landing = try store.createFile(io, partial, .{
        .read = true,
        .exclusive = true,
        .permissions = .fromMode(0o444),
    });
    defer {
        landing.close(io);
        store.deleteFile(io, partial) catch {};
    }

    var read_buffer: [4096]u8 = undefined;
    var write_buffer: [4096]u8 = undefined;
    var from = file.reader(io, &read_buffer);
    var to = landing.writer(io, &write_buffer);
    _ = from.interface.streamRemaining(&to.interface) catch return error.ObjectCopyFailed;
    to.interface.flush() catch return error.ObjectCopyFailed;

    var check_buffer: [4096]u8 = undefined;
    var written = landing.reader(io, &check_buffer);
    try checkObjectStream(&written.interface, id);

    // A link and not a rename, so an object the project already holds is kept rather than replaced.
    store.hardLink(partial, store, target, io, .{}) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => |e| return e,
    };
}

/// A loose object is a zlib stream of `<kind> <size>\0<payload>`, and its name is the hash of
/// the inflated bytes. Nothing may follow the stream.
pub fn checkObjectStream(source: *std.Io.Reader, id: []const u8) error{ObjectDoesNotHashToItsName}!void {
    const format: ziggit.Format = if (id.len == 40) .sha1 else .sha256;
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var inflate = std.compress.flate.Decompress.init(source, .zlib, &window);
    const stream = &inflate.reader;

    const header = stream.takeSentinel(0) catch return error.ObjectDoesNotHashToItsName;
    const space = std.mem.indexOfScalar(u8, header, ' ') orelse return error.ObjectDoesNotHashToItsName;
    const kinds = [_][]const u8{ "blob", "tree", "commit", "tag" };
    for (kinds) |kind| {
        if (std.mem.eql(u8, kind, header[0..space])) break;
    } else return error.ObjectDoesNotHashToItsName;
    const digits = header[space + 1 ..];
    if (digits.len > 1 and digits[0] == '0') return error.ObjectDoesNotHashToItsName;
    for (digits) |c| if (!std.ascii.isDigit(c)) return error.ObjectDoesNotHashToItsName;
    const size = std.fmt.parseInt(u64, digits, 10) catch return error.ObjectDoesNotHashToItsName;

    var hasher = ziggit.Hasher.init(format);
    hasher.update(header);
    hasher.update(&.{0});
    var seen: u64 = 0;
    while (true) {
        const chunk = stream.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return error.ObjectDoesNotHashToItsName,
        };
        hasher.update(chunk);
        seen += chunk.len;
        stream.toss(chunk.len);
    }
    if (seen != size) return error.ObjectDoesNotHashToItsName;
    if (source.peekByte()) |_| return error.ObjectDoesNotHashToItsName else |_| {}

    var hex: [ziggit.Oid.max_formatted_length]u8 = undefined;
    if (!std.ascii.eqlIgnoreCase(hasher.final().toHex(&hex), id)) return error.ObjectDoesNotHashToItsName;
}

pub fn gitOk(
    gpa: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    cwd: []const u8,
    argv: []const []const u8,
) ![]u8 {
    var output = try git.run(gpa, testing.io, env, cwd, argv, null);
    defer output.deinit(gpa);
    // `zig build` treats stderr output as failure, so the error carries what git said.
    if (output.term != .exited or output.term.exited != 0) {
        try testing.expectEqualStrings("", output.stderr);
    }
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    return gpa.dupe(u8, std.mem.trimEnd(u8, output.stdout, "\n"));
}

test "an approved workspace.apply moves the objects and updates the ref" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    const objects_before = try project.objectList();
    defer gpa.free(objects_before);
    try testing.expect(std.mem.indexOf(u8, objects_before, new_id) == null);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/heads/main",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    try testing.expect(apply.objects.len >= 3);
    try testing.expect(apply.old_id.len > 0);
    try testing.expect(std.mem.indexOf(u8, apply.diff, "the agent wrote this") != null);

    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .workspace_apply = apply }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);
    try testing.expectEqual(Broker.Outcome.approved_by_user, attempt.done.outcome);
    try testing.expectEqual(apply.objects.len, attempt.done.result.workspace_apply.objects_moved);
    try testing.expectEqualStrings(new_id, attempt.done.result.workspace_apply.new_id);

    for (apply.objects) |id| {
        gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "cat-file", "-e", id }));
    }

    const head_now = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "refs/heads/main" });
    defer gpa.free(head_now);
    try testing.expectEqualStrings(new_id, head_now);

    const shown = try gitOk(gpa, &project.env, project.root_path, &.{ "show", "refs/heads/main:agent.txt" });
    defer gpa.free(shown);
    try testing.expectEqualStrings("the agent wrote this", shown);
}

test "a mode change, a binary file, a symlink and an exact rename are all written for the reader" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try writeInProject(&project, arena, "script.sh", "#!/bin/sh\n");
    try writeInProject(&project, arena, "old name.txt", "a file that moves\nwith two lines\n");
    try writeInProject(&project, arena, "blob.bin", "\x00\x01\x02 before");
    const old = try commitAll(&project, arena, "setup");

    _ = try gitOk(arena, &project.env, project.root_path, &.{ "mv", "old name.txt", "new name.txt" });
    try writeInProject(&project, arena, "blob.bin", "\x00\x01\x02 after");
    try writeInProject(&project, arena, "other.bin", "\x00\xff");
    try std.Io.Dir.cwd().symLink(testing.io, "tracked.txt", try std.fs.path.join(arena, &.{ project.root_path, "link" }), .{});
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "add", "-A" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "update-index", "--chmod=+x", "script.sh" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", "change" });
    const new = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    try expectChangeAgrees(&project, arena, old, new);

    // The scenario must hold each thing a reviewer looks for, or agreement says nothing.
    const written = try gitOk(arena, &project.env, project.root_path, &.{ "diff", old, new });
    for ([_][]const u8{ "old mode 100644", "new mode 100755", "rename from old name.txt", "Binary files", "new file mode 120000" }) |needle| {
        if (std.mem.indexOf(u8, written, needle) == null) try testing.expectEqualStrings(needle, written);
    }
}

test "a rename with an edit reads as a deletion and an addition, so every changed line is still shown" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try writeInProject(&project, arena, "before.txt", "one\ntwo\nthree\nfour\nfive\nsix\n");
    const old = try commitAll(&project, arena, "setup");
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "mv", "before.txt", "after.txt" });
    try writeInProject(&project, arena, "after.txt", "one\ntwo\nthree\nfour\nfive\nSIX\n");
    const new = try commitAll(&project, arena, "move and edit");

    var repo = try integrate.openRepository(arena, testing.io, project.root_path, .{}, null);
    defer repo.deinit();
    const mine = try describeChange(arena, &repo, old, new, null);
    try testing.expect(std.mem.indexOf(u8, try gitOk(arena, &project.env, project.root_path, &.{ "diff", old, new }), "rename from before.txt") != null);
    for ([_][]const u8{ "deleted file mode 100644", "-six", "new file mode 100644", "+SIX", "a/before.txt", "b/after.txt" }) |needle| {
        try testing.expect(std.mem.indexOf(u8, mine, needle) != null);
    }
}

test "a submodule that is added, moved and removed names the commit it points at" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const first = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    try writeInProject(&project, arena, "other.txt", "other\n");
    const second = try commitAll(&project, arena, "second");
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "update-index", "--add", "--cacheinfo", try std.fmt.allocPrint(arena, "160000,{s},module", .{first}) });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", "add the submodule" });
    const added = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "update-index", "--cacheinfo", try std.fmt.allocPrint(arena, "160000,{s},module", .{second}) });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", "move the submodule" });
    const moved = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "update-index", "--force-remove", "module" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", "remove the submodule" });
    const removed = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });

    try expectChangeAgrees(&project, arena, second, added);
    try expectChangeAgrees(&project, arena, added, moved);
    try expectChangeAgrees(&project, arena, moved, removed);
}

test "a new ref is described by the commit's id, its subject and what it adds, a root commit included" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    try expectChangeAgrees(&project, arena, "", root);

    try writeInProject(&project, arena, "next.txt", "next\n");
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "add", "-A" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", "a subject that\nwraps\n\nand a body" });
    const child = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    try expectChangeAgrees(&project, arena, "", child);
}

test "an apply keeps the bytes of an object the project store already holds" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const existing_id = try gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD:tracked.txt" });
    const target = try projectObjectPath(arena, &project, existing_id);
    const before = try std.Io.Dir.cwd().readFileAlloc(io, target, arena, .limited(4096));

    const planted = try objectPath(arena, session.worktree.object_store_source, existing_id);
    try std.Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(planted).?);
    try writeFileAbsolute(io, planted, "planted bytes");

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    try testing.expectError(error.WriteFailed, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .workspace_apply = apply })));

    const after = try std.Io.Dir.cwd().readFileAlloc(io, target, arena, .limited(4096));
    try testing.expectEqualSlices(u8, before, after);
}

test "an apply refuses a scratch entry that became a symlink after the description" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    const blob_spec = try std.fmt.allocPrint(arena, "{s}:agent.txt", .{new_id});
    const blob_id = try gitOk(arena, &session.env, session.worktree.path, &.{ "rev-parse", blob_spec });
    const entry = try objectPath(arena, session.worktree.object_store_source, blob_id);
    const secret = try std.fs.path.join(arena, &.{ project.scratch_path, "host-secret.txt" });
    try writeFileAbsolute(io, secret, "a file of the host\n");
    try std.Io.Dir.deleteFileAbsolute(io, entry);
    try std.Io.Dir.cwd().symLink(io, secret, entry, .{});

    try testing.expectError(error.WriteFailed, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .workspace_apply = apply })));

    const target = try projectObjectPath(arena, &project, blob_id);
    const landed = std.Io.Dir.cwd().readFileAlloc(io, target, arena, .limited(4096)) catch return;
    try testing.expect(!std.mem.eql(u8, landed, "a file of the host\n"));
}

test "an apply refuses a scratch entry that became a FIFO after the description without blocking" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    const blob_spec = try std.fmt.allocPrint(arena, "{s}:agent.txt", .{new_id});
    const blob_id = try gitOk(arena, &session.env, session.worktree.path, &.{ "rev-parse", blob_spec });
    const entry = try objectPath(arena, session.worktree.object_store_source, blob_id);
    try std.Io.Dir.deleteFileAbsolute(io, entry);
    const entry_z = try arena.dupeSentinel(u8, entry, 0);
    const made = std.os.linux.mknodat(std.posix.AT.FDCWD, entry_z, std.os.linux.S.IFIFO | 0o600, 0);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(made));

    try testing.expectError(error.WriteFailed, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .workspace_apply = apply })));
}

test "a refused workspace.apply leaves the user's repository byte for byte unchanged" {
    // Objects and refs both: a refused ref leaves refs identical and the object list longer.
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    const objects_before = try project.objectList();
    defer gpa.free(objects_before);
    const refs_before = try project.refList();
    defer gpa.free(refs_before);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/heads/main",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);
    try testing.expect(apply.objects.len >= 3);

    var attempt = try askAndAnswer(gpa, io, .refused_by_user, ctx, testAsk(.{ .workspace_apply = apply }));
    try testing.expect(attempt == .refused);
    try testing.expectEqual(Broker.Outcome.refused_by_user, attempt.refused);
    try testing.expect(!attempt.refused.permits());

    const objects_after = try project.objectList();
    defer gpa.free(objects_after);
    const refs_after = try project.refList();
    defer gpa.free(refs_after);

    try testing.expectEqualStrings(objects_before, objects_after);
    try testing.expectEqualStrings(refs_before, refs_after);

    for (apply.objects) |id| {
        gpa.free(try gitOk(gpa, &session.env, session.worktree.path, &.{ "cat-file", "-e", id }));
    }
}

test "a workspace.apply the project's own policy allows lands with nobody at the keyboard" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "the agent wrote this\n", "work from the session");
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const allow_apply: [:0]const u8 =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "workspace.apply", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const policy = try chock_policy.table.Table.parse(gpa, allow_apply, null);
    defer chock_policy.table.Table.destroy(gpa, policy);
    const broker = Broker{ .policy = policy, .waiter = Broker.SystemWaiter.waiter() };

    var ask = testAsk(.{ .workspace_apply = apply });
    ask.timeout_ms = 0;

    var attempt = try run(&broker, gpa, io, store, &locked, ctx, ask, null);
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);
    try testing.expectEqual(Broker.Outcome.allowed_by_policy, attempt.done.outcome);

    for (apply.objects) |id| {
        gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "cat-file", "-e", id }));
    }
    const ref_now = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "refs/chock/01SESSION" });
    defer gpa.free(ref_now);
    try testing.expectEqualStrings(new_id, ref_now);

    const main_now = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "refs/heads/main" });
    defer gpa.free(main_now);
    try testing.expect(!std.mem.eql(u8, main_now, new_id));
}

test "an approved git.commit makes the commit the user read the diff of" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const new_file = try std.fs.path.join(gpa, &.{ project.root_path, "added.txt" });
    defer gpa.free(new_file);
    try writeFileAbsolute(io, new_file, "brand new\n");

    const before = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(before);

    const ctx = Context{ .env = &project.env };
    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .git_commit = .{
        .repository = project.root_path,
        .paths = &.{"added.txt"},
        .message = "add the new file",
        .diff = "+brand new\n",
    } }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);

    const after = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(after);
    try testing.expect(!std.mem.eql(u8, before, after));
    try testing.expectEqualStrings(after, attempt.done.result.git_commit.commit_id);

    const message = try gitOk(gpa, &project.env, project.root_path, &.{ "log", "-1", "--format=%s" });
    defer gpa.free(message);
    try testing.expectEqualStrings("add the new file", message);

    const content = try gitOk(gpa, &project.env, project.root_path, &.{ "show", "HEAD:added.txt" });
    defer gpa.free(content);
    try testing.expectEqualStrings("brand new", content);
}

test "git.commit stages only the paths the user read, and leaves the rest alone" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const approved = try std.fs.path.join(gpa, &.{ project.root_path, "approved.txt" });
    defer gpa.free(approved);
    try writeFileAbsolute(io, approved, "the user read this\n");

    const sneaked = try std.fs.path.join(gpa, &.{ project.root_path, "sneaked.txt" });
    defer gpa.free(sneaked);
    try writeFileAbsolute(io, sneaked, "the user never read this\n");

    const ctx = Context{ .env = &project.env };
    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .git_commit = .{
        .repository = project.root_path,
        .paths = &.{"approved.txt"},
        .message = "only the approved path",
        .diff = "+the user read this\n",
    } }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);

    const listed = try gitOk(gpa, &project.env, project.root_path, &.{ "show", "--name-only", "--format=", "HEAD" });
    defer gpa.free(listed);
    try testing.expectEqualStrings("approved.txt", listed);
}

test "a local git.push moves the remote ref and runs no hook of the target" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var remote_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const remote_path = try makeRemote(gpa, &project, &remote_buffer);
    const old_id = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(old_id);
    const new_id = try commitTracked(gpa, &project, "second commit\n");
    defer gpa.free(new_id);

    // Each of these would refuse the push if git ran it.
    for ([_][]const u8{ "pre-receive", "update", "post-receive" }) |name| {
        const hook_path = try std.fmt.allocPrint(gpa, "{s}/hooks/{s}", .{ remote_path, name });
        defer gpa.free(hook_path);
        var hook = try std.Io.Dir.createFileAbsolute(io, hook_path, .{ .permissions = .executable_file });
        defer hook.close(io);
        try hook.writeStreamingAll(io, "#!/bin/sh\nexit 1\n");
    }

    const ctx = Context{ .env = &project.env };
    var result = try perform(gpa, io, ctx, pushOf(&project, remote_path, old_id, new_id, false), null);
    defer result.deinit(gpa);
    try testing.expectEqualStrings("refs/heads/main", result.git_push.remote_ref);
    try testing.expectEqualStrings(new_id, result.git_push.new_id);
    try expectRemoteAt(gpa, &project, remote_path, new_id);
}

test "a push the remote cannot fast forward is refused, and a forced one is sent" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var remote_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const remote_path = try makeRemote(gpa, &project, &remote_buffer);
    const first = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(first);
    const remote_side = try commitTracked(gpa, &project, "remote side\n");
    defer gpa.free(remote_side);
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "push", "origin", "refs/heads/main:refs/heads/main" }));
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "reset", "--hard", first }));
    const local_side = try commitTracked(gpa, &project, "local side\n");
    defer gpa.free(local_side);

    const ctx = Context{ .env = &project.env };
    var diag: ?Diagnostic = null;
    defer if (diag) |*held| held.deinit(gpa);
    try testing.expectError(error.GitFailed, perform(gpa, io, ctx, pushOf(&project, remote_path, remote_side, local_side, false), &diag));
    try testing.expect(diag.? == .git_refused_the_act);
    try testing.expect(std.mem.indexOf(u8, diag.?.git_refused_the_act, "fast forward") != null);
    try expectRemoteAt(gpa, &project, remote_path, remote_side);

    var result = try perform(gpa, io, ctx, pushOf(&project, remote_path, remote_side, local_side, true), null);
    defer result.deinit(gpa);
    try expectRemoteAt(gpa, &project, remote_path, local_side);
}

test "a push whose lease does not hold is refused and the remote ref stays where it was" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var remote_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const remote_path = try makeRemote(gpa, &project, &remote_buffer);
    const first = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(first);
    const moved = try commitTracked(gpa, &project, "somebody else moved it\n");
    defer gpa.free(moved);
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "push", "origin", "refs/heads/main:refs/heads/main" }));
    const newer = try commitTracked(gpa, &project, "newer\n");
    defer gpa.free(newer);

    const ctx = Context{ .env = &project.env };
    var diag: ?Diagnostic = null;
    defer if (diag) |*held| held.deinit(gpa);
    // The approval saw the remote at `first`, and it is at `moved` now.
    try testing.expectError(error.GitFailed, perform(gpa, io, ctx, pushOf(&project, remote_path, first, newer, false), &diag));
    try testing.expect(std.mem.indexOf(u8, diag.?.git_refused_the_act, "no longer at") != null);
    try testing.expect(std.mem.indexOf(u8, diag.?.git_refused_the_act, first) != null);
    try expectRemoteAt(gpa, &project, remote_path, moved);
}

test "a git.push to a file url is refused" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var remote_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const remote_path = try makeRemote(gpa, &project, &remote_buffer);
    const old_id = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(old_id);
    const new_id = try commitTracked(gpa, &project, "second commit\n");
    defer gpa.free(new_id);

    const url = try std.fmt.allocPrint(gpa, "file://{s}", .{remote_path});
    defer gpa.free(url);
    const ctx = Context{ .env = &project.env };
    var diag: ?Diagnostic = null;
    defer if (diag) |*held| held.deinit(gpa);
    try testing.expectError(error.GitFailed, perform(gpa, io, ctx, pushOf(&project, url, old_id, new_id, false), &diag));
    try testing.expect(std.mem.indexOf(u8, diag.?.git_refused_the_act, "file://") != null);
    try expectRemoteAt(gpa, &project, remote_path, old_id);
}

test "a git.push to the git daemon is refused" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const head = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(head);
    const ctx = Context{ .env = &project.env };
    var diag: ?Diagnostic = null;
    defer if (diag) |*held| held.deinit(gpa);
    try testing.expectError(error.GitFailed, perform(gpa, testing.io, ctx, pushOf(&project, "git://example.invalid/r.git", head, head, false), &diag));
    try testing.expect(std.mem.indexOf(u8, diag.?.git_refused_the_act, "git daemon") != null);
}

test "a git.push to a loopback host is refused before anything connects" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const head = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
    defer gpa.free(head);
    const ctx = Context{ .env = &project.env };
    var diag: ?Diagnostic = null;
    defer if (diag) |*held| held.deinit(gpa);
    try testing.expectError(error.AddressNotPermitted, perform(gpa, testing.io, ctx, pushOf(&project, "https://127.0.0.1/r.git", head, head, false), &diag));
    try testing.expect(diag.? == .net_address_not_permitted);
}

test "a forced push says so in what the user reads, and a plain one does not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var push: GitPush = .{
        .repository = "/home/ross/project",
        .remote = "origin",
        .remote_url = "https://example.invalid/ross/project.git",
        .remote_ref = "refs/heads/main",
        .old_id = "1111111111111111111111111111111111111111",
        .new_id = "2222222222222222222222222222222222222222",
        .commits = "2222222 raise the limit",
        .force = true,
    };
    const forced_summary = try (Action{ .git_push = push }).summary(arena);
    try testing.expect(std.mem.indexOf(u8, forced_summary, "force") != null);
    push.force = false;
    const plain_summary = try (Action{ .git_push = push }).summary(arena);
    try testing.expect(std.mem.indexOf(u8, plain_summary, "force") == null);
}

test "an approved git.branch.delete removes the branch, and a moved branch is refused" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "branch", "spike" }));
    const points_at = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "refs/heads/spike" });
    defer gpa.free(points_at);

    const ctx = Context{ .env = &project.env };

    try testing.expectError(error.GitFailed, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .git_branch_delete = .{
        .repository = project.root_path,
        .branch = "spike",
        .points_at = "0123456789012345678901234567890123456789",
        .merged_into = "refs/heads/main",
    } })));
    const still_there = try gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "refs/heads/spike" });
    defer gpa.free(still_there);
    try testing.expectEqualStrings(points_at, still_there);

    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .git_branch_delete = .{
        .repository = project.root_path,
        .branch = "spike",
        .points_at = points_at,
        .merged_into = "refs/heads/main",
    } }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);
    try testing.expectEqualStrings(points_at, attempt.done.result.git_branch_delete.deleted_id);

    var gone = try git.run(gpa, io, &project.env, project.root_path, &.{ "rev-parse", "--verify", "refs/heads/spike" }, null);
    defer gone.deinit(gpa);
    try testing.expect(gone.term != .exited or gone.term.exited != 0);
}
