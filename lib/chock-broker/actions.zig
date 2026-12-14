//! The eight acts the broker can do, and the one way to ask for one. An
//! approval does one act; it does not widen the sandbox.

const std = @import("std");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_version = @import("chock-version");
const chock_workspace = @import("chock-workspace");
const ziggit = @import("ziggit");
const ziggit_revwalk = @import("ziggit-revwalk");
const Broker = @import("Broker.zig");
const diagnostic = @import("diagnostic.zig");
const git_write = @import("git_write.zig");
const integrate = @import("integrate.zig");
const network = @import("network.zig");
pub const Diagnostic = diagnostic.Diagnostic;

const event = chock_proto.event;

/// A person approving a change has to see every line it touches. An exact rename
/// hides nothing, since the content is identical either way. An inexact one folds
/// the edit into the move header, so only a perfect match counts as a rename here.
const review_diff: ziggit.DiffOptions = .{ .rename_threshold = 100 };
const git = chock_workspace.git;

pub const Kind = enum {
    git_commit,
    git_push,
    git_branch_delete,
    net_fetch,
    nix_build,
    file_write,
    workspace_apply,
    model_select,

    /// `chock-policy` matches a `git.*` prefix on this dotted spelling.
    pub fn wireName(self: Kind) []const u8 {
        return switch (self) {
            .git_commit => "git.commit",
            .git_push => "git.push",
            .git_branch_delete => "git.branch.delete",
            .net_fetch => "net.fetch",
            .nix_build => "nix.build",
            .file_write => "file.write",
            .workspace_apply => "workspace.apply",
            .model_select => "model.select",
        };
    }
};

pub const self_asked_tool = "request_action";

pub const GitCommit = struct {
    repository: []const u8,
    paths: []const []const u8,
    message: []const u8,
    diff: []const u8,
};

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

pub const GitBranchDelete = struct {
    repository: []const u8,
    branch: []const u8,
    points_at: []const u8,
    merged_into: []const u8,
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

pub const NixBuild = struct {
    installable: []const u8,
    /// The sandbox never has this socket, and the broker does.
    daemon_socket: []const u8 = default_nix_daemon_socket,
};

pub const FileWrite = struct {
    path: []const u8,
    workspace_root: []const u8,
    contents: []const u8,
    previous: ?[]const u8 = null,

    pub fn describing(
        arena: std.mem.Allocator,
        io: std.Io,
        params: struct {
            path: []const u8,
            workspace_root: []const u8,
            contents: []const u8,
        },
        diag: ?*?Diagnostic,
    ) DescribeError!FileWrite {
        const previous: ?[]const u8 = if (std.Io.Dir.cwd().readFileAlloc(
            io,
            params.path,
            arena,
            .limited(max_previous_bytes),
        )) |bytes| bytes else |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => return error.OutOfMemory,
            // A silent empty "what is there now" would read as an empty file.
            error.StreamTooLong => "[more bytes than the broker shows, and every one of them is replaced]",
            else => {
                _ = diagnostic.note(diag, .{ .path_read_failed = .{ .path = params.path, .err = err } });
                return error.Unexpected;
            },
        };

        return .{
            .path = params.path,
            .workspace_root = params.workspace_root,
            .contents = params.contents,
            .previous = previous,
        };
    }
};

pub const max_previous_bytes: usize = 1 << 20;

pub const WorkspaceApply = struct {
    repository: []const u8,
    scratch_object_store: []const u8,
    project_object_store: []const u8,
    ref: []const u8,
    old_id: []const u8,
    new_id: []const u8,
    objects: []const []const u8,
    diff: []const u8,
    /// No default: `chock_policy.apply.Settings` decides where work lands.
    integration: integrate.Plan,
    /// The `workspace` block's copies onto the user's files when this applies; one answer covers both.
    copies: []const []const u8 = &.{},

    pub fn describing(
        arena: std.mem.Allocator,
        io: std.Io,
        params: struct {
            repository: []const u8,
            scratch_object_store: []const u8,
            ref: []const u8,
            new_id: []const u8,
            wanted: integrate.Wanted,
            copies: []const []const u8 = &.{},
            claimed_identity_in_message: bool = false,
            identity: chock_policy.identity.Identity = .{},
            signing: ?git_write.Signing = null,
        },
        diag: ?*?Diagnostic,
    ) DescribeError!WorkspaceApply {
        try checkScratchStoreShape(io, params.scratch_object_store, diag);

        var repo = try integrate.openRepository(arena, io, params.repository, .{ .alternate_directories = &.{params.scratch_object_store} }, diag);
        defer repo.deinit();

        // The common directory: `.git/objects` is wrong for a worktree or bare repo.
        var common_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const common_len = repo.layout.common_dir.realPath(io, &common_buffer) catch |err| {
            var no_detail: ?ziggit.Diagnostic = null;
            return integrate.refused(arena, diag, params.repository, err, &no_detail);
        };
        const project_object_store = try std.fs.path.join(arena, &.{ common_buffer[0..common_len], "objects" });

        const old_id = try readRef(arena, &repo, params.ref, diag);

        // Before the object list: a merge/rebase/squash builds new commits the list must hold.
        const integration = try integrate.planning(arena, io, .{
            .repository = params.repository,
            .scratch_object_store = params.scratch_object_store,
            .project_object_store = project_object_store,
            .wanted = params.wanted,
            .ref = params.ref,
            .new_id = params.new_id,
            .claimed_identity_in_message = params.claimed_identity_in_message,
            .identity = params.identity,
            .signing = params.signing,
        }, diag);

        const objects = try looseObjects(arena, io, params.scratch_object_store, diag);

        const diff = try describeChange(arena, &repo, old_id, params.new_id, diag);

        return .{
            .repository = params.repository,
            .scratch_object_store = params.scratch_object_store,
            .project_object_store = project_object_store,
            .ref = params.ref,
            .old_id = old_id,
            .new_id = params.new_id,
            .objects = objects,
            .diff = diff,
            .integration = integration,
            .copies = params.copies,
        };
    }
};

/// What a person reads before work lands: the diff from `old_id`, or for a new ref everything
/// since the merge base with HEAD, headed by the id and subject of the newest commit.
fn describeChange(
    arena: std.mem.Allocator,
    repo: *ziggit.Repository,
    old_id: []const u8,
    new_id: []const u8,
    diag: ?*?Diagnostic,
) DescribeError![]u8 {
    var fault: ?ziggit.Diagnostic = null;
    defer if (fault) |*it| it.deinit(arena);
    const new = ziggit.Oid.parse(repo.format, new_id) catch |err|
        return integrate.refused(arena, diag, new_id, err, &fault);

    var text: std.Io.Writer.Allocating = .init(arena);
    var changes: ziggit.Diff = undefined;
    if (old_id.len > 0) {
        const old = ziggit.Oid.parse(repo.format, old_id) catch |err|
            return integrate.refused(arena, diag, old_id, err, &fault);
        changes = ziggit.diffCommits(arena, &repo.odb, old, new, review_diff, &fault) catch |err|
            return integrate.refused(arena, diag, "the diff to apply", err, &fault);
    } else {
        const bytes = repo.odb.readAlloc(arena, new, integrate.max_commit_bytes, &fault) catch |err|
            return integrate.refused(arena, diag, new_id, err, &fault);
        const commit = ziggit.Commit.parse(arena, repo.format, bytes) catch |err|
            return integrate.refused(arena, diag, new_id, err, &fault);
        const subject = try integrate.subjectOf(arena, commit.message);
        text.writer.print("{s}\n{s}\n\n\n", .{ new_id, subject }) catch return error.OutOfMemory;
        // The ref does not exist yet, so everything since the branch's tip lands.
        const tip: ?ziggit.Oid = repo.refs.resolve("HEAD", &fault) catch |err| switch (err) {
            error.RefNotFound => null,
            else => return integrate.refused(arena, diag, "HEAD", err, &fault),
        };
        const fork: ?ziggit.Oid = if (tip) |at|
            ziggit.mergeBase(arena, repo, at, new, &fault) catch |err|
                return integrate.refused(arena, diag, "the base of the commits to apply", err, &fault)
        else
            null;
        // A commit the branch holds already has no range, so it shows as `git show` does: against its first parent.
        const from: ?ziggit.Oid = if (fork) |id| blk: {
            if (!id.eql(new)) break :blk id;
            break :blk if (commit.parents.len > 0) commit.parents[0] else null;
        } else null;
        const base: ?ziggit.Oid = if (from) |id| blk: {
            const base_bytes = repo.odb.readAlloc(arena, id, integrate.max_commit_bytes, &fault) catch |err|
                return integrate.refused(arena, diag, "the base of the commits to apply", err, &fault);
            const base_commit = ziggit.Commit.parse(arena, repo.format, base_bytes) catch |err|
                return integrate.refused(arena, diag, "the base of the commits to apply", err, &fault);
            break :blk base_commit.tree;
        } else null;
        changes = ziggit.diffTrees(arena, &repo.odb, base, commit.tree, review_diff, &fault) catch |err|
            return integrate.refused(arena, diag, "the diff to apply", err, &fault);
    }
    for (changes.patches) |patch| {
        patch.writeUnified(&text.writer) catch return error.OutOfMemory;
        writeSubprojectLines(&text.writer, patch) catch return error.OutOfMemory;
    }
    return arena.dupe(u8, std.mem.trimEnd(u8, text.written(), "\n"));
}

/// A submodule has no text to diff, so the diff names the commit it points at, as git does.
fn writeSubprojectLines(w: *std.Io.Writer, patch: ziggit.Patch) std.Io.Writer.Error!void {
    const old_pointer = patch.old_mode == .gitlink and patch.status != .added;
    const new_pointer = patch.new_mode == .gitlink and patch.status != .deleted;
    if (!old_pointer and !new_pointer) return;
    var old_hex: [ziggit.Oid.max_formatted_length]u8 = undefined;
    var new_hex: [ziggit.Oid.max_formatted_length]u8 = undefined;
    try w.writeAll(if (old_pointer) "--- a/" else "--- /dev/null\n");
    if (old_pointer) try w.print("{s}\n", .{patch.old_path});
    try w.writeAll(if (new_pointer) "+++ b/" else "+++ /dev/null\n");
    if (new_pointer) try w.print("{s}\n", .{patch.new_path});
    try w.print("@@ -{s} +{s} @@\n", .{ if (old_pointer) "1" else "0,0", if (new_pointer) "1" else "0,0" });
    if (old_pointer) try w.print("-Subproject commit {s}\n", .{patch.old_oid.?.toHex(&old_hex)});
    if (new_pointer) try w.print("+Subproject commit {s}\n", .{patch.new_oid.?.toHex(&new_hex)});
}

fn readRef(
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

/// Runs before the host reads anything from the scratch store, so a pack is never parsed and an
/// `info/alternates` file the session wrote never names a directory for the host to read.
fn checkScratchStoreShape(
    io: std.Io,
    path: []const u8,
    diag: ?*?Diagnostic,
) DescribeError!void {
    var dir = std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch |err| {
        _ = diagnostic.note(diag, .{ .scratch_store_unreadable = .{ .path = path, .err = err } });
        return error.Unexpected;
    };
    defer dir.close(io);

    if (dir.access(io, "info/alternates", .{ .follow_symlinks = false })) |_| {
        return error.AlternatesFound;
    } else |_| {}

    var packs = dir.openDir(io, "pack", .{ .iterate = true, .follow_symlinks = false }) catch return;
    defer packs.close(io);
    var it = packs.iterate();
    const first = it.next(io) catch return error.PackedObjectsFound;
    if (first != null) return error.PackedObjectsFound;
}

/// A pack file refuses the description; only `git gc` writes one, and Chock never runs it.
fn looseObjects(
    arena: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    diag: ?*?Diagnostic,
) DescribeError![]const []const u8 {
    var dir = std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch |err| {
        _ = diagnostic.note(diag, .{ .scratch_store_unreadable = .{ .path = path, .err = err } });
        return error.Unexpected;
    };
    defer dir.close(io);

    var walker = try dir.walk(arena);
    defer walker.deinit();

    var ids: std.ArrayList([]const u8) = .empty;
    while (walker.next(io) catch |err| {
        _ = diagnostic.note(diag, .{ .scratch_store_walk_failed = err });
        return error.Unexpected;
    }) |entry| {
        if (entry.kind != .file) continue;
        if (std.mem.startsWith(u8, entry.path, "info" ++ std.fs.path.sep_str)) continue;
        if (std.mem.startsWith(u8, entry.path, "pack" ++ std.fs.path.sep_str)) return error.PackedObjectsFound;

        const id = objectIdOfPath(arena, entry.path) catch |err| switch (err) {
            error.NotAnObject => {
                // `entry.path` belongs to the walker, so this keeps a copy.
                if (diagnostic.wants(diag)) {
                    _ = diagnostic.note(diag, .{
                        .scratch_store_holds_a_non_object = try arena.dupe(u8, entry.path),
                    });
                }
                continue;
            },
            else => |e| return e,
        };
        try ids.append(arena, id);
    }

    const owned = try ids.toOwnedSlice(arena);
    std.mem.sort([]const u8, owned, {}, lessThanBytes);
    return owned;
}

fn lessThanBytes(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn objectIdOfPath(arena: std.mem.Allocator, entry_path: []const u8) (std.mem.Allocator.Error || error{NotAnObject})![]const u8 {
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

pub const ModelSelect = struct {
    from: []const u8,
    to: []const u8,
};

pub const default_fetch_bytes: usize = 8 * 1024 * 1024;

pub const default_nix_daemon_socket = "/nix/var/nix/daemon-socket/socket";

/// The name a `robots.txt` group is written for; no version, or a release would stop matching.
pub const product_token = "chock";

pub const user_agent = product_token ++ "/" ++ chock_version.text;

pub const Action = union(Kind) {
    git_commit: GitCommit,
    git_push: GitPush,
    git_branch_delete: GitBranchDelete,
    net_fetch: NetFetch,
    nix_build: NixBuild,
    file_write: FileWrite,
    workspace_apply: WorkspaceApply,
    model_select: ModelSelect,

    pub fn name(self: Action) []const u8 {
        return std.meta.activeTag(self).wireName();
    }

    /// What a session grant covers beyond the action name. Empty means a repeat of the exact question.
    pub fn scope(self: Action, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return switch (self) {
            .git_commit => |a| gpa.dupe(u8, a.repository),
            .git_push => |a| std.fmt.allocPrint(gpa, "{s} {s}{s}", .{
                a.remote_url,
                a.remote_ref,
                if (a.force) " force" else "",
            }),
            .git_branch_delete => |a| std.fmt.allocPrint(gpa, "{s} {s}", .{ a.repository, a.branch }),
            .net_fetch => |a| std.fmt.allocPrint(gpa, "{s} {s}", .{ a.method.wireName(), a.host }),
            .nix_build => |a| gpa.dupe(u8, a.installable),
            .file_write => |a| gpa.dupe(u8, a.path),
            .model_select => |a| std.fmt.allocPrint(gpa, "{s} {s}", .{ a.from, a.to }),
            .workspace_apply => gpa.alloc(u8, 0),
        };
    }

    pub fn summary(self: Action, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return switch (self) {
            .git_commit => |a| std.fmt.allocPrint(
                gpa,
                "commit {d} {s} in {s}, as \"{s}\"",
                .{ a.paths.len, plural(a.paths.len, "path", "paths"), a.repository, firstLine(a.message) },
            ),
            .git_push => |a| std.fmt.allocPrint(
                gpa,
                "{s} {s} on {s} ({s}) to {s}",
                .{
                    if (a.force) "force-set" else "set",
                    a.remote_ref,
                    a.remote,
                    a.remote_url,
                    shortId(a.new_id),
                },
            ),
            .git_branch_delete => |a| std.fmt.allocPrint(
                gpa,
                "delete the branch {s}, at {s}, in {s}",
                .{ a.branch, shortId(a.points_at), a.repository },
            ),
            .net_fetch => |a| std.fmt.allocPrint(
                gpa,
                "read {s} {s} from the host {s}",
                .{ a.method.wireName(), a.url, a.host },
            ),
            .nix_build => |a| std.fmt.allocPrint(
                gpa,
                "realise {s} through the Nix daemon at {s}",
                .{ a.installable, a.daemon_socket },
            ),
            .file_write => |a| std.fmt.allocPrint(
                gpa,
                "put {d} bytes at {s}, outside the workspace",
                .{ a.contents.len, a.path },
            ),
            // A park must say in words that no branch moves: merge and park share the same "y".
            .workspace_apply => |a| switch (a.integration) {
                .move => |m| std.fmt.allocPrint(
                    gpa,
                    "land {d} {s} of the session in {s}, set {s} to {s}, and {s} it into {s}",
                    .{
                        a.objects.len,
                        plural(a.objects.len, "object", "objects"),
                        a.repository,
                        a.ref,
                        shortId(a.new_id),
                        m.landing.wireName(),
                        m.branch,
                    },
                ),
                .park => |p| if (p.wanted == null) std.fmt.allocPrint(
                    gpa,
                    "land {d} {s} of the session in {s}, and set {s} to {s}. " ++
                        "No branch of yours moves, because {s}",
                    .{
                        a.objects.len,
                        plural(a.objects.len, "object", "objects"),
                        a.repository,
                        a.ref,
                        shortId(a.new_id),
                        p.why.sentence(),
                    },
                ) else std.fmt.allocPrint(
                    gpa,
                    "land {d} {s} of the session in {s}, and set {s} to {s}. " ++
                        "No branch of yours moves: the {s} this apply would take does not " ++
                        "happen, because {s}",
                    .{
                        a.objects.len,
                        plural(a.objects.len, "object", "objects"),
                        a.repository,
                        a.ref,
                        shortId(a.new_id),
                        p.wanted.?.wireName(),
                        p.why.sentence(),
                    },
                ),
            },
            .model_select => |a| std.fmt.allocPrint(
                gpa,
                "use the model {s} from now on, in place of {s}",
                .{ a.to, a.from },
            ),
        };
    }

    pub fn detail(self: Action, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return switch (self) {
            .git_commit => |a| commit: {
                const paths = try indentedList(gpa, a.paths);
                defer gpa.free(paths);
                break :commit std.fmt.allocPrint(gpa,
                    \\repository: {s}
                    \\message: {s}
                    \\paths that become the commit:
                    \\{s}what those paths change:
                    \\{s}
                , .{ a.repository, a.message, paths, a.diff });
            },
            .git_push => |a| std.fmt.allocPrint(gpa,
                \\repository the objects come from: {s}
                \\remote: {s}
                \\remote address: {s}
                \\ref on the remote: {s}
                \\that ref is at: {s}
                \\that ref moves to: {s}
                \\force: {s}
                \\what moves onto the remote:
                \\{s}
            , .{
                a.repository,
                a.remote,
                a.remote_url,
                a.remote_ref,
                if (a.old_id.len > 0) a.old_id else "nothing, the ref is not there yet",
                a.new_id,
                if (a.force) "yes, the remote loses any commit the new tip does not hold" else "no, a push that would drop commits is refused",
                a.commits,
            }),
            .git_branch_delete => |a| std.fmt.allocPrint(gpa,
                \\repository: {s}
                \\branch: {s}
                \\that branch is at: {s}
                \\{s}
            , .{
                a.repository,
                a.branch,
                a.points_at,
                if (a.merged_into.len > 0)
                    "that commit is still reached by another ref, so nothing becomes unreachable"
                else
                    "no other ref reaches that commit, so this work stops being named",
            }),
            .net_fetch => |a| std.fmt.allocPrint(gpa,
                \\host: {s}
                \\address: {s}
                \\this reads and never writes: the method is {s}
                \\at most {d} bytes of the reply are kept
                \\no redirect is followed, because a redirect reaches a host this does not cover
            , .{ a.host, a.url, a.method.wireName(), a.max_bytes }),
            .nix_build => |a| std.fmt.allocPrint(gpa,
                \\installable: {s}
                \\daemon socket: {s}
                \\the store is written by the daemon, never by this process
            , .{ a.installable, a.daemon_socket }),
            .file_write => |a| std.fmt.allocPrint(gpa,
                \\path: {s}
                \\the workspace it sits outside of: {s}
                \\what is there now:
                \\{s}
                \\what will be there:
                \\{s}
            , .{
                a.path,
                a.workspace_root,
                a.previous orelse "nothing, the path is empty",
                a.contents,
            }),
            .workspace_apply => |a| apply: {
                const objects = try indentedList(gpa, a.objects);
                defer gpa.free(objects);
                const branch = try branchText(gpa, a);
                defer gpa.free(branch);
                const copies = try copiesText(gpa, a.copies);
                defer gpa.free(copies);
                break :apply std.fmt.allocPrint(gpa,
                    \\repository: {s}
                    \\the objects come from: {s}
                    \\the objects land in: {s}
                    \\ref: {s}
                    \\that ref is at: {s}
                    \\that ref moves to: {s}
                    \\{s}what the ref move changes:
                    \\{s}
                    \\{s}objects that land, {d} of them:
                    \\{s}
                , .{
                    a.repository,
                    a.scratch_object_store,
                    a.project_object_store,
                    a.ref,
                    if (a.old_id.len > 0) a.old_id else "nothing, the ref is not there yet",
                    a.new_id,
                    branch,
                    a.diff,
                    copies,
                    a.objects.len,
                    objects,
                });
            },
            .model_select => |a| std.fmt.allocPrint(gpa,
                \\the model in use now: {s}
                \\the model in use after this: {s}
                \\every later turn of this session reaches the second one
            , .{ a.from, a.to }),
        };
    }
};

fn branchText(gpa: std.mem.Allocator, a: WorkspaceApply) std.mem.Allocator.Error![]u8 {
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
fn copiesText(gpa: std.mem.Allocator, copies: []const []const u8) std.mem.Allocator.Error![]u8 {
    if (copies.len == 0) return gpa.dupe(u8, "");
    const listed = try indentedList(gpa, copies);
    defer gpa.free(listed);
    return std.fmt.allocPrint(
        gpa,
        "files copied back over your own, {d} of them:\n{s}",
        .{ copies.len, listed },
    );
}

fn indentedList(gpa: std.mem.Allocator, items: []const []const u8) std.mem.Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (items) |item| {
        try out.appendSlice(gpa, "  ");
        try out.appendSlice(gpa, item);
        try out.append(gpa, '\n');
    }
    return out.toOwnedSlice(gpa);
}

fn firstLine(text: []const u8) []const u8 {
    return text[0 .. std.mem.indexOfScalar(u8, text, '\n') orelse text.len];
}

fn shortId(id: []const u8) []const u8 {
    return if (id.len > 7) id[0..7] else id;
}

fn plural(count: usize, one: []const u8, many: []const u8) []const u8 {
    return if (count == 1) one else many;
}

pub const Result = union(Kind) {
    git_commit: struct { commit_id: []u8 },
    git_push: struct { remote_ref: []u8, new_id: []u8 },
    git_branch_delete: struct { deleted_id: []u8 },
    /// The `Location` header, or empty. Reported and never followed.
    net_fetch: struct { status: u16, body: []u8, location: []u8 },
    nix_build: struct { out_paths: []u8 },
    file_write: struct { path: []u8, bytes_written: usize },
    workspace_apply: struct {
        objects_moved: usize,
        ref: []u8,
        new_id: []u8,
        /// The outcome, not the plan: a `merge` plan can still end at `park` on reread.
        integration: integrate.Outcome,
    },
    model_select: struct { alias: []u8 },

    pub fn deinit(self: *Result, gpa: std.mem.Allocator) void {
        switch (self.*) {
            .git_commit => |r| gpa.free(r.commit_id),
            .git_push => |r| {
                gpa.free(r.remote_ref);
                gpa.free(r.new_id);
            },
            .git_branch_delete => |r| gpa.free(r.deleted_id),
            .net_fetch => |r| {
                gpa.free(r.body);
                gpa.free(r.location);
            },
            .nix_build => |r| gpa.free(r.out_paths),
            .file_write => |r| gpa.free(r.path),
            .workspace_apply => |*r| {
                gpa.free(r.ref);
                gpa.free(r.new_id);
                r.integration.deinit(gpa);
            },
            .model_select => |r| gpa.free(r.alias),
        }
        self.* = undefined;
    }
};

/// Every address wanted, not the first: `std.http.Client` re-resolves and dials any of them.
pub const Resolver = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const Address = network.Transport.Address;

    pub const max_addresses = 16;

    pub const LookupError = error{
        NotResolved,
        /// A refusal, not a truncation: addresses past the bound stay
        /// unchecked, where a hostile zone hides the loopback.
        TooManyAddresses,
    };

    pub const VTable = struct {
        lookup: *const fn (
            ptr: *anyopaque,
            io: std.Io,
            host: []const u8,
            into: []Address,
        ) LookupError!usize,
    };

    pub fn lookup(self: Resolver, io: std.Io, host: []const u8, into: []Address) LookupError!usize {
        return self.vtable.lookup(self.ptr, io, host, into);
    }

    pub const system: Resolver = .{
        .ptr = @constCast(&system_marker),
        .vtable = &system_vtable,
    };
};

const system_marker: u8 = 0;

const system_vtable = Resolver.VTable{ .lookup = systemLookup };

fn systemLookup(
    ptr: *anyopaque,
    io: std.Io,
    host: []const u8,
    into: []Resolver.Address,
) Resolver.LookupError!usize {
    _ = ptr;
    if (into.len == 0) return error.TooManyAddresses;

    if (std.Io.net.IpAddress.parse(host, 0)) |parsed| {
        into[0] = parsed;
        return 1;
    } else |_| {}

    const name = std.Io.net.HostName.init(host) catch return error.NotResolved;
    var results: [Resolver.max_addresses]std.Io.net.HostName.LookupResult = undefined;
    var queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results);

    var future = io.async(std.Io.net.HostName.lookup, .{ name, io, &queue, .{ .port = 0 } });
    defer future.cancel(io) catch {};

    var found: usize = 0;
    var too_many = false;
    while (queue.getOne(io)) |result| {
        switch (result) {
            .address => |address| {
                if (found == into.len) {
                    too_many = true;
                    continue;
                }
                into[found] = address;
                found += 1;
            },
            .canonical_name => {},
        }
    } else |_| {}

    if (too_many) return error.TooManyAddresses;
    if (found == 0) return error.NotResolved;
    return found;
}

pub const Context = struct {
    env: *const std.process.Environ.Map,
    roster: []const []const u8 = &.{},
    resolver: Resolver = .system,
    /// Only a test sets this, for a loopback server; no project file can name one.
    reachable: *const fn (address: Resolver.Address) bool = network.addressIsReachable,
    /// How a push over http answers a remote that asks for a credential.
    /// `askpass.Credentials.answer` is what fills it, with the `Credentials`
    /// itself as `credentials_ctx`. Null sends the remote nothing, and an
    /// authenticated push then ends in a refusal that says so.
    credentials: ?ziggit.CredentialCallback = null,
    credentials_ctx: ?*anyopaque = null,
    /// What a commit is signed with, when the organization's policy is bound
    /// and the platform issued this login a key. Null leaves a commit
    /// unsigned, which is what every session without a platform login does.
    signing: ?git_write.Signing = null,
};

pub const Ask = struct {
    action: Action,
    reason: []const u8,
    agent_kind: []const u8,
    model_alias: []const u8,
    tool: []const u8,
    tool_call_id: []const u8,
    spawn_chain: []const event.SpawnLink = &.{},
    timeout_ms: i64 = Broker.default_timeout_ms,
    self_policy: []const chock_policy.ratchet.Restriction = &.{},
};

pub const Attempt = union(enum) {
    refused: Broker.Outcome,
    done: Done,

    pub const Done = struct {
        outcome: Broker.Outcome,
        result: Result,
    };
};

/// A refusal is not in here. A refusal is an `Attempt.refused`.
pub const PerformError = error{
    /// A moved ref makes git exit nonzero: that's the compare-and-swap refusal.
    GitFailed,
    HostNotApproved,
    UrlNotUsable,
    AddressNotPermitted,
    FetchFailed,
    /// Applies to decoded bytes, so a compressed body growing past it ends here too.
    ResponseTooLarge,
    ResponseEncodingNotReadable,
    NixDaemonUnavailable,
    NixFailed,
    PathInsideWorkspace,
    PathNotAbsolute,
    WriteFailed,
    ObjectMissing,
    BadObjectId,
    ModelNotOnRoster,
} || git.Error;

pub const DescribeError = git.Error || error{
    GitFailed,
    PackedObjectsFound,
    AlternatesFound,
};

pub const Error = Broker.Error || PerformError;

/// Logged whichever way it went: a failed act is still recorded as approved.
pub fn run(
    broker: *const Broker,
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    locked: anytype,
    ctx: Context,
    ask: Ask,
    diag: ?*?Diagnostic,
) Error!Attempt {
    const summary = try ask.action.summary(gpa);
    defer gpa.free(summary);
    const detail = try ask.action.detail(gpa);
    defer gpa.free(detail);
    const scope = try ask.action.scope(gpa);
    defer gpa.free(scope);

    const outcome = try broker.request(gpa, io, storage, locked, .{
        .action = ask.action.name(),
        .summary = summary,
        .detail = detail,
        .scope = scope,
        .reason = ask.reason,
        .agent_kind = ask.agent_kind,
        .model_alias = ask.model_alias,
        .tool = ask.tool,
        .tool_call_id = ask.tool_call_id,
        .spawn_chain = ask.spawn_chain,
        .timeout_ms = ask.timeout_ms,
        .self_policy = ask.self_policy,
    }, diag);

    if (!outcome.permits()) return .{ .refused = outcome };
    return .{ .done = .{ .outcome = outcome, .result = try perform(gpa, io, ctx, ask.action, diag) } };
}

/// Nothing here checks whether the act was approved. `run` has done that.
pub fn perform(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    action: Action,
    diag: ?*?Diagnostic,
) PerformError!Result {
    return switch (action) {
        .git_commit => |a| performGitCommit(gpa, io, ctx, a, diag),
        .git_push => |a| performGitPush(gpa, io, ctx, a, diag),
        .git_branch_delete => |a| performGitBranchDelete(gpa, io, ctx, a, diag),
        .net_fetch => |a| performNetFetch(gpa, io, ctx, a, diag),
        .nix_build => |a| performNixBuild(gpa, io, ctx, a, diag),
        .file_write => |a| performFileWrite(gpa, io, a, diag),
        .workspace_apply => |a| performWorkspaceApply(gpa, io, a, diag),
        .model_select => |a| performModelSelect(gpa, ctx, a, diag),
    };
}

/// Says why an act did not happen, where git's stderr used to go, and gives the
/// one error every caller of `perform` already reads.
fn refusedAct(
    gpa: std.mem.Allocator,
    diag: ?*?Diagnostic,
    doing: []const u8,
    err: anyerror,
) PerformError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (diagnostic.wants(diag)) {
        const text = std.fmt.allocPrint(gpa, "{s} ({s})", .{ doing, @errorName(err) }) catch
            return error.OutOfMemory;
        _ = diagnostic.note(diag, .{ .git_refused_the_act = text });
    }
    return error.GitFailed;
}

fn performGitCommit(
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

fn whyNoCommit(err: anyerror) []const u8 {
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
fn performGitPush(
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

fn isFileUrl(url: []const u8) bool {
    const scheme = "file:";
    return url.len >= scheme.len and std.ascii.eqlIgnoreCase(url[0..scheme.len], scheme);
}

const PushSendError = PerformError || error{LeaseNotHeld};

fn pushToPath(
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

fn faultText(fault: ?ziggit.Diagnostic, fallback: []const u8) []const u8 {
    const held = fault orelse return fallback;
    return held.detail orelse fallback;
}

fn pushOverNetwork(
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

/// A push asks the person once, for the host the url names, and keeps nothing.
/// Both halves of that are a reason the remote gets no credential: nobody typed
/// one, and a url with no user name leaves nothing to pair a password with.
const why_no_credential = "the remote asked for a credential and chock had none to give. " ++
    "A person is asked once, for the host the remote url names, and the user must be in " ++
    "that url, as in https://you@example.com/project.git";

const RemotePlace = struct { host: []const u8, port: u16 };

/// Null when the url names no host.
fn remotePlace(arena: std.mem.Allocator, url: []const u8, kind: ziggit.UrlKind) ?RemotePlace {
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

fn remoteMoved(gpa: std.mem.Allocator, a: GitPush, diag: ?*?Diagnostic) PerformError {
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

fn pushRefused(gpa: std.mem.Allocator, report: ziggit.PushReport, diag: ?*?Diagnostic) PerformError {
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

fn performGitBranchDelete(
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
fn branchMoved(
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
fn gateHost(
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

/// A URL is written on the request line as given, so a space, a control byte or DEL would end that line.
pub fn hasUnsafeUrlByte(url: []const u8) bool {
    for (url) |byte| {
        if (byte < 0x21 or byte == 0x7f) return true;
    }
    return false;
}

fn performNetFetch(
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

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    const protocol = std.http.Client.Protocol.fromUri(uri) orelse return error.UrlNotUsable;
    const pinned = try pinnedConnection(gpa, io, &client, host, addresses[0..found], port, protocol);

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

const max_ip_text = 64;

const not_pinned: ?*std.http.Client.Connection = null;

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

fn pinnedHost(checked: []const Resolver.Address, text: *[max_ip_text]u8) ?std.Io.net.HostName {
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

fn uriPort(uri: std.Uri) u16 {
    if (uri.port) |port| return port;
    return if (std.mem.eql(u8, uri.scheme, "https")) 443 else 80;
}

fn performNixBuild(
    gpa: std.mem.Allocator,
    io: std.Io,
    ctx: Context,
    a: NixBuild,
    diag: ?*?Diagnostic,
) PerformError!Result {
    std.Io.Dir.accessAbsolute(io, a.daemon_socket, .{}) catch |err| {
        _ = diagnostic.note(diag, .{ .nix_daemon_unreachable = .{ .path = a.daemon_socket, .err = err } });
        return error.NixDaemonUnavailable;
    };

    var child_env = try ctx.env.clone(gpa);
    defer child_env.deinit();
    // A plain `daemon` reads the ordinary socket, `unix://<path>` names one.
    if (std.mem.eql(u8, a.daemon_socket, default_nix_daemon_socket)) {
        try child_env.put("NIX_REMOTE", "daemon");
    } else {
        const remote = try std.fmt.allocPrint(gpa, "unix://{s}", .{a.daemon_socket});
        defer gpa.free(remote);
        try child_env.put("NIX_REMOTE", remote);
    }

    const out_paths = try runProgram(gpa, io, &child_env, &.{
        "nix",         "build",
        "--no-link",   "--print-out-paths",
        a.installable,
    }, diag) orelse return error.NixFailed;

    return .{ .nix_build = .{ .out_paths = out_paths } };
}

fn performFileWrite(
    gpa: std.mem.Allocator,
    io: std.Io,
    a: FileWrite,
    diag: ?*?Diagnostic,
) PerformError!Result {
    if (!std.fs.path.isAbsolute(a.path)) return error.PathNotAbsolute;
    // A write inside the workspace needs no approval, so one must not reach it.
    if (isInside(a.path, a.workspace_root)) return error.PathInsideWorkspace;

    var file = std.Io.Dir.createFileAbsolute(io, a.path, .{}) catch |err| {
        _ = diagnostic.note(diag, .{ .file_not_openable = .{ .path = a.path, .err = err } });
        return error.WriteFailed;
    };
    defer file.close(io);
    file.writeStreamingAll(io, a.contents) catch |err| {
        _ = diagnostic.note(diag, .{ .file_not_writable = .{ .path = a.path, .err = err } });
        return error.WriteFailed;
    };

    return .{ .file_write = .{
        .path = try gpa.dupe(u8, a.path),
        .bytes_written = a.contents.len,
    } };
}

fn performWorkspaceApply(
    gpa: std.mem.Allocator,
    io: std.Io,
    a: WorkspaceApply,
    diag: ?*?Diagnostic,
) PerformError!Result {
    for (a.objects) |id| try checkObjectId(id);
    try checkObjectId(a.new_id);

    // Objects first: a ref that names a missing object is unreadable.
    var moved: usize = 0;
    for (a.objects) |id| {
        const source = try objectPath(gpa, a.scratch_object_store, id);
        defer gpa.free(source);
        const target = try objectPath(gpa, a.project_object_store, id);
        defer gpa.free(target);

        copyVerifiedObject(io, source, target, id) catch |err| switch (err) {
            error.FileNotFound => {
                // git skips an object it can read through the alternate; an earlier apply left this one.
                std.Io.Dir.accessAbsolute(io, target, .{}) catch {
                    _ = diagnostic.note(diag, .{ .object_missing = id });
                    return error.ObjectMissing;
                };
            },
            else => {
                _ = diagnostic.note(diag, .{ .object_not_moved = .{ .path = id, .err = err } });
                return error.WriteFailed;
            },
        };
        moved += 1;
    }

    try moveRef(gpa, io, a, diag);

    // Ref set first, so a failure below still leaves it reachable by `git merge`.
    const integration = switch (a.integration) {
        .park => |p| integrate.Outcome{ .park = p },
        .move => |m| try integrate.moving(gpa, io, a.repository, m, diag),
    };

    return .{ .workspace_apply = .{
        .objects_moved = moved,
        .ref = try gpa.dupe(u8, a.ref),
        .new_id = try gpa.dupe(u8, a.new_id),
        .integration = integration,
    } };
}

/// Moves the session's own ref onto the commit the approval named. An empty
/// `old_id` says the ref must not exist yet, which is how `git update-ref` reads
/// an empty old value, and the compare and swap is what refuses a second apply.
fn moveRef(
    gpa: std.mem.Allocator,
    io: std.Io,
    a: WorkspaceApply,
    diag: ?*?Diagnostic,
) PerformError!void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var repo = try integrate.openRepository(arena, io, a.repository, .{}, diag);
    defer repo.deinit();

    const new = ziggit.Oid.parse(repo.format, a.new_id) catch |err|
        return refusedAct(gpa, diag, "the approved commit is not an object id", err);
    const old: ?ziggit.Oid = if (a.old_id.len == 0) null else ziggit.Oid.parse(repo.format, a.old_id) catch |err|
        return refusedAct(gpa, diag, "the id the ref was expected to hold is not an object id", err);

    repo.refs.update(a.ref, new, old, null, null) catch |err|
        return refusedAct(gpa, diag, "the session's own ref could not be moved", err);
}

fn performModelSelect(
    gpa: std.mem.Allocator,
    ctx: Context,
    a: ModelSelect,
    diag: ?*?Diagnostic,
) PerformError!Result {
    for (ctx.roster) |alias| {
        if (!std.mem.eql(u8, alias, a.to)) continue;
        return .{ .model_select = .{ .alias = try gpa.dupe(u8, a.to) } };
    }
    _ = diagnostic.note(diag, .{ .model_not_on_roster = a.to });
    return error.ModelNotOnRoster;
}

/// The separator check keeps `/home/a/projects` out of `/home/a/project`.
fn isInside(path: []const u8, root: []const u8) bool {
    const trimmed = std.mem.trimEnd(u8, root, std.fs.path.sep_str);
    if (trimmed.len == 0) return true;
    if (!std.mem.startsWith(u8, path, trimmed)) return false;
    if (path.len == trimmed.len) return true;
    return path[trimmed.len] == std.fs.path.sep;
}

fn objectPath(gpa: std.mem.Allocator, store: []const u8, id: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s}{c}{s}{c}{s}", .{
        store,
        std.fs.path.sep,
        id[0..2],
        std.fs.path.sep,
        id[2..],
    });
}

/// Streams the scratch object from one descriptor, opened without following a link, into a
/// partial file beside its place in the project store. The bytes in that file are then inflated
/// and hashed, and the file takes the object's name only if the hash is that name. An object the
/// project holds already stays as it is.
fn copyVerifiedObject(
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
fn checkObjectStream(source: *std.Io.Reader, id: []const u8) error{ObjectDoesNotHashToItsName}!void {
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

/// An id becomes a path, so only a hexadecimal SHA-1 or SHA-256 name passes.
fn checkObjectId(id: []const u8) PerformError!void {
    if (id.len != 40 and id.len != 64) return error.BadObjectId;
    for (id) |c| {
        const is_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_hex) return error.BadObjectId;
    }
}

/// Standard error is inherited and not piped: one pipe cannot deadlock.
fn runProgram(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    argv: []const []const u8,
    diag: ?*?Diagnostic,
) PerformError!?[]u8 {
    var child = std.process.spawn(io, .{
        .argv = argv,
        .environ_map = env,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            _ = diagnostic.note(diag, .{ .command_not_started = .{ .path = argv[0], .err = err } });
            return error.Unexpected;
        },
    };

    var reader: std.Io.File.Reader = .initStreaming(child.stdout.?, io, &.{});
    const printed = reader.interface.allocRemaining(gpa, .unlimited) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            _ = child.wait(io) catch {};
            _ = diagnostic.note(diag, .{ .command_output_unreadable = argv[0] });
            return error.Unexpected;
        },
    };
    errdefer gpa.free(printed);

    const term = child.wait(io) catch |err| {
        _ = diagnostic.note(diag, .{ .command_wait_failed = .{ .path = argv[0], .err = err } });
        return error.Unexpected;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            gpa.free(printed);
            return null;
        },
        else => {
            gpa.free(printed);
            return null;
        },
    }
    return printed;
}

const testing = std.testing;

const LockedHandle = @typeInfo(
    @typeInfo(@TypeOf(chock_proto.storage.Storage.lock)).@"fn".return_type.?,
).error_union.payload;

fn absoluteDirPath(io: std.Io, buffer: []u8, dir: std.Io.Dir) ![:0]u8 {
    const len = dir.realPath(io, buffer) catch return error.RealPathFailed;
    buffer[len] = 0;
    return buffer[0..len :0];
}

fn writeFileAbsolute(io: std.Io, path: []const u8, contents: []const u8) !void {
    var file = try std.Io.Dir.createFileAbsolute(io, path, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, contents);
}

fn gitOk(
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

const TestProject = struct {
    gpa: std.mem.Allocator,
    root_path: [:0]const u8,
    scratch_path: [:0]const u8,
    env: std.process.Environ.Map,

    fn init(gpa: std.mem.Allocator, tmp: std.testing.TmpDir) !TestProject {
        const io = testing.io;
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(io, &buffer, tmp.dir);

        var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const root_path = try std.fmt.bufPrintSentinel(&root_buffer, "{s}/project", .{tmp_path}, 0);
        try std.Io.Dir.createDirAbsolute(io, root_path, .default_dir);

        var scratch_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const scratch_path = try std.fmt.bufPrintSentinel(&scratch_buffer, "{s}/scratch", .{tmp_path}, 0);
        try std.Io.Dir.createDirAbsolute(io, scratch_path, .default_dir);

        var env = try std.testing.environ.createMap(gpa);
        errdefer env.deinit();
        // Sits inside Chock's own checkout, which git's upward search reaches with no ceiling.
        try env.put("GIT_CEILING_DIRECTORIES", tmp_path);

        gpa.free(try gitOk(gpa, &env, root_path, &.{ "init", "-b", "main" }));
        gpa.free(try gitOk(gpa, &env, root_path, &.{ "config", "user.email", "test@example.com" }));
        gpa.free(try gitOk(gpa, &env, root_path, &.{ "config", "user.name", "Test" }));

        var tracked_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tracked_path = try std.fmt.bufPrintSentinel(&tracked_buffer, "{s}/tracked.txt", .{root_path}, 0);
        try writeFileAbsolute(io, tracked_path, "hello\n");
        gpa.free(try gitOk(gpa, &env, root_path, &.{ "add", "tracked.txt" }));
        gpa.free(try gitOk(gpa, &env, root_path, &.{ "commit", "-m", "first commit" }));

        return .{
            .gpa = gpa,
            .root_path = try gpa.dupeSentinel(u8, root_path, 0),
            .scratch_path = try gpa.dupeSentinel(u8, scratch_path, 0),
            .env = env,
        };
    }

    fn deinit(self: *TestProject) void {
        self.gpa.free(self.root_path);
        self.gpa.free(self.scratch_path);
        self.env.deinit();
    }

    fn objectList(self: *const TestProject) ![]u8 {
        return gitOk(self.gpa, &self.env, self.root_path, &.{
            "cat-file", "--batch-all-objects", "--batch-check=%(objectname)",
        });
    }

    fn refList(self: *const TestProject) ![]u8 {
        return gitOk(self.gpa, &self.env, self.root_path, &.{ "show-ref", "--head" });
    }
};

const TestSession = struct {
    gpa: std.mem.Allocator,
    worktree: chock_workspace.worktree.Worktree,
    env: std.process.Environ.Map,

    fn init(gpa: std.mem.Allocator, project: *const TestProject) !TestSession {
        const io = testing.io;
        var wt = try chock_workspace.worktree.create(
            gpa,
            io,
            &project.env,
            project.root_path,
            project.scratch_path,
            "sess1",
            null,
        );
        errdefer wt.remove(gpa, io, &project.env, null) catch {};

        var env = try project.env.clone(gpa);
        errdefer env.deinit();
        try env.put("GIT_OBJECT_DIRECTORY", wt.object_store_source);
        const real_objects = try std.fs.path.join(gpa, &.{ wt.git_dir, "objects" });
        defer gpa.free(real_objects);
        try env.put("GIT_ALTERNATE_OBJECT_DIRECTORIES", real_objects);

        return .{ .gpa = gpa, .worktree = wt, .env = env };
    }

    fn deinit(self: *TestSession, project: *const TestProject) void {
        self.env.deinit();
        self.worktree.remove(self.gpa, testing.io, &project.env, null) catch {};
    }

    fn commit(self: *const TestSession, rel_path: []const u8, contents: []const u8, message: []const u8) ![]u8 {
        const path = try std.fs.path.join(self.gpa, &.{ self.worktree.path, rel_path });
        defer self.gpa.free(path);
        try writeFileAbsolute(testing.io, path, contents);
        self.gpa.free(try gitOk(self.gpa, &self.env, self.worktree.path, &.{ "add", rel_path }));
        self.gpa.free(try gitOk(self.gpa, &self.env, self.worktree.path, &.{ "commit", "-m", message }));
        return gitOk(self.gpa, &self.env, self.worktree.path, &.{ "rev-parse", "HEAD" });
    }
};

const ask_every_action: [:0]const u8 =
    \\.{
    \\    .policy = .{
    \\        .rules = .{
    \\            .{ .decision = .ask },
    \\        },
    \\    },
    \\}
;

const TestWaiter = struct {
    now_ms: i64 = 1_700_000_000_000,
    waits: usize = 0,
    gpa: std.mem.Allocator,
    store: chock_proto.storage.Storage,
    locked: *LockedHandle,
    decision: event.ApprovalDecision,
    failed: ?anyerror = null,

    fn waiter(self: *TestWaiter) Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = io;
        const self: *TestWaiter = @ptrCast(@alignCast(ptr));
        return self.now_ms;
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) Broker.Waiter.Wake {
        const self: *TestWaiter = @ptrCast(@alignCast(ptr));
        self.waits += 1;
        if (self.waits == 1) {
            self.answer(io) catch |err| {
                if (self.failed == null) self.failed = err;
            };
        }
        self.now_ms += @intCast(budget_ms);
        return .slept;
    }

    fn answer(self: *TestWaiter, io: std.Io) !void {
        var replay = try self.store.replay(self.gpa, io, 0);
        defer replay.deinit();
        var request_id: ?u64 = null;
        while (try replay.next(io)) |parsed| {
            defer parsed.deinit();
            if (parsed.value.event != .approval_request) continue;
            request_id = parsed.value.id;
        }
        const id = request_id orelse return error.NoRequestInTheLog;
        _ = try self.locked.append(self.gpa, io, .{ .approval_response = .{
            .request_id = id,
            .decision = self.decision,
            .responder = "ross",
        } }, self.now_ms);
    }
};

fn askAndAnswer(
    gpa: std.mem.Allocator,
    io: std.Io,
    decision: event.ApprovalDecision,
    ctx: Context,
    ask: Ask,
) !Attempt {
    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    var waiter = TestWaiter{
        .gpa = gpa,
        .store = store,
        .locked = &locked,
        .decision = decision,
    };

    const policy = try chock_policy.table.Table.parse(gpa, ask_every_action, null);
    defer chock_policy.table.Table.destroy(gpa, policy);

    const broker = Broker{ .policy = policy, .waiter = waiter.waiter() };
    const attempt = run(&broker, gpa, io, store, &locked, ctx, ask, null);
    if (waiter.failed) |err| return err;
    return attempt;
}

fn testAsk(action: Action) Ask {
    return .{
        .action = action,
        .reason = "the task asked for it",
        .agent_kind = "coder",
        .model_alias = "main",
        .tool = "request_action",
        .tool_call_id = "call1",
    };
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

/// What `describeChange` writes for two commits, beside what `git diff` and `git show` write for the same two.
fn expectChangeAgrees(project: *const TestProject, arena: std.mem.Allocator, old_id: []const u8, new_id: []const u8) !void {
    var repo = try integrate.openRepository(arena, testing.io, project.root_path, .{}, null);
    defer repo.deinit();
    const mine = try describeChange(arena, &repo, old_id, new_id, null);
    const theirs = if (old_id.len > 0)
        try gitOk(arena, &project.env, project.root_path, &.{ "diff", old_id, new_id })
    else
        try gitOk(arena, &project.env, project.root_path, &.{ "show", "--format=%H%n%s%n", new_id });
    try testing.expectEqualStrings(try withoutHunkContext(arena, theirs), try withoutEmptyIndexLine(arena, mine));
}

/// A change of mode alone gets an `index` line here that names one id twice. Git leaves the line out.
fn withoutEmptyIndexLine(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "index ")) {
            const ids = line["index ".len..];
            const dots = std.mem.indexOf(u8, ids, "..") orelse 0;
            const rest = ids[@min(dots + 2, ids.len)..];
            if (std.mem.eql(u8, ids[0..dots], rest)) continue;
        }
        if (!first) try out.append(arena, '\n');
        first = false;
        try out.appendSlice(arena, line);
    }
    return out.items;
}

/// Git ends a hunk header with the nearest line above it that looks like a function. This diff does not.
fn withoutHunkContext(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (lines.next()) |line| {
        if (!first) try out.append(arena, '\n');
        first = false;
        const header_end = if (std.mem.startsWith(u8, line, "@@ ")) std.mem.indexOfPos(u8, line, 3, " @@") else null;
        try out.appendSlice(arena, if (header_end) |at| line[0 .. at + 3] else line);
    }
    return out.items;
}

fn commitAll(project: *const TestProject, arena: std.mem.Allocator, message: []const u8) ![]const u8 {
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "add", "-A" });
    _ = try gitOk(arena, &project.env, project.root_path, &.{ "commit", "-m", message });
    return gitOk(arena, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
}

fn writeInProject(project: *const TestProject, arena: std.mem.Allocator, name: []const u8, contents: []const u8) !void {
    const path = try std.fs.path.join(arena, &.{ project.root_path, name });
    if (std.fs.path.dirname(path)) |dir| try std.Io.Dir.cwd().createDirPath(testing.io, dir);
    try writeFileAbsolute(testing.io, path, contents);
}

test "the text a person reads for an edit, an addition and a deletion is what git diff writes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try writeInProject(&project, arena, "keep.txt", "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n");
    try writeInProject(&project, arena, "gone.txt", "going\n");
    const old = try commitAll(&project, arena, "setup");
    try writeInProject(&project, arena, "keep.txt", "one\ntwo\nthree\nfour\nFIVE\nsix\nseven\neight\nnine\nten\nmore");
    try writeInProject(&project, arena, "tracked.txt", "");
    try writeInProject(&project, arena, "deep/er/new.txt", "fresh\n");
    try std.Io.Dir.deleteFileAbsolute(testing.io, try std.fs.path.join(arena, &.{ project.root_path, "gone.txt" }));
    const new = try commitAll(&project, arena, "change");
    try expectChangeAgrees(&project, arena, old, new);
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

test "a file that becomes a symlink shows the old mode, the new mode and both contents" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(testing.allocator, tmp);
    defer project.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try writeInProject(&project, arena, "swap", "was a file\n");
    const old = try commitAll(&project, arena, "setup");
    try std.Io.Dir.deleteFileAbsolute(testing.io, try std.fs.path.join(arena, &.{ project.root_path, "swap" }));
    try std.Io.Dir.cwd().symLink(testing.io, "tracked.txt", try std.fs.path.join(arena, &.{ project.root_path, "swap" }), .{});
    const new = try commitAll(&project, arena, "change");

    var repo = try integrate.openRepository(arena, testing.io, project.root_path, .{}, null);
    defer repo.deinit();
    const mine = try describeChange(arena, &repo, old, new, null);
    // Git writes this as a deletion and an addition; the same facts are all here.
    for ([_][]const u8{ "old mode 100644", "new mode 120000", "-was a file", "+tracked.txt" }) |needle| {
        if (std.mem.indexOf(u8, mine, needle) == null) try testing.expectEqualStrings(needle, mine);
    }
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

test "the first apply of a session describes every commit that lands, not the last one" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const first_id = try session.commit("hostile.txt", "the hostile first change\n", "first");
    defer gpa.free(first_id);
    const new_id = try session.commit("small.txt", "the small last change\n", "second");
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);
    try testing.expectEqualStrings("", apply.old_id);
    try testing.expect(std.mem.indexOf(u8, apply.diff, "the small last change") != null);
    try testing.expect(std.mem.indexOf(u8, apply.diff, "the hostile first change") != null);
}

fn projectObjectPath(arena: std.mem.Allocator, project: *const TestProject, id: []const u8) ![]u8 {
    const store = try std.fs.path.join(arena, &.{ project.root_path, ".git", "objects" });
    return objectPath(arena, store, id);
}

test "an apply refuses a scratch object whose bytes do not hash to its name" {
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

    const forged_id = "abababababababababababababababababababab";
    const forged = try objectPath(arena, session.worktree.object_store_source, forged_id);
    try std.Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(forged).?);
    try writeFileAbsolute(io, forged, "these bytes hash to some other name");

    const ctx = Context{ .env = &project.env };
    const apply = try WorkspaceApply.describing(arena, io, .{
        .repository = project.root_path,
        .scratch_object_store = session.worktree.object_store_source,
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);

    try testing.expectError(error.WriteFailed, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .workspace_apply = apply })));

    const target = try projectObjectPath(arena, &project, forged_id);
    try testing.expectError(error.FileNotFound, std.Io.Dir.accessAbsolute(io, target, .{}));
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

test "a workspace.apply nobody can answer expires at once, and the repository is unchanged" {
    // `chock run` holds the log's exclusive lock, so nothing else can answer; timeout is zero.
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var session = try TestSession.init(gpa, &project);
    defer session.deinit(&project);

    const new_id = try session.commit("agent.txt", "nobody approved this\n", "work from the session");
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
        .ref = "refs/chock/01SESSION",
        .new_id = new_id,
        .wanted = .{ .none = .nobody_answered },
    }, null);
    try testing.expect(apply.objects.len >= 3);
    try testing.expectEqualStrings("", apply.old_id);

    var backing = try chock_proto.storage.Memory.init(gpa, "01BROKER");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};

    const policy = try chock_policy.table.Table.parse(gpa, ask_every_action, null);
    defer chock_policy.table.Table.destroy(gpa, policy);
    const broker = Broker{ .policy = policy, .waiter = Broker.SystemWaiter.waiter() };

    var ask = testAsk(.{ .workspace_apply = apply });
    ask.timeout_ms = 0;

    const attempt = try run(&broker, gpa, io, store, &locked, ctx, ask, null);
    try testing.expect(attempt == .refused);
    try testing.expectEqual(Broker.Outcome.expired, attempt.refused);

    const objects_after = try project.objectList();
    defer gpa.free(objects_after);
    const refs_after = try project.refList();
    defer gpa.free(refs_after);
    try testing.expectEqualStrings(objects_before, objects_after);
    try testing.expectEqualStrings(refs_before, refs_after);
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

test "an action names its effect, and the effect is a diff and not a command" {
    const gpa = testing.allocator;

    try testing.expect(!@hasField(Ask, "summary"));
    try testing.expect(!@hasField(Ask, "detail"));

    const forbidden = [_][]const u8{ "command", "argv", "args", "cmd", "shell", "script" };
    inline for (@typeInfo(Action).@"union".field_names, @typeInfo(Action).@"union".field_types) |_, field_type| {
        inline for (@typeInfo(field_type).@"struct".field_names, @typeInfo(field_type).@"struct".field_types) |payload_field_name, _| {
            for (forbidden) |bad| {
                try testing.expect(!std.ascii.eqlIgnoreCase(payload_field_name, bad));
            }
        }
    }

    const diff =
        \\diff --git a/parser.zig b/parser.zig
        \\@@ -1 +1 @@
        \\-const limit = 4;
        \\+const limit = 8;
    ;
    const cases = [_]struct {
        action: Action,
        name: []const u8,
        effect: []const []const u8,
        never: []const u8,
    }{
        .{
            .action = .{ .git_commit = .{
                .repository = "/home/ross/project",
                .paths = &.{"parser.zig"},
                .message = "raise the limit",
                .diff = diff,
            } },
            .name = "git.commit",
            .effect = &.{ "/home/ross/project", "parser.zig", "raise the limit", "+const limit = 8;" },
            .never = "git commit",
        },
        .{
            .action = .{ .git_push = .{
                .repository = "/home/ross/project",
                .remote = "origin",
                .remote_url = "https://example.invalid/ross/project.git",
                .remote_ref = "refs/heads/main",
                .old_id = "1111111111111111111111111111111111111111",
                .new_id = "2222222222222222222222222222222222222222",
                .commits = "2222222 raise the limit",
            } },
            .name = "git.push",
            .effect = &.{
                "https://example.invalid/ross/project.git",
                "refs/heads/main",
                "1111111111111111111111111111111111111111",
                "2222222222222222222222222222222222222222",
                "2222222 raise the limit",
            },
            .never = "git push",
        },
        .{
            .action = .{ .git_branch_delete = .{
                .repository = "/home/ross/project",
                .branch = "spike",
                .points_at = "3333333333333333333333333333333333333333",
                .merged_into = "",
            } },
            .name = "git.branch.delete",
            .effect = &.{ "spike", "3333333333333333333333333333333333333333" },
            .never = "git branch",
        },
        .{
            .action = .{ .net_fetch = .{
                .host = "example.invalid",
                .url = "https://example.invalid/spec.txt",
            } },
            .name = "net.fetch",
            .effect = &.{ "example.invalid", "https://example.invalid/spec.txt", "GET" },
            .never = "curl",
        },
        .{
            .action = .{ .nix_build = .{ .installable = ".#chock" } },
            .name = "nix.build",
            .effect = &.{ ".#chock", default_nix_daemon_socket },
            .never = "nix build",
        },
        .{
            .action = .{ .file_write = .{
                .path = "/home/ross/.config/chock/roster.zon",
                .workspace_root = "/home/ross/project",
                .contents = ".{ .models = .{} }\n",
                .previous = ".{}\n",
            } },
            .name = "file.write",
            .effect = &.{ "/home/ross/.config/chock/roster.zon", ".{ .models = .{} }", ".{}" },
            .never = "tee",
        },
        .{
            .action = .{ .workspace_apply = .{
                .repository = "/home/ross/project",
                .scratch_object_store = "/tmp/sess1.objects",
                .project_object_store = "/home/ross/project/.git/objects",
                .ref = "refs/heads/main",
                .old_id = "1111111111111111111111111111111111111111",
                .new_id = "2222222222222222222222222222222222222222",
                .objects = &.{
                    "2222222222222222222222222222222222222222",
                    "4444444444444444444444444444444444444444",
                },
                .diff = diff,
                .integration = .{ .park = .{ .wanted = null, .why = .nobody_answered } },
            } },
            .name = "workspace.apply",
            .effect = &.{
                "refs/heads/main",
                "1111111111111111111111111111111111111111",
                "2222222222222222222222222222222222222222",
                "4444444444444444444444444444444444444444",
                "+const limit = 8;",
            },
            .never = "git update-ref",
        },
        .{
            .action = .{ .model_select = .{ .from = "main", .to = "review" } },
            .name = "model.select",
            .effect = &.{ "main", "review" },
            .never = "chock model",
        },
    };

    try testing.expectEqual(@as(usize, 8), @typeInfo(Action).@"union".field_names.len);
    try testing.expectEqual(cases.len, @typeInfo(Action).@"union".field_names.len);

    for (cases) |case| {
        try testing.expectEqualStrings(case.name, case.action.name());

        const summary = try case.action.summary(gpa);
        defer gpa.free(summary);
        const detail = try case.action.detail(gpa);
        defer gpa.free(detail);

        try testing.expect(summary.len > 0);
        try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, summary, '\n'));
        try testing.expect(std.mem.indexOf(u8, summary, case.never) == null);

        for (case.effect) |part| {
            if (std.mem.indexOf(u8, detail, part) == null) {
                try testing.expectEqualStrings(part, detail);
                return error.DetailDoesNotNameItsEffect;
            }
        }
        if (std.mem.indexOf(u8, detail, case.never) != null) {
            try testing.expectEqualStrings("a detail that names no command", detail);
            return error.DetailNamesACommand;
        }
    }
}

test "the copies a workspace block writes back are a line of the apply prompt" {
    const gpa = testing.allocator;

    const base = WorkspaceApply{
        .repository = "/home/ross/project",
        .scratch_object_store = "/tmp/sess1.objects",
        .project_object_store = "/home/ross/project/.git/objects",
        .ref = "refs/chock/01JQAAAAAAAAAAAAAAAAAAAAAA",
        .old_id = "",
        .new_id = "2222222222222222222222222222222222222222",
        .objects = &.{"2222222222222222222222222222222222222222"},
        .diff = "",
        .integration = .{ .park = .{ .wanted = null, .why = .nobody_answered } },
    };

    {
        const said = try (Action{ .workspace_apply = base }).detail(gpa);
        defer gpa.free(said);
        try testing.expect(std.mem.indexOf(u8, said, "copied back") == null);
    }

    {
        var apply = base;
        apply.copies = &.{ "scripts/release", "config.local.json" };
        const said = try (Action{ .workspace_apply = apply }).detail(gpa);
        defer gpa.free(said);
        try testing.expect(std.mem.indexOf(u8, said, "copied back over your own, 2 of them") != null);
        try testing.expect(std.mem.indexOf(u8, said, "  scripts/release\n") != null);
    }
}

test "the one line of an apply that parks says that no branch of yours moves" {
    const gpa = testing.allocator;

    const base = WorkspaceApply{
        .repository = "/home/ross/project",
        .scratch_object_store = "/tmp/sess1.objects",
        .project_object_store = "/home/ross/project/.git/objects",
        .ref = "refs/chock/01JQAAAAAAAAAAAAAAAAAAAAAA",
        .old_id = "",
        .new_id = "2222222222222222222222222222222222222222",
        .objects = &.{"2222222222222222222222222222222222222222"},
        .diff = "",
        .integration = .{ .park = .{ .wanted = null, .why = .nobody_answered } },
    };

    {
        var apply = base;
        apply.integration = .{ .park = .{ .wanted = null, .why = .policy_refused } };
        const said = try (Action{ .workspace_apply = apply }).summary(gpa);
        defer gpa.free(said);
        if (std.mem.indexOf(u8, said, "No branch of yours moves") == null) {
            try testing.expectEqualStrings("a summary that names the branch", said);
            return error.SummaryDoesNotSayTheBranchStays;
        }
        try testing.expect(std.mem.indexOf(u8, said, "workspace.integrate") != null);
        try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, said, '\n'));
    }

    {
        var apply = base;
        apply.integration = .{ .park = .{ .wanted = .merge, .why = .dirty_tree } };
        const said = try (Action{ .workspace_apply = apply }).summary(gpa);
        defer gpa.free(said);
        if (std.mem.indexOf(u8, said, "No branch of yours moves") == null) {
            try testing.expectEqualStrings("a summary that names the branch", said);
            return error.SummaryDoesNotSayTheBranchStays;
        }
        try testing.expect(std.mem.indexOf(u8, said, "merge") != null);
        try testing.expect(std.mem.indexOf(u8, said, "not committed") != null);
        try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, said, '\n'));
    }

    {
        var apply = base;
        apply.integration = .{ .move = .{
            .landing = .merge,
            .branch = "refs/heads/main",
            .at = "1111111111111111111111111111111111111111",
            .to = "3333333333333333333333333333333333333333",
        } };
        const said = try (Action{ .workspace_apply = apply }).summary(gpa);
        defer gpa.free(said);
        try testing.expect(std.mem.indexOf(u8, said, "No branch of yours moves") == null);
        try testing.expect(std.mem.indexOf(u8, said, "refs/heads/main") != null);
    }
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

/// A bare remote that already holds the project's first commit on main.
fn makeRemote(
    gpa: std.mem.Allocator,
    project: *const TestProject,
    buffer: *[std.fs.max_path_bytes]u8,
) ![:0]const u8 {
    const remote_path = try std.fmt.bufPrintSentinel(buffer, "{s}/remote.git", .{project.scratch_path}, 0);
    try std.Io.Dir.createDirAbsolute(testing.io, remote_path, .default_dir);
    gpa.free(try gitOk(gpa, &project.env, remote_path, &.{ "init", "--bare", "-b", "main" }));
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "remote", "add", "origin", remote_path }));
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "push", "origin", "refs/heads/main:refs/heads/main" }));
    return remote_path;
}

fn commitTracked(gpa: std.mem.Allocator, project: *const TestProject, contents: []const u8) ![]u8 {
    const changed = try std.fs.path.join(gpa, &.{ project.root_path, "tracked.txt" });
    defer gpa.free(changed);
    try writeFileAbsolute(testing.io, changed, contents);
    gpa.free(try gitOk(gpa, &project.env, project.root_path, &.{ "commit", "-am", contents }));
    return gitOk(gpa, &project.env, project.root_path, &.{ "rev-parse", "HEAD" });
}

fn expectRemoteAt(
    gpa: std.mem.Allocator,
    project: *const TestProject,
    remote_path: []const u8,
    id: []const u8,
) !void {
    const held = try gitOk(gpa, &project.env, remote_path, &.{ "rev-parse", "refs/heads/main" });
    defer gpa.free(held);
    try testing.expectEqualStrings(id, held);
}

fn pushOf(
    project: *const TestProject,
    url: []const u8,
    old_id: []const u8,
    new_id: []const u8,
    force: bool,
) Action {
    return .{ .git_push = .{
        .repository = project.root_path,
        .remote = "origin",
        .remote_url = url,
        .remote_ref = "refs/heads/main",
        .old_id = old_id,
        .new_id = new_id,
        .commits = "a commit",
        .force = force,
    } };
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

test "an approved file.write lands outside the workspace, and a path inside it is refused" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outside = try std.fs.path.join(arena, &.{ project.scratch_path, "outside.txt" });
    try writeFileAbsolute(io, outside, "the old bytes\n");

    const ctx = Context{ .env = &project.env };
    const write = try FileWrite.describing(arena, io, .{
        .path = outside,
        .workspace_root = project.root_path,
        .contents = "the new bytes\n",
    }, null);
    try testing.expectEqualStrings("the old bytes\n", write.previous.?);

    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .file_write = write }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);
    try testing.expectEqual(@as(usize, "the new bytes\n".len), attempt.done.result.file_write.bytes_written);

    const landed = try std.Io.Dir.cwd().readFileAlloc(io, outside, gpa, .limited(4096));
    defer gpa.free(landed);
    try testing.expectEqualStrings("the new bytes\n", landed);

    const inside = try std.fs.path.join(arena, &.{ project.root_path, "tracked.txt" });
    try testing.expectError(error.PathInsideWorkspace, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .file_write = .{
        .path = inside,
        .workspace_root = project.root_path,
        .contents = "clobbered\n",
    } })));
    const untouched = try std.Io.Dir.cwd().readFileAlloc(io, inside, gpa, .limited(4096));
    defer gpa.free(untouched);
    try testing.expectEqualStrings("hello\n", untouched);
}

test "net.fetch refuses a URL whose host is not the one the approval covers" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const ctx = Context{ .env = &project.env };
    try testing.expectError(error.HostNotApproved, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .net_fetch = .{
        .host = "docs.example.invalid",
        .url = "https://evil.example.invalid/steal",
    } })));

    try testing.expectError(error.UrlNotUsable, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .net_fetch = .{
        .host = "docs.example.invalid",
        .url = "file:///home/ross/.ssh/id_ed25519",
    } })));
}

test "nix.build refuses when nothing is listening on the daemon socket" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const missing = try std.fs.path.join(arena_state.allocator(), &.{ project.scratch_path, "no-daemon-here" });

    const ctx = Context{ .env = &project.env };
    try testing.expectError(error.NixDaemonUnavailable, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .nix_build = .{
        .installable = ".#chock",
        .daemon_socket = missing,
    } })));
}

test "model.select refuses an alias the roster does not name" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const ctx = Context{ .env = &project.env, .roster = &.{ "main", "review" } };

    var attempt = try askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .model_select = .{
        .from = "main",
        .to = "review",
    } }));
    try testing.expect(attempt == .done);
    defer attempt.done.result.deinit(gpa);
    try testing.expectEqualStrings("review", attempt.done.result.model_select.alias);

    try testing.expectError(error.ModelNotOnRoster, askAndAnswer(gpa, io, .approved_by_user, ctx, testAsk(.{ .model_select = .{
        .from = "main",
        .to = "a-model-the-user-never-offered",
    } })));
}

test "a refusal is not an error, and the act it refused never runs" {
    // An off-roster alias makes `perform` fail: a performed refusal surfaces as an error, not a refusal.
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(gpa, tmp);
    defer project.deinit();

    const ctx = Context{ .env = &project.env, .roster = &.{} };
    const ask = testAsk(.{ .model_select = .{ .from = "main", .to = "review" } });

    const attempt = try askAndAnswer(gpa, io, .refused_by_user, ctx, ask);
    try testing.expect(attempt == .refused);
    try testing.expectEqual(Broker.Outcome.refused_by_user, attempt.refused);

    const expired = try askAndAnswer(gpa, io, .expired, ctx, ask);
    try testing.expect(expired == .refused);
    try testing.expectEqual(Broker.Outcome.expired, expired.refused);

    // Without this the two refusals above could hold because `perform` won.
    try testing.expectError(
        error.ModelNotOnRoster,
        askAndAnswer(gpa, io, .approved_by_user, ctx, ask),
    );
}

// The effect and never a command, enforced by the build and not by a reviewer.
comptime {
    const forbidden = [_][]const u8{ "command", "argv", "args", "cmd", "shell", "script" };
    for (@typeInfo(Action).@"union".field_names, @typeInfo(Action).@"union".field_types) |field_name, field_type| {
        const payload = @typeInfo(field_type);
        if (payload != .@"struct") {
            @compileError("an action payload must be a struct that names an effect: " ++ field_name);
        }
        if (payload.@"struct".field_names.len == 0) {
            @compileError("an action payload with no field names no effect: " ++ field_name);
        }
        for (payload.@"struct".field_names) |payload_field_name| {
            for (forbidden) |bad| {
                if (std.ascii.eqlIgnoreCase(payload_field_name, bad)) {
                    @compileError("an action names its effect, never a command: " ++
                        field_name ++ "." ++ payload_field_name);
                }
            }
        }
    }
    for (@typeInfo(Ask).@"struct".field_names, @typeInfo(Ask).@"struct".field_types) |field_name, _| {
        if (std.mem.eql(u8, field_name, "summary") or std.mem.eql(u8, field_name, "detail")) {
            @compileError("Ask must not carry a summary or a detail: both come from the action itself");
        }
    }

    const decides = [_][]const u8{ "mode", "landing", "integration", "branch", "merge", "rebase", "squash" };
    for (@typeInfo(Ask).@"struct".field_names, @typeInfo(Ask).@"struct".field_types) |field_name, _| {
        for (decides) |bad| {
            if (std.ascii.eqlIgnoreCase(field_name, bad)) {
                @compileError("an Ask carries an argument and never an answer, and \"" ++
                    field_name ++ "\" would decide how the work lands. The mode comes from " ++
                    "chock.zon, bounded by the workspace.integrate row");
            }
        }
    }
}

test "the model a refused selection named reaches the caller, and no longer only a terminal" {
    const gpa = testing.allocator;
    var env = try std.process.Environ.empty.createMap(gpa);
    defer env.deinit();
    const ctx = Context{ .env = &env, .roster = &.{"sonnet"} };

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.ModelNotOnRoster,
        perform(gpa, testing.io, ctx, .{ .model_select = .{ .from = "sonnet", .to = "opus" } }, &diag),
    );
    try testing.expectEqualStrings("opus", diag.?.model_not_on_roster);

    var buffer: [128]u8 = undefined;
    try testing.expectEqualStrings(
        "the roster of this session does not name the model opus",
        try std.fmt.bufPrint(&buffer, "{f}", .{&diag.?}),
    );
}

test "a caller that wants no diagnostic gets the same refusal and stores nothing" {
    const gpa = testing.allocator;
    var env = try std.process.Environ.empty.createMap(gpa);
    defer env.deinit();
    const ctx = Context{ .env = &env, .roster = &.{"sonnet"} };
    try testing.expectError(
        error.ModelNotOnRoster,
        perform(gpa, testing.io, ctx, .{ .model_select = .{ .from = "sonnet", .to = "opus" } }, null),
    );
}

test "a write outside the workspace names the path it could not open" {
    const gpa = testing.allocator;
    var env = try std.process.Environ.empty.createMap(gpa);
    defer env.deinit();
    const ctx = Context{ .env = &env };

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    const missing = "/nonexistent-chock-directory/target.txt";
    try testing.expectError(error.WriteFailed, perform(gpa, testing.io, ctx, .{ .file_write = .{
        .path = missing,
        .workspace_root = "/some/other/place",
        .contents = "bytes",
        .previous = null,
    } }, &diag));
    try testing.expectEqualStrings(missing, diag.?.file_not_openable.path);

    var buffer: [256]u8 = undefined;
    const line = try std.fmt.bufPrint(&buffer, "{f}", .{&diag.?});
    try testing.expect(std.mem.startsWith(u8, line, "the broker could not open "));
}

test "the user agent names the build, and opens with the token a robots.txt group is written for" {
    // A versioned token would stop matching a `robots.txt` group written for `chock`.
    try testing.expect(std.mem.startsWith(u8, user_agent, product_token ++ "/"));
    try testing.expectEqualStrings("chock", product_token);

    try testing.expect(chock_version.text.len != 0);
    try testing.expectEqualStrings(product_token ++ "/" ++ chock_version.text, user_agent);
}

test "the diff of an apply comes before a long object list, so a cut of the detail keeps it" {
    const gpa = testing.allocator;

    const ids = try gpa.alloc([]const u8, 300);
    defer gpa.free(ids);
    @memset(ids, "0123456789abcdef0123456789abcdef01234567");

    const text = try (Action{ .workspace_apply = .{
        .repository = "/home/ross/project",
        .scratch_object_store = "/scratch/objects",
        .project_object_store = "/project/.git/objects",
        .ref = "refs/chock/01TEST",
        .old_id = "",
        .new_id = "2222222222222222222222222222222222222222",
        .objects = ids,
        .diff = "+the change the person must read",
        .integration = .{ .park = .{ .wanted = null, .why = .nobody_answered } },
    } }).detail(gpa);
    defer gpa.free(text);

    const cut = 8 * 1024;
    try testing.expect(text.len > cut);
    const at = std.mem.indexOf(u8, text, "the change the person must read") orelse return error.DiffMissing;
    try testing.expect(at < cut);
}
