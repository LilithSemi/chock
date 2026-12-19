//! Creates the throwaway git worktree the agent works in, and builds the mount
//! list that lets the sandbox mount it at the project's own path.

const std = @import("std");
const worktree_create = @import("worktree/create.zig");
pub const createAt = worktree_create.createAt;
pub const createWithLayout = worktree_create.createWithLayout;
pub const createAtWithLayout = worktree_create.createAtWithLayout;
pub const adopt = worktree_create.adopt;
pub const adoptWithLayout = worktree_create.adoptWithLayout;
pub const addLinked = worktree_create.addLinked;
pub const removeLinked = worktree_create.removeLinked;
pub const readWorktreeId = worktree_create.readWorktreeId;
pub const writePointerFile = worktree_create.writePointerFile;
pub const copyMetaDirectory = worktree_create.copyMetaDirectory;
pub const copyTree = worktree_create.copyTree;
const TestProject = worktree_create.TestProject;
const ProjectSnapshot = worktree_create.ProjectSnapshot;
const snapshotTree = worktree_create.snapshotTree;
const treeContainsBytes = worktree_create.treeContainsBytes;
const expectSameWorktreeFields = worktree_create.expectSameWorktreeFields;
const countRegisteredWorktrees = worktree_create.countRegisteredWorktrees;
const expectRefusedConvertingCheckout = worktree_create.expectRefusedConvertingCheckout;
const mostSpecificMount = worktree_create.mostSpecificMount;

pub const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;
pub const git = @import("git.zig");
const layout_mod = @import("layout.zig");
pub const Layout = layout_mod.Layout;
const palisade = @import("palisade");
const chock_net = @import("chock-net");

pub const Error = git.Error || error{
    GitFailed,
    NotALinkedWorktree,
    /// `session_id` goes into a path join for the worktree path, the mount target, and the pointer file.
    InvalidSessionId,
    /// A path `git status` named was absolute or held a `..` component.
    PathEscapesProject,
    /// A refusal, not a fault: `adopt` only takes a checkout another process already made.
    NoWorktreeToAdopt,
    /// git prunes the registration of a checkout it cannot find, so no git command works in it.
    WorktreeRegistrationGone,
};

pub const Mount = palisade.linux.namespace.Mount;

/// A path no real project uses, under which `mounts` puts the shared parts of `.git`.
pub const sandbox_git_root_prefix = chock_runtime_prefix ++ "/git";

/// The kernel takes the last matching mount, not the longest prefix, so a
/// wide mount at `/run` applied after these would shadow all three at once.
pub const chock_runtime_prefix = chock_net.runtime_prefix;

/// Not nested under `sandbox_git_root_prefix`: a new mount point under an
/// already read only parent gets EROFS.
pub const object_store_prefix = chock_runtime_prefix ++ "/objects";

pub const ImportReport = struct {
    modified: std.ArrayList([]u8) = .empty,
    /// A file already `git add`ed before this ran is still counted under `modified`.
    added: std.ArrayList([]u8) = .empty,
    deleted: std.ArrayList([]u8) = .empty,
    skipped: std.ArrayList(Skip) = .empty,

    pub const Skip = struct {
        path: []u8,
        reason: []u8,
    };

    pub fn total(self: ImportReport) usize {
        return self.modified.items.len + self.added.items.len + self.deleted.items.len;
    }

    pub fn deinit(self: *ImportReport, allocator: std.mem.Allocator) void {
        for (self.modified.items) |path| allocator.free(path);
        self.modified.deinit(allocator);
        for (self.added.items) |path| allocator.free(path);
        self.added.deinit(allocator);
        for (self.deleted.items) |path| allocator.free(path);
        self.deleted.deinit(allocator);
        for (self.skipped.items) |skip| {
            allocator.free(skip.path);
            allocator.free(skip.reason);
        }
        self.skipped.deinit(allocator);
        self.* = undefined;
    }
};

pub const Uncommitted = struct {
    modified: usize = 0,
    untracked: usize = 0,

    pub fn total(self: Uncommitted) usize {
        return self.modified + self.untracked;
    }

    pub fn any(self: Uncommitted) bool {
        return self.total() != 0;
    }
};

/// `git worktree add` checks out the commit, not the index or working tree.
pub fn countUncommitted(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    diag: ?*?Diagnostic,
) Error!Uncommitted {
    const found = try git.changes(allocator, io, env, project_root, diag) orelse return error.GitFailed;
    defer git.freeChanges(allocator, found);

    var counts = Uncommitted{};
    for (found) |one| {
        if (one.untracked) counts.untracked += 1 else counts.modified += 1;
    }
    return counts;
}

pub const Worktree = struct {
    path: []u8,
    project_root: []u8,
    layout: Layout,
    /// Told to the agent; `sandboxConfig` makes it the working directory of every tool call.
    sandbox_root: []u8,
    /// Read back right after `git worktree add` ran, never assumed to equal `HEAD`.
    base_commit: []u8,
    git_dir: []u8,
    /// Read back from the `.git` file git wrote: git deduplicates a registered name.
    worktree_id: []u8,
    sandbox_git_root: []u8,
    /// A fresh writable directory, since the real `.git/objects` stays read only.
    object_store_source: []u8,
    object_store_target: []u8,
    git_object_directory_env: []u8,
    /// A variable, never a file, since the agent could rewrite a path like `commondir` or `gitdir`.
    git_alternate_object_directories_env: []u8,
    /// Null under `Layout.remapped`; set under `Layout.in_place`, which moves no path.
    git_dir_env: ?[]u8,
    /// `GIT_DIR` alone is not enough: with no `GIT_WORK_TREE`, `git add` from
    /// a subdirectory reports files outside it as deleted.
    git_work_tree_env: ?[]u8,
    worktree_meta_source: []u8,
    worktree_meta_target: []u8,
    worktree_meta_bind_source: []u8,
    /// Always true today; `remove` deletes a whole directory tree on the strength of it.
    worktree_meta_is_copy: bool,
    worktree_index_source: []u8,
    worktree_index_target: []u8,
    worktree_head_source: []u8,
    worktree_head_target: []u8,
    worktree_logs_source: []u8,
    worktree_logs_target: []u8,
    worktree_commondir_source: []u8,
    worktree_commondir_target: []u8,
    worktree_gitdir_file_source: []u8,
    worktree_gitdir_file_target: []u8,
    /// Always set: the project's file at create time, else an empty scratch file this session owns.
    worktree_config_worktree_source: []u8,
    worktree_config_worktree_target: []u8,
    worktree_config_worktree_is_scratch: bool,
    /// A directory cannot be bind mounted onto a path that is a file
    /// (ENOTDIR), so this scratch file shadows the worktree's `.git` instead.
    pointer_path: []u8,

    pub fn sandboxRoot(self: Worktree) []const u8 {
        return self.sandbox_root;
    }

    /// Order matters: the kernel applies the last mount that covers a path.
    /// The metadata directory is copied whole, since a lock file inside it
    /// must rename within it; later entries claw files back to read only.
    fn metaFileSource(self: Worktree, project_file: []const u8, target: []const u8) []const u8 {
        return switch (self.layout) {
            .remapped => project_file,
            .in_place => target,
        };
    }

    pub fn mounts(self: Worktree, allocator: std.mem.Allocator) Error![]Mount {
        var list: std.ArrayList(Mount) = .empty;
        errdefer list.deinit(allocator);

        // 0: the worktree itself. Read write: the agent works here.
        try list.append(allocator, .{ .bind = .{ .source = self.path, .target = self.sandbox_root, .read_only = false } });

        // 1: the whole real .git, read only, at the synthetic path the sandbox owns.
        try list.append(allocator, .{ .bind = .{ .source = self.git_dir, .target = self.sandbox_git_root, .read_only = true } });

        // 2: this session's own scratch object store, read write.
        try list.append(allocator, .{ .bind = .{
            .source = self.object_store_source,
            .target = self.object_store_target,
            .read_only = false,
        } });

        // 3: this worktree's metadata directory, read write, as a copy.
        try list.append(allocator, .{ .bind = .{
            .source = self.worktree_meta_bind_source,
            .target = self.worktree_meta_target,
            .read_only = false,
        } });

        // 4, 5: commondir and gitdir. git writes both for every worktree.
        try list.append(allocator, .{ .bind = .{
            .source = self.metaFileSource(self.worktree_commondir_source, self.worktree_commondir_target),
            .target = self.worktree_commondir_target,
            .read_only = true,
        } });
        try list.append(allocator, .{ .bind = .{
            .source = self.metaFileSource(self.worktree_gitdir_file_source, self.worktree_gitdir_file_target),
            .target = self.worktree_gitdir_file_target,
            .read_only = true,
        } });

        // 6: config.worktree, unconditional.
        try list.append(allocator, .{ .bind = .{
            .source = self.metaFileSource(self.worktree_config_worktree_source, self.worktree_config_worktree_target),
            .target = self.worktree_config_worktree_target,
            .read_only = true,
        } });

        // last: the replacement .git file. .in_place needs no such entry, since nothing was moved.
        if (self.layout == .remapped) {
            try list.append(allocator, .{ .bind = .{ .source = self.pointer_path, .target = self.git_dir, .read_only = true } });
        }

        return list.toOwnedSlice(allocator);
    }

    /// `GIT_DIR` and `GIT_WORK_TREE` are set only under `Layout.in_place`;
    /// under `.remapped` they would reach every git command a tool call
    /// makes. An agent gains nothing by overriding these: git never writes to an alternate.
    pub fn gitEnv(self: Worktree, allocator: std.mem.Allocator) Error![]const []const u8 {
        if (self.git_dir_env) |dir_env| {
            return allocator.dupe([]const u8, &.{
                self.git_object_directory_env,
                self.git_alternate_object_directories_env,
                dir_env,
                self.git_work_tree_env.?,
            });
        }
        return allocator.dupe([]const u8, &.{
            self.git_object_directory_env,
            self.git_alternate_object_directories_env,
        });
    }

    /// A new file is named, a rename is two entries, and the index is never
    /// rewritten. A path named twice is imported once; one bad path does not
    /// abort the run.
    pub fn importUncommitted(
        self: Worktree,
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        diag: ?*?Diagnostic,
    ) Error!ImportReport {
        const found = try git.changes(allocator, io, env, self.project_root, diag) orelse return error.GitFailed;
        defer git.freeChanges(allocator, found);

        var report = ImportReport{};
        errdefer report.deinit(allocator);

        for (found) |one| try self.importPath(allocator, io, one, &report);

        return report;
    }

    fn importPath(
        self: Worktree,
        allocator: std.mem.Allocator,
        io: std.Io,
        change: git.Change,
        report: *ImportReport,
    ) Error!void {
        const rel_path = change.path;
        try validateRelativePath(rel_path);

        const source_path = try std.fs.path.join(allocator, &.{ self.project_root, rel_path });
        defer allocator.free(source_path);
        const target_path = try std.fs.path.join(allocator, &.{ self.path, rel_path });
        defer allocator.free(target_path);

        const kind = classify(io, source_path) catch |err| {
            const reason = try std.fmt.allocPrint(allocator, "checking the project failed: {s}", .{@errorName(err)});
            return recordSkip(report, allocator, rel_path, reason);
        };

        const found_kind = kind orelse return removeFromWorktree(allocator, io, rel_path, target_path, report);

        const is_new = change.untracked;

        switch (found_kind) {
            .file => return copyRegularFile(allocator, io, rel_path, source_path, target_path, is_new, report),
            .sym_link => return recreateSymlink(allocator, io, rel_path, source_path, target_path, is_new, report),
            .directory => {
                const reason = try allocator.dupe(
                    u8,
                    "a directory, not carried across: chock does not import a submodule, a vendored " ++
                        "clone, or any other nested repository",
                );
                return recordSkip(report, allocator, rel_path, reason);
            },
            else => |other_kind| {
                const reason = try std.fmt.allocPrint(
                    allocator,
                    "not a regular file or a link, and not carried across (it is a {s})",
                    .{@tagName(other_kind)},
                );
                return recordSkip(report, allocator, rel_path, reason);
            },
        }
    }

    /// Tolerates the worktree not having the path either.
    fn removeFromWorktree(
        allocator: std.mem.Allocator,
        io: std.Io,
        rel_path: []const u8,
        target_path: []const u8,
        report: *ImportReport,
    ) Error!void {
        std.Io.Dir.deleteFileAbsolute(io, target_path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => |e| {
                const reason = try std.fmt.allocPrint(allocator, "removing from the worktree failed: {s}", .{@errorName(e)});
                return recordSkip(report, allocator, rel_path, reason);
            },
        };
        try report.deleted.append(allocator, try allocator.dupe(u8, rel_path));
    }

    pub fn copyRegularFile(
        allocator: std.mem.Allocator,
        io: std.Io,
        rel_path: []const u8,
        source_path: []const u8,
        target_path: []const u8,
        is_new: bool,
        report: *ImportReport,
    ) Error!void {
        // make_path: an untracked file can sit in a directory HEAD never had.
        std.Io.Dir.copyFileAbsolute(source_path, target_path, io, .{ .make_path = true }) catch |err| {
            const reason = try std.fmt.allocPrint(allocator, "copying into the worktree failed: {s}", .{@errorName(err)});
            return recordSkip(report, allocator, rel_path, reason);
        };
        const list: *std.ArrayList([]u8) = if (is_new) &report.added else &report.modified;
        try list.append(allocator, try allocator.dupe(u8, rel_path));
    }

    /// Never opens or resolves the link; a link outside the project is copied as that string alone.
    pub fn recreateSymlink(
        allocator: std.mem.Allocator,
        io: std.Io,
        rel_path: []const u8,
        source_path: []const u8,
        target_path: []const u8,
        is_new: bool,
        report: *ImportReport,
    ) Error!void {
        var link_target_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const link_target_len = std.Io.Dir.readLinkAbsolute(io, source_path, &link_target_buffer) catch |err| {
            const reason = try std.fmt.allocPrint(allocator, "reading the link failed: {s}", .{@errorName(err)});
            return recordSkip(report, allocator, rel_path, reason);
        };
        const link_target_text = link_target_buffer[0..link_target_len];

        if (std.fs.path.dirname(target_path)) |parent_path| {
            std.Io.Dir.cwd().createDirPath(io, parent_path) catch |err| {
                const reason = try std.fmt.allocPrint(
                    allocator,
                    "making room for the link in the worktree failed: {s}",
                    .{@errorName(err)},
                );
                return recordSkip(report, allocator, rel_path, reason);
            };
        }

        // Dir.symLink refuses to overwrite an existing entry.
        std.Io.Dir.deleteFileAbsolute(io, target_path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => |e| {
                const reason = try std.fmt.allocPrint(
                    allocator,
                    "clearing the worktree for the link failed: {s}",
                    .{@errorName(e)},
                );
                return recordSkip(report, allocator, rel_path, reason);
            },
        };

        // Not symLinkAbsolute: it asserts the target is absolute, and an ordinary target is often relative.
        std.Io.Dir.cwd().symLink(io, link_target_text, target_path, .{}) catch |err| {
            const reason = try std.fmt.allocPrint(allocator, "recreating the link in the worktree failed: {s}", .{@errorName(err)});
            return recordSkip(report, allocator, rel_path, reason);
        };

        const list: *std.ArrayList([]u8) = if (is_new) &report.added else &report.modified;
        try list.append(allocator, try allocator.dupe(u8, rel_path));
    }

    pub fn recordSkip(
        report: *ImportReport,
        allocator: std.mem.Allocator,
        rel_path: []const u8,
        reason: []u8,
    ) Error!void {
        errdefer allocator.free(reason);
        const path_copy = try allocator.dupe(u8, rel_path);
        errdefer allocator.free(path_copy);
        try report.skipped.append(allocator, .{ .path = path_copy, .reason = reason });
    }

    /// The session's commit is only in the scratch object store, named here as an alternate.
    pub fn headAfterSession(
        self: Worktree,
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        diag: ?*?Diagnostic,
    ) Error![]u8 {
        // The session's own HEAD is in the copy, so it is read from there instead.
        const git_dir: ?[]const u8 = if (self.worktree_meta_is_copy) self.worktree_meta_bind_source else null;
        return readHeadWith(allocator, io, env, self.path, git_dir, diag);
    }

    /// An idle session answers false; a session that changed nothing cannot make the project dirty.
    pub fn headMoved(
        self: Worktree,
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        diag: ?*?Diagnostic,
    ) Error!?[]u8 {
        const head = try self.headAfterSession(allocator, io, env, diag);
        if (std.mem.eql(u8, head, self.base_commit)) {
            allocator.free(head);
            return null;
        }
        return head;
    }

    /// Every deletion and free happens regardless of whether `git worktree remove` succeeded.
    pub fn remove(
        self: *Worktree,
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        diag: ?*?Diagnostic,
    ) Error!void {
        const failed = try removeLinked(allocator, io, env, self.project_root, self.worktree_id, diag);

        deleteFileAbsolute(io, self.pointer_path, diag) catch {};
        // The project's own real config.worktree is never touched here.
        if (self.worktree_config_worktree_is_scratch) {
            deleteFileAbsolute(io, self.worktree_config_worktree_source, diag) catch {};
        }
        // Only ever the copy; under .in_place there is none.
        if (self.worktree_meta_is_copy) {
            std.Io.Dir.cwd().deleteTree(io, self.worktree_meta_bind_source) catch {};
        }
        std.Io.Dir.cwd().deleteTree(io, self.object_store_source) catch {};

        self.freeFields(allocator);

        if (failed) return error.GitFailed;
    }

    /// Frees every field and leaves the worktree where it is on disk.
    pub fn keep(self: *Worktree, allocator: std.mem.Allocator) void {
        self.freeFields(allocator);
    }

    fn freeFields(self: *Worktree, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        allocator.free(self.project_root);
        allocator.free(self.base_commit);
        allocator.free(self.git_dir);
        allocator.free(self.worktree_id);
        allocator.free(self.sandbox_root);
        allocator.free(self.sandbox_git_root);
        allocator.free(self.object_store_source);
        allocator.free(self.object_store_target);
        allocator.free(self.git_object_directory_env);
        allocator.free(self.git_alternate_object_directories_env);
        if (self.git_dir_env) |value| allocator.free(value);
        if (self.git_work_tree_env) |value| allocator.free(value);
        allocator.free(self.worktree_meta_source);
        allocator.free(self.worktree_meta_target);
        allocator.free(self.worktree_meta_bind_source);
        allocator.free(self.worktree_index_source);
        allocator.free(self.worktree_index_target);
        allocator.free(self.worktree_head_source);
        allocator.free(self.worktree_head_target);
        allocator.free(self.worktree_logs_source);
        allocator.free(self.worktree_logs_target);
        allocator.free(self.worktree_commondir_source);
        allocator.free(self.worktree_commondir_target);
        allocator.free(self.worktree_gitdir_file_source);
        allocator.free(self.worktree_gitdir_file_target);
        allocator.free(self.worktree_config_worktree_source);
        allocator.free(self.worktree_config_worktree_target);
        allocator.free(self.pointer_path);
        self.* = undefined;
    }
};

pub fn targetPath(
    allocator: std.mem.Allocator,
    layout: Layout,
    source: []const u8,
    parts: []const []const u8,
) std.mem.Allocator.Error![]u8 {
    return switch (layout) {
        .remapped => std.fs.path.join(allocator, parts),
        .in_place => allocator.dupe(u8, source),
    };
}

/// `targetPath` with the session's own copy in place of the project's directory.
pub fn metaTarget(
    allocator: std.mem.Allocator,
    layout: Layout,
    bind_source: []const u8,
    parts: []const []const u8,
) std.mem.Allocator.Error![]u8 {
    return switch (layout) {
        .remapped => std.fs.path.join(allocator, parts),
        .in_place => allocator.dupe(u8, bind_source),
    };
}

pub fn create(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    scratch_dir: []const u8,
    session_id: []const u8,
    diag: ?*?Diagnostic,
) Error!Worktree {
    return createAtWithLayout(allocator, io, env, project_root, scratch_dir, session_id, "HEAD", Layout.forHost(), diag);
}

pub fn readHeadWith(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    worktree_path: []const u8,
    git_dir: ?[]const u8,
    diag: ?*?Diagnostic,
) Error![]u8 {
    return try git.headCommit(allocator, io, env, worktree_path, git_dir, diag) orelse error.GitFailed;
}

pub fn validateSessionId(session_id: []const u8) Error!void {
    if (session_id.len == 0) return error.InvalidSessionId;
    if (std.mem.eql(u8, session_id, ".")) return error.InvalidSessionId;
    if (std.mem.eql(u8, session_id, "..")) return error.InvalidSessionId;
    if (std.mem.indexOfScalar(u8, session_id, '/') != null) return error.InvalidSessionId;
}

pub fn cleanupFailedAdd(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    worktree_id: []const u8,
) void {
    _ = removeLinked(allocator, io, env, project_root, worktree_id, null) catch {};
}

pub fn metaBindSource(
    allocator: std.mem.Allocator,
    scratch_dir: []const u8,
    session_id: []const u8,
) std.mem.Allocator.Error![]u8 {
    const name = try std.fmt.allocPrint(allocator, "{s}.meta", .{session_id});
    defer allocator.free(name);
    return std.fs.path.join(allocator, &.{ scratch_dir, name });
}

pub fn writeEmptyScratchFile(io: std.Io, path: []const u8, diag: ?*?Diagnostic) Error!void {
    var file = std.Io.Dir.createFileAbsolute(io, path, .{}) catch |err| {
        diagnostic.noteErr(diag, .empty_scratch_file_create, err);
        return error.Unexpected;
    };
    file.close(io);
}

pub fn deleteFileAbsolute(io: std.Io, path: []const u8, diag: ?*?Diagnostic) Error!void {
    std.Io.Dir.deleteFileAbsolute(io, path) catch |err| switch (err) {
        error.Canceled => return error.Unexpected,
        else => {
            diagnostic.noteErr(diag, .scratch_file_delete, err);
            return error.Unexpected;
        },
    };
}

pub fn existsOnDisk(io: std.Io, absolute_path: []const u8) std.Io.Dir.StatFileError!bool {
    _ = std.Io.Dir.cwd().statFile(io, absolute_path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => |e| return e,
    };
    return true;
}

pub fn directoryOnDisk(io: std.Io, absolute_path: []const u8) std.Io.Dir.StatFileError!bool {
    const entry_stat = std.Io.Dir.cwd().statFile(io, absolute_path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => |e| return e,
    };
    return entry_stat.kind == .directory;
}

/// What `importPath` found at `absolute_path`, without following a link.
pub fn classify(io: std.Io, absolute_path: []const u8) std.Io.Dir.StatFileError!?std.Io.File.Kind {
    const entry_stat = std.Io.Dir.cwd().statFile(io, absolute_path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return null,
        else => |e| return e,
    };
    return entry_stat.kind;
}

/// Rejects a `rel_path` that is absolute or holds a `..` component.
fn validateRelativePath(rel_path: []const u8) Error!void {
    if (rel_path.len == 0) return error.PathEscapesProject;
    if (std.fs.path.isAbsolute(rel_path)) return error.PathEscapesProject;

    var components = std.mem.tokenizeScalar(u8, rel_path, '/');
    while (components.next()) |component| {
        if (std.mem.eql(u8, component, "..")) return error.PathEscapesProject;
    }
}

pub fn absoluteDirPath(buffer: []u8, dir: std.Io.Dir) ![:0]u8 {
    const len = dir.realPath(std.testing.io, buffer) catch return error.RealPathFailed;
    buffer[len] = 0;
    return buffer[0..len :0];
}

pub fn testEnviron(allocator: std.mem.Allocator, scratch_path: []const u8) !std.process.Environ.Map {
    var env = try std.testing.environ.createMap(allocator);
    errdefer env.deinit();
    const ceiling = std.fs.path.dirname(scratch_path) orelse scratch_path;
    try env.put("GIT_CEILING_DIRECTORIES", ceiling);
    return env;
}

pub fn makeDir(path: [:0]const u8) !void {
    std.Io.Dir.createDirAbsolute(std.testing.io, path, .default_dir) catch return error.MkdirFailed;
}

pub fn isMountTargetPrefix(target: []const u8, path: []const u8) bool {
    if (target.len > path.len) return false;
    if (!std.mem.eql(u8, target, path[0..target.len])) return false;
    return target.len == path.len or path[target.len] == '/';
}

pub fn writeFile(path: [:0]const u8, contents: []const u8) !void {
    var file = try std.Io.Dir.createFileAbsolute(std.testing.io, path, .{});
    defer file.close(std.testing.io);
    try file.writeStreamingAll(std.testing.io, contents);
}

pub fn readFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
}

test "validateRelativePath rejects a path that escapes the project root" {
    try std.testing.expectError(error.PathEscapesProject, validateRelativePath("../escaped.txt"));
    try std.testing.expectError(error.PathEscapesProject, validateRelativePath("nested/../../escaped.txt"));
    try std.testing.expectError(error.PathEscapesProject, validateRelativePath("/etc/passwd"));
    try std.testing.expectError(error.PathEscapesProject, validateRelativePath(""));
    try validateRelativePath("ordinary/path.txt");
}

pub fn makeSymlink(target_text: []const u8, link_path: [:0]const u8) !void {
    try std.Io.Dir.cwd().symLink(std.testing.io, target_text, link_path, .{});
}

pub fn readSymlinkTarget(allocator: std.mem.Allocator, path: [:0]const u8) ![]u8 {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const n = try std.Io.Dir.readLinkAbsolute(std.testing.io, path, &buffer);
    return allocator.dupe(u8, buffer[0..n]);
}

pub fn gitPlainOutput(
    allocator: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    root_path: []const u8,
    argv: []const []const u8,
) ![]u8 {
    var output = try git.run(allocator, std.testing.io, env, root_path, argv, null);
    defer output.deinit(allocator);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    return allocator.dupe(u8, output.stdout);
}

pub fn gitOk(allocator: std.mem.Allocator, project: *TestProject, cwd: []const u8, argv: []const []const u8) !void {
    var output = try git.run(allocator, std.testing.io, &project.env, cwd, argv, null);
    defer output.deinit(allocator);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
}

pub fn projectFile(allocator: std.mem.Allocator, project: *TestProject, rel: []const u8, contents: []const u8) !void {
    const path = try std.fs.path.joinZ(allocator, &.{ project.root_path, rel });
    defer allocator.free(path);
    if (std.fs.path.dirname(rel)) |dir| {
        const dir_path = try std.fs.path.join(allocator, &.{ project.root_path, dir });
        defer allocator.free(dir_path);
        try std.Io.Dir.cwd().createDirPath(std.testing.io, dir_path);
    }
    try writeFile(path, contents);
}
