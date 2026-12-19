//! Joins the two backings `worktree.zig` and `overlay.zig` build into one type
//! a caller can use without knowing which one a project got. `open` picks by
//! asking `git.isRepository`, and the caller never chooses.

const std = @import("std");
const builtin = @import("builtin");

const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;
const git = @import("git.zig");
const layout_mod = @import("layout.zig");
pub const Layout = layout_mod.Layout;
const worktree_mod = @import("worktree.zig");
const overlay_mod = @import("overlay.zig");
const deny_mod = @import("deny.zig");
const binds_mod = @import("binds.zig");
const palisade = @import("palisade");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");

pub const Error = worktree_mod.Error || overlay_mod.Error || deny_mod.Error || error{
    OverlayCannotBeAdopted,
    ChockZonIsSymlink,
};

/// How many entries the identity takes in a sandbox environment.
pub const identity_entries = 4;

/// The sandbox has no `HOME` and `.git` is read only, so git has no configured identity to fall back to.
/// The project's `identity` block may set it. Never `GIT_AUTHOR_DATE` or `GIT_COMMITTER_DATE`, so git reads the real clock.
const default_identity_env = [identity_entries][]const u8{
    "GIT_AUTHOR_NAME=" ++ chock_policy.identity.default_name,
    "GIT_AUTHOR_EMAIL=" ++ chock_policy.identity.default_email,
    "GIT_COMMITTER_NAME=" ++ chock_policy.identity.default_name,
    "GIT_COMMITTER_EMAIL=" ++ chock_policy.identity.default_email,
};

/// Git runs `gc --auto` itself after a commit or a fetch, and a pack it writes makes the session unlandable.
/// Config arrives as environment because `.git` is read only. A caller that adds config entries of its own must count these two.
pub const maintenance_env = [_][]const u8{
    "GIT_CONFIG_COUNT=2",
    "GIT_CONFIG_KEY_0=gc.auto",
    "GIT_CONFIG_VALUE_0=0",
    "GIT_CONFIG_KEY_1=maintenance.auto",
    "GIT_CONFIG_VALUE_1=false",
};

/// Neither `mounts` call opens or mounts anything; `chock-sandbox`'s own `buildRoot` performs it.
pub const Kind = union(enum) {
    worktree: worktree_mod.Worktree,
    overlay: overlay_mod.Overlay,
};

pub const KindTag = std.meta.Tag(Kind);

pub const Workspace = struct {
    kind: Kind,
    chock_zon_source: ?[]u8,
    chock_zon_target: ?[]u8,
    deny_paths: []const []u8,
    /// Empty until `attachBinds` runs.
    binds: []binds_mod.Attached = &.{},
    /// The entries `sandboxConfig` hands out; `useIdentity` replaces them.
    identity_env: [identity_entries][]const u8 = default_identity_env,

    /// On Darwin, `scratch_dir` must share the project's volume, or `error.ScratchOnAnotherVolume`.
    pub fn open(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return openWithLayout(allocator, io, env, project_root, scratch_dir, session_id, Layout.forHost(), diag);
    }

    pub fn openAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return openAtWithLayoutAndDenied(
            allocator,
            io,
            env,
            project_root,
            scratch_dir,
            session_id,
            null,
            Layout.forHost(),
            also_denied,
            diag,
        );
    }

    /// Opens a Git-backed workspace at an exact revision instead of live HEAD.
    /// Non-Git overlay projects have no commit object to pin and are refused.
    pub fn openAtAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        revision: []const u8,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return openAtWithLayoutAndDenied(allocator, io, env, project_root, scratch_dir, session_id, revision, Layout.forHost(), also_denied, diag);
    }

    pub fn openWithLayout(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        layout: Layout,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return openWithLayoutAndDenied(
            allocator,
            io,
            env,
            project_root,
            scratch_dir,
            session_id,
            layout,
            &.{},
            diag,
        );
    }

    pub fn openWithLayoutAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        layout: Layout,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return openAtWithLayoutAndDenied(allocator, io, env, project_root, scratch_dir, session_id, null, layout, also_denied, diag);
    }

    fn openAtWithLayoutAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        revision: ?[]const u8,
        layout: Layout,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        // Checked before either backing is built, so a bad block refuses rather than half building.
        const own = try deny_mod.loadEntries(allocator, io, project_root, diag);
        defer deny_mod.free(allocator, own);

        const entries = try withAlsoDenied(allocator, own, also_denied);
        defer deny_mod.free(allocator, entries);

        if (try git.isRepository(allocator, io, env, project_root, diag)) {
            var wt = if (revision) |commit|
                try worktree_mod.createAtWithLayout(allocator, io, env, project_root, scratch_dir, session_id, commit, layout, diag)
            else
                try worktree_mod.createWithLayout(allocator, io, env, project_root, scratch_dir, session_id, layout, diag);
            errdefer wt.remove(allocator, io, env, null) catch {};

            const denied = try deny_mod.joinOnto(allocator, entries, wt.sandboxRoot());
            errdefer deny_mod.free(allocator, denied);

            const chock_zon = try findChockZon(allocator, io, wt.path, wt.sandboxRoot(), diag);
            return .{
                .kind = .{ .worktree = wt },
                .chock_zon_source = chock_zon.source,
                .chock_zon_target = chock_zon.target,
                .deny_paths = denied,
            };
        }

        if (revision != null) return error.OverlayCannotBeAdopted;

        var ov = try overlay_mod.createWithLayout(allocator, io, project_root, scratch_dir, layout, diag);
        errdefer ov.deinit(allocator);

        const denied = try deny_mod.joinOnto(allocator, entries, ov.sandboxRoot());
        errdefer deny_mod.free(allocator, denied);

        // A deletion of chock.zon only whiteouts the upper layer; binding
        // the project's file back over that path closes it.
        const zon_source_root = switch (layout) {
            .remapped => ov.project,
            .in_place => ov.upper,
        };
        const chock_zon = try findChockZon(allocator, io, zon_source_root, ov.sandboxRoot(), diag);
        return .{
            .kind = .{ .overlay = ov },
            .chock_zon_source = chock_zon.source,
            .chock_zon_target = chock_zon.target,
            .deny_paths = denied,
        };
    }

    fn withAlsoDenied(
        allocator: std.mem.Allocator,
        own: []const []u8,
        also: []const []const u8,
    ) Error![]const []u8 {
        for (also) |entry| try deny_mod.check(entry);
        if (own.len + also.len > deny_mod.max_paths) return error.TooManyDenyPaths;
        return copiedInto(allocator, own, also);
    }

    fn copiedInto(
        allocator: std.mem.Allocator,
        own: []const []u8,
        also: []const []const u8,
    ) Error![]const []u8 {
        const list = try allocator.alloc([]u8, own.len + also.len);
        var filled: usize = 0;
        errdefer {
            for (list[0..filled]) |one| allocator.free(one);
            allocator.free(list);
        }
        for (own) |one| {
            list[filled] = try allocator.dupe(u8, one);
            filled += 1;
        }
        for (also) |one| {
            list[filled] = try allocator.dupe(u8, one);
            filled += 1;
        }
        return list;
    }

    /// `base_commit` must come from the caller: reading HEAD after the
    /// session committed would make `headMoved` answer "nothing changed".
    /// Refuses the overlay backing with `error.OverlayCannotBeAdopted`.
    pub fn adopt(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        base_commit: []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return adoptWithLayout(allocator, io, env, project_root, scratch_dir, session_id, base_commit, Layout.forHost(), diag);
    }

    pub fn adoptWithLayout(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        base_commit: []const u8,
        layout: Layout,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return adoptExistingWithLayoutAndDenied(
            allocator,
            io,
            env,
            project_root,
            scratch_dir,
            session_id,
            .worktree,
            base_commit,
            layout,
            &.{},
            diag,
        );
    }

    /// Rebuilds the backing named by a previous `workspace.open`. Unlike
    /// `open`, this never chooses a backing from the project's current state:
    /// a project may have gained or lost `.git` while the session was away.
    pub fn adoptExistingAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        kind: KindTag,
        base_commit: []const u8,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        return adoptExistingWithLayoutAndDenied(
            allocator,
            io,
            env,
            project_root,
            scratch_dir,
            session_id,
            kind,
            base_commit,
            Layout.forHost(),
            also_denied,
            diag,
        );
    }

    pub fn adoptExistingWithLayoutAndDenied(
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        project_root: []const u8,
        scratch_dir: []const u8,
        session_id: []const u8,
        kind: KindTag,
        base_commit: []const u8,
        layout: Layout,
        also_denied: []const []const u8,
        diag: ?*?Diagnostic,
    ) Error!Workspace {
        // The host project's own, not the checkout's, else the deny list could be escaped.
        const own = try deny_mod.loadEntries(allocator, io, project_root, diag);
        defer deny_mod.free(allocator, own);
        const entries = try withAlsoDenied(allocator, own, also_denied);
        defer deny_mod.free(allocator, entries);

        switch (kind) {
            .overlay => {
                var ov = try overlay_mod.adoptWithLayout(allocator, io, project_root, scratch_dir, layout, diag);
                errdefer ov.deinit(allocator);

                const denied = try deny_mod.joinOnto(allocator, entries, ov.sandboxRoot());
                errdefer deny_mod.free(allocator, denied);

                const zon_source_root = switch (layout) {
                    .remapped => ov.project,
                    .in_place => ov.upper,
                };
                const chock_zon = try findChockZon(allocator, io, zon_source_root, ov.sandboxRoot(), diag);
                return .{
                    .kind = .{ .overlay = ov },
                    .chock_zon_source = chock_zon.source,
                    .chock_zon_target = chock_zon.target,
                    .deny_paths = denied,
                };
            },
            .worktree => {},
        }

        var wt = try worktree_mod.adoptWithLayout(
            allocator,
            io,
            env,
            project_root,
            scratch_dir,
            session_id,
            base_commit,
            layout,
            diag,
        );
        // keep, never remove: a failed handover must not delete the checkout it was handed.
        errdefer wt.keep(allocator);

        const denied = try deny_mod.joinOnto(allocator, entries, wt.sandboxRoot());
        errdefer deny_mod.free(allocator, denied);

        const chock_zon = try findChockZonForAdopt(allocator, io, wt.path, wt.sandboxRoot(), project_root, layout, diag);
        return .{
            .kind = .{ .worktree = wt },
            .chock_zon_source = chock_zon.source,
            .chock_zon_target = chock_zon.target,
            .deny_paths = denied,
        };
    }

    pub fn close(
        self: *Workspace,
        allocator: std.mem.Allocator,
        io: std.Io,
        env: *const std.process.Environ.Map,
        diag: ?*?Diagnostic,
    ) Error!void {
        if (self.chock_zon_source) |s| allocator.free(s);
        if (self.chock_zon_target) |t| allocator.free(t);
        deny_mod.free(allocator, self.deny_paths);
        binds_mod.free(allocator, self.binds);

        switch (self.kind) {
            .worktree => |*wt| try wt.remove(allocator, io, env, diag),
            .overlay => |*ov| ov.deinit(allocator),
        }
        self.* = undefined;
    }

    pub fn keep(self: *Workspace, allocator: std.mem.Allocator) void {
        if (self.chock_zon_source) |s| allocator.free(s);
        if (self.chock_zon_target) |t| allocator.free(t);
        deny_mod.free(allocator, self.deny_paths);
        binds_mod.free(allocator, self.binds);

        switch (self.kind) {
            .worktree => |*wt| wt.keep(allocator),
            .overlay => |*ov| ov.deinit(allocator),
        }
        self.* = undefined;
    }

    pub fn workPath(self: *const Workspace) []const u8 {
        return switch (self.kind) {
            .worktree => |wt| wt.path,
            .overlay => |ov| ov.upper,
        };
    }

    /// Call once, after `open` and before `sandboxConfig`. `copy_in` is
    /// false for an adopted workspace, which already holds the copies.
    pub fn attachBinds(
        self: *Workspace,
        allocator: std.mem.Allocator,
        io: std.Io,
        resolved: []const binds_mod.Resolved,
        copy_in: bool,
        report: *binds_mod.Report,
    ) Error!void {
        binds_mod.free(allocator, self.binds);
        self.binds = try binds_mod.attach(
            allocator,
            io,
            self.workPath(),
            self.sandboxRoot(),
            resolved,
            copy_in,
            report,
        );
    }

    /// Copies every `copy` bind the caller permitted back over the user's own files.
    pub fn writeBackBinds(
        self: *const Workspace,
        allocator: std.mem.Allocator,
        io: std.Io,
        report: *binds_mod.Report,
    ) Error!binds_mod.WriteBack {
        return binds_mod.writeBack(allocator, io, self.binds, report);
    }

    /// The strings belong to `allocator`, which must outlive every config made from `self`.
    /// Call it once, with the project's `identity` block, before `sandboxConfig`.
    pub fn useIdentity(
        self: *Workspace,
        allocator: std.mem.Allocator,
        identity: chock_policy.identity.Identity,
    ) std.mem.Allocator.Error!void {
        self.identity_env = .{
            try std.fmt.allocPrint(allocator, "GIT_AUTHOR_NAME={s}", .{identity.name}),
            try std.fmt.allocPrint(allocator, "GIT_AUTHOR_EMAIL={s}", .{identity.email}),
            try std.fmt.allocPrint(allocator, "GIT_COMMITTER_NAME={s}", .{identity.name}),
            try std.fmt.allocPrint(allocator, "GIT_COMMITTER_EMAIL={s}", .{identity.email}),
        };
    }

    /// The caller owns the returned slices; every string in them is a
    /// slice into `self` and stays valid only as long as `self` does.
    pub fn sandboxConfig(
        self: *const Workspace,
        allocator: std.mem.Allocator,
        root: []const u8,
    ) Error!palisade.Sandbox.Config {
        var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
        errdefer mounts.deinit(allocator);
        var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
        errdefer rules.deinit(allocator);
        // The identity comes first for both backings; without it git refuses to commit.
        var env: std.ArrayList([]const u8) = .empty;
        errdefer env.deinit(allocator);
        try env.appendSlice(allocator, &self.identity_env);
        try env.appendSlice(allocator, &maintenance_env);

        const cwd = self.sandboxRoot();

        switch (self.kind) {
            .worktree => |wt| {
                const backing_mounts = try wt.mounts(allocator);
                defer allocator.free(backing_mounts);
                try mounts.appendSlice(allocator, backing_mounts);

                try rules.append(allocator, .{
                    .path = wt.sandboxRoot(),
                    .access = palisade.linux.landlock.AccessFs.read_write,
                });
                try rules.append(allocator, .{
                    .path = wt.sandbox_git_root,
                    .access = palisade.linux.landlock.AccessFs.read_only,
                });
                // The scratch object store is not nested under sandbox_git_root, so it needs its own rule.
                try rules.append(allocator, .{
                    .path = wt.object_store_target,
                    .access = palisade.linux.landlock.AccessFs.read_write,
                });
                try rules.append(allocator, .{
                    .path = wt.worktree_meta_target,
                    .access = palisade.linux.landlock.AccessFs.read_write,
                });

                const backing_env = try wt.gitEnv(allocator);
                defer allocator.free(backing_env);
                try env.appendSlice(allocator, backing_env);
            },
            .overlay => |ov| {
                const backing_mounts = try ov.mounts(allocator);
                defer allocator.free(backing_mounts);
                try mounts.appendSlice(allocator, backing_mounts);

                try rules.append(allocator, .{
                    .path = ov.sandboxRoot(),
                    .access = palisade.linux.landlock.AccessFs.read_write,
                });
            },
        }

        if (self.chock_zon_source) |source| {
            try mounts.append(allocator, .{ .bind = .{
                .source = source,
                .target = self.chock_zon_target.?,
                .read_only = true,
            } });
        }

        // After the backing and before the denied files, so a bind can never shadow one.
        try binds_mod.appendMounts(allocator, &mounts, self.binds);

        // No Landlock rule covers a denied path, so the mount is the whole boundary.
        for (self.deny_paths) |path| {
            try mounts.append(allocator, .{ .deny = .{ .target = path } });
        }

        return .{
            // `.in_place` has no root of its own: macOS cannot pivot into one.
            // Nothing deletes this path: the clear after a failed setup takes
            // the session's own root and refuses any other name.
            .root = switch (self.sandboxLayout()) {
                .remapped => root,
                .in_place => "/",
            },
            .mounts = try mounts.toOwnedSlice(allocator),
            .rules = try rules.toOwnedSlice(allocator),
            .cwd = cwd,
            .env = try env.toOwnedSlice(allocator),
            .deny_notice = chock_net.deny_notice,
        };
    }

    pub fn sandboxLayout(self: *const Workspace) Layout {
        return switch (self.kind) {
            .worktree => |wt| wt.layout,
            .overlay => |ov| ov.layout,
        };
    }

    pub fn sandboxRoot(self: *const Workspace) []const u8 {
        return switch (self.kind) {
            .worktree => |wt| wt.sandboxRoot(),
            .overlay => |ov| ov.sandboxRoot(),
        };
    }
};

const FoundChockZon = struct {
    source: ?[]u8,
    target: ?[]u8,
};

fn findChockZon(
    allocator: std.mem.Allocator,
    io: std.Io,
    source_root: []const u8,
    target_root: []const u8,
    diag: ?*?Diagnostic,
) Error!FoundChockZon {
    const source_path = try std.fs.path.join(allocator, &.{ source_root, "chock.zon" });
    errdefer allocator.free(source_path);

    const found = chockZonExists(io, source_path) catch |err| switch (err) {
        error.ChockZonIsSymlink => return error.ChockZonIsSymlink,
        else => {
            diagnostic.noteErr(diag, .chock_zon_check, err);
            return error.Unexpected;
        },
    };
    if (!found) {
        allocator.free(source_path);
        return .{ .source = null, .target = null };
    }

    const target_path = try std.fs.path.join(allocator, &.{ target_root, "chock.zon" });
    return .{ .source = source_path, .target = target_path };
}

fn chockZonExists(io: std.Io, absolute_path: []const u8) (std.Io.Dir.StatFileError || error{ChockZonIsSymlink})!bool {
    const st = std.Io.Dir.cwd().statFile(io, absolute_path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => |e| return e,
    };
    if (st.kind == .sym_link) return error.ChockZonIsSymlink;
    return true;
}

/// A session must not be able to hand over its way out of its own policy file.
fn findChockZonForAdopt(
    allocator: std.mem.Allocator,
    io: std.Io,
    checkout_root: []const u8,
    target_root: []const u8,
    project_root: []const u8,
    layout: Layout,
    diag: ?*?Diagnostic,
) Error!FoundChockZon {
    const in_checkout = try findChockZon(allocator, io, checkout_root, target_root, diag);
    if (in_checkout.source != null) return in_checkout;
    // No fallback under `.in_place`: macOS cannot bind a path to move it.
    if (layout == .in_place) return in_checkout;
    return findChockZon(allocator, io, project_root, target_root, diag);
}

fn existsAsFile(io: std.Io, absolute_path: []const u8) std.Io.Dir.StatFileError!bool {
    _ = std.Io.Dir.cwd().statFile(io, absolute_path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => |e| return e,
    };
    return true;
}

/// `std.testing.tmpDir` hands back a directory only a relative path reaches.
fn absoluteDirPath(buffer: []u8, dir: std.Io.Dir) ![:0]u8 {
    const len = dir.realPath(std.testing.io, buffer) catch return error.RealPathFailed;
    buffer[len] = 0;
    return buffer[0..len :0];
}

fn testEnviron(allocator: std.mem.Allocator, scratch_path: []const u8) !std.process.Environ.Map {
    var env = try std.testing.environ.createMap(allocator);
    errdefer env.deinit();
    const ceiling = std.fs.path.dirname(scratch_path) orelse scratch_path;
    try env.put("GIT_CEILING_DIRECTORIES", ceiling);
    return env;
}

/// A program the system could not start answers differently from one that ran and failed.
fn ranWell(term: std.process.Child.Term) bool {
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn makeDir(path: [:0]const u8) !void {
    std.Io.Dir.createDirAbsolute(std.testing.io, path, .default_dir) catch return error.MkdirFailed;
}

const TestProject = struct {
    allocator: std.mem.Allocator,
    root_path: [:0]const u8,
    scratch_path: [:0]const u8,
    env: std.process.Environ.Map,

    fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !TestProject {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir);

        var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const root_path = try std.fmt.bufPrintSentinel(&root_buffer, "{s}/project", .{tmp_path}, 0);
        try makeDir(root_path);

        var scratch_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const scratch_path = try std.fmt.bufPrintSentinel(&scratch_buffer, "{s}/scratch", .{tmp_path}, 0);
        try makeDir(scratch_path);

        const env = try testEnviron(allocator, tmp_path);

        return .{
            .allocator = allocator,
            .root_path = try allocator.dupeSentinel(u8, root_path, 0),
            .scratch_path = try allocator.dupeSentinel(u8, scratch_path, 0),
            .env = env,
        };
    }

    fn deinit(self: *TestProject) void {
        self.allocator.free(self.root_path);
        self.allocator.free(self.scratch_path);
        self.env.deinit();
    }

    fn makeGitRepository(self: TestProject) !void {
        var init_output = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{"init"}, null);
        defer init_output.deinit(self.allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, init_output.term);

        var config_email = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "config", "user.email", "test@example.com" }, null);
        defer config_email.deinit(self.allocator);
        var config_name = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "config", "user.name", "Test" }, null);
        defer config_name.deinit(self.allocator);

        var tracked_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tracked_path = try std.fmt.bufPrintSentinel(&tracked_buffer, "{s}/tracked.txt", .{self.root_path}, 0);
        var tracked_file = try std.Io.Dir.createFileAbsolute(std.testing.io, tracked_path, .{});
        try tracked_file.writeStreamingAll(std.testing.io, "hello\n");
        tracked_file.close(std.testing.io);

        var add_output = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "add", "tracked.txt" }, null);
        defer add_output.deinit(self.allocator);
        var commit_output = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "commit", "-m", "first commit" }, null);
        defer commit_output.deinit(self.allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, commit_output.term);
    }

    fn commitChockZon(self: TestProject) !void {
        return self.commitChockZonSaying(".{}\n");
    }

    fn commitChockZonSaying(self: TestProject, source: []const u8) !void {
        var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = try std.fmt.bufPrintSentinel(&path_buffer, "{s}/chock.zon", .{self.root_path}, 0);
        var file = try std.Io.Dir.createFileAbsolute(std.testing.io, path, .{});
        try file.writeStreamingAll(std.testing.io, source);
        file.close(std.testing.io);

        var add_output = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "add", "chock.zon" }, null);
        defer add_output.deinit(self.allocator);
        var commit_output = try git.run(self.allocator, std.testing.io, &self.env, self.root_path, &.{ "commit", "-m", "add chock.zon" }, null);
        defer commit_output.deinit(self.allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, commit_output.term);
    }
};

fn headOf(allocator: std.mem.Allocator, project: *const TestProject) ![]u8 {
    var output = try git.run(allocator, std.testing.io, &project.env, project.root_path, &.{ "rev-parse", "HEAD" }, null);
    defer output.deinit(allocator);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    return allocator.dupe(u8, std.mem.trimEnd(u8, output.stdout, "\n"));
}

test "open picks the worktree kind for a project that is a git repository" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    try std.testing.expect(workspace.kind == .worktree);
}

test "the in place layout builds a config the darwin driver can express, for both kinds" {
    const allocator = std.testing.allocator;

    for ([_]bool{ true, false }) |with_git| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var project = try TestProject.init(allocator, tmp);
        defer project.deinit();
        if (with_git) try project.makeGitRepository();

        var workspace = try Workspace.openWithLayout(
            allocator,
            std.testing.io,
            &project.env,
            project.root_path,
            project.scratch_path,
            "sess1",
            .in_place,
            null,
        );
        defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

        const config = try workspace.sandboxConfig(allocator, "/a/session/root/that/is/ignored");
        defer allocator.free(config.mounts);
        defer allocator.free(config.rules);
        defer if (config.env.len > 0) allocator.free(config.env);

        for (config.mounts) |mount| switch (mount) {
            .bind => |bind| try std.testing.expectEqualStrings(bind.source, bind.target),
            .deny => {},
            .overlay, .proc, .devpts => return error.ExpectedABindEntry,
        };
        try std.testing.expectEqual(@as(?palisade.Sandbox.Inexpressible, null), palisade.Sandbox.inexpressibleOnDarwin(config));
        // The root is the real root, because macOS cannot pivot into one of ours.
        try std.testing.expectEqualStrings("/", config.root);
        try std.testing.expectEqualStrings(workspace.sandboxRoot(), config.cwd);
        try std.testing.expect(!std.mem.eql(u8, project.root_path, config.cwd));
    }
}

test "a real tool call runs in the workspace on macos, and the boundaries hold" {
    if (builtin.os.tag != .macos) return;
    // Nix on macOS runs every builder under sandbox-exec, which refuses a nested sandbox.
    if (palisade.Sandbox.confinedAlready()) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    var workspace = try Workspace.open(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, io, &project.env, null) catch unreachable;
    try std.testing.expectEqual(Layout.in_place, workspace.sandboxLayout());

    const config = try workspace.sandboxConfig(allocator, "/unused");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer if (config.env.len > 0) allocator.free(config.env);

    const quiet = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{ .mode = .read_write });
    defer quiet.close(io);

    var run = config;
    run.stdout_fd = quiet.handle;
    run.stderr_fd = quiet.handle;

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try std.fmt.bufPrint(&buffer, "{s}/agent-wrote-this.txt", .{workspace.sandboxRoot()});
    try std.testing.expectEqual(
        std.process.Child.Term{ .exited = 0 },
        try palisade.Sandbox.spawn(allocator, run, &.{ "/usr/bin/touch", written }, .{}),
    );
    try std.testing.expect(try existsAsFile(io, written));
    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const in_project = try std.fmt.bufPrint(&project_buffer, "{s}/agent-wrote-this.txt", .{project.root_path});
    try std.testing.expect(!try existsAsFile(io, in_project));

    var tracked_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const tracked = try std.fmt.bufPrint(&tracked_buffer, "{s}/tracked.txt", .{project.root_path});
    try std.testing.expect(!ranWell(try palisade.Sandbox.spawn(allocator, run, &.{ "/bin/cat", tracked }, .{})));

    const wt = workspace.kind.worktree;

    var objects_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const in_objects = try std.fmt.bufPrint(&objects_buffer, "{s}/objects/agent-wrote-this", .{wt.sandbox_git_root});
    try std.testing.expect(!ranWell(try palisade.Sandbox.spawn(allocator, run, &.{ "/usr/bin/touch", in_objects }, .{})));

    // `commondir` redirects git at a git directory of the agent's own choosing.
    try std.testing.expect(!ranWell(try palisade.Sandbox.spawn(allocator, run, &.{ "/usr/bin/touch", wt.worktree_commondir_target }, .{})));
    var index_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const in_meta = try std.fmt.bufPrint(&index_buffer, "{s}/agent-wrote-this", .{wt.worktree_meta_target});
    try std.testing.expectEqual(
        std.process.Child.Term{ .exited = 0 },
        try palisade.Sandbox.spawn(allocator, run, &.{ "/usr/bin/touch", in_meta }, .{}),
    );
    var real_meta_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const in_real_meta = try std.fmt.bufPrint(&real_meta_buffer, "{s}/agent-wrote-this", .{wt.worktree_meta_source});
    try std.testing.expect(!try existsAsFile(io, in_real_meta));
}

test "the remapped layout still moves the workspace to the project's own path" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    var workspace = try Workspace.openWithLayout(
        allocator,
        std.testing.io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        .remapped,
        null,
    );
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const config = try workspace.sandboxConfig(allocator, "/session/root");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer if (config.env.len > 0) allocator.free(config.env);

    try std.testing.expectEqualStrings("/session/root", config.root);
    try std.testing.expectEqualStrings(project.root_path, config.cwd);
    try std.testing.expect(!std.mem.eql(
        u8,
        config.mounts[0].bind.source,
        config.mounts[0].bind.target,
    ));
    try std.testing.expectEqualStrings(project.root_path, config.mounts[0].bind.target);
}

test "open picks the overlay kind for a project with no git of its own" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    try std.testing.expect(workspace.kind == .overlay);
}

test "keeping a workspace leaves the agent's file on disk, and closing one takes it away" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    var kept_path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const kept_file = kept: {
        var workspace = try Workspace.open(
            allocator,
            io,
            &project.env,
            project.root_path,
            project.scratch_path,
            "kept",
            null,
        );
        const written = try std.fmt.bufPrintSentinel(
            &kept_path_buffer,
            "{s}/agent-wrote-this.txt",
            .{workspace.workPath()},
            0,
        );
        var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
        try handle.writeStreamingAll(io, "work nobody committed\n");
        handle.close(io);

        workspace.keep(allocator);
        break :kept written;
    };

    var kept_handle = try std.Io.Dir.openFileAbsolute(io, kept_file, .{});
    defer kept_handle.close(io);
    var read_buffer: [64]u8 = undefined;
    var reader = kept_handle.readerStreaming(io, &read_buffer);
    const contents = try reader.interface.allocRemaining(allocator, .limited(1024));
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("work nobody committed\n", contents);

    var removed_path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const removed_file = removed: {
        var workspace = try Workspace.open(
            allocator,
            io,
            &project.env,
            project.root_path,
            project.scratch_path,
            "removed",
            null,
        );
        const written = try std.fmt.bufPrintSentinel(
            &removed_path_buffer,
            "{s}/agent-wrote-this.txt",
            .{workspace.workPath()},
            0,
        );
        var handle = try std.Io.Dir.createFileAbsolute(io, written, .{});
        try handle.writeStreamingAll(io, "work about to be discarded\n");
        handle.close(io);

        try workspace.close(allocator, io, &project.env, null);
        break :removed written;
    };

    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(io, removed_file, .{}),
    );
}

test "sandboxConfig for the worktree kind needs no namespace, so an ordinary caller can call it directly" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    var workspace = try Workspace.openWithLayout(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const config = try workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer allocator.free(config.env);

    try std.testing.expect(config.mounts.len > 0);
    try std.testing.expect(config.rules.len > 0);
    try std.testing.expectEqualStrings(workspace.kind.worktree.project_root, config.cwd);

    try std.testing.expectEqual(identity_entries + maintenance_env.len + 2, config.env.len);
    var found_object_directory = false;
    var found_alternate = false;
    for (config.env) |entry| {
        if (std.mem.startsWith(u8, entry, "GIT_OBJECT_DIRECTORY=")) found_object_directory = true;
        if (std.mem.startsWith(u8, entry, "GIT_ALTERNATE_OBJECT_DIRECTORIES=")) found_alternate = true;
    }
    try std.testing.expect(found_object_directory);
    try std.testing.expect(found_alternate);
}

test "both backings carry the git identity, author and committer, and neither carries a date" {
    const allocator = std.testing.allocator;

    const wanted = [_][]const u8{
        "GIT_AUTHOR_NAME=" ++ chock_policy.identity.default_name,
        "GIT_AUTHOR_EMAIL=" ++ chock_policy.identity.default_email,
        "GIT_COMMITTER_NAME=" ++ chock_policy.identity.default_name,
        "GIT_COMMITTER_EMAIL=" ++ chock_policy.identity.default_email,
    };

    for ([_]bool{ true, false }) |as_git_repository| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var project = try TestProject.init(allocator, tmp);
        defer project.deinit();
        if (as_git_repository) try project.makeGitRepository();

        var workspace = try Workspace.openWithLayout(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
        defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

        const config = try workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
        defer allocator.free(config.mounts);
        defer allocator.free(config.rules);
        defer allocator.free(config.env);

        for (wanted) |entry| {
            const key = entry[0 .. std.mem.indexOfScalar(u8, entry, '=').? + 1];
            var found: ?[]const u8 = null;
            for (config.env) |candidate| {
                if (std.mem.startsWith(u8, candidate, key)) found = candidate;
            }
            try std.testing.expectEqualStrings(
                entry,
                found orelse return error.TheGitIdentityWasNotInTheSandboxEnvironment,
            );
        }

        // No date, ever. git reads the real clock when neither is set.
        for (config.env) |candidate| {
            try std.testing.expect(!std.mem.startsWith(u8, candidate, "GIT_AUTHOR_DATE="));
            try std.testing.expect(!std.mem.startsWith(u8, candidate, "GIT_COMMITTER_DATE="));
        }
    }
}

test "the default identity is chock at localhost, and a configured one replaces both halves in the sandbox" {
    try std.testing.expectEqualStrings("chock", chock_policy.identity.default_name);
    try std.testing.expectEqualStrings("chock@localhost", chock_policy.identity.default_email);

    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    var workspace = try Workspace.openWithLayout(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;
    try workspace.useIdentity(arena_state.allocator(), .{ .name = "Acme Bot", .email = "bot@acme.com" });

    const config = try workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer allocator.free(config.env);
    for ([_][]const u8{
        "GIT_AUTHOR_NAME=Acme Bot",
        "GIT_AUTHOR_EMAIL=bot@acme.com",
        "GIT_COMMITTER_NAME=Acme Bot",
        "GIT_COMMITTER_EMAIL=bot@acme.com",
    }) |entry| {
        var found = false;
        for (config.env) |candidate| {
            if (std.mem.eql(u8, candidate, entry)) found = true;
        }
        try std.testing.expect(found);
    }
}

test "sandboxConfig for the overlay kind needs no namespace either, so an ordinary caller can call it directly" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    var workspace = try Workspace.openWithLayout(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const config = try workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer allocator.free(config.env);

    try std.testing.expect(config.mounts.len > 0);
    try std.testing.expect(config.rules.len > 0);
    try std.testing.expectEqualStrings(workspace.kind.overlay.project, config.cwd);
    try std.testing.expectEqual(identity_entries + maintenance_env.len, config.env.len);

    const overlay_entry = switch (config.mounts[0]) {
        .overlay => |o| o,
        .bind, .proc, .devpts, .deny => return error.ExpectedAnOverlayEntry,
    };
    try std.testing.expectEqualStrings(workspace.kind.overlay.project, overlay_entry.target);
}

test "every landlock rule sandboxConfig writes names a path its own mount list holds" {
    // The two lists are one judgement written twice, so they must not drift.
    const allocator = std.testing.allocator;

    for ([_]Layout{ .remapped, .in_place }) |layout| {
        var git_tmp = std.testing.tmpDir(.{});
        defer git_tmp.cleanup();
        var git_project = try TestProject.init(allocator, git_tmp);
        defer git_project.deinit();
        try git_project.makeGitRepository();
        try git_project.commitChockZonSaying(".{ .deny_read = .{ \".env\" } }\n");

        var worktree_workspace = try Workspace.openWithLayout(allocator, std.testing.io, &git_project.env, git_project.root_path, git_project.scratch_path, "sess1", layout, null);
        defer worktree_workspace.close(allocator, std.testing.io, &git_project.env, null) catch unreachable;

        const worktree_config = try worktree_workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
        defer allocator.free(worktree_config.mounts);
        defer allocator.free(worktree_config.rules);
        defer allocator.free(worktree_config.env);

        try expectLayersAgree(worktree_config);

        var plain_tmp = std.testing.tmpDir(.{});
        defer plain_tmp.cleanup();
        var plain_project = try TestProject.init(allocator, plain_tmp);
        defer plain_project.deinit();

        var overlay_workspace = try Workspace.openWithLayout(allocator, std.testing.io, &plain_project.env, plain_project.root_path, plain_project.scratch_path, "sess1", layout, null);
        defer overlay_workspace.close(allocator, std.testing.io, &plain_project.env, null) catch unreachable;

        const overlay_config = try overlay_workspace.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
        defer allocator.free(overlay_config.mounts);
        defer allocator.free(overlay_config.rules);
        defer allocator.free(overlay_config.env);

        try expectLayersAgree(overlay_config);
    }
}

fn expectLayersAgree(config: palisade.Sandbox.Config) !void {
    var buffer: [256]u8 = undefined;
    const said = if (palisade.Sandbox.firstGap(config)) |gap|
        try std.fmt.bufPrint(&buffer, "{f}", .{gap})
    else
        "";
    try std.testing.expectEqualStrings("", said);
}

test "adopt takes the worktree a first process left, with the work still in it" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    const base_commit = try headOf(allocator, &project);
    defer allocator.free(base_commit);

    var work_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var left_path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var work_path: [:0]const u8 = undefined;
    const left_path = left: {
        var first = try Workspace.open(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", null);
        defer first.keep(allocator);

        work_path = try std.fmt.bufPrintSentinel(&work_buffer, "{s}/agent-wrote-this.txt", .{first.workPath()}, 0);
        var handle = try std.Io.Dir.createFileAbsolute(io, work_path, .{});
        try handle.writeStreamingAll(io, "work nobody committed\n");
        handle.close(io);

        break :left try std.fmt.bufPrint(&left_path_buffer, "{s}", .{first.workPath()});
    };

    var second = try Workspace.adopt(
        allocator,
        io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        base_commit,
        null,
    );
    defer second.close(allocator, io, &project.env, null) catch unreachable;

    try std.testing.expect(second.kind == .worktree);
    try std.testing.expectEqualStrings(left_path, second.workPath());

    const contents = try std.Io.Dir.cwd().readFileAlloc(io, work_path, allocator, .limited(1024));
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("work nobody committed\n", contents);
}

test "adopt binds a chock.zon the checkout lost, from the project itself" {
    // Stated as `.remapped`, because the fallback is a bind that moves a path.
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();
    try project.commitChockZon();

    const base_commit = try headOf(allocator, &project);
    defer allocator.free(base_commit);

    var deleted_buffer: [std.fs.max_path_bytes]u8 = undefined;
    {
        var first = try Workspace.openWithLayout(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
        defer first.keep(allocator);

        try std.testing.expect(first.chock_zon_source != null);

        const path = try std.fmt.bufPrintSentinel(&deleted_buffer, "{s}/chock.zon", .{first.workPath()}, 0);
        try std.Io.Dir.deleteFileAbsolute(io, path);
    }

    var second = try Workspace.adoptWithLayout(
        allocator,
        io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        base_commit,
        .remapped,
        null,
    );
    defer second.close(allocator, io, &project.env, null) catch unreachable;

    const project_chock_zon = try std.fs.path.join(allocator, &.{ project.root_path, "chock.zon" });
    defer allocator.free(project_chock_zon);
    try std.testing.expectEqualStrings(project_chock_zon, second.chock_zon_source.?);
    try std.testing.expectEqualStrings(project_chock_zon, second.chock_zon_target.?);

    const config = try second.sandboxConfig(allocator, "/does-not-need-to-exist-for-this-check");
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer allocator.free(config.env);
    const last = switch (config.mounts[config.mounts.len - 1]) {
        .bind => |b| b,
        .overlay, .proc, .devpts, .deny => return error.ExpectedABindEntry,
    };
    try std.testing.expectEqualStrings(project_chock_zon, last.target);
    try std.testing.expectEqual(true, last.read_only);
}

test "adopt keeps the checkout's own chock.zon when the checkout still has one" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();
    try project.commitChockZon();

    const base_commit = try headOf(allocator, &project);
    defer allocator.free(base_commit);

    {
        var first = try Workspace.open(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", null);
        first.keep(allocator);
    }

    var second = try Workspace.adopt(
        allocator,
        io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        base_commit,
        null,
    );
    defer second.close(allocator, io, &project.env, null) catch unreachable;

    const in_checkout = try std.fs.path.join(allocator, &.{ second.workPath(), "chock.zon" });
    defer allocator.free(in_checkout);
    try std.testing.expectEqualStrings(in_checkout, second.chock_zon_source.?);
}

test "adopt refuses a chock.zon that is a symlink instead of an ordinary file" {
    // The live path needs no committed chock.zon at all.
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();
    try project.makeGitRepository();

    const base_commit = try headOf(allocator, &project);
    defer allocator.free(base_commit);

    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var target_buffer: [std.fs.max_path_bytes]u8 = undefined;
    {
        var first = try Workspace.openWithLayout(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", .remapped, null);
        defer first.keep(allocator);

        try std.testing.expect(first.chock_zon_source == null);

        const link_path = try std.fmt.bufPrintSentinel(&link_buffer, "{s}/chock.zon", .{first.workPath()}, 0);
        const target_path = try std.fmt.bufPrintSentinel(&target_buffer, "{s}/outside-the-project", .{project.scratch_path}, 0);
        try std.Io.Dir.symLinkAbsolute(io, target_path, link_path, .{});
    }

    try std.testing.expectError(error.ChockZonIsSymlink, Workspace.adoptWithLayout(
        allocator,
        io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        base_commit,
        .remapped,
        null,
    ));
}

test "adoptExisting rebuilds an overlay a first process left" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    var first = try Workspace.open(allocator, io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    try std.testing.expect(first.kind == .overlay);
    first.keep(allocator);

    var second = try Workspace.adoptExistingAndDenied(
        allocator,
        io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        .overlay,
        "",
        &.{},
        null,
    );
    defer second.close(allocator, io, &project.env, null) catch unreachable;
    try std.testing.expect(second.kind == .overlay);
}

test "a layer above the project adds denied paths, and the project cannot take one off" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    try writeChockZon(project, ".{ .deny_read = .{ \"own.txt\" } }\n");

    var workspace = try Workspace.openAndDenied(
        allocator,
        std.testing.io,
        &project.env,
        project.root_path,
        project.scratch_path,
        "sess1",
        &.{"from-the-org.txt"},
        null,
    );
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    try std.testing.expectEqual(@as(usize, 2), workspace.deny_paths.len);
    try std.testing.expect(endsWithAny(workspace.deny_paths, "own.txt"));
    try std.testing.expect(endsWithAny(workspace.deny_paths, "from-the-org.txt"));
}

test "a path the layer above names is refused by the same rules a project's own is" {
    // One copy of the rules, and it is `deny.check`.
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try TestProject.init(allocator, tmp);
    defer project.deinit();

    const refused = [_]struct { entry: []const u8, want: anyerror }{
        .{ .entry = "/etc/shadow", .want = error.DenyPathNotRelative },
        .{ .entry = "../outside.txt", .want = error.DenyPathLeavesProject },
        .{ .entry = "secret*.txt", .want = error.DenyPathIsAPattern },
        .{ .entry = "chock.zon", .want = error.DenyPathIsChockZon },
    };
    for (refused) |one| {
        try std.testing.expectError(one.want, Workspace.openAndDenied(
            allocator,
            std.testing.io,
            &project.env,
            project.root_path,
            project.scratch_path,
            "sess1",
            &.{one.entry},
            null,
        ));
    }
}

fn writeChockZon(project: TestProject, source: []const u8) !void {
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buffer, "{s}/chock.zon", .{project.root_path}, 0);
    var file = try std.Io.Dir.createFileAbsolute(std.testing.io, path, .{});
    try file.writeStreamingAll(std.testing.io, source);
    file.close(std.testing.io);
}

/// The paths are absolute and joined onto a root a test does not spell.
fn endsWithAny(paths: []const []u8, leaf: []const u8) bool {
    for (paths) |one| {
        if (std.mem.endsWith(u8, one, leaf)) return true;
    }
    return false;
}
