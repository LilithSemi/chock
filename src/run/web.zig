//! What a session may reach on the web. The search engine it is given, and the
//! fetch seam that asks the policy table about a host.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");

const tty = @import("../tty.zig");
const StartError = @import("../run.zig").StartError;

pub fn loadSearchCredential(
    arena: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    search: chock_policy.search.Search,
) StartError!?[]const u8 {
    const name = search.credential orelse return null;

    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const held = chock_auth.search.load(arena, io, store.secrets, name, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the search key could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the search key could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    if (held == null) {
        tty.print(
            .warn,
            "chock run: the search block names the credential \"{s}\" and the credential store " ++
                "holds nothing under it. A search will be refused until you run:\n" ++
                "  chock login --search {s}\n",
            .{ name, name },
        );
    }
    return held;
}

pub fn resolveSearch(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!chock_policy.search.Search {
    var diag: ?chock_policy.search.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const operator = chock_policy.search.loadOperator(arena, io, config_dir, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the search block could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the search block could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const ceiling = if (org_bundle) |bundle| bundle.search else null;
    return chock_policy.search.foldLayers(operator, ceiling, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the org bundle does not permit this search engine: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the org bundle does not permit this search engine: {t}\n", .{err});
        }
        return error.Reported;
    };
}

pub const SessionSearcher = struct {
    session: chock_broker.search.Session,

    pub fn searcher(self: *SessionSearcher) chock_core.search.Searcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.search.Searcher.VTable{ .search = searchFn };

    pub fn searchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.search.Ask,
    ) chock_core.search.Error!chock_core.search.Answer {
        const self: *SessionSearcher = @ptrCast(@alignCast(ptr));
        const answered = try self.session.search(gpa, io, .{ .query = ask.query });
        return .{ .text = answered.text, .is_error = answered.is_error };
    }
};

pub const SessionFetcher = struct {
    gpa: std.mem.Allocator,
    session: chock_broker.fetch.Session,
    ancestors: []const chock_policy.ratchet.Restriction = &.{},

    pub fn deinit(self: *SessionFetcher) void {
        self.session.deinit();
    }

    pub fn fetcher(self: *SessionFetcher) chock_core.fetch.Fetcher {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.fetch.Fetcher.VTable{ .fetch = fetchFn };

    pub fn fetchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.fetch.Ask,
    ) chock_core.fetch.Error!chock_core.fetch.Answer {
        const self: *SessionFetcher = @ptrCast(@alignCast(ptr));

        self.session.tool = ask.tool;

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var promised: std.ArrayList(chock_policy.ratchet.Restriction) = .empty;
        try promised.appendSlice(arena, ask.self_policy);
        try promised.appendSlice(arena, self.ancestors);

        var diag: ?chock_broker.Diagnostic = null;
        defer if (diag) |*one| one.deinit(self.gpa);

        var outcome = try self.session.fetch(io, .{
            .url = ask.url,
            .self_policy = promised.items,
            .ask_host = if (ask.ask_host) |one| .{ .ptr = one.ptr, .call = one.call } else null,
        }, &diag);
        defer outcome.deinit(self.gpa);

        const note: []u8 = if (diag) |*one|
            try std.fmt.allocPrint(gpa, "{f}", .{one})
        else
            &.{};
        errdefer if (note.len != 0) gpa.free(note);

        return switch (outcome) {
            .refused => |refusal| .{
                .text = try gpa.dupe(u8, refusal.text),
                .is_error = true,
                .note = note,
            },
            .fetched => |page| .{
                .text = try chock_core.fetch.textForModel(gpa, page.url, page.status, page.body),
                .is_error = false,
                .note = note,
            },
        };
    }
};
