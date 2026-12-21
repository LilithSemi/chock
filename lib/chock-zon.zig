//! Parsing one named block out of a larger ZON file.
//!
//! **A workaround for Zig 0.17.0.** `std.zon.parse.FromZoirOptions` carries a
//! `node` field, documented as the node to start parsing at, and
//! `fromZoirInner` builds its `InnerOptions` without it, so the value falls
//! back to `.root` and the whole file is parsed instead of the block. Nothing
//! Zig ships calls `fromZoir`, so the option is never exercised there.
//!
//! The way around it is to hand `fromSlice` the block's own source text, cut
//! out of the file with the span the AST already knows. That keeps a strict
//! parse inside the block, which `ignore_unknown_fields` could not: the flag
//! covers every struct in the parse, so relaxing the outer file would relax the
//! block with it.
//!
//! Delete this once a Zig release passes `node` through, and go back to
//! `std.zon.parse.fromZoir`.

const std = @import("std");

/// Owns the syntax tree and ZOIR for a borrowed, sentinel-terminated source.
pub const Document = struct {
    source: [:0]const u8,
    ast: std.zig.Ast,
    zoir: std.zig.Zoir,

    pub fn init(gpa: std.mem.Allocator, source: [:0]const u8, options: std.zig.ZonGen.Options) std.mem.Allocator.Error!Document {
        var ast = try std.zig.Ast.parse(gpa, source, .{ .mode = .zon });
        errdefer ast.deinit(gpa);
        return .{ .source = source, .ast = ast, .zoir = try std.zig.ZonGen.generate(gpa, ast, options) };
    }

    pub fn deinit(self: *Document, gpa: std.mem.Allocator) void {
        self.zoir.deinit(gpa);
        self.ast.deinit(gpa);
        self.* = undefined;
    }

    /// Render the syntax error using the caller's diagnostic arena.
    pub fn syntaxDiagnostics(self: *const Document, T: type, arena: std.mem.Allocator) std.zon.parse.Diagnostics {
        std.debug.assert(self.zoir.hasCompileErrors());
        var diagnostics: std.zon.parse.Diagnostics = undefined;
        _ = std.zon.parse.fromZoir(T, .{
            .arena = arena,
            .ast = &self.ast,
            .zoir = &self.zoir,
            .diagnostics = &diagnostics,
        }) catch {};
        return diagnostics;
    }

    pub fn parseBlock(
        self: *const Document,
        T: type,
        gpa: std.mem.Allocator,
        arena: std.mem.Allocator,
        node: std.zig.Zoir.Node.Index,
        diagnostics: *std.zon.parse.Diagnostics,
    ) error{ OutOfMemory, ParseZon }!T {
        return fromNode(T, gpa, arena, self.source, &self.ast, &self.zoir, node, diagnostics, .{});
    }

    /// Call after checking compile errors so the caller can report syntax
    /// errors before a missing block or a non-struct root.
    pub fn find(self: *const Document, field: []const u8) error{NotStruct}!?std.zig.Zoir.Node.Index {
        const zoir = &self.zoir;
        const root: std.zig.Zoir.Node.Index = .root;
        switch (root.get(zoir)) {
            .struct_literal => |fields| {
                for (fields.names, 0..) |name, index| {
                    if (std.mem.eql(u8, name.get(zoir), field)) return fields.vals.at(@intCast(index));
                }
                return null;
            },
            .empty_literal => return null,
            else => return error.NotStruct,
        }
    }
};

/// The source text of one Zoir node, cut from the file it was parsed from.
///
/// Sentinel terminated and owned by `arena`, because `fromSlice` takes a
/// `[:0]const u8` and a slice of the original carries no terminator.
pub fn nodeSource(
    arena: std.mem.Allocator,
    source: [:0]const u8,
    ast: *const std.zig.Ast,
    zoir: *const std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
) std.mem.Allocator.Error![:0]const u8 {
    // The token bounds and not `nodeToSpan`: that goes through `tokensToSpan`,
    // which collapses a span to its main token when the ends sit on different
    // lines. That is right for quoting one line of a diagnostic and wrong here,
    // where a block written across lines would be cut down to its opening `.{`.
    const ast_node = node.getAstNode(zoir);
    const first = ast.firstToken(ast_node);
    const last = ast.lastToken(ast_node);
    const start = ast.tokenStart(first);
    const end = ast.tokenStart(last) + @as(u32, @intCast(ast.tokenSlice(last).len));
    return arena.dupeSentinel(u8, source[start..end], 0);
}

/// `std.zon.parse.fromZoir` for one node, with the node actually honoured.
///
/// The positions in `diagnostics` are relative to the block, not to the file.
pub fn fromNode(
    T: type,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    source: [:0]const u8,
    ast: *const std.zig.Ast,
    zoir: *const std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
    diagnostics: *std.zon.parse.Diagnostics,
    options: struct { ignore_unknown_fields: bool = false },
) error{ OutOfMemory, ParseZon }!T {
    const block = try nodeSource(arena, source, ast, zoir, node);
    return std.zon.parse.fromSlice(T, .{
        .gpa = gpa,
        .arena = arena,
        .source = block,
        .diagnostics = diagnostics,
        .ignore_unknown_fields = options.ignore_unknown_fields,
    });
}

const testing = std.testing;

test "a named block is parsed on its own, and the rest of the file is not" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source: [:0]const u8 =
        \\.{
        \\    .policy = .{ .rules = .{} },
        \\    .budget = .{ .max_cost = 5.0, .currency = "USD" },
        \\}
    ;

    var doc = try Document.init(testing.allocator, source, .{ .parse_str_lits = false });
    defer doc.deinit(testing.allocator);
    const budget = (try doc.find("budget")).?;

    const Wire = struct { max_cost: f64, currency: []const u8 };
    var diag: std.zon.parse.Diagnostics = undefined;
    const wire = try doc.parseBlock(Wire, testing.allocator, arena, budget, &diag);

    try testing.expectApproxEqAbs(@as(f64, 5.0), wire.max_cost, 1e-12);
    try testing.expectEqualStrings("USD", wire.currency);
}

test "a misspelled field inside the block is still refused" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source: [:0]const u8 =
        \\.{
        \\    .policy = .{},
        \\    .budget = .{ .max_const = 5.0 },
        \\}
    ;

    var doc = try Document.init(testing.allocator, source, .{ .parse_str_lits = false });
    defer doc.deinit(testing.allocator);
    const budget = (try doc.find("budget")).?;

    const Wire = struct { max_cost: f64 = 0 };
    var diag: std.zon.parse.Diagnostics = undefined;
    // Strict: the outer file is not in the parse at all, so nothing has to be
    // relaxed to get past `.policy`.
    try testing.expectError(
        error.ParseZon,
        doc.parseBlock(Wire, testing.allocator, arena, budget, &diag),
    );
}

test "a block written across lines is cut whole, not down to its opening brace" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source: [:0]const u8 =
        \\.{
        \\    .policy = .{ .rules = .{} },
        \\    .budget = .{
        \\        .max_cost = 5.0,
        \\        .currency = "USD",
        \\    },
        \\}
    ;

    var doc = try Document.init(testing.allocator, source, .{ .parse_str_lits = false });
    defer doc.deinit(testing.allocator);
    const budget = (try doc.find("budget")).?;

    const cut = try nodeSource(arena, source, &doc.ast, &doc.zoir, budget);
    try testing.expect(std.mem.indexOf(u8, cut, "max_cost") != null);
    try testing.expect(std.mem.indexOf(u8, cut, "USD") != null);
    try testing.expect(std.mem.endsWith(u8, cut, "}"));

    const Wire = struct { max_cost: f64, currency: []const u8 };
    var diag: std.zon.parse.Diagnostics = undefined;
    const wire = try doc.parseBlock(Wire, testing.allocator, arena, budget, &diag);
    try testing.expectApproxEqAbs(@as(f64, 5.0), wire.max_cost, 1e-12);
    try testing.expectEqualStrings("USD", wire.currency);
}
