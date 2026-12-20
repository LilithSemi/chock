//! The check before storing. A provider with a model catalogue, such as ai&'s

const std = @import("std");
const config = @import("config.zig");
const ProviderProxy = @import("chock-net").HttpProxy;

pub const max_body_bytes: usize = 1024 * 1024;

const identity_encoding = "identity";

pub const Outcome = union(enum) {
    ok: Ok,
    rejected: Rejected,
    not_reached: []const u8,

    pub fn deinit(self: *Outcome, gpa: std.mem.Allocator) void {
        switch (self.*) {
            .rejected => |rejected| gpa.free(rejected.body),
            .ok => |ok| if (ok.models) |models| {
                for (models) |model| gpa.free(model);
                gpa.free(models);
            },
            .not_reached => {},
        }
        self.* = undefined;
    }
};

pub const Ok = struct {
    model_count: ?usize,
    /// Sorted model identifiers from a standard `data[].id` catalogue. Null
    /// means the endpoint answered successfully in a shape Chock does not
    /// recognize. This typed result is shared by the CLI and future daemon/UI
    /// consumers; neither needs to retain or reparse a provider response.
    models: ?[]const []const u8,
};

pub const Rejected = struct {
    status: std.http.Status,
    body: []u8,
};

pub const Error = std.mem.Allocator.Error;

/// The complete catalogue exchange is bounded, including connect, headers,
/// and body reads.
pub const request_timeout: std.Io.Duration = .fromSeconds(15);

pub fn credential(
    gpa: std.mem.Allocator,
    io: std.Io,
    kind: config.Kind,
    base_url: []const u8,
    token: []const u8,
) Error!Outcome {
    return credentialWithTimeout(gpa, io, kind, base_url, token, request_timeout);
}

pub fn credentialViaProxy(
    gpa: std.mem.Allocator,
    io: std.Io,
    kind: config.Kind,
    base_url: []const u8,
    token: []const u8,
    proxy_url: ?[]const u8,
) Error!Outcome {
    const url = proxy_url orelse return credential(gpa, io, kind, base_url, token);
    var proxy = ProviderProxy.init(gpa, base_url, url) catch |err| return .{ .not_reached = @errorName(err) };
    defer proxy.deinit();
    return credential(gpa, proxy.io(), kind, base_url, token);
}

/// Performs the same check with a caller-selected bound. This is useful for
/// short probes and deterministic tests.
pub fn credentialWithTimeout(
    gpa: std.mem.Allocator,
    io: std.Io,
    kind: config.Kind,
    base_url: []const u8,
    token: []const u8,
    timeout: std.Io.Duration,
) Error!Outcome {
    const Race = union(enum) {
        request: Error!Outcome,
        deadline: std.Io.Cancelable!void,
    };
    var completed: [2]Race = undefined;
    var race: std.Io.Select(Race) = .init(io, &completed);
    race.async(.request, credentialRequest, .{ gpa, io, kind, base_url, token });
    const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = timeout,
        .clock = .awake,
    });
    race.async(.deadline, waitUntil, .{ deadline, io });

    const first = race.await() catch {
        discardRace(Race, &race, gpa);
        return .{ .not_reached = "Canceled" };
    };
    return switch (first) {
        .request => |result| {
            race.cancelDiscard();
            return result;
        },
        .deadline => |result| {
            result catch |err| {
                discardRace(Race, &race, gpa);
                return .{ .not_reached = @errorName(err) };
            };
            discardRace(Race, &race, gpa);
            return .{ .not_reached = "TimedOut" };
        },
    };
}

fn discardRace(comptime Race: type, race: *std.Io.Select(Race), gpa: std.mem.Allocator) void {
    while (race.cancel()) |remaining| switch (remaining) {
        .request => |result| {
            var outcome = result catch continue;
            outcome.deinit(gpa);
        },
        .deadline => {},
    };
}

fn waitUntil(deadline: std.Io.Clock.Timestamp, io: std.Io) std.Io.Cancelable!void {
    return deadline.wait(io);
}

/// PureDarwin ships system roots as a PEM bundle. Keep the normal macOS keychain
/// lookup when it is available.
pub fn prepareHttpTrust(client: *std.http.Client, uri: std.Uri) !void {
    if (@import("builtin").os.tag != .macos or
        std.http.Client.Protocol.fromUri(uri) != .tls or client.now != null) return;

    const now = std.Io.Clock.real.now(client.io);
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(client.allocator);
    bundle.rescan(client.allocator, client.io, now) catch |err| {
        if (err != error.FileNotFound or bundle.map.count() != 0) return err;
        try bundle.addCertsFromFilePathAbsolute(client.allocator, client.io, now, "/etc/ssl/cert.pem");
    };
    if (bundle.map.count() == 0) return error.CertificateBundleLoadFailure;
    std.mem.swap(std.crypto.Certificate.Bundle, &client.ca_bundle, &bundle);
    client.now = now;
}

fn credentialRequest(
    gpa: std.mem.Allocator,
    io: std.Io,
    kind: config.Kind,
    base_url: []const u8,
    token: []const u8,
) Error!Outcome {
    const url = try std.fmt.allocPrint(gpa, "{s}/models", .{base_url});
    defer gpa.free(url);
    const uri = std.Uri.parse(url) catch |err| return .{ .not_reached = @errorName(err) };

    var http: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http.deinit();
    prepareHttpTrust(&http, uri) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return .{ .not_reached = @errorName(err) };
    };

    // Built once and wiped before it is freed: a credential sitting freed but unzeroed in the heap is still readable in a crash dump or a swapped page.
    const header_value = try switch (kind) {
        .anthropic => gpa.dupe(u8, token),
        .aiand, .openai, .openai_compat => std.fmt.allocPrint(gpa, "Bearer {s}", .{token}),
    };
    defer {
        std.crypto.secureZero(u8, header_value);
        gpa.free(header_value);
    }

    var extra: [2]std.http.Header = undefined;
    var extra_count: usize = 0;
    var authorization: std.http.Client.Request.Headers.Value = .omit;
    switch (kind) {
        .anthropic => {
            extra[0] = .{ .name = "anthropic-version", .value = "2023-06-01" };
            extra_count = 1;
            if (token.len != 0) {
                extra[1] = .{ .name = "x-api-key", .value = header_value };
                extra_count = 2;
            }
        },
        .aiand, .openai, .openai_compat => {
            if (token.len != 0) authorization = .{ .override = header_value };
        },
    }

    var request = http.request(.GET, uri, .{
        .keep_alive = false,
        // A provider that answers a catalogue with a redirect is not followed: a redirect would carry the credential wherever it points.
        .redirect_behavior = .not_allowed,
        .headers = .{
            .authorization = authorization,
            .accept_encoding = .{ .override = identity_encoding },
        },
        .extra_headers = extra[0..extra_count],
    }) catch |err| return .{ .not_reached = @errorName(err) };
    defer request.deinit();

    request.sendBodiless() catch |err| return .{ .not_reached = @errorName(err) };

    var redirect_buffer: [4 * 1024]u8 = undefined;
    var response = request.receiveHead(&redirect_buffer) catch |err| return .{ .not_reached = @errorName(err) };

    var transfer_buffer: [4 * 1024]u8 = undefined;
    const body_reader = response.reader(&transfer_buffer);
    const body = body_reader.allocRemaining(gpa, .limited(max_body_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => try std.fmt.allocPrint(gpa, "[the answer could not be read: {s}]", .{@errorName(err)}),
    };

    if (response.head.status.class() != .success) {
        return .{ .rejected = .{ .status = response.head.status, .body = body } };
    }
    defer gpa.free(body);
    const models = try parseModels(gpa, body);
    return .{ .ok = .{
        .model_count = if (models) |found| found.len else null,
        .models = models,
    } };
}

fn parseModels(gpa: std.mem.Allocator, body: []const u8) std.mem.Allocator.Error!?[]const []const u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, body, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const CatalogueShape = enum { standard, codex };
    const Located = struct {
        entries: std.json.Value,
        id_field: []const u8,
        shape: CatalogueShape,
    };
    const located: Located = if (parsed.value.object.get("data")) |data|
        .{ .entries = data, .id_field = "id", .shape = .standard }
    else if (parsed.value.object.get("models")) |models|
        .{ .entries = models, .id_field = "slug", .shape = .codex }
    else
        return null;
    if (located.entries != .array) return null;

    var models: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (models.items) |model| gpa.free(model);
        models.deinit(gpa);
    }
    for (located.entries.array.items) |entry| {
        if (entry != .object) continue;
        if (located.shape == .codex) {
            if (entry.object.get("visibility")) |visibility| {
                if (visibility != .string or !std.mem.eql(u8, visibility.string, "list")) continue;
            }
        }
        const id = entry.object.get(located.id_field) orelse continue;
        if (id != .string or id.string.len == 0) continue;
        if (!safeModelId(id.string)) continue;
        try models.append(gpa, try gpa.dupe(u8, id.string));
    }
    const owned = try models.toOwnedSlice(gpa);
    std.mem.sort([]const u8, owned, {}, struct {
        fn lessThan(_: void, left: []const u8, right: []const u8) bool {
            return std.mem.order(u8, left, right) == .lt;
        }
    }.lessThan);
    return owned;
}

fn safeModelId(id: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(id)) return false;
    for (id) |byte| if (byte < 0x20 or byte == 0x7f) return false;
    return true;
}

const testing = std.testing;

test "a catalogue returns sorted model ids, and an unknown shape stays unknown" {
    const gpa = testing.allocator;
    const found = (try parseModels(gpa,
        \\{"object":"list","data":[{"id":"z"},{"id":"a"},{"id":"bad\nline"},{"not_id":"ignored"}]}
    )).?;
    defer {
        for (found) |model| gpa.free(model);
        gpa.free(found);
    }
    try testing.expectEqual(@as(usize, 2), found.len);
    try testing.expectEqualStrings("a", found[0]);
    try testing.expectEqualStrings("z", found[1]);

    const empty = (try parseModels(gpa, "{\"object\":\"list\",\"data\":[]}")).?;
    defer gpa.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
    try testing.expect((try parseModels(gpa, "{\"object\":\"list\"}")) == null);
    try testing.expect((try parseModels(gpa, "not json at all")) == null);
    try testing.expect((try parseModels(gpa, "{\"data\":\"a string, not a list\"}")) == null);
}

test "the OpenAI Codex catalogue uses model slugs and hides non-picker entries" {
    const gpa = testing.allocator;
    const found = (try parseModels(gpa,
        \\{"models":[
        \\  {"slug":"gpt-z","display_name":"GPT Z","visibility":"list","supported_in_api":true},
        \\  {"slug":"gpt-hidden","display_name":"Hidden","visibility":"none","supported_in_api":true},
        \\  {"slug":"gpt-a","display_name":"GPT A","visibility":"list","supported_in_api":false}
        \\]}
    )).?;
    defer {
        for (found) |model| gpa.free(model);
        gpa.free(found);
    }
    try testing.expectEqual(@as(usize, 2), found.len);
    try testing.expectEqualStrings("gpt-a", found[0]);
    try testing.expectEqualStrings("gpt-z", found[1]);
}

test "a provider that cannot be reached is not reported as a wrong credential" {
    const gpa = testing.allocator;
    var outcome = try credential(gpa, testing.io, .openai_compat, "http://127.0.0.1:1/v1", "sk-not-a-real-key");
    defer outcome.deinit(gpa);
    try testing.expectEqual(std.meta.activeTag(outcome), Outcome.not_reached);
}

test "the provider catalogue reaches an unresolved hostname through SOCKS5h" {
    const gpa = testing.allocator;
    const io = testing.io;
    const loopback: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try loopback.listen(io, .{});
    defer server.deinit(io);

    const proxy_url = try std.fmt.allocPrint(gpa, "socks5h://127.0.0.1:{d}", .{server.socket.address.getPort()});
    defer gpa.free(proxy_url);
    var serving = try io.concurrent(serveSocksCatalogue, .{ io, &server });
    defer serving.cancel(io) catch {};

    var outcome = try credentialViaProxy(gpa, io, .openai_compat, "http://provider.invalid/v1", "probe-token", proxy_url);
    defer outcome.deinit(gpa);
    try testing.expectEqual(Outcome.ok, std.meta.activeTag(outcome));
    try testing.expectEqualStrings("proxied", outcome.ok.models.?[0]);
    try serving.await(io);
}

fn serveSocksCatalogue(io: std.Io, server: *std.Io.net.Server) !void {
    const stream = try server.accept(io);
    defer stream.close(io);
    var receive_buffer: [1024]u8 = undefined;
    var send_buffer: [256]u8 = undefined;
    var reader = stream.reader(io, &receive_buffer);
    var writer = stream.writer(io, &send_buffer);
    const request = &reader.interface;
    const response = &writer.interface;

    try testing.expectEqualSlices(u8, &.{ 5, 1, 0 }, try request.takeArray(3));
    try response.writeAll(&.{ 5, 0 });
    try response.flush();
    const origin = "provider.invalid";
    try testing.expectEqualSlices(u8, &.{ 5, 1, 0, 3, origin.len }, try request.takeArray(5));
    try testing.expectEqualStrings(origin, try request.takeArray(origin.len));
    try testing.expectEqualSlices(u8, &.{ 0, 80 }, try request.takeArray(2));
    try response.writeAll(&.{ 5, 0, 0, 1, 127, 0, 0, 1, 0, 80 });
    try response.flush();

    try testing.expectEqualStrings("GET /v1/models HTTP/1.1\r\n", try request.takeDelimiterInclusive('\n'));
    var authorized = false;
    while (true) {
        const line = try request.takeDelimiterInclusive('\n');
        if (std.mem.eql(u8, line, "\r\n")) break;
        authorized = authorized or std.ascii.eqlIgnoreCase(line, "authorization: Bearer probe-token\r\n");
    }
    try testing.expect(authorized);
    const body = "{\"data\":[{\"id\":\"proxied\"}]}";
    try response.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
    try response.flush();
}

test {
    testing.refAllDecls(@This());
}
