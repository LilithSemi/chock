//! The certificate authorities a login or a token renewal verifies against.

const std = @import("std");
const oauth = @import("oauth-core");
const zurl = @import("zurl");

const testing = std.testing;

/// The trust sources `oauth.ZurlTransport` takes.
pub const Sources = @FieldType(oauth.ZurlTransport, "ca");

/// Reads the trust sources from the environment.
///
/// `SSL_CERT_FILE` replaces the roots the binary carries, the way it does in
/// curl, so a platform, an identity provider or an MCP server behind a private
/// authority can be reached. An unset variable keeps the public roots.
pub fn fromEnv(env: *const std.process.Environ.Map) Sources {
    return .{ .ssl_cert_file = env.get("SSL_CERT_FILE") };
}

test "SSL_CERT_FILE names the trust sources, and without it the public roots stand" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    const unset = fromEnv(&env);
    try testing.expectEqual(@as(?[]const u8, null), unset.ssl_cert_file);
    try testing.expect(!unset.ca_native);

    try env.put("SSL_CERT_FILE", "/etc/test-ca.pem");
    const named = fromEnv(&env);
    try testing.expectEqualStrings("/etc/test-ca.pem", named.ssl_cert_file.?);
}

/// The same sources, in the zurl this binary links for its own requests. The
/// oauth library carries its own copy of zurl, so the compiler sees two types
/// where there is one shape.
pub const Own = @FieldType(zurl.Transfer.Options, "ca");

pub fn ownFromEnv(env: *const std.process.Environ.Map) Own {
    return .{ .ssl_cert_file = env.get("SSL_CERT_FILE") };
}

test "both readings of the trust sources name the same file" {
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("SSL_CERT_FILE", "/etc/test-ca.pem");

    try testing.expectEqualStrings("/etc/test-ca.pem", fromEnv(&env).ssl_cert_file.?);
    try testing.expectEqualStrings("/etc/test-ca.pem", ownFromEnv(&env).ssl_cert_file.?);
}
