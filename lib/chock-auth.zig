//! Configuration and credentials: which providers a user has, and how a
//! secret for one of them is stored and read back.

pub const paths = @import("chock-auth/paths.zig");
pub const config = @import("chock-auth/config.zig");
pub const store = @import("chock-auth/store.zig");
pub const lock = @import("chock-auth/lock.zig");
pub const lookup = @import("chock-auth/lookup.zig");
pub const signing = @import("chock-auth/signing.zig");
pub const search = @import("chock-auth/search.zig");
pub const push = @import("chock-auth/push.zig");
pub const check = @import("chock-auth/check.zig");
pub const ProviderProxy = @import("chock-net").HttpProxy;
pub const openai_oauth = @import("chock-auth/openai_oauth.zig");
pub const mcp_oauth = @import("chock-auth/mcp_oauth.zig");
pub const platform = @import("chock-auth/platform.zig");

pub const darwin_status = @import("chock-auth/darwin/status.zig");

const std = @import("std");

test {
    std.testing.refAllDecls(@This());
}
