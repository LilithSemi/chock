//! The broker does the privileged work an agent cannot do itself.

pub const Diagnostic = @import("chock-broker/diagnostic.zig").Diagnostic;

pub const Broker = @import("chock-broker/Broker.zig");

pub const actions = @import("chock-broker/actions.zig");

pub const integrate = @import("chock-broker/integrate.zig");

pub const git_shim = @import("chock-broker/git_shim.zig");

pub const secrets = @import("chock-broker/secrets.zig");

pub const askpass = @import("chock-broker/askpass.zig");

pub const agentproxy = @import("chock-broker/agentproxy.zig");

pub const sshsig = @import("chock-broker/sshsig.zig");

pub const git_remote = @import("chock-broker/git_remote.zig");

pub const review = @import("chock-broker/review.zig");

pub const network = @import("chock-broker/network.zig");

pub const serve = @import("chock-broker/serve.zig");

pub const fetch = @import("chock-broker/fetch.zig");
pub const mcp_remote = @import("chock-broker/mcp_remote.zig");

pub const search = @import("chock-broker/search.zig");

pub const socket = @import("chock-broker/socket.zig");

pub const handover = @import("chock-broker/handover.zig");

pub const git_write = @import("chock-broker/git_write.zig");

test {
    @import("std").testing.refAllDecls(@This());
}
