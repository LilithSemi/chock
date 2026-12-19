//! `chock login`: put one credential in the store.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_policy = @import("chock-policy");
const oauth = @import("oauth-core");
const oauth_mcp = @import("oauth-mcp");
const oauth_openai = @import("oauth-openai");

const Exit = @import("exit.zig").Exit;
const directory_help = @import("directory_help.zig");
const approval = @import("approval.zig");
const trust = @import("trust.zig");
const platform_api = @import("platform.zig");
const tty = @import("tty.zig");

const usage_text =
    \\Usage: chock login --provider <kind>[=<url>] [options]
    \\       chock login --search <name> [options]
    \\       chock login --tool-secret <name> [options]
    \\       chock login --mcp <name>=<https-url> [options]
    \\       chock login --platform <https-url> [options]
    \\
    \\Kinds: anthropic, aiand, openai, openai-compat=<url>
    \\
    \\Options:
    \\  --search <name>            Store the key of a web search engine under this name,
    \\                             which is the name your config.zon gives as .credential.
    \\  --tool-secret <name>       Store a secret a tool call may be given under this name,
    \\                             which is the name your chock.zon secrets block gives.
    \\  --mcp <name>=<https-url>   Authorize a remote MCP server with OAuth and store its
    \\                             resource-bound credential under this secret name.
    \\  --platform <https-url>     Log in to a Chock platform. A person approves the login in a
    \\                             browser, and the credential covers one organization.
    \\  --enroll                   Enroll this machine on the platform with an enroll token,
    \\                             which is read the way a password is read. For CI.
    \\  --machine-name <name>      Name this machine on the platform. Omitted, the host name is
    \\                             the name. Letters, digits, dot, underscore and dash.
    \\  --name <name>              Name this instance. Omitted, the kind is the name.
    \\  --replace                  Replace a credential of this name without asking.
    \\                             A second instance of one kind needs a name of its own.
    \\  --password-method <method> Where the credential comes from:
    \\                               prompt      a hidden prompt (the default at a terminal)
    \\                               stdin       one line of standard input (the default otherwise)
    \\                               file=<path> read it from a file
    \\
++ tty.options_text ++
    \\
    \\There is no option that takes the credential itself. A command line is visible
    \\to every other user through ps and it lands in the shell history.
    \\
;

const max_credential_bytes: usize = 64 * 1024;

const forbidden_value_options = [_][]const u8{
    "--password", "--token", "--key", "--api-key", "--secret", "-p", "-w",
};

const Method = union(enum) {
    prompt,
    stdin,
    file: []const u8,
};

const Options = struct {
    provider: []const u8 = "",
    search: ?[]const u8 = null,
    secret: ?[]const u8 = null,
    mcp: ?[]const u8 = null,
    platform: ?[]const u8 = null,
    machine_name: ?[]const u8 = null,
    enroll: bool = false,
    name: ?[]const u8 = null,
    method: ?Method = null,
    replace: bool = false,
};

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) !u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map.*;

    _ = exe_path;

    const options = parseOptions(args) catch |err| switch (err) {
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        error.BadArguments => return Exit.usage.code(),
    };

    const config_dir = chock_auth.paths.configDir(arena, &env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("login", .config);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    const data_dir = chock_auth.paths.dataDir(arena, &env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("login", .data);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    const credential_store = chock_auth.config.credentialStore(arena, io, config_dir);
    const driver = chock_auth.store.Driver{
        .data_dir = data_dir,
        .store = credential_store,
        .env = &env,
    };
    const store = chock_auth.store.Store{ .data_dir = data_dir, .secrets = driver.secrets() };

    if (options.search) |search_name| {
        return searchLogin(gpa, io, driver.secrets(), data_dir, search_name, options);
    }

    if (options.secret) |secret_name| {
        return secretLogin(gpa, io, store, data_dir, secret_name, options);
    }

    if (options.mcp) |mcp| {
        return mcpLogin(arena, gpa, io, &env, store, data_dir, mcp, options);
    }

    if (options.platform) |platform_url| {
        return platformLogin(arena, gpa, io, &env, driver.secrets(), data_dir, platform_url, options);
    }

    const kind_and_url = splitProvider(options.provider) catch return Exit.usage.code();
    const name = options.name orelse kind_and_url.kind.wireName();
    const name_was_given = options.name != null;

    const loaded = loadConfig(arena, io, config_dir);
    const target = checkTarget(kind_and_url, loaded.find(name)) catch {
        const declared = loaded.find(name).?;
        tty.print(
            .warn,
            "chock login: the configuration declares \"{s}\" as kind {s}, and this command says {s}. " ++
                "Nothing was stored.\n",
            .{ name, declared.kind.wireName(), kind_and_url.kind.wireName() },
        );
        return Exit.usage.code();
    };

    // Holds no lock here: a lock held across a person answering a prompt would hold it for minutes, and every other login would time out.
    const method = options.method orelse defaultMethod(io);

    var replacing = options.replace;
    if (!name_was_given and !options.replace) {
        var store_diag: ?chock_auth.store.Diagnostic = null;
        defer if (store_diag) |*d| d.deinit(gpa);
        const existing = store.get(gpa, io, name, &store_diag) catch |err| {
            if (store_diag) |*d| {
                tty.print(.err, "chock login: the credential store could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock login: the credential store could not be read: {s}\n", .{@errorName(err)});
            }
            return Exit.usage.code();
        };
        if (existing) |found| {
            var stored = found;
            defer stored.deinit();

            if (method != .prompt) {
                reportNameTaken(name, stored.kind, options.provider);
                return Exit.usage.code();
            }
            replacing = askReplace(io, name, stored.kind) catch return Exit.usage.code();
            if (!replacing) {
                tty.print(.plain, "chock login: nothing was changed.\n", .{});
                return Exit.refused.code();
            }
        }
    }
    const credential = if (kind_and_url.kind == .openai)
        openAiCredential(arena, gpa, io, &env, store, name) catch |err| {
            tty.print(.err, "chock login: OpenAI web login failed: {t}\n", .{err});
            return Exit.usage.code();
        }
    else
        readCredential(gpa, io, method, name) catch |err| switch (err) {
            error.Reported => return Exit.usage.code(),
            else => |e| return e,
        };
    defer {
        std.crypto.secureZero(u8, credential);
        gpa.free(credential);
    }
    if (credential.len == 0) {
        tty.print(.warn, "chock login: nothing was given, so nothing was stored.\n", .{});
        return Exit.usage.code();
    }

    if (target.kind != .openai) check: {
        tty.print(.plain, "chock login: asking {s} whether this credential works...\n", .{target.base_url});
        var outcome = try chock_auth.check.credential(gpa, io, target.kind, target.base_url, credential);
        defer outcome.deinit(gpa);
        switch (outcome) {
            .ok => |ok| {
                if (ok.model_count) |count| {
                    tty.print(
                        .plain,
                        "chock login: {s} at {s} answered and listed {d} models.\n",
                        .{ target.kind.wireName(), target.base_url, count },
                    );
                } else {
                    tty.print(
                        .plain,
                        "chock login: {s} at {s} answered and accepted the credential.\n",
                        .{ target.kind.wireName(), target.base_url },
                    );
                }
            },
            .rejected => |rejected| {
                tty.print(
                    .warn,
                    "chock login: {s} refused this credential with status {d}: {s}\n" ++
                        "Nothing was stored.\n",
                    .{ target.base_url, @backingInt(rejected.status), std.mem.trim(u8, rejected.body, " \t\r\n") },
                );
                return Exit.usage.code();
            },
            .not_reached => |reason| {
                tty.print(
                    .warn,
                    "chock login: {s} could not be reached ({s}), so this credential was not checked. " ++
                        "Nothing was stored.\n",
                    .{ target.base_url, reason },
                );
                return Exit.usage.code();
            },
        }
        break :check;
    }

    var put_diag: ?chock_auth.store.Diagnostic = null;
    defer if (put_diag) |*d| d.deinit(gpa);
    store.put(gpa, io, .{
        .name = name,
        .kind = target.kind,
        .base_url = target.base_url,
        .token = credential,
        .stored_ms = std.Io.Timestamp.now(io, .real).toMilliseconds(),
        // The true check: the store makes it with the index locked, so a login that started during another one's prompt is refused here.
        .replace_existing = name_was_given or replacing,
    }, &put_diag) catch |err| {
        if (put_diag) |*d| {
            if (std.meta.activeTag(d.*) == .name_already_stored) {
                reportNameTaken(name, d.name_already_stored.kind, options.provider);
                return Exit.usage.code();
            }
            tty.print(.err, "chock login: the credential could not be stored: {f}\n", .{d});
        } else {
            tty.print(.err, "chock login: the credential could not be stored: {s}\n", .{@errorName(err)});
        }
        return Exit.usage.code();
    };
    tty.print(.plain, "chock login: stored the credential for \"{s}\".\n", .{name});

    reportConfiguration(arena, config_dir, name, target, loaded);
    return Exit.finished.code();
}

fn openAiCredential(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    store: chock_auth.store.Store,
    name: []const u8,
) ![]u8 {
    var previous: ?chock_auth.store.Stored = try store.get(gpa, io, name, null);
    defer if (previous) |*held| held.deinit();

    var previous_credential: ?std.json.Parsed(chock_auth.openai_oauth.Credential) = null;
    defer if (previous_credential) |*held| held.deinit();
    if (previous) |held| {
        if (std.mem.eql(u8, held.kind, "openai")) {
            previous_credential = chock_auth.openai_oauth.Credential.parse(gpa, held.token) catch null;
        }
    }

    const host_id = if (previous_credential) |*held|
        try arena.dupe(u8, held.value.ext_agent_host_id)
    else
        try oauth_openai.hostId(arena, io);
    const registration: oauth_openai.Registration = if (previous_credential) |*held| .{ .stored = .{
        .client_id = held.value.client_id,
        .host_id = host_id,
        .login_hint = if (held.value.email.len == 0) null else held.value.email,
    } } else .{ .initial = .{ .agent_name = "Chock", .host_id = host_id } };

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    const callback_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/auth/callback", .{port});
    var attempt = oauth.Attempt.init(io);
    defer attempt.wipe();
    var extra: [6]oauth.Param = undefined;
    const url = try oauth.authorizeUrl(
        arena,
        oauth_openai.endpoints.authorization.?,
        registration.client(),
        &attempt,
        oauth_openai.authorizeOptions(registration, callback_url, &extra),
    );

    tty.print(.plain, "chock login: opening OpenAI in your browser. Waiting for the callback on 127.0.0.1...\n", .{});
    openBrowser(io, env, url) catch {
        reportBrowserFailure(url);
    };

    const callback = try awaitCallback(arena, io, &listener, &attempt, .{});

    const client_id = try oauth_openai.issuedClientId(registration, callback);
    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);
    const call: oauth.Call = .{
        .transport = zurl_transport.transport(),
        .endpoints = oauth_openai.endpoints,
        .client = .{ .id = client_id },
        .extra = oauth_openai.token_extra,
    };
    var token_set = try oauth.exchangeCode(gpa, call, callback.code(), &attempt.verifier, callback_url);
    defer token_set.deinit();
    const token = token_set.value();
    const extension = token_set.extension(arena, oauth_openai.Extension) catch |err| switch (err) {
        error.MalformedResponse => oauth_openai.Extension{},
        error.OutOfMemory => return error.OutOfMemory,
    };
    const id_token = token.id_token orelse return error.IdTokenMissing;
    const jwks = try oauth.oidc.fetchJwks(arena, zurl_transport.transport(), oauth_openai.jwks_uri);
    const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    const identity = try oauth.oidc.verifyIdToken(arena, id_token, jwks, .{
        .issuer = oauth_openai.issuer,
        .client_id = client_id,
        .nonce = &attempt.nonce,
        .now = now,
        .algs = oauth_openai.algs,
    });
    const saved = chock_auth.openai_oauth.Credential{
        .email = identity.email orelse "",
        .issuer = oauth_openai.issuer,
        .subject = identity.subject,
        .client_id = client_id,
        .ext_agent_host_id = host_id,
        .id_token = id_token,
        .access_token = token.access_token,
        .refresh_token = token.refresh_token orelse return error.RefreshTokenMissing,
        .token_type = token.token_type,
        .expires_at = now + (token.expires_in orelse return error.ExpiryMissing),
        .earliest_refresh_at = extension.earliest_refresh_at,
        .scope = token.scope orelse "",
    };
    if (!saved.hasInferenceScope()) return error.InferenceScopeNotGranted;
    return saved.serialize(gpa);
}

/// A person signs in at the browser with a password and a second factor, so the
/// whole wait is ten minutes. One connection gets ten seconds to send its
/// request line.
const CallbackWait = struct {
    total_ms: u32 = 10 * 60 * 1000,
    read_ms: u32 = 10 * 1000,
};

const callback_path = "/auth/callback";
const max_request_line = 8 * 1024;

/// Returns the callback that carries this attempt's state. A connection that
/// sends nothing, or a request for another path or state, is answered and
/// dropped, and the wait goes on until the deadline.
fn awaitCallback(
    arena: std.mem.Allocator,
    io: std.Io,
    listener: *std.Io.net.Server,
    attempt: *const oauth.Attempt,
    wait: CallbackWait,
) !oauth.Callback {
    const started = std.Io.Timestamp.now(io, .awake).toMilliseconds();
    while (true) {
        const spent = std.Io.Timestamp.now(io, .awake).toMilliseconds() - started;
        if (spent >= wait.total_ms) return error.CallbackTimedOut;
        const left: i32 = @intCast(wait.total_ms - spent);

        var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&fds, left) == 0) return error.CallbackTimedOut;

        var stream = try listener.accept(io);
        defer stream.close(io);

        var line: [max_request_line]u8 = undefined;
        const target = readTarget(stream, &line, @min(wait.read_ms, @as(u32, @intCast(left)))) orelse continue;
        const callback = oauth.parseCallback(arena, target, callback_path, attempt) catch |err| switch (err) {
            error.WrongPath, error.MissingState, error.StateMismatch, error.BadEncoding => {
                respond(io, stream, "404 Not Found", "This is not the Chock login callback.\n");
                continue;
            },
            else => {
                respond(io, stream, "400 Bad Request", "The login was not accepted. You can close this page.\n");
                return err;
            },
        };
        respond(io, stream, "200 OK", "Chock received the login. You can close this page and return to the terminal.\n");
        return callback;
    }
}

/// The target of a GET request line, read within `budget_ms`, or null.
fn readTarget(stream: std.Io.net.Stream, buffer: []u8, budget_ms: u32) ?[]const u8 {
    var filled: usize = 0;
    var spent: u32 = 0;
    while (std.mem.indexOf(u8, buffer[0..filled], "\r\n") == null) {
        if (filled == buffer.len or spent >= budget_ms) return null;
        var fds = [_]std.posix.pollfd{.{ .fd = stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const step: u32 = @min(budget_ms - spent, 50);
        spent += step;
        if ((std.posix.poll(&fds, @intCast(step)) catch return null) == 0) continue;
        const count = std.posix.read(stream.socket.handle, buffer[filled..]) catch return null;
        if (count == 0) return null;
        filled += count;
    }
    const end = std.mem.indexOf(u8, buffer[0..filled], "\r\n").?;
    var parts = std.mem.splitScalar(u8, buffer[0..end], ' ');
    if (!std.mem.eql(u8, parts.next() orelse return null, "GET")) return null;
    return parts.next();
}

fn respond(io: std.Io, stream: std.Io.net.Stream, status: []const u8, body: []const u8) void {
    var buffer: [1024]u8 = undefined;
    var writer = stream.writer(io, &buffer);
    writer.interface.print(
        "HTTP/1.1 {s}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {d}\r\nconnection: close\r\n\r\n{s}",
        .{ status, body.len, body },
    ) catch return;
    writer.interface.flush() catch {};
}

fn openBrowser(io: std.Io, env: *const std.process.Environ.Map, url: []const u8) !void {
    // The desktop handler picks a program by scheme, so only an https address may reach it.
    oauth.checkUrl(url) catch return error.BrowserDidNotOpen;
    for (url) |byte| if (byte <= 0x20 or byte == 0x7f) return error.BrowserDidNotOpen;
    const command = switch (builtin.os.tag) {
        .macos => "open",
        else => "xdg-open",
    };
    var child = try std.process.spawn(io, .{
        .argv = &.{ command, url },
        .environ_map = env,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    switch (try child.wait(io)) {
        .exited => |status| if (status != 0) return error.BrowserDidNotOpen,
        else => return error.BrowserDidNotOpen,
    }
}

/// Prints text from a remote party with each byte that drives a terminal shown as a question mark.
const Filtered = struct {
    text: []const u8,

    pub fn format(self: Filtered, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        for (self.text) |byte| {
            const shown: u8 = if (approval.drivesTheTerminal(byte) or byte == '\n' or byte == '\t') '?' else byte;
            try writer.writeByte(shown);
        }
    }
};

fn reportBrowserFailure(url: []const u8) void {
    tty.print(.err, "chock login: the browser did not open. Continue at:\n{f}\n", .{Filtered{ .text = url }});
}

fn searchLogin(
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    name: []const u8,
    options: Options,
) !u8 {
    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    chock_auth.store.ensureDir(io, data_dir, &diag) catch |err| {
        reportStoreFault("the credential store could not be made", &diag, err);
        return Exit.usage.code();
    };

    const method = options.method orelse defaultMethod(io);

    if (!options.replace) {
        const existing = chock_auth.search.load(gpa, io, secrets, name, &diag) catch |err| {
            reportStoreFault("the credential store could not be read", &diag, err);
            return Exit.usage.code();
        };
        if (existing) |held| {
            defer {
                std.crypto.secureZero(u8, held);
                gpa.free(held);
            }
            tty.print(
                .warn,
                "chock login: there is already a key stored for the search credential \"{s}\".\n",
                .{name},
            );
            if (method != .prompt) {
                tty.print(
                    .warn,
                    "This run has nobody to ask. Say it was meant:\n\n" ++
                        "  chock login --search {s} --replace\n",
                    .{name},
                );
                return Exit.usage.code();
            }
            if (!(confirmReplace(io) catch return Exit.usage.code())) {
                tty.print(.plain, "chock login: nothing was changed.\n", .{});
                return Exit.refused.code();
            }
        }
    }

    const credential = readCredential(gpa, io, method, name) catch |err| switch (err) {
        error.Reported => return Exit.usage.code(),
        else => |e| return e,
    };
    defer {
        std.crypto.secureZero(u8, credential);
        gpa.free(credential);
    }
    if (credential.len == 0) {
        tty.print(.warn, "chock login: nothing was given, so nothing was stored.\n", .{});
        return Exit.usage.code();
    }

    chock_auth.search.save(gpa, io, secrets, name, credential, &diag) catch |err| {
        reportStoreFault("the key could not be stored", &diag, err);
        return Exit.usage.code();
    };

    tty.print(
        .plain,
        "chock login: stored the key for the search credential \"{s}\". It was not checked " ++
            "against the engine.\n",
        .{name},
    );
    tty.print(
        .plain,
        "\nThe search block of your config.zon reads it under that name:\n\n" ++
            "  .search = .{{ .kind = \"api\", .provider = \"brave\", " ++
            ".base_url = \"https://api.search.brave.com\", .credential = \"{s}\" }}\n",
        .{name},
    );
    return Exit.finished.code();
}

fn secretLogin(
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    data_dir: []const u8,
    name: []const u8,
    options: Options,
) !u8 {
    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    chock_auth.store.ensureDir(io, data_dir, &diag) catch |err| {
        reportStoreFault("the credential store could not be made", &diag, err);
        return Exit.usage.code();
    };

    const instance = store.get(gpa, io, name, &diag) catch |err| {
        tty.print(
            .err,
            "chock login: whether \"{s}\" is already a provider instance could not be read, so " ++
                "the secret was not stored. A tool secret and a provider instance share one set " ++
                "of names, and writing over an instance would take a session's model credential " ++
                "away. The fault was: {t}\n",
            .{ name, err },
        );
        if (diag) |*d| tty.print(.err, "chock login: {f}\n", .{d});
        return Exit.usage.code();
    };
    if (instance) |held| {
        var taken = held;
        defer taken.deinit();
        tty.print(
            .err,
            "chock login: \"{s}\" already names a provider instance of kind {s}, and a secret " ++
                "granted to a tool shares the same set of names. Pick another name for the " ++
                "secret, and name that one in the secrets block of your chock.zon.\n",
            .{ name, taken.kind },
        );
        return Exit.usage.code();
    }

    const method = options.method orelse defaultMethod(io);

    if (!options.replace) {
        const existing = store.getToolSecret(gpa, io, name, &diag) catch |err| {
            reportStoreFault("the credential store could not be read", &diag, err);
            return Exit.usage.code();
        };
        if (existing) |value| {
            defer {
                std.crypto.secureZero(u8, value);
                gpa.free(value);
            }
            tty.print(
                .warn,
                "chock login: there is already a secret stored under \"{s}\".\n",
                .{name},
            );
            if (method != .prompt) {
                tty.print(
                    .warn,
                    "This run has nobody to ask. Say it was meant:\n\n" ++
                        "  chock login --tool-secret {s} --replace\n",
                    .{name},
                );
                return Exit.usage.code();
            }
            if (!(confirmReplace(io) catch return Exit.usage.code())) {
                tty.print(.plain, "chock login: nothing was changed.\n", .{});
                return Exit.refused.code();
            }
        }
    }

    const credential = readCredential(gpa, io, method, name) catch |err| switch (err) {
        error.Reported => return Exit.usage.code(),
        else => |e| return e,
    };
    defer {
        std.crypto.secureZero(u8, credential);
        gpa.free(credential);
    }
    if (credential.len == 0) {
        tty.print(.warn, "chock login: nothing was given, so nothing was stored.\n", .{});
        return Exit.usage.code();
    }

    const had_old_key = store.holdsOldToolSecret(gpa, io, name);
    store.putToolSecret(gpa, io, name, credential, &diag) catch |err| {
        reportStoreFault("the secret could not be stored", &diag, err);
        return Exit.usage.code();
    };
    if (had_old_key) {
        store.dropOldToolSecret(gpa, io, name);
        tty.print(.plain, "chock login: the old entry for \"{s}\" was removed.\n", .{name});
    }

    tty.print(
        .plain,
        "chock login: stored the secret \"{s}\". No agent is ever shown it.\n",
        .{name},
    );
    tty.print(
        .plain,
        "\nThe secrets block of your project's chock.zon says which tool may be given it:\n\n" ++
            "  .secrets = .{{\n" ++
            "      .{{ .name = \"{s}\", .to = \"exec.path.gh\" }},\n" ++
            "  }}\n" ++
            "\nUsing it is asked about as secret.use.{s}, so a policy rule can make it a " ++
            "standing permission or a question every time.\n",
        .{ name, name },
    );
    return Exit.finished.code();
}

fn mcpLogin(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    store: chock_auth.store.Store,
    data_dir: []const u8,
    target: []const u8,
    options: Options,
) !u8 {
    const equals = std.mem.indexOfScalar(u8, target, '=') orelse return Exit.usage.code();
    const name = target[0..equals];
    const resource = target[equals + 1 ..];
    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    chock_auth.store.ensureDir(io, data_dir, &diag) catch |err| {
        reportStoreFault("the credential store could not be made", &diag, err);
        return Exit.usage.code();
    };
    if (try store.get(gpa, io, name, &diag)) |held| {
        var existing = held;
        defer existing.deinit();
        tty.print(.err, "chock login: {s} already names a provider credential, not an MCP secret.\n", .{name});
        return Exit.usage.code();
    }
    if (!options.replace) {
        if (try store.getToolSecret(gpa, io, name, &diag)) |value| {
            defer {
                std.crypto.secureZero(u8, value);
                gpa.free(value);
            }
            tty.print(.warn, "chock login: there is already a secret stored under \"{s}\". Say it was meant:\n\n  chock login --mcp {s} --replace\n", .{ name, target });
            return Exit.usage.code();
        }
    }

    const address = std.Io.net.IpAddress.parse("127.0.0.1", 0) catch return Exit.usage.code();
    var listener = address.listen(io, .{ .reuse_address = true }) catch |err| {
        tty.print(.err, "chock login: the OAuth callback could not listen on 127.0.0.1: {t}\n", .{err});
        return Exit.usage.code();
    };
    defer listener.deinit(io);
    const callback_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/auth/callback", .{listener.socket.address.getPort()});

    tty.print(.plain, "chock login: discovering OAuth for {s}...\n", .{resource});
    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);
    const transport = zurl_transport.transport();
    const discovery = oauth_mcp.discover(arena, transport, resource, .{ .client_name = "Chock" }) catch |err| {
        tty.print(.err, "chock login: the MCP server's OAuth metadata was not accepted: {t}\n", .{err});
        return Exit.usage.code();
    };
    const registration_endpoint = discovery.registration_endpoint orelse {
        tty.print(.err, "chock login: the authorization server offers no dynamic client registration endpoint.\n", .{});
        return Exit.usage.code();
    };
    const client = oauth_mcp.register(arena, transport, registration_endpoint, .{
        .client_name = "Chock",
        .redirect_uris = &.{callback_url},
    }) catch |err| switch (err) {
        // A server that asks for client authentication, and one that does not
        // say, both leave Chock without a usable public client. Only the
        // second is a server that said nothing, so the advice differs.
        error.ConfidentialClientUnsupported => {
            tty.print(.err, "chock login: the authorization server requires client authentication, which Chock has nowhere to keep. Use a manually obtained bearer token instead: chock login --tool-secret <name>\n", .{});
            return Exit.usage.code();
        },
        error.AuthMethodUnspecified => {
            tty.print(.err, "chock login: the authorization server did not say how a client authenticates, so RFC 7591 reads it as needing a secret. Use a manually obtained bearer token instead: chock login --tool-secret <name>\n", .{});
            return Exit.usage.code();
        },
        else => |other| {
            tty.print(.err, "chock login: dynamic client registration failed: {t}\n", .{other});
            return Exit.usage.code();
        },
    };
    const scope = try oauth_mcp.scopeString(arena, discovery.scopes_supported);
    var attempt = oauth.Attempt.init(io);
    defer attempt.wipe();
    const url = try oauth.authorizeUrl(
        arena,
        discovery.endpoints.authorization.?,
        client,
        &attempt,
        .{
            .redirect_uri = callback_url,
            .scope = scope,
            .extra = &.{oauth_mcp.resourceParam(discovery.resource)},
        },
    );
    tty.print(.plain, "chock login: opening the authorization server in your browser. Waiting for the callback on 127.0.0.1...\n", .{});
    openBrowser(io, env, url) catch reportBrowserFailure(url);

    const callback = awaitCallback(arena, io, &listener, &attempt, .{}) catch |err| {
        tty.print(.err, "chock login: the OAuth callback was not accepted: {t}\n", .{err});
        return Exit.usage.code();
    };

    const call: oauth.Call = .{
        .transport = transport,
        .endpoints = discovery.endpoints,
        .client = client,
        .extra = &.{oauth_mcp.resourceParam(discovery.resource)},
    };
    var token_set = oauth.exchangeCode(gpa, call, callback.code(), &attempt.verifier, callback_url) catch |err| {
        tty.print(.err, "chock login: exchanging the authorization code failed: {t}\n", .{err});
        return Exit.usage.code();
    };
    defer token_set.deinit();
    const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    const token = token_set.value();
    const credential = chock_auth.mcp_oauth.Credential{
        .resource = discovery.resource,
        .issuer = discovery.issuer,
        .client_id = client.id,
        .token_endpoint = discovery.endpoints.token,
        .access_token = token.access_token,
        .refresh_token = token.refresh_token orelse "",
        .token_type = token.token_type,
        .expires_at = now + (token.expires_in orelse 3600),
        .scope = token.scope orelse "",
    };
    const serialized = try credential.serialize(gpa);
    defer {
        std.crypto.secureZero(u8, serialized);
        gpa.free(serialized);
    }
    const had_old_key = store.holdsOldToolSecret(gpa, io, name);
    store.putToolSecret(gpa, io, name, serialized, &diag) catch |err| {
        reportStoreFault("the MCP OAuth credential could not be stored", &diag, err);
        return Exit.usage.code();
    };
    if (had_old_key) {
        store.dropOldToolSecret(gpa, io, name);
        tty.print(.plain, "chock login: the old entry for \"{s}\" was removed.\n", .{name});
    }
    tty.print(.plain, "chock login: stored an OAuth credential for {s} under \"{s}\".\n", .{ resource, name });
    tty.print(.plain, "\nBind it to that remote server in chock.zon:\n\n  .secrets = .{{ .{{ .name = \"{s}\", .to = \"mcp.<server>.*\", .bind = \"header\" }} }}\n", .{name});
    return Exit.finished.code();
}

fn platformLogin(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    secrets: chock_auth.store.Secrets,
    data_dir: []const u8,
    platform_url: []const u8,
    options: Options,
) !u8 {
    const endpoints = platform_api.endpointsFor(arena, platform_url) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.UrlNotSafe => {
            tty.print(
                .err,
                "chock login: a platform url must be https, and carry no path, user name, query " ++
                    "or fragment. A token must not cross the network in the clear, so http is " ++
                    "refused, and a platform answers requests, so a file path is not one. Give " ++
                    "the platform its own name, as in https://chock.example.com, because that " ++
                    "is the name it signs an org policy with.\n",
                .{},
            );
            return Exit.usage.code();
        },
    };

    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    chock_auth.store.ensureDir(io, data_dir, &diag) catch |err| {
        reportStoreFault("the credential store could not be made", &diag, err);
        return Exit.usage.code();
    };

    var zurl_transport: oauth.ZurlTransport = .init(io);
    zurl_transport.ca = trust.fromEnv(env);
    const transport = zurl_transport.transport();
    var code: oauth.ErrorCode = .other;

    var token_set = (if (options.enroll)
        enrollMachine(gpa, io, transport, endpoints, options, &code)
    else
        approveInBrowser(arena, gpa, io, env, transport, endpoints, &code)) catch |err| switch (err) {
        error.Refused => return Exit.refused.code(),
        error.Reported => return Exit.usage.code(),
        else => |other| return other,
    };
    defer token_set.deinit();
    const fields = token_set.value();

    // The org names the stored secret, so the platform is asked who this
    // credential speaks for before anything is written.
    const who = platform_api.fetchSelf(arena, gpa, transport, endpoints, fields.access_token) catch |err| {
        tty.print(
            .err,
            "chock login: the platform would not say who this credential speaks for ({t}), " ++
                "so nothing was stored.\n",
            .{err},
        );
        return Exit.usage.code();
    };
    if (!chock_auth.platform.orgIsAcceptable(who.org)) {
        tty.print(
            .err,
            "chock login: the platform named its organization \"{s}\", which is not a uuid. " ++
                "Nothing was stored.\n",
            .{who.org},
        );
        return Exit.usage.code();
    }

    var logins = chock_auth.platform.read(gpa, io, data_dir, &diag) catch |err| {
        reportStoreFault("the platform logins could not be read", &diag, err);
        return Exit.usage.code();
    };
    defer logins.deinit();
    if (logins.find(endpoints.base, who.org)) |existing| {
        const same_subject = std.mem.eql(u8, existing.subject, who.subject) and
            existing.subject_kind == who.kind;
        if (!same_subject and !options.replace) {
            tty.print(
                .warn,
                "chock login: this machine already holds a {t} login for that organization, as " ++
                    "\"{s}\". One login is kept for each organization, so this one would drop it. " ++
                    "Say it was meant:\n\n  chock login --platform {s}{s} --replace\n",
                .{
                    existing.subject_kind,
                    existing.subject,
                    endpoints.base,
                    if (options.enroll) " --enroll" else "",
                },
            );
            return Exit.usage.code();
        }
    }

    const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    const credential = chock_auth.platform.Credential{
        .platform_url = endpoints.base,
        .org = who.org,
        .subject = who.subject,
        .subject_kind = who.kind,
        .access_token = fields.access_token,
        .refresh_token = fields.refresh_token orelse "",
        .token_type = fields.token_type,
        .expires_at = now + (fields.expires_in orelse 3600),
    };
    chock_auth.platform.save(gpa, io, secrets, data_dir, credential, &diag) catch |err| {
        reportStoreFault("the platform login could not be stored", &diag, err);
        return Exit.usage.code();
    };

    // The key this login signs its commits with. It is made here and
    // registered now, because a session reads it and never makes one: a key
    // the platform has not seen signs nothing anybody can verify.
    registerCommitKey(arena, gpa, io, secrets, transport, endpoints, who.org, fields.access_token, &diag);

    // The keys the platform signs its org policy with are public, and they
    // are read now so the first session asks for the policy alone. A platform
    // that will not serve the list has not failed the login: the list is read
    // again when a policy names a key this machine does not hold.
    if (platform_api.fetchKeys(arena, gpa, transport, endpoints)) |keys| {
        chock_auth.platform.recordKeys(gpa, io, data_dir, endpoints.base, keys, &diag) catch |err| {
            tty.print(
                .warn,
                "chock login: the signing keys of {s} could not be stored ({t}). They are read " ++
                    "again when an org policy names one.\n",
                .{ endpoints.base, err },
            );
        };
    } else |err| {
        tty.print(
            .warn,
            "chock login: {s} would not serve the keys it signs an org policy with ({t}). They " ++
                "are read again when an org policy names one.\n",
            .{ endpoints.base, err },
        );
    }

    tty.print(
        .plain,
        "chock login: stored a {t} login as \"{s}\", for organization {s} at {s}.\n",
        .{ who.kind, who.subject, who.org, endpoints.base },
    );
    if (credential.refresh_token.len == 0) {
        tty.print(
            .plain,
            "It carries no refresh token, so it ends in {d} minutes and cannot be renewed.\n",
            .{@divTrunc(credential.expires_at - now, 60)},
        );
    }
    return Exit.finished.code();
}

const FlowError = error{ Reported, Refused } || std.mem.Allocator.Error;

/// The device flow: the person approves the login on the platform, and this
/// waits for it. Nothing is typed here, so no password crosses the terminal.
fn approveInBrowser(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    transport: oauth.Transport,
    endpoints: platform_api.Endpoints,
    code: *oauth.ErrorCode,
) FlowError!oauth.TokenSet {
    const label = try platform_api.clientLabel(arena);
    const named = [_]oauth.Param{.{ .name = "client_name", .value = label }};
    const answer = oauth.device.deviceAuthorize(arena, endpoints.call(transport, &named, code), "") catch |err| {
        tty.print(.err, "chock login: the platform would not start a device login: {t}\n", .{err});
        return error.Reported;
    };

    tty.print(
        .plain,
        "chock login: approve this login as \"{s}\", and check the page shows this code.\n\n" ++
            "  {f}\n  code: {f}\n\n",
        .{ label, Filtered{ .text = answer.verification_uri }, Filtered{ .text = answer.user_code } },
    );
    const target = answer.verification_uri_complete orelse answer.verification_uri;
    openBrowser(io, env, target) catch reportBrowserFailure(target);

    const started = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    var interval = answer.interval;
    while (true) {
        std.Io.sleep(io, .fromNanoseconds(@intCast(interval * std.time.ns_per_s)), .awake) catch |err| {
            tty.print(.err, "chock login: the wait for the approval ended early: {t}\n", .{err});
            return error.Reported;
        };

        const result = oauth.device.pollDeviceOnce(
            gpa,
            endpoints.call(transport, &.{}, code),
            answer.device_code,
        ) catch |err| {
            if (err == error.TokenRefused) switch (code.*) {
                .access_denied => {
                    tty.print(.warn, "chock login: the login was refused on the platform.\n", .{});
                    return error.Refused;
                },
                .expired_token => {
                    tty.print(.warn, "chock login: the code ran out before anybody approved it.\n", .{});
                    return error.Reported;
                },
                else => {},
            };
            tty.print(.err, "chock login: waiting for the approval failed: {t}\n", .{err});
            return error.Reported;
        };
        switch (result) {
            .token => |set| return set,
            .pending => {},
            .slow_down => interval = oauth.device.nextInterval(interval, .slow_down),
        }

        const waited = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000) - started;
        if (waited >= answer.expires_in) {
            tty.print(.warn, "chock login: nobody approved the login, so it ended.\n", .{});
            return error.Reported;
        }
    }
}

/// The CI path: an enroll token, used once, buys a credential for this machine.
fn enrollMachine(
    gpa: std.mem.Allocator,
    io: std.Io,
    transport: oauth.Transport,
    endpoints: platform_api.Endpoints,
    options: Options,
    code: *oauth.ErrorCode,
) FlowError!oauth.TokenSet {
    var host_buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const machine = options.machine_name orelse (std.posix.gethostname(&host_buffer) catch "");
    if (!platform_api.machineNameIsAcceptable(machine)) {
        tty.print(
            .err,
            "chock login: a machine name is 1 to 64 letters, digits, dot, underscore or dash, " ++
                "and this host is named \"{s}\". Give one with --machine-name.\n",
            .{machine},
        );
        return error.Reported;
    }

    const method = options.method orelse defaultMethod(io);
    const enroll_token = readCredential(gpa, io, method, "the platform enroll token") catch |err| switch (err) {
        error.Reported => return error.Reported,
        else => |other| return other,
    };
    defer {
        std.crypto.secureZero(u8, enroll_token);
        gpa.free(enroll_token);
    }
    if (enroll_token.len == 0) {
        tty.print(.warn, "chock login: no enroll token was given, so nothing was stored.\n", .{});
        return error.Reported;
    }

    return platform_api.enroll(gpa, transport, endpoints, enroll_token, machine, code) catch |err| {
        if (err == error.TokenRefused) {
            tty.print(
                .warn,
                "chock login: the platform would not take this enroll token. One is spent by the " ++
                    "first machine that uses it, and it expires, so this needs a new one.\n",
                .{},
            );
            return error.Reported;
        }
        tty.print(.err, "chock login: enrolling this machine failed: {t}\n", .{err});
        return error.Reported;
    };
}

fn reportStoreFault(
    what: []const u8,
    diag: *?chock_auth.store.Diagnostic,
    err: anyerror,
) void {
    if (diag.*) |*d| {
        tty.print(.err, "chock login: {s}: {f}\n", .{ what, d });
    } else {
        tty.print(.err, "chock login: {s}: {s}\n", .{ what, @errorName(err) });
    }
}

fn reportNameTaken(name: []const u8, stored_kind: []const u8, provider: []const u8) void {
    tty.print(
        .warn,
        "chock login: there is already a credential named \"{s}\", stored as kind {s}, " ++
            "and this run has nobody to ask. Say which was meant:\n\n" ++
            "  chock login --provider {s} --replace\n" ++
            "  chock login --provider {s} --name <a name of your own>\n",
        .{ name, stored_kind, provider, provider },
    );
}

fn askReplace(io: std.Io, name: []const u8, stored_kind: []const u8) error{Reported}!bool {
    tty.print(
        .warn,
        "chock login: there is already a credential named \"{s}\", stored as kind {s}.\n",
        .{ name, stored_kind },
    );
    return confirmReplace(io);
}

fn confirmReplace(io: std.Io) error{Reported}!bool {
    tty.print(.plain, "Replace it? [y/N] ", .{});
    tty.flushOut();

    var buffer: [64]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &buffer);
    const line = reader.interface.takeDelimiterExclusive('\n') catch |err| switch (err) {
        error.EndOfStream => return false,
        else => {
            tty.print(.err, "chock login: the answer could not be read: {s}\n", .{@errorName(err)});
            return error.Reported;
        },
    };
    const answer = std.mem.trim(u8, line, " \t\r");
    return std.ascii.eqlIgnoreCase(answer, "y") or std.ascii.eqlIgnoreCase(answer, "yes");
}

const LoadedConfig = union(enum) {
    absent,
    unreadable: ?chock_auth.config.Diagnostic,
    loaded: chock_auth.config.Config,

    fn find(self: *const LoadedConfig, name: []const u8) ?chock_auth.config.Instance {
        return switch (self.*) {
            .absent, .unreadable => null,
            .loaded => |*config| config.find(name),
        };
    }
};

fn loadConfig(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8) LoadedConfig {
    var diag: ?chock_auth.config.Diagnostic = null;
    const config = chock_auth.config.load(arena, io, config_dir, &diag) catch |err| switch (err) {
        error.NoConfigFile => return .absent,
        else => return .{ .unreadable = diag },
    };
    return .{ .loaded = config };
}

fn checkTarget(
    from_command_line: KindAndUrl,
    declared: ?chock_auth.config.Instance,
) error{KindConflict}!KindAndUrl {
    const instance = declared orelse return from_command_line;
    if (instance.kind != from_command_line.kind) return error.KindConflict;
    if (from_command_line.url_was_given) return from_command_line;
    return .{ .kind = instance.kind, .base_url = instance.base_url, .url_was_given = false };
}

fn reportConfiguration(
    arena: std.mem.Allocator,
    config_dir: []const u8,
    name: []const u8,
    kind_and_url: KindAndUrl,
    loaded: LoadedConfig,
) void {
    const config_path = std.fs.path.join(arena, &.{ config_dir, chock_auth.config.file_name }) catch return;

    switch (loaded) {
        .absent => printConfigurationHint(config_path, name, kind_and_url, true),
        .unreadable => |diag| {
            if (diag) |*d| {
                tty.print(
                    .warn,
                    "chock login: {f}, so whether {s} declares \"{s}\" is unknown.\n",
                    .{ d, config_path, name },
                );
            } else {
                tty.print(
                    .warn,
                    "chock login: {s} could not be read, so whether it declares \"{s}\" is unknown.\n",
                    .{ config_path, name },
                );
            }
        },
        .loaded => |config| {
            if (config.find(name) != null) return;
            printConfigurationHint(config_path, name, kind_and_url, false);
        },
    }
}

fn printConfigurationHint(
    config_path: []const u8,
    name: []const u8,
    kind_and_url: KindAndUrl,
    whole_file: bool,
) void {
    const url_field = if (std.mem.eql(u8, kind_and_url.base_url, kind_and_url.kind.defaultBaseUrl()))
        ""
    else
        kind_and_url.base_url;

    tty.print(
        .warn,
        "\nchock login: {s} does not declare a provider named \"{s}\" yet. " ++
            "Chock never writes that file, so add this to it{s}:\n\n",
        .{ config_path, name, if (whole_file) " (the file does not exist yet)" else "" },
    );
    if (whole_file) tty.print(.warn, "  .{{\n      .providers = .{{\n", .{});
    if (url_field.len == 0) {
        tty.print(
            .warn,
            "  {s}.{{ .name = \"{s}\", .kind = \"{s}\" }},\n",
            .{ if (whole_file) "        " else "", name, kind_and_url.kind.wireName() },
        );
    } else {
        tty.print(
            .warn,
            "  {s}.{{ .name = \"{s}\", .kind = \"{s}\", .base_url = \"{s}\" }},\n",
            .{ if (whole_file) "        " else "", name, kind_and_url.kind.wireName(), url_field },
        );
    }
    if (whole_file) tty.print(.warn, "      }},\n  }}\n", .{});
    tty.print(
        .warn,
        "\nThe credential is already in the store and stays there. " ++
            "The configuration names the instance and holds no secret.\n",
        .{},
    );
}

const KindAndUrl = struct {
    kind: chock_auth.config.Kind,
    base_url: []const u8,
    url_was_given: bool = false,
};

fn splitProvider(text: []const u8) error{BadArguments}!KindAndUrl {
    if (text.len == 0) {
        tty.print(.err, "chock login: --provider is needed.\n\n", .{});
        tty.print(.err, "{s}", .{usage_text});
        return error.BadArguments;
    }

    const separator = std.mem.indexOfScalar(u8, text, '=');
    const kind_text = if (separator) |at| text[0..at] else text;
    const url_text = if (separator) |at| text[at + 1 ..] else "";

    const kind = chock_auth.config.Kind.fromWireName(kind_text) orelse {
        tty.print(
            .err,
            "chock login: \"{s}\" is not a provider kind Chock knows. The kinds are: {s}\n",
            .{ kind_text, chock_auth.config.Kind.all_wire_names },
        );
        return error.BadArguments;
    };

    if (url_text.len != 0) return .{ .kind = kind, .base_url = url_text, .url_was_given = true };

    const fallback = kind.defaultBaseUrl();
    if (fallback.len == 0) {
        tty.print(
            .err,
            "chock login: the kind {s} has no address of its own, so it needs one: " ++
                "--provider {s}=https://example.com/v1\n",
            .{ kind.wireName(), kind.wireName() },
        );
        return error.BadArguments;
    }
    return .{ .kind = kind, .base_url = fallback };
}

fn defaultMethod(io: std.Io) Method {
    const is_terminal = std.Io.File.stdin().isTty(io) catch false;
    return if (is_terminal) .prompt else .stdin;
}

const ReadError = error{Reported} || std.mem.Allocator.Error;

fn readCredential(
    gpa: std.mem.Allocator,
    io: std.Io,
    method: Method,
    name: []const u8,
) ReadError![]u8 {
    switch (method) {
        .prompt => return readPrompt(gpa, io, name),
        .stdin => return readLine(gpa, io),
        .file => |path| {
            var mode_fault: ?chock_auth.paths.Diagnostic = null;
            chock_auth.paths.requirePrivate(io, path, &mode_fault) catch {
                if (mode_fault) |fault| tty.print(.err, "chock login: {f}\n", .{fault});
                return error.Reported;
            };
            const source = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_credential_bytes)) catch |err| {
                tty.print(.err, "chock login: {s} could not be read: {s}\n", .{ path, @errorName(err) });
                return error.Reported;
            };
            defer {
                std.crypto.secureZero(u8, source);
                gpa.free(source);
            }
            return gpa.dupe(u8, std.mem.trim(u8, source, " \t\r\n"));
        },
    }
}

fn readPrompt(gpa: std.mem.Allocator, io: std.Io, name: []const u8) ReadError![]u8 {
    const fd = std.posix.STDIN_FILENO;
    const original = std.posix.tcgetattr(fd) catch |err| {
        tty.print(
            .err,
            "chock login: standard input is not a terminal ({s}), so there is nothing to prompt. " ++
                "Use --password-method stdin.\n",
            .{@errorName(err)},
        );
        return error.Reported;
    };

    var quiet = original;
    quiet.lflag.ECHO = false;
    std.posix.tcsetattr(fd, .FLUSH, quiet) catch |err| {
        tty.print(.err, "chock login: the terminal would not stop echoing ({s}), so nothing was read. " ++
            "A credential must not be shown on screen.\n", .{@errorName(err)});
        return error.Reported;
    };
    defer {
        std.posix.tcsetattr(fd, .FLUSH, original) catch {};
        std.Io.File.stdout().writeStreamingAll(io, "\n") catch {};
    }

    var prompt_buffer: [256]u8 = undefined;
    const prompt = std.fmt.bufPrint(&prompt_buffer, "Credential for {s}: ", .{name}) catch "Credential: ";
    std.Io.File.stdout().writeStreamingAll(io, prompt) catch {};

    return readLine(gpa, io);
}

fn readLine(gpa: std.mem.Allocator, io: std.Io) ReadError![]u8 {
    var buffer: [4096]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &buffer);
    const line = reader.interface.takeDelimiterExclusive('\n') catch |err| switch (err) {
        error.EndOfStream => {
            const rest = reader.interface.buffered();
            if (rest.len == 0) {
                tty.print(.err, "chock login: nothing was given on standard input.\n", .{});
                return error.Reported;
            }
            return gpa.dupe(u8, std.mem.trim(u8, rest, " \t\r"));
        },
        else => {
            tty.print(.err, "chock login: standard input could not be read: {s}\n", .{@errorName(err)});
            return error.Reported;
        },
    };
    return gpa.dupe(u8, std.mem.trim(u8, line, " \t\r"));
}

const ParseError = error{ HelpWanted, BadArguments };

fn parseOptions(args: []const []const u8) ParseError!Options {
    var options = Options{};

    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const argument = args[index];

        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) return error.HelpWanted;

        for (forbidden_value_options) |forbidden| {
            const matches = std.mem.eql(u8, argument, forbidden) or
                (std.mem.startsWith(u8, argument, forbidden) and
                    argument.len > forbidden.len and argument[forbidden.len] == '=');
            if (!matches) continue;
            tty.print(
                .err,
                "chock login: there is no {s} option, and there will not be one. " ++
                    "A command line is visible to every other user on this machine through ps, " ++
                    "and it lands in your shell history. Pipe the credential in instead:\n\n" ++
                    "  printf '%s' \"$SECRET\" | chock login --provider <kind> --password-method stdin\n" ++
                    "\nTo store a secret a tool call may be given, --tool-secret takes its name " ++
                    "and never its value.\n",
                .{forbidden},
            );
            return error.BadArguments;
        }

        const split = std.mem.indexOfScalar(u8, argument, '=');
        const name = if (split) |at| argument[0..at] else argument;
        const inline_value: ?[]const u8 = if (split) |at| argument[at + 1 ..] else null;

        if (std.mem.eql(u8, argument, "--provider") or std.mem.eql(u8, name, "--provider")) {
            if (std.mem.eql(u8, argument, "--provider")) {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --provider needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                options.provider = args[index];
            } else {
                options.provider = inline_value.?;
            }
            continue;
        }

        if (std.mem.eql(u8, name, "--search")) {
            options.search = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --search needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            continue;
        }

        if (std.mem.eql(u8, name, "--tool-secret")) {
            options.secret = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --tool-secret needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            continue;
        }

        if (std.mem.eql(u8, name, "--mcp")) {
            options.mcp = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --mcp needs <name>=<https-url>.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            continue;
        }

        if (std.mem.eql(u8, name, "--platform")) {
            options.platform = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --platform needs an https url.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            continue;
        }

        if (std.mem.eql(u8, name, "--machine-name")) {
            options.machine_name = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --machine-name needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            continue;
        }

        if (std.mem.eql(u8, name, "--enroll")) {
            options.enroll = true;
            continue;
        }

        if (std.mem.eql(u8, name, "--replace")) {
            options.replace = true;
            continue;
        }

        if (std.mem.eql(u8, name, "--name")) {
            options.name = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --name needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            if (options.name.?.len == 0) {
                tty.print(.err, "chock login: --name cannot be empty.\n", .{});
                return error.BadArguments;
            }
            continue;
        }

        if (std.mem.eql(u8, name, "--password-method")) {
            const text = inline_value orelse next: {
                index += 1;
                if (index >= args.len) {
                    tty.print(.err, "chock login: --password-method needs a value.\n\n{s}", .{usage_text});
                    return error.BadArguments;
                }
                break :next args[index];
            };
            options.method = try parseMethod(text);
            continue;
        }

        tty.print(.err, "chock login: there is no option named {s}.\n\n", .{name});
        tty.print(.err, "{s}", .{usage_text});
        return error.BadArguments;
    }

    {
        var named: usize = 0;
        if (options.provider.len != 0) named += 1;
        if (options.search != null) named += 1;
        if (options.secret != null) named += 1;
        if (options.mcp != null) named += 1;
        if (options.platform != null) named += 1;
        if (named > 1) {
            tty.print(
                .err,
                "chock login: --provider, --search, --tool-secret, --mcp and --platform store different " ++
                    "things, so one command does one of them. Run it again for the next.\n",
                .{},
            );
            return error.BadArguments;
        }
    }
    if (options.platform == null and (options.enroll or options.machine_name != null)) {
        tty.print(
            .err,
            "chock login: --enroll and --machine-name are part of a platform login, so they need " ++
                "--platform <https-url>.\n",
            .{},
        );
        return error.BadArguments;
    }
    if (options.platform) |platform_url| {
        if (options.name != null) {
            tty.print(
                .err,
                "chock login: a platform login is named by the organization it covers, so --name " ++
                    "says nothing more. Drop it.\n",
                .{},
            );
            return error.BadArguments;
        }
        if (!options.enroll and (options.method != null or options.machine_name != null)) {
            tty.print(
                .err,
                "chock login: a person approves a platform login in a browser and types nothing, so " ++
                    "--password-method and --machine-name apply to --enroll alone.\n",
                .{},
            );
            return error.BadArguments;
        }
        if (!std.mem.startsWith(u8, platform_url, "https://")) {
            tty.print(
                .err,
                "chock login: --platform needs an https url. A token must not cross the network in " ++
                    "the clear.\n",
                .{},
            );
            return error.BadArguments;
        }
        return options;
    }
    if (options.mcp) |target| {
        if (options.name != null or options.method != null) {
            tty.print(.err, "chock login: --mcp already names its stored credential and uses a browser, so --name and --password-method do not apply.\n", .{});
            return error.BadArguments;
        }
        const equals = std.mem.indexOfScalar(u8, target, '=') orelse {
            tty.print(.err, "chock login: --mcp needs <name>=<https-url>.\n", .{});
            return error.BadArguments;
        };
        const secret_name = target[0..equals];
        const url = target[equals + 1 ..];
        if (!chock_policy.secrets.nameIsWellFormed(secret_name) or
            !std.mem.startsWith(u8, url, "https://"))
        {
            tty.print(.err, "chock login: --mcp needs a usable secret name and an https URL.\n", .{});
            return error.BadArguments;
        }
        return options;
    }
    if (options.secret) |secret_name| {
        if (options.name != null) {
            tty.print(
                .err,
                "chock login: --tool-secret already names the secret, so --name says nothing more. " ++
                    "Drop it.\n",
                .{},
            );
            return error.BadArguments;
        }
        if (!chock_policy.secrets.nameIsWellFormed(secret_name)) {
            tty.print(
                .err,
                "chock login: \"{s}\" cannot name a secret. A name holds letters, digits and " ++
                    "underscore, because a project asks about it as secret.use.<name>.\n",
                .{secret_name},
            );
            return error.BadArguments;
        }
        return options;
    }
    if (options.search) |search_name| {
        if (options.name != null) {
            tty.print(
                .err,
                "chock login: --search already names the credential, so --name says nothing " ++
                    "more. Drop it.\n",
                .{},
            );
            return error.BadArguments;
        }
        if (!chock_auth.search.nameIsAcceptable(search_name)) {
            tty.print(
                .err,
                "chock login: \"{s}\" cannot name a search credential. A name holds letters, " ++
                    "digits, and any of - _ . and nothing else.\n",
                .{search_name},
            );
            return error.BadArguments;
        }
        return options;
    }
    if (options.provider.len == 0) {
        tty.print(.err, "chock login: --provider, --search, --tool-secret, --mcp or --platform is needed.\n\n", .{});
        tty.print(.err, "{s}", .{usage_text});
        return error.BadArguments;
    }
    return options;
}

fn parseMethod(text: []const u8) ParseError!Method {
    if (std.mem.eql(u8, text, "prompt")) return .prompt;
    if (std.mem.eql(u8, text, "stdin")) return .stdin;
    if (std.mem.startsWith(u8, text, "file=")) {
        const path = text["file=".len..];
        if (path.len == 0) {
            tty.print(.err, "chock login: --password-method file= needs a path.\n", .{});
            return error.BadArguments;
        }
        return .{ .file = path };
    }
    tty.print(
        .err,
        "chock login: \"{s}\" is not a password method. The methods are: prompt, stdin, file=<path>.\n",
        .{text},
    );
    return error.BadArguments;
}

const testing = std.testing;

test "a failed browser launch prints the OpenAI authorization link" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const url = "https://auth.openai.com/authorize?client_id=dynamic_agent_client&state=test";
    reportBrowserFailure(url);
    try testing.expect(std.mem.indexOf(u8, said.err(), "browser did not open") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), url) != null);
    try testing.expectEqualStrings("", said.out());
}

test "a kind with an address of its own gets it, and one without needs a URL" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const aiand = try splitProvider("aiand");
    try testing.expectEqual(chock_auth.config.Kind.aiand, aiand.kind);
    try testing.expectEqualStrings(chock_auth.config.Kind.aiand.defaultBaseUrl(), aiand.base_url);

    const local = try splitProvider("openai-compat=http://127.0.0.1:5000/v1");
    try testing.expectEqual(chock_auth.config.Kind.openai_compat, local.kind);
    try testing.expectEqualStrings("http://127.0.0.1:5000/v1", local.base_url);

    said.clear();
    try testing.expectError(error.BadArguments, splitProvider("openai-compat"));
    try testing.expect(std.mem.indexOf(u8, said.err(), "openai-compat=") != null);

    said.clear();
    try testing.expectError(error.BadArguments, splitProvider("mystery"));
    for ([_][]const u8{ "anthropic", "aiand", "openai", "openai-compat" }) |kind| {
        try testing.expect(std.mem.indexOf(u8, said.err(), kind) != null);
    }

    said.clear();
    try testing.expectError(error.BadArguments, splitProvider(""));
    try testing.expect(said.err().len != 0);
    try testing.expectEqualStrings("", said.out());

    const mirror = try splitProvider("aiand=https://mirror.example.invalid/v1");
    try testing.expectEqualStrings("https://mirror.example.invalid/v1", mirror.base_url);
}

fn declaredInstance(kind: chock_auth.config.Kind, base_url: []const u8) chock_auth.config.Instance {
    return .{
        .name = "local",
        .kind = kind,
        .base_url = base_url,
        .credential = .absent,
        .context_tokens = null,
        .capabilities = .{},
    };
}

test "the check goes to the instance's own address, not to its kind's default" {
    const from_command_line = try splitProvider("anthropic");
    try testing.expectEqualStrings("https://api.anthropic.com/v1", from_command_line.base_url);

    const target = try checkTarget(
        from_command_line,
        declaredInstance(.anthropic, "http://127.0.0.1:9099/v1"),
    );
    try testing.expectEqualStrings("http://127.0.0.1:9099/v1", target.base_url);
    try testing.expectEqual(chock_auth.config.Kind.anthropic, target.kind);
}

test "an address on the command line wins over the one the configuration declares" {
    const from_command_line = try splitProvider("anthropic=https://mirror.example.invalid/v1");
    const target = try checkTarget(
        from_command_line,
        declaredInstance(.anthropic, "http://127.0.0.1:9099/v1"),
    );
    try testing.expectEqualStrings("https://mirror.example.invalid/v1", target.base_url);
}

test "a name the configuration does not declare keeps its kind's own address" {
    const from_command_line = try splitProvider("aiand");
    const target = try checkTarget(from_command_line, null);
    try testing.expectEqualStrings(chock_auth.config.Kind.aiand.defaultBaseUrl(), target.base_url);
    try testing.expectEqual(chock_auth.config.Kind.aiand, target.kind);
}

test "a configuration that declares this name as another kind is refused, not resolved" {
    const from_command_line = try splitProvider("anthropic");
    try testing.expectError(
        error.KindConflict,
        checkTarget(from_command_line, declaredInstance(.aiand, "https://api.aiand.com/v1")),
    );
    const with_url = try splitProvider("anthropic=http://127.0.0.1:9099/v1");
    try testing.expectError(
        error.KindConflict,
        checkTarget(with_url, declaredInstance(.openai_compat, "http://127.0.0.1:9099/v1")),
    );
}

test "there is no option that takes the credential, and each one is refused by name" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    for (forbidden_value_options) |forbidden| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(&.{ "--provider", "aiand", forbidden, "sk-x" }));
        try testing.expect(std.mem.indexOf(u8, said.err(), forbidden) != null);
        try testing.expect(std.mem.indexOf(u8, said.err(), "ps") != null);
        try testing.expect(std.mem.indexOf(u8, said.err(), "--password-method stdin") != null);
        try testing.expect(std.mem.indexOf(u8, said.err(), "sk-x") == null);
    }
    for ([_][]const u8{ "--token=sk-x", "--password=sk-x" }) |spelled| {
        said.clear();
        try testing.expectError(error.BadArguments, parseOptions(&.{ "--provider", "aiand", spelled }));
        try testing.expect(std.mem.indexOf(u8, said.err(), "ps") != null);
        try testing.expect(std.mem.indexOf(u8, said.err(), "sk-x") == null);
    }
    try testing.expectEqualStrings("", said.out());
}

test "the password method parses in both spellings, and an unknown one is refused" {
    {
        const options = try parseOptions(&.{ "--provider", "aiand", "--password-method", "stdin" });
        try testing.expectEqual(std.meta.activeTag(options.method.?), .stdin);
    }
    {
        const options = try parseOptions(&.{ "--provider", "aiand", "--password-method=prompt" });
        try testing.expectEqual(std.meta.activeTag(options.method.?), .prompt);
    }
    {
        const options = try parseOptions(&.{ "--provider", "aiand", "--password-method=file=/run/secrets/x" });
        try testing.expectEqualStrings("/run/secrets/x", options.method.?.file);
    }
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(&.{ "--provider", "aiand", "--password-method", "argv" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "argv") != null);
    for ([_][]const u8{ "prompt", "stdin", "file=" }) |method| {
        try testing.expect(std.mem.indexOf(u8, said.err(), method) != null);
    }

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{ "--provider", "aiand", "--password-method=file=" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "path") != null);
    try testing.expectEqualStrings("", said.out());
}

test "the provider takes its own value even when that value carries an equals sign" {
    const options = try parseOptions(&.{"--provider=openai-compat=http://127.0.0.1:5000/v1"});
    try testing.expectEqualStrings("openai-compat=http://127.0.0.1:5000/v1", options.provider);
    const split = try splitProvider(options.provider);
    try testing.expectEqualStrings("http://127.0.0.1:5000/v1", split.base_url);
}

test "an instance with no name takes the kind, and --name names one of its own" {
    {
        const options = try parseOptions(&.{ "--provider", "aiand" });
        try testing.expect(options.name == null);
    }
    {
        const options = try parseOptions(&.{ "--provider", "aiand", "--name", "work" });
        try testing.expectEqualStrings("work", options.name.?);
    }
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(&.{ "--provider", "aiand", "--name", "" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "empty") != null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{"--name"}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--name") != null);

    said.clear();
    try testing.expectError(error.BadArguments, parseOptions(&.{}));
    try testing.expect(std.mem.indexOf(u8, said.err(), "--provider, --search, --tool-secret, --mcp or --platform is needed") != null);
    try testing.expectEqualStrings("", said.out());
}

test "--replace is a flag, and a login with neither it nor --name asks for itself" {
    {
        const options = try parseOptions(&.{ "--provider", "aiand", "--replace" });
        try testing.expect(options.replace);
        try testing.expect(options.name == null);
    }
    {
        const options = try parseOptions(&.{ "--provider", "aiand" });
        try testing.expect(!options.replace);
    }
}

test "a run with nobody to ask names both ways of meaning it" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    reportNameTaken("aiand", "aiand", "aiand");

    try testing.expect(std.mem.indexOf(u8, said.err(), "--replace") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "--name") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "nobody to ask") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "A name is needed") == null);
}

test "--search names the credential and takes the place of --provider" {
    {
        const options = try parseOptions(&.{ "--search", "brave" });
        try testing.expectEqualStrings("brave", options.search.?);
        try testing.expectEqualStrings("", options.provider);
    }
    {
        const options = try parseOptions(&.{"--search=brave"});
        try testing.expectEqualStrings("brave", options.search.?);
    }
}

test "--provider and --search together are refused, and so is neither" {
    {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(
            error.BadArguments,
            parseOptions(&.{ "--provider", "aiand", "--search", "brave" }),
        );
        try testing.expect(std.mem.indexOf(u8, said.err(), "Run it again") != null);
    }
    {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(&.{}));
        try testing.expect(std.mem.indexOf(u8, said.err(), "--search") != null);
    }
}

test "--name says nothing next to --search, so it is refused rather than ignored" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(&.{ "--search", "brave", "--name", "work" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "--name") != null);
}

test "a search name the credential store cannot hold is refused at the command line" {
    for ([_][]const u8{ "", "with space", "has:colon", "has/slash" }) |bad| {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(&.{ "--search", bad }));
    }

    for ([_][]const u8{ "brave", "work-key", "my_key.2" }) |good| {
        const options = try parseOptions(&.{ "--search", good });
        try testing.expectEqualStrings(good, options.search.?);
    }
}

test "--tool-secret names what a project may grant, and stands beside neither other kind" {
    {
        const options = try parseOptions(&.{ "--tool-secret", "GITHUB_TOKEN" });
        try testing.expectEqualStrings("GITHUB_TOKEN", options.secret.?);
        try testing.expectEqualStrings("", options.provider);
        try testing.expectEqual(@as(?[]const u8, null), options.search);
    }
    {
        const options = try parseOptions(&.{"--tool-secret=GITHUB_TOKEN"});
        try testing.expectEqualStrings("GITHUB_TOKEN", options.secret.?);
    }

    for ([_][]const []const u8{
        &.{ "--tool-secret", "A", "--provider", "aiand" },
        &.{ "--tool-secret", "A", "--search", "brave" },
    }) |both| {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(both));
        try testing.expect(std.mem.indexOf(u8, said.err(), "Run it again") != null);
    }
}

test "a secret name a project could not write is refused at the command line" {
    for ([_][]const u8{ "", "has.dot", "has:colon", "with space", "has-dash" }) |bad| {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(&.{ "--tool-secret", bad }));
        try testing.expect(!chock_policy.secrets.nameIsWellFormed(bad));
    }

    for ([_][]const u8{ "GITHUB_TOKEN", "openai_key", "k3" }) |good| {
        const options = try parseOptions(&.{ "--tool-secret", good });
        try testing.expectEqualStrings(good, options.secret.?);
        try testing.expect(chock_policy.secrets.nameIsWellFormed(good));
    }
}

test "--name says nothing next to --tool-secret either" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectError(
        error.BadArguments,
        parseOptions(&.{ "--tool-secret", "GITHUB_TOKEN", "--name", "work" }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "--name") != null);
}

test "--mcp names one stored secret and one exact HTTPS resource" {
    const separated = try parseOptions(&.{ "--mcp", "NOTION=https://mcp.notion.com/mcp" });
    try testing.expectEqualStrings("NOTION=https://mcp.notion.com/mcp", separated.mcp.?);
    const inline_form = try parseOptions(&.{"--mcp=NOTION=https://mcp.notion.com/mcp"});
    try testing.expectEqualStrings(separated.mcp.?, inline_form.mcp.?);

    for ([_][]const []const u8{
        &.{ "--mcp", "NOTION" },
        &.{ "--mcp", "has-dash=https://mcp.example/mcp" },
        &.{ "--mcp", "NOTION=http://mcp.example/mcp" },
        &.{ "--mcp", "NOTION=https://mcp.example/mcp", "--password-method", "stdin" },
        &.{ "--mcp", "NOTION=https://mcp.example/mcp", "--tool-secret", "OTHER" },
    }) |bad| {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(bad));
    }
}

test "--platform takes one https url, in both spellings" {
    const separated = try parseOptions(&.{ "--platform", "https://platform.example" });
    try testing.expectEqualStrings("https://platform.example", separated.platform.?);
    const inline_form = try parseOptions(&.{"--platform=https://platform.example"});
    try testing.expectEqualStrings(separated.platform.?, inline_form.platform.?);
    try testing.expect(!separated.enroll);

    for ([_][]const []const u8{
        &.{ "--platform", "http://platform.example" },
        &.{ "--platform", "file:///tmp/platform" },
        &.{ "--platform", "platform.example" },
        &.{ "--platform", "https://platform.example", "--name", "work" },
        &.{ "--platform", "https://platform.example", "--password-method", "stdin" },
        &.{ "--platform", "https://platform.example", "--machine-name", "build-box" },
        &.{ "--platform", "https://platform.example", "--provider", "aiand" },
        &.{"--enroll"},
        &.{ "--machine-name", "build-box" },
    }) |bad| {
        var said: tty.Capture = undefined;
        said.start(testing.io, testing.allocator);
        defer said.stop(testing.io);
        try testing.expectError(error.BadArguments, parseOptions(bad));
    }
}

test "--enroll takes a machine name and a way to read the token, which a browser login does not" {
    const options = try parseOptions(&.{
        "--platform",      "https://platform.example",
        "--enroll",        "--machine-name",
        "build-box",       "--password-method",
        "file=/run/token",
    });
    try testing.expect(options.enroll);
    try testing.expectEqualStrings("build-box", options.machine_name.?);
    try testing.expectEqualStrings("/run/token", options.method.?.file);
}

// --secret takes a value on the command line, which ps shows to every other user, so --tool-secret's name must not be reached by it.
test "--secret still refuses, and now says which option takes a name" {
    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectError(error.BadArguments, parseOptions(&.{ "--secret", "a-real-value" }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "there is no --secret option") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "--tool-secret takes its name") != null);
}

/// Makes the key this login signs its commits with, registers the public half
/// with the platform, and stores the pair.
///
/// Nothing here fails a login. A platform that will not take the key leaves
/// the login usable for everything else, and a session with no key simply
/// commits unsigned and says so once.
fn registerCommitKey(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    secrets: chock_auth.store.Secrets,
    transport: oauth.Transport,
    endpoints: platform_api.Endpoints,
    org: []const u8,
    access_token: []const u8,
    diag: *?chock_auth.store.Diagnostic,
) void {
    const pair = std.crypto.sign.Ed25519.KeyPair.generate(io);
    const line = chock_broker.sshsig.publicKeyLine(gpa, pair.public_key) catch return;
    defer gpa.free(line);

    const answer = platform_api.registerCommitKey(
        arena,
        gpa,
        transport,
        endpoints,
        access_token,
        line,
    ) catch |err| {
        tty.print(
            .warn,
            "chock login: {s} would not take a commit signing key ({t}), so this machine's " ++
                "commits are not signed. Everything else about the login works.\n",
            .{ endpoints.base, err },
        );
        return;
    };

    if (answer.signer == null) {
        // The platform holds a different key for this login, and the private
        // half of that one is not here. Storing this key would sign commits
        // nobody can verify, so nothing is stored.
        tty.print(.warn, "chock login: this login already has a different commit signing key.\n", .{});
        if (answer.message.len != 0) tty.print(.warn, "  {s}\n", .{answer.message});
        return;
    }

    var secret: [std.crypto.sign.Ed25519.SecretKey.encoded_length]u8 = pair.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &secret);
    const encoded = encodeBase64(gpa, &secret) catch return;
    defer {
        std.crypto.secureZero(u8, encoded);
        gpa.free(encoded);
    }

    chock_auth.platform.saveCommitKey(gpa, io, secrets, org, .{
        .secret_key = encoded,
        .public_key = line,
    }, diag) catch |err| {
        reportStoreFault("the commit signing key could not be stored", diag, err);
        return;
    };

    tty.print(
        .plain,
        "chock login: commits from this machine are signed as {s} <{s}>.\n",
        .{ answer.signer.?.name, answer.signer.?.email },
    );
}

fn encodeBase64(gpa: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error![]u8 {
    const encoder = std.base64.standard.Encoder;
    const out = try gpa.alloc(u8, encoder.calcSize(bytes.len));
    _ = encoder.encode(out, bytes);
    return out;
}

const CallbackRun = struct {
    listener: *std.Io.net.Server,
    attempt: *const oauth.Attempt,
    wait: CallbackWait,
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    code: [16]u8 = undefined,
    code_len: usize = 0,

    fn run(self: *CallbackRun) void {
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        if (awaitCallback(arena_state.allocator(), testing.io, self.listener, self.attempt, self.wait)) |callback| {
            const code = callback.code();
            self.code_len = @min(code.len, self.code.len);
            @memcpy(self.code[0..self.code_len], code[0..self.code_len]);
        } else |err| {
            self.failure = err;
        }
        self.done.store(true, .release);
    }

    /// Gives up after a fixed time, so a callback that never returns cannot
    /// hold the test suite.
    fn finishedWithin(self: *CallbackRun, io: std.Io, limit_ms: usize) bool {
        var waited: usize = 0;
        while (waited < limit_ms and !self.done.load(.acquire)) : (waited += 20) {
            std.Io.sleep(io, .fromNanoseconds(20 * std.time.ns_per_ms), .awake) catch return false;
        }
        return self.done.load(.acquire);
    }
};

fn sendRequest(io: std.Io, stream: std.Io.net.Stream, target: []const u8) !void {
    var buffer: [512]u8 = undefined;
    var writer = stream.writer(io, &buffer);
    try writer.interface.print("GET {s} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n", .{target});
    try writer.interface.flush();
}

test "a connection that sends nothing does not stop the callback that carries the right state" {
    const io = testing.io;

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const where = try std.Io.net.IpAddress.parse("127.0.0.1", listener.socket.address.getPort());

    var attempt = oauth.Attempt.init(io);
    defer attempt.wipe();
    var run: CallbackRun = .{
        .listener = &listener,
        .attempt = &attempt,
        .wait = .{ .total_ms = 20_000, .read_ms = 300 },
    };
    const thread = try std.Thread.spawn(.{}, CallbackRun.run, .{&run});

    var holder = try where.connect(io, .{ .mode = .stream });
    var stray = try where.connect(io, .{ .mode = .stream });
    var real = try where.connect(io, .{ .mode = .stream });
    var target_buffer: [128]u8 = undefined;
    try sendRequest(io, stray, "/auth/callback?code=wrong&state=wrong");
    try sendRequest(io, real, try std.fmt.bufPrint(&target_buffer, "/auth/callback?code=right&state={s}", .{attempt.state}));

    const finished = run.finishedWithin(io, 5000);
    holder.close(io);
    stray.close(io);
    real.close(io);
    thread.join();

    try testing.expect(finished);
    try testing.expectEqual(@as(?anyerror, null), run.failure);
    try testing.expectEqualStrings("right", run.code[0..run.code_len]);
}

test "a wait for the callback ends at its deadline" {
    const io = testing.io;

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const where = try std.Io.net.IpAddress.parse("127.0.0.1", listener.socket.address.getPort());

    var attempt = oauth.Attempt.init(io);
    defer attempt.wipe();
    var run: CallbackRun = .{
        .listener = &listener,
        .attempt = &attempt,
        .wait = .{ .total_ms = 200, .read_ms = 100 },
    };
    const thread = try std.Thread.spawn(.{}, CallbackRun.run, .{&run});

    const finished = run.finishedWithin(io, 5000);
    // A late connection frees a wait that has no deadline, so the join cannot hang.
    if (!finished) (try where.connect(io, .{ .mode = .stream })).close(io);
    thread.join();

    try testing.expect(finished);
    try testing.expectEqual(@as(?anyerror, error.CallbackTimedOut), run.failure);
}

const DeviceRun = struct { printed: []const u8, opened: []const u8 };

fn runDeviceLogin(
    arena: std.mem.Allocator,
    user_code: []const u8,
    uri: []const u8,
    complete: []const u8,
) !DeviceRun {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];

    try tmp.dir.writeFile(io, .{
        .sub_path = "xdg-open",
        .data = "#!/bin/sh\nprintf '%s' \"$1\" > \"$(dirname \"$0\")/opened\"\n",
        .flags = .{ .permissions = .fromMode(0o755) },
    });

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("PATH", root);

    const device_body = try std.fmt.allocPrint(
        arena,
        "{{\"device_code\":\"dc\",\"user_code\":\"{s}\",\"verification_uri\":\"{s}\"," ++
            "\"verification_uri_complete\":\"{s}\",\"expires_in\":900,\"interval\":1}}",
        .{ user_code, uri, complete },
    );
    var fake = oauth.testing.FakeTransport.init(gpa, &.{
        .{ .body = device_body },
        .{ .status = 400, .body = "{\"error\":\"access_denied\"}" },
    });
    defer fake.deinit();

    const endpoints = try platform_api.endpointsFor(arena, "https://platform.example");
    var code: oauth.ErrorCode = .other;
    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    // A library that refuses the address ends the flow as Reported, and an older one as Refused.
    if (approveInBrowser(arena, gpa, io, &env, fake.transport(), endpoints, &code)) |_| {
        return error.TestUnexpectedResult;
    } else |err| try testing.expect(err == error.Refused or err == error.Reported);
    const opened = tmp.dir.readFileAlloc(io, "opened", arena, .limited(4096)) catch "";
    return .{ .printed = try arena.dupe(u8, said.err()), .opened = opened };
}

test "the browser is opened only on an https address from the platform" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const run = try runDeviceLogin(arena_state.allocator(), "AAAA-BBBB", "https://platform.example/device", "file:///etc/passwd");
    try testing.expect(!std.mem.startsWith(u8, run.opened, "file:"));
}

test "a code from the platform is printed without terminal control bytes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const run = try runDeviceLogin(
        arena_state.allocator(),
        "AAAA\\u001b]0;pwned\\u0007BBBB",
        "https://platform.example/ok",
        "https://platform.example/ok",
    );
    try testing.expect(std.mem.indexOf(u8, run.printed, "AAAA") != null);
    try testing.expect(std.mem.indexOfScalar(u8, run.printed, 0x1b) == null);
}
