// 7mex-cli — Standalone Agent-Only Trading Client (ZERO server/engine/KMS/bridge code)
// Pure Zig std HTTPS + HMAC-SHA256 client targeting https://7mex.ai (or MEX_GATEWAY).

const std = @import("std");
const builtin = @import("builtin");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const DEFAULT_GATEWAY = "https://7mex.ai";

const WinWrite = if (builtin.os.tag == .windows) struct {
    extern "c" fn _write(fd: c_int, buf: [*]const u8, count: c_uint) c_int;
    extern "c" fn _read(fd: c_int, buf: [*]u8, count: c_uint) c_int;
} else struct {};

fn writeStdout(bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        if (comptime builtin.os.tag == .windows) {
            const chunk: c_uint = @intCast(@min(bytes.len - off, 1024 * 1024));
            const rc = WinWrite._write(1, bytes.ptr + off, chunk);
            if (rc <= 0) break;
            off += @intCast(rc);
        } else {
            const rc = std.c.write(1, bytes.ptr + off, bytes.len - off);
            if (rc <= 0) break;
            off += @intCast(rc);
        }
    }
}

fn getEnvSlice(name: [:0]const u8) ?[]const u8 {
    const ptr = std.c.getenv(name.ptr) orelse return null;
    const s = std.mem.span(ptr);
    return if (s.len > 0) s else null;
}

fn getHomeDir() ?[]const u8 {
    if (comptime builtin.os.tag == .windows) {
        return getEnvSlice("USERPROFILE") orelse getEnvSlice("HOME");
    } else {
        return getEnvSlice("HOME") orelse getEnvSlice("USERPROFILE");
    }
}

const LoadedCreds = struct {
    gateway: ?[]const u8 = null,
    api_key: ?[]const u8 = null,
    api_secret: ?[]const u8 = null,
};

fn trimQuotes(s: []const u8) []const u8 {
    const t = std.mem.trim(u8, s, " \t\r\n");
    if (t.len >= 2 and ((t[0] == '"' and t[t.len - 1] == '"') or (t[0] == '\'' and t[t.len - 1] == '\''))) {
        return t[1 .. t.len - 1];
    }
    return t;
}

fn isSafeProfileName(p: []const u8) bool {
    if (p.len == 0 or p.len > 48) return false;
    for (p) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '-' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn loadCredsFile(arena: std.mem.Allocator, io: std.Io, profile: ?[]const u8) LoadedCreds {
    var out = LoadedCreds{};
    const home = getHomeDir() orelse return out;
    if (profile) |p| {
        if (!isSafeProfileName(p)) return out;
    }
    const path = if (profile) |p|
        std.fmt.allocPrint(arena, "{s}/.7mex/{s}.env", .{ home, p }) catch return out
    else
        std.fmt.allocPrint(arena, "{s}/.7mex/credentials", .{home}) catch return out;

    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(64 * 1024)) catch return out;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |raw_line| {
        var line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (std.mem.startsWith(u8, line, "export ")) {
            line = std.mem.trimStart(u8, line["export ".len..], " \t");
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.mem.trim(u8, line[0..eq], " \t");
        const v = trimQuotes(line[eq + 1 ..]);
        if (v.len == 0) continue;
        if (std.mem.eql(u8, k, "MEX_GATEWAY")) out.gateway = v else if (std.mem.eql(u8, k, "MEX_API_KEY")) out.api_key = v else if (std.mem.eql(u8, k, "MEX_API_SECRET")) out.api_secret = v;
    }
    return out;
}

fn wallTimeMs(io: std.Io) u64 {
    const ms = std.Io.Clock.real.now(io).toMilliseconds();
    return if (ms > 0) @intCast(ms) else 0;
}

fn encodeHexLower(bytes: []const u8, out: []u8) []u8 {
    const LUT = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = LUT[b >> 4];
        out[i * 2 + 1] = LUT[b & 0x0F];
    }
    return out[0 .. bytes.len * 2];
}

fn computeHmacHex(
    secret: []const u8,
    ts_str: []const u8,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    out_hex: *[64]u8,
) []const u8 {
    var hm = HmacSha256.init(secret);
    hm.update(ts_str);
    hm.update("\n");
    hm.update(method);
    hm.update("\n");
    hm.update(path);
    hm.update("\n");
    hm.update(body);
    var mac: [32]u8 = undefined;
    hm.final(&mac);
    return encodeHexLower(&mac, out_hex);
}

fn nextVal(args: []const []const u8, i: *usize, flag: []const u8) []const u8 {
    if (i.* + 1 >= args.len) {
        std.debug.print("missing value for {s}\n", .{flag});
        std.process.exit(2);
    }
    i.* += 1;
    return args[i.*];
}

fn parseMarketArg(s: []const u8) u16 {
    if (std.fmt.parseInt(u16, s, 10)) |v| return v else |_| {}
    if (std.ascii.eqlIgnoreCase(s, "BTC") or std.ascii.eqlIgnoreCase(s, "BTC-PERP")) return 0;
    if (std.ascii.eqlIgnoreCase(s, "ETH") or std.ascii.eqlIgnoreCase(s, "ETH-PERP")) return 1;
    if (std.ascii.eqlIgnoreCase(s, "SOL") or std.ascii.eqlIgnoreCase(s, "SOL-PERP")) return 2;
    std.debug.print("unknown market '{s}' (use 0/BTC-PERP, 1/ETH-PERP, 2/SOL-PERP)\n", .{s});
    std.process.exit(2);
}

fn parseSideArg(s: []const u8) u8 {
    if (std.ascii.eqlIgnoreCase(s, "buy") or std.ascii.eqlIgnoreCase(s, "long") or std.mem.eql(u8, s, "0")) return 0;
    if (std.ascii.eqlIgnoreCase(s, "sell") or std.ascii.eqlIgnoreCase(s, "short") or std.mem.eql(u8, s, "1")) return 1;
    std.debug.print("invalid side '{s}' (use buy|sell)\n", .{s});
    std.process.exit(2);
}

const HttpResp = struct { status: u16, body: []u8 };

fn responseFailed(r: HttpResp) bool {
    return r.status >= 400 or std.mem.indexOf(u8, r.body, "\"ok\":false") != null;
}

fn signedFetchWithClient(
    http_cli: *std.http.Client,
    gpa: std.mem.Allocator,
    io: std.Io,
    gateway: []const u8,
    api_key: ?[]const u8,
    api_secret: ?[]const u8,
    method: std.http.Method,
    path: []const u8,
    query: []const u8,
    body: []const u8,
    keep_alive: bool,
) !HttpResp {
    const base = std.mem.trimEnd(u8, gateway, "/");
    const full_url = if (query.len > 0)
        try std.fmt.allocPrint(gpa, "{s}{s}?{s}", .{ base, path, query })
    else
        try std.fmt.allocPrint(gpa, "{s}{s}", .{ base, path });
    defer gpa.free(full_url);

    var attempt: usize = 0;
    while (attempt < 2) : (attempt += 1) {
        var ts_buf: [32]u8 = undefined;
        const ts_str = std.fmt.bufPrint(&ts_buf, "{d}", .{wallTimeMs(io)}) catch unreachable;
        var sig_buf: [64]u8 = undefined;
        var extra_hdrs: [3]std.http.Header = undefined;
        var nh: usize = 0;

        if (api_key != null and api_secret != null) {
            const m_str: []const u8 = if (method == .POST) "POST" else "GET";
            const sig = computeHmacHex(api_secret.?, ts_str, m_str, path, body, &sig_buf);
            extra_hdrs[nh] = .{ .name = "X-7MEX-KEY", .value = api_key.? };
            nh += 1;
            extra_hdrs[nh] = .{ .name = "X-7MEX-TS", .value = ts_str };
            nh += 1;
            extra_hdrs[nh] = .{ .name = "X-7MEX-SIG", .value = sig };
            nh += 1;
        }

        var resp_buf: [262144]u8 = undefined;
        var writer = std.Io.Writer.fixed(&resp_buf);
        const res = http_cli.fetch(.{
            .location = .{ .url = full_url },
            .method = method,
            .payload = if (method == .POST) body else null,
            .response_writer = &writer,
            .keep_alive = keep_alive,
            .headers = .{
                .content_type = if (method == .POST) .{ .override = "application/json" } else .default,
                .accept_encoding = .{ .override = "identity" },
                .user_agent = .{ .override = "7mex-cli/1.4.2" },
            },
            .extra_headers = extra_hdrs[0..nh],
        }) catch |err| {
            // Only retry idempotent GET requests on stale keep-alive socket drop — NEVER blindly retry POST orders!
            if (keep_alive and method == .GET and attempt == 0) continue;
            return err;
        };
        return .{ .status = @intFromEnum(res.status), .body = try gpa.dupe(u8, writer.buffered()) };
    }
    return error.HttpFailed;
}

fn signedFetch(
    gpa: std.mem.Allocator,
    io: std.Io,
    gateway: []const u8,
    api_key: ?[]const u8,
    api_secret: ?[]const u8,
    method: std.http.Method,
    path: []const u8,
    query: []const u8,
    body: []const u8,
) !HttpResp {
    var http_cli: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http_cli.deinit();
    return signedFetchWithClient(&http_cli, gpa, io, gateway, api_key, api_secret, method, path, query, body, false);
}

fn writeFdAll(fd: std.c.fd_t, bytes: []const u8) !void {
    if (comptime builtin.os.tag == .windows) unreachable;
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = std.c.write(fd, bytes.ptr + off, bytes.len - off);
        if (rc <= 0) return error.WriteFailed;
        off += @intCast(rc);
    }
}

const PosixChmod = if (builtin.os.tag == .windows) struct {} else struct {
    extern "c" fn chmod(path: [*:0]const u8, mode: std.c.mode_t) c_int;
    extern "c" fn fchmod(fd: std.c.fd_t, mode: std.c.mode_t) c_int;
};

fn saveCredsFile(
    arena: std.mem.Allocator,
    io: std.Io,
    profile: ?[]const u8,
    gateway: []const u8,
    api_key: []const u8,
    api_secret: []const u8,
) ![]const u8 {
    const home = getHomeDir() orelse return error.MissingHomeEnv;
    if (profile) |p| {
        if (!isSafeProfileName(p)) return error.InvalidProfileName;
    }
    const content = try std.fmt.allocPrint(
        arena,
        "MEX_GATEWAY={s}\nMEX_API_KEY={s}\nMEX_API_SECRET={s}\n",
        .{ gateway, api_key, api_secret },
    );

    if (comptime builtin.os.tag == .windows) {
        const dir_path = try std.fmt.allocPrint(arena, "{s}/.7mex", .{home});
        std.Io.Dir.cwd().createDirPath(io, dir_path) catch {};
        const file_path = if (profile) |p|
            try std.fmt.allocPrint(arena, "{s}/.7mex/{s}.env", .{ home, p })
        else
            try std.fmt.allocPrint(arena, "{s}/.7mex/credentials", .{home});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = file_path, .data = content });
    } else {
        const dir_z = try std.fmt.allocPrintSentinel(arena, "{s}/.7mex", .{home}, 0);
        std.Io.Dir.cwd().createDirPath(io, dir_z) catch {};
        _ = PosixChmod.chmod(dir_z.ptr, 0o700);

        const file_z = if (profile) |p|
            try std.fmt.allocPrintSentinel(arena, "{s}/.7mex/{s}.env", .{ home, p }, 0)
        else
            try std.fmt.allocPrintSentinel(arena, "{s}/.7mex/credentials", .{home}, 0);

        const fd = std.c.open(file_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(std.c.mode_t, 0o600));
        if (fd < 0) return error.OpenFailed;
        defer _ = std.c.close(fd);
        _ = PosixChmod.fchmod(fd, 0o600);
        try writeFdAll(fd, content);
    }

    return if (profile) |p|
        try std.fmt.allocPrint(arena, "~/.7mex/{s}.env", .{p})
    else
        "~/.7mex/credentials";
}

fn printUsage() void {
    std.debug.print(
        \\7mex — Standalone Agent Trading CLI (https://7mex.ai)
        \\
        \\Credentials (auto-loaded in precedence order):
        \\  1. CLI flags: --gateway / --api-key / --api-secret
        \\  2. Env vars:  MEX_GATEWAY / MEX_API_KEY / MEX_API_SECRET
        \\  3. File:      ~/.7mex/<profile>.env via --profile / MEX_PROFILE (fallback: ~/.7mex/credentials)
        \\
        \\Commands (all accept optional leading `--profile <name>` and/or `trade`):
        \\  mcp [--profile <name>]                               Start persistent Keep-Alive stdio MCP server (JSON-RPC 2.0)
        \\  claim <7mx_...> [--profile <name>] [--default]       Exchange one-time claim code & save chmod 600 creds to ~/.7mex/agent-<uid>.env
        \\  schema [--json]
        \\  markets [--human] [--json]
        \\  book --market <0|BTC-PERP|1|ETH-PERP|2|SOL-PERP> [--depth N] [--human] [--json]
        \\  account [--human] [--json]
        \\  fills [--limit N] [--json]
        \\  orders [--limit N] [--json]
        \\  ledger [--limit N] [--json]
        \\  place --market <M> --side <buy|sell> --lots <N> [--price <T> | --market-order]
        \\        [--ioc] [--post-only] [--reduce-only] [--fok] [--cid <N>] [--dry-run] [--json]
        \\  amend --id <order_id> [--price <T>] [--lots <N>] [--json]
        \\  cancel --id <order_id> [--json]
        \\  cancel-all [--market <M>] [--json]
        \\  close --market <M> [--pct 100] [--dry-run] [--json]
        \\  leverage --market <M> --leverage <L> [--json]
        \\  trigger --market <M> --side <buy|sell> --dir <gte|lte> --trigger-price <T> --price <T> --lots <N> [--reduce-only] [--json]
        \\  trigger-cancel --id <trigger_id> [--json]
        \\
        \\Global flags: --profile <name>  --gateway <url>  --api-key <k>  --api-secret <s>  --human  --json
        \\
    , .{});
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len < 2) {
        printUsage();
        return;
    }

    var profile: ?[]const u8 = getEnvSlice("MEX_PROFILE");
    var profile_explicit = false;
    var use_default_creds = false;
    var human_out = false;
    var claim_code: ?[]const u8 = null;
    var gateway_flag: ?[]const u8 = null;
    var api_key_flag: ?[]const u8 = null;
    var api_secret_flag: ?[]const u8 = null;

    // Allow global flags before the subcommand, e.g. `7mex --profile agent-13 account --json`
    var idx: usize = 1;
    while (idx < args.len) {
        const a = args[idx];
        if (std.mem.eql(u8, a, "--profile")) {
            profile = nextVal(args, &idx, a);
            profile_explicit = true;
            idx += 1;
        } else if (std.mem.eql(u8, a, "--gateway")) {
            gateway_flag = nextVal(args, &idx, a);
            idx += 1;
        } else if (std.mem.eql(u8, a, "--api-key")) {
            api_key_flag = nextVal(args, &idx, a);
            idx += 1;
        } else if (std.mem.eql(u8, a, "--api-secret")) {
            api_secret_flag = nextVal(args, &idx, a);
            idx += 1;
        } else if (std.mem.eql(u8, a, "--human")) {
            human_out = true;
            idx += 1;
        } else {
            break;
        }
    }
    if (idx >= args.len) {
        printUsage();
        return;
    }

    var sub = args[idx];
    if (std.mem.eql(u8, sub, "--help") or std.mem.eql(u8, sub, "-h") or std.mem.eql(u8, sub, "help")) {
        printUsage();
        return;
    }
    if (std.mem.eql(u8, sub, "version") or std.mem.eql(u8, sub, "--version")) {
        writeStdout("7mex-cli 1.4.2\n");
        return;
    }
    // Support both `7mex trade <subcmd> ...` and `7mex <subcmd> ...`
    if (std.mem.eql(u8, sub, "trade")) {
        idx += 1;
        if (idx >= args.len) {
            printUsage();
            return;
        }
        sub = args[idx];
        if (std.mem.eql(u8, sub, "--help") or std.mem.eql(u8, sub, "-h")) {
            printUsage();
            return;
        }
    }

    var market: u16 = 0;
    var has_market = false;
    var side: u8 = 0;
    var has_side = false;
    var price: u32 = 0;
    var lots: u64 = 0;
    var order_id: u64 = 0;
    var cid: u64 = 0;
    var flags: u32 = 0;
    var depth: usize = 10;
    var limit: usize = 50;
    var pct: u64 = 100;
    var leverage: u32 = 10;
    var trig_dir: u8 = 0;
    var trig_price: u32 = 0;
    var is_spot = false;
    var dry_run = false;

    var i: usize = idx + 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            printUsage();
            return;
        } else if (std.mem.eql(u8, a, "--json")) {
            // always emits clean JSON
        } else if (std.mem.eql(u8, a, "--human")) {
            human_out = true;
        } else if (std.mem.eql(u8, a, "--profile")) {
            profile = nextVal(args, &i, a);
            profile_explicit = true;
        } else if (std.mem.eql(u8, a, "--default")) {
            use_default_creds = true;
        } else if (std.mem.eql(u8, a, "--gateway")) {
            gateway_flag = nextVal(args, &i, a);
        } else if (std.mem.eql(u8, a, "--api-key")) {
            api_key_flag = nextVal(args, &i, a);
        } else if (std.mem.eql(u8, a, "--api-secret")) {
            api_secret_flag = nextVal(args, &i, a);
        } else if (std.mem.eql(u8, a, "--market") or std.mem.eql(u8, a, "-m")) {
            market = parseMarketArg(nextVal(args, &i, a));
            has_market = true;
        } else if (std.mem.eql(u8, a, "--side") or std.mem.eql(u8, a, "-s")) {
            side = parseSideArg(nextVal(args, &i, a));
            has_side = true;
        } else if (std.mem.eql(u8, a, "--price") or std.mem.eql(u8, a, "-p")) {
            price = try std.fmt.parseInt(u32, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--lots") or std.mem.eql(u8, a, "-l")) {
            lots = try std.fmt.parseInt(u64, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--id")) {
            order_id = try std.fmt.parseInt(u64, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--cid")) {
            cid = try std.fmt.parseInt(u64, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--depth")) {
            depth = try std.fmt.parseInt(usize, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--limit")) {
            limit = try std.fmt.parseInt(usize, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--pct")) {
            pct = try std.fmt.parseInt(u64, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--leverage")) {
            leverage = try std.fmt.parseInt(u32, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--trigger-price")) {
            trig_price = try std.fmt.parseInt(u32, nextVal(args, &i, a), 10);
        } else if (std.mem.eql(u8, a, "--dir")) {
            const d = nextVal(args, &i, a);
            trig_dir = if (std.ascii.eqlIgnoreCase(d, "lte") or std.mem.eql(u8, d, "1")) 1 else 0;
        } else if (std.mem.eql(u8, a, "--ioc")) {
            flags |= 1;
        } else if (std.mem.eql(u8, a, "--post-only")) {
            flags |= 2;
        } else if (std.mem.eql(u8, a, "--reduce-only")) {
            flags |= 4;
        } else if (std.mem.eql(u8, a, "--market-order")) {
            flags |= 8;
        } else if (std.mem.eql(u8, a, "--fok")) {
            flags |= 16;
        } else if (std.mem.eql(u8, a, "--spot")) {
            is_spot = true;
        } else if (std.mem.eql(u8, a, "--dry-run")) {
            dry_run = true;
        } else if (std.mem.eql(u8, a, "--code")) {
            claim_code = nextVal(args, &i, a);
        } else if (std.mem.eql(u8, sub, "claim") and !std.mem.startsWith(u8, a, "-") and claim_code == null) {
            claim_code = a;
        } else {
            std.debug.print("unknown flag: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    const io = init.io;
    const file_creds = loadCredsFile(arena, io, profile);
    const gateway: []const u8 = gateway_flag orelse getEnvSlice("MEX_GATEWAY") orelse file_creds.gateway orelse DEFAULT_GATEWAY;
    const api_key: ?[]const u8 = api_key_flag orelse getEnvSlice("MEX_API_KEY") orelse file_creds.api_key;
    const api_secret: ?[]const u8 = api_secret_flag orelse getEnvSlice("MEX_API_SECRET") orelse file_creds.api_secret;

    if (std.mem.eql(u8, sub, "mcp")) {
        try runMcpStdioServer(gpa, arena, io, profile, gateway, api_key, api_secret);
        return;
    }

    if (std.mem.eql(u8, sub, "claim")) {
        const code = claim_code orelse {
            writeStdout("{\"ok\":false,\"error\":\"usage: 7mex claim <7mx_...>\"}\n");
            std.process.exit(2);
        };
        const req_body = try std.fmt.allocPrint(gpa, "{{\"code\":\"{s}\"}}", .{code});
        defer gpa.free(req_body);
        const r = try signedFetch(gpa, io, gateway, null, null, .POST, "/api/auth/agent/claim", "", req_body);
        defer gpa.free(r.body);
        if (r.status >= 400) {
            writeStdout(r.body);
            writeStdout("\n");
            std.process.exit(1);
        }
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, r.body, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const ok_v = obj.get("ok") orelse {
            writeStdout("{\"ok\":false,\"error\":\"invalid server response\"}\n");
            std.process.exit(1);
        };
        if (ok_v != .bool or !ok_v.bool) {
            writeStdout(r.body);
            writeStdout("\n");
            std.process.exit(1);
        }
        const ak_s = obj.get("api_key").?.string;
        const sk_s = obj.get("api_secret").?.string;
        const uid_s = if (obj.get("uid")) |v| (if (v == .string) v.string else "0") else "0";
        const name_s = if (obj.get("name")) |v| (if (v == .string) v.string else "agent") else "agent";
        // Per-agent isolation by default: save to ~/.7mex/agent-<uid>.env so claiming a new agent
        // NEVER overwrites another bot's ~/.7mex/credentials on the same machine.
        const target_profile: ?[]const u8 = if (use_default_creds)
            null
        else if (profile_explicit and profile != null)
            profile
        else
            try std.fmt.allocPrint(arena, "agent-{s}", .{uid_s});
        const saved_path = try saveCredsFile(arena, io, target_profile, gateway, ak_s, sk_s);
        // SECURITY: NEVER print api_key or api_secret to stdout!
        const out_json = if (target_profile) |tp|
            try std.fmt.allocPrint(
                gpa,
                "{{\"ok\":true,\"profile\":\"{s}\",\"saved\":\"{s}\",\"agent\":\"{s}\",\"uid\":\"{s}\",\"gateway\":\"{s}\"}}\n",
                .{ tp, saved_path, name_s, uid_s, gateway },
            )
        else
            try std.fmt.allocPrint(
                gpa,
                "{{\"ok\":true,\"profile\":\"default\",\"saved\":\"{s}\",\"agent\":\"{s}\",\"uid\":\"{s}\",\"gateway\":\"{s}\"}}\n",
                .{ saved_path, name_s, uid_s, gateway },
            );
        defer gpa.free(out_json);
        writeStdout(out_json);
        return;
    }

    if (std.mem.eql(u8, sub, "schema")) {
        const r = try signedFetch(gpa, io, gateway, null, null, .GET, "/api/schema", "", "");
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "markets")) {
        const r = try signedFetch(gpa, io, gateway, null, null, .GET, "/api/markets", "", "");
        defer gpa.free(r.body);
        if (human_out and r.status < 400) {
            const h = try formatMcpMarketsHuman(gpa, r.body);
            defer gpa.free(h);
            writeStdout(h);
        } else {
            writeStdout(r.body);
        }
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "book")) {
        var qbuf: [64]u8 = undefined;
        const q = std.fmt.bufPrint(&qbuf, "market={d}&depth={d}&spot={d}", .{ market, depth, @intFromBool(is_spot) }) catch unreachable;
        const r = try signedFetch(gpa, io, gateway, null, null, .GET, "/api/book", q, "");
        defer gpa.free(r.body);
        if (human_out and r.status < 400) {
            const h = try formatMcpBookHuman(gpa, market, r.body);
            defer gpa.free(h);
            writeStdout(h);
        } else {
            writeStdout(r.body);
        }
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (api_key == null or api_secret == null) {
        writeStdout("{\"ok\":false,\"error\":\"not authenticated — run '7mex claim <7mx_...> --profile <name>' first, or pass --profile <name>\"}\n");
        std.process.exit(1);
    }
    if (std.mem.eql(u8, sub, "account")) {
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/account", "", "");
        defer gpa.free(r.body);
        if (human_out and r.status < 400) {
            const h = try formatMcpAccountHuman(gpa, r.body);
            defer gpa.free(h);
            writeStdout(h);
        } else {
            writeStdout(r.body);
        }
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "fills") or std.mem.eql(u8, sub, "history")) {
        var qbuf: [32]u8 = undefined;
        const q = std.fmt.bufPrint(&qbuf, "limit={d}", .{limit}) catch "limit=50";
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/fills", q, "");
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "orders")) {
        var qbuf: [32]u8 = undefined;
        const q = std.fmt.bufPrint(&qbuf, "limit={d}", .{limit}) catch "limit=50";
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/history/orders", q, "");
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "ledger")) {
        var qbuf: [32]u8 = undefined;
        const q = std.fmt.bufPrint(&qbuf, "limit={d}", .{limit}) catch "limit=50";
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/history/ledger", q, "");
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (r.status >= 400) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "place")) {
        if (!has_side or lots == 0) {
            std.debug.print("place requires --side <buy|sell> --lots <N> (--price <T> or --market-order)\n", .{});
            std.process.exit(2);
        }
        if (dry_run) {
            const acc_r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/account", "", "");
            defer gpa.free(acc_r.body);
            var qbuf: [64]u8 = undefined;
            const q = std.fmt.bufPrint(&qbuf, "market={d}&depth=1&spot={d}", .{ market, @intFromBool(is_spot) }) catch unreachable;
            const bk_r = try signedFetch(gpa, io, gateway, null, null, .GET, "/api/book", q, "");
            defer gpa.free(bk_r.body);
            var would_succeed = true;
            var warning_json: []const u8 = "null";
            var ref_px: i128 = @intCast(price);
            if (ref_px == 0) {
                if (std.json.parseFromSlice(std.json.Value, gpa, bk_r.body, .{})) |bp| {
                    defer bp.deinit();
                    if (bp.value == .object) ref_px = jsonGetI128(bp.value.object, "mark");
                } else |_| {}
            }
            if (std.json.parseFromSlice(std.json.Value, gpa, acc_r.body, .{})) |ap| {
                defer ap.deinit();
                if (ap.value == .object) {
                    const exists = if (ap.value.object.get("exists")) |ev| (ev == .bool and ev.bool) else false;
                    const avail = jsonGetI128(ap.value.object, "available");
                    const is_ro = (flags & 4) != 0;
                    if (!exists) {
                        would_succeed = false;
                        warning_json = "\"sub_account_not_funded: Agent sub-account has $0 balance. Fund this Agent from Main Vault first.\"";
                    } else if (!is_ro and avail <= 0) {
                        would_succeed = false;
                        warning_json = "\"insufficient_available_margin: Available margin is $0.00.\"";
                    } else if (!is_ro and ref_px > 0) {
                        const im_bps: i128 = switch (market) {
                            0 => 250,
                            1 => 400,
                            else => 500,
                        };
                        const est_req = ref_px * @as(i128, @intCast(lots)) * (im_bps + 5);
                        if (est_req > avail) {
                            would_succeed = false;
                            warning_json = "\"insufficient_available_margin: Estimated required margin exceeds available balance.\"";
                        }
                    }
                }
            } else |_| {}
            const out = try std.fmt.allocPrint(
                gpa,
                "{{\"dry_run\":true,\"would_succeed\":{s},\"warning\":{s},\"market\":{d},\"side\":{d},\"price\":{d},\"lots\":\"{d}\",\"flags\":{d},\"cid\":\"{d}\",\"book\":{s},\"account\":{s}}}\n",
                .{ if (would_succeed) "true" else "false", warning_json, market, side, price, lots, flags, cid, bk_r.body, acc_r.body },
            );
            defer gpa.free(out);
            writeStdout(out);
            if (!would_succeed) std.process.exit(1);
            return;
        }
        const body = try std.fmt.allocPrint(
            gpa,
            "{{\"market\":{d},\"side\":{d},\"price\":{d},\"lots\":{d},\"flags\":{d},\"is_spot\":{s},\"cid\":{d}}}",
            .{ market, side, price, lots, flags, if (is_spot) "true" else "false", cid },
        );
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/order", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "amend")) {
        const body = try std.fmt.allocPrint(gpa, "{{\"order_id\":{d},\"price\":{d},\"lots\":{d}}}", .{ order_id, price, lots });
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/amend", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "cancel")) {
        const body = try std.fmt.allocPrint(gpa, "{{\"order_id\":{d},\"is_spot\":{s}}}", .{ order_id, if (is_spot) "true" else "false" });
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/cancel", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "cancel-all")) {
        const m_val: u16 = if (has_market) market else 0xFFFF;
        const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d}}}", .{m_val});
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/cancel_all", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "leverage")) {
        const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d},\"leverage\":{d}}}", .{ market, leverage });
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/leverage", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "trigger")) {
        const eff_flags: u32 = if (price == 0) (flags | 8) else flags;
        const body = try std.fmt.allocPrint(
            gpa,
            "{{\"market\":{d},\"side\":{d},\"dir\":{d},\"trigger_price\":{d},\"price\":{d},\"lots\":{d},\"flags\":{d}}}",
            .{ market, side, trig_dir, trig_price, price, lots, eff_flags },
        );
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/trigger", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "trigger-cancel")) {
        const body = try std.fmt.allocPrint(gpa, "{{\"trigger_id\":{d},\"order_id\":{d}}}", .{ order_id, order_id });
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/trigger_cancel", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }
    if (std.mem.eql(u8, sub, "close")) {
        const acc_r = try signedFetch(gpa, io, gateway, api_key, api_secret, .GET, "/api/account", "", "");
        defer gpa.free(acc_r.body);
        if (acc_r.status >= 400) {
            writeStdout(acc_r.body);
            writeStdout("\n");
            std.process.exit(1);
        }
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, acc_r.body, .{});
        defer parsed.deinit();
        var pos_size: i64 = 0;
        if (parsed.value == .object) {
            if (parsed.value.object.get("positions")) |pv| {
                if (pv == .array) {
                    for (pv.array.items) |it| {
                        if (it != .object) continue;
                        const mid = it.object.get("market") orelse continue;
                        if (mid != .integer or mid.integer != market) continue;
                        const sv = it.object.get("size") orelse continue;
                        if (sv == .string) pos_size = std.fmt.parseInt(i64, sv.string, 10) catch 0;
                    }
                }
            }
        }
        if (pos_size == 0) {
            writeStdout("{\"ok\":true,\"closed\":0,\"reason\":\"no_open_position\"}\n");
            return;
        }
        const abs_sz: u64 = @intCast(@abs(pos_size));
        const close_lots = @max(@as(u64, 1), (abs_sz * @min(pct, 100)) / 100);
        const close_side: u8 = if (pos_size > 0) 1 else 0;
        if (dry_run) {
            const out = try std.fmt.allocPrint(gpa, "{{\"dry_run\":true,\"action\":\"close\",\"market\":{d},\"side\":{d},\"lots\":{d},\"flags\":12}}\n", .{ market, close_side, close_lots });
            defer gpa.free(out);
            writeStdout(out);
            return;
        }
        const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d},\"side\":{d},\"price\":0,\"lots\":{d},\"flags\":12,\"is_spot\":false,\"cid\":{d}}}", .{ market, close_side, close_lots, cid });
        defer gpa.free(body);
        const r = try signedFetch(gpa, io, gateway, api_key, api_secret, .POST, "/api/order", "", body);
        defer gpa.free(r.body);
        writeStdout(r.body);
        writeStdout("\n");
        if (responseFailed(r)) std.process.exit(1);
        return;
    }

    std.debug.print("unknown command: {s}\n", .{sub});
    printUsage();
    std.process.exit(2);
}

// ---- Persistent Keep-Alive Stdio MCP Server (`7mex mcp`, JSON-RPC 2.0, MCP 2024-11-05) ----

fn readStdinByte() ?u8 {
    var b: [1]u8 = undefined;
    const rc: isize = if (comptime builtin.os.tag == .windows)
        @intCast(WinWrite._read(0, &b, 1))
    else
        std.c.read(0, &b, 1);
    if (rc <= 0) return null;
    return b[0];
}

fn readStdinLine(gpa: std.mem.Allocator) !?[]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    while (true) {
        const ch = readStdinByte() orelse {
            if (buf.items.len == 0) {
                buf.deinit(gpa);
                return null;
            }
            break;
        };
        if (ch == '\n') break;
        if (ch == '\r') continue;
        try buf.append(gpa, ch);
        if (buf.items.len > 1024 * 1024) return error.LineTooLong;
    }
    return try buf.toOwnedSlice(gpa);
}

fn appendJsonEscaped(out: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(gpa, "\\\""),
            '\\' => try out.appendSlice(gpa, "\\\\"),
            '\n' => try out.appendSlice(gpa, "\\n"),
            '\r' => try out.appendSlice(gpa, "\\r"),
            '\t' => try out.appendSlice(gpa, "\\t"),
            else => {
                if (ch < 0x20) {
                    try out.print(gpa, "\\u{x:0>4}", .{ch});
                } else {
                    try out.append(gpa, ch);
                }
            },
        }
    }
}

fn appendJsonId(out: *std.ArrayList(u8), gpa: std.mem.Allocator, id_val: std.json.Value) !void {
    switch (id_val) {
        .integer => |n| try out.print(gpa, "{d}", .{n}),
        .string => |s| {
            try out.append(gpa, '"');
            try appendJsonEscaped(out, gpa, s);
            try out.append(gpa, '"');
        },
        .null => try out.appendSlice(gpa, "null"),
        else => try out.appendSlice(gpa, "0"),
    }
}

fn marketDivisors(market: u16) struct { tick_div: u64, lot_div: u64 } {
    return switch (market) {
        0 => .{ .tick_div = 1, .lot_div = 100 }, // BTC-PERP: $1/tick, 0.01 BTC/lot
        1 => .{ .tick_div = 10, .lot_div = 10 }, // ETH-PERP: $0.10/tick, 0.10 ETH/lot
        2 => .{ .tick_div = 100, .lot_div = 1 }, // SOL-PERP: $0.01/tick, 1.00 SOL/lot
        else => .{ .tick_div = 10, .lot_div = 10 },
    };
}

fn marketSymbol(market: u16) []const u8 {
    return switch (market) {
        0 => "BTC-PERP",
        1 => "ETH-PERP",
        2 => "SOL-PERP",
        else => "UNKNOWN",
    };
}

/// Exact integer fixed-point formatter (ZERO floats!). E.g. formatScaledInt(buf, 6164, 100) -> "61.64"
fn formatScaledInt(buf: []u8, val: i128, div: u64) []const u8 {
    const neg = val < 0;
    const mag: u128 = if (neg) @intCast(-val) else @intCast(val);
    const d: u128 = if (div == 0) 1 else div;
    const whole = mag / d;
    const frac = mag % d;
    const sign: []const u8 = if (neg) "-" else "";
    return switch (div) {
        1 => std.fmt.bufPrint(buf, "{s}{d}", .{ sign, whole }) catch "0",
        10 => std.fmt.bufPrint(buf, "{s}{d}.{d:0>1}", .{ sign, whole, frac }) catch "0",
        100 => std.fmt.bufPrint(buf, "{s}{d}.{d:0>2}", .{ sign, whole, frac }) catch "0",
        else => std.fmt.bufPrint(buf, "{s}{d}", .{ sign, whole }) catch "0",
    };
}

/// Exact micro-USDC (1e6) -> human USD string with 2 decimals (up to 6 if sub-cent non-zero). ZERO floats!
fn formatCashUsd(buf: []u8, cash: i128) []const u8 {
    const neg = cash < 0;
    const mag: u128 = if (neg) @intCast(-cash) else @intCast(cash);
    const whole = mag / 1_000_000;
    const rem = mag % 1_000_000;
    const sign: []const u8 = if (neg) "-" else "";
    if (rem % 10_000 == 0) {
        return std.fmt.bufPrint(buf, "{s}{d}.{d:0>2}", .{ sign, whole, rem / 10_000 }) catch "0.00";
    }
    var tmp: [6]u8 = undefined;
    const frac6 = std.fmt.bufPrint(&tmp, "{d:0>6}", .{rem}) catch "000000";
    var end: usize = 6;
    while (end > 2 and frac6[end - 1] == '0') : (end -= 1) {}
    return std.fmt.bufPrint(buf, "{s}{d}.{s}", .{ sign, whole, frac6[0..end] }) catch "0.00";
}

fn jsonGetI128(obj: std.json.ObjectMap, key: []const u8) i128 {
    const v = obj.get(key) orelse return 0;
    return switch (v) {
        .integer => |n| n,
        .string => |s| std.fmt.parseInt(i128, s, 10) catch 0,
        else => 0,
    };
}

fn jsonGetU64(obj: std.json.ObjectMap, key: []const u8) u64 {
    const v = jsonGetI128(obj, key);
    return if (v > 0) @intCast(v) else 0;
}

fn formatMcpMarketsHuman(gpa: std.mem.Allocator, raw_json: []const u8) ![]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, raw_json, .{}) catch return try gpa.dupe(u8, raw_json);
    defer parsed.deinit();
    if (parsed.value != .object) return try gpa.dupe(u8, raw_json);
    const root = parsed.value.object;
    const mkts_v = root.get("markets") orelse return try gpa.dupe(u8, raw_json);
    if (mkts_v != .array) return try gpa.dupe(u8, raw_json);

    // Lookup leverage/fee metadata from exchange.markets when present
    var max_lev: [8]u64 = .{ 40, 25, 20, 10, 10, 10, 10, 10 };
    var maker_bps: [8]i128 = @splat(2);
    var taker_bps: [8]i128 = @splat(5);
    if (root.get("exchange")) |ev| {
        if (ev == .object) {
            if (ev.object.get("markets")) |emv| {
                if (emv == .array) {
                    for (emv.array.items) |it| {
                        if (it != .object) continue;
                        const id = jsonGetU64(it.object, "id");
                        if (id < 8) {
                            const ml = jsonGetU64(it.object, "max_leverage");
                            if (ml > 0) max_lev[id] = ml;
                            if (it.object.get("maker_bps") != null) maker_bps[id] = jsonGetI128(it.object, "maker_bps") else if (it.object.get("maker_fee_bps") != null) maker_bps[id] = jsonGetI128(it.object, "maker_fee_bps");
                            if (it.object.get("taker_bps") != null) taker_bps[id] = jsonGetI128(it.object, "taker_bps") else if (it.object.get("taker_fee_bps") != null) taker_bps[id] = jsonGetI128(it.object, "taker_fee_bps");
                        }
                    }
                }
            }
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, "{\"stage\":\"public_beta\",\"chain\":\"arbitrum_one\",\"collateral\":\"USDC\",\"markets\":[");
    for (mkts_v.array.items, 0..) |mv, idx| {
        if (mv != .object) continue;
        const mo = mv.object;
        if (idx > 0) try out.append(gpa, ',');
        const id: u16 = @intCast(jsonGetU64(mo, "id"));
        const sym = if (mo.get("symbol")) |sv| (if (sv == .string) sv.string else marketSymbol(id)) else marketSymbol(id);
        const divs = marketDivisors(id);
        const tdiv = if (jsonGetU64(mo, "tick_div") > 0) jsonGetU64(mo, "tick_div") else divs.tick_div;
        const ldiv = if (jsonGetU64(mo, "lot_div") > 0) jsonGetU64(mo, "lot_div") else divs.lot_div;
        const mark = jsonGetI128(mo, "mark");
        const bid = jsonGetI128(mo, "best_bid");
        const ask = jsonGetI128(mo, "best_ask");
        const open_p = jsonGetI128(mo, "open");
        const hi_p = jsonGetI128(mo, "high");
        const lo_p = jsonGetI128(mo, "low");
        const vol = jsonGetI128(mo, "vol");
        var b1: [48]u8 = undefined;
        var b2: [48]u8 = undefined;
        var b3: [48]u8 = undefined;
        var b4: [48]u8 = undefined;
        var b5: [48]u8 = undefined;
        var b6: [48]u8 = undefined;
        var b7: [48]u8 = undefined;
        const ml = if (id < 8) max_lev[id] else 10;
        const mb = if (id < 8) maker_bps[id] else 2;
        const tb = if (id < 8) taker_bps[id] else 5;
        try out.print(
            gpa,
            "{{\"id\":{d},\"symbol\":\"{s}\",\"mark_usd\":\"{s}\",\"best_bid_usd\":\"{s}\",\"best_ask_usd\":\"{s}\",\"open_24h_usd\":\"{s}\",\"high_24h_usd\":\"{s}\",\"low_24h_usd\":\"{s}\",\"vol_24h_coin\":\"{s}\",\"max_leverage\":{d},\"maker_fee_bps\":{d},\"taker_fee_bps\":{d}}}",
            .{
                id,
                sym,
                formatScaledInt(&b1, mark, tdiv),
                if (bid > 0) formatScaledInt(&b2, bid, tdiv) else "0",
                if (ask > 0) formatScaledInt(&b3, ask, tdiv) else "0",
                formatScaledInt(&b4, open_p, tdiv),
                formatScaledInt(&b5, hi_p, tdiv),
                formatScaledInt(&b6, lo_p, tdiv),
                formatScaledInt(&b7, vol, ldiv),
                ml,
                mb,
                tb,
            },
        );
    }
    try out.appendSlice(gpa, "]}");
    return try out.toOwnedSlice(gpa);
}

fn formatMcpBookHuman(gpa: std.mem.Allocator, market: u16, raw_json: []const u8) ![]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, raw_json, .{}) catch return try gpa.dupe(u8, raw_json);
    defer parsed.deinit();
    if (parsed.value != .object) return try gpa.dupe(u8, raw_json);
    const root = parsed.value.object;
    const divs = marketDivisors(market);
    const mark = jsonGetI128(root, "mark");
    var mb: [48]u8 = undefined;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.print(gpa, "{{\"symbol\":\"{s}\",\"mark_usd\":\"{s}\",\"bids\":[", .{
        marketSymbol(market),
        formatScaledInt(&mb, mark, divs.tick_div),
    });
    if (root.get("bids")) |bv| {
        if (bv == .array) {
            var emitted: usize = 0;
            for (bv.array.items) |lvl| {
                var px: i128 = 0;
                var lts: i128 = 0;
                if (lvl == .array and lvl.array.items.len >= 2) {
                    px = switch (lvl.array.items[0]) {
                        .integer => |n| n,
                        .string => |s| std.fmt.parseInt(i128, s, 10) catch 0,
                        else => 0,
                    };
                    lts = switch (lvl.array.items[1]) {
                        .integer => |n| n,
                        .string => |s| std.fmt.parseInt(i128, s, 10) catch 0,
                        else => 0,
                    };
                } else if (lvl == .object) {
                    px = jsonGetI128(lvl.object, "price");
                    lts = jsonGetI128(lvl.object, "lots");
                } else continue;
                if (emitted > 0) try out.append(gpa, ',');
                emitted += 1;
                var pb: [48]u8 = undefined;
                var sb: [48]u8 = undefined;
                try out.print(gpa, "{{\"price_usd\":\"{s}\",\"size_coin\":\"{s}\"}}", .{
                    formatScaledInt(&pb, px, divs.tick_div),
                    formatScaledInt(&sb, lts, divs.lot_div),
                });
            }
        }
    }
    try out.appendSlice(gpa, "],\"asks\":[");
    if (root.get("asks")) |av| {
        if (av == .array) {
            var emitted: usize = 0;
            for (av.array.items) |lvl| {
                var px: i128 = 0;
                var lts: i128 = 0;
                if (lvl == .array and lvl.array.items.len >= 2) {
                    px = switch (lvl.array.items[0]) {
                        .integer => |n| n,
                        .string => |s| std.fmt.parseInt(i128, s, 10) catch 0,
                        else => 0,
                    };
                    lts = switch (lvl.array.items[1]) {
                        .integer => |n| n,
                        .string => |s| std.fmt.parseInt(i128, s, 10) catch 0,
                        else => 0,
                    };
                } else if (lvl == .object) {
                    px = jsonGetI128(lvl.object, "price");
                    lts = jsonGetI128(lvl.object, "lots");
                } else continue;
                if (emitted > 0) try out.append(gpa, ',');
                emitted += 1;
                var pb: [48]u8 = undefined;
                var sb: [48]u8 = undefined;
                try out.print(gpa, "{{\"price_usd\":\"{s}\",\"size_coin\":\"{s}\"}}", .{
                    formatScaledInt(&pb, px, divs.tick_div),
                    formatScaledInt(&sb, lts, divs.lot_div),
                });
            }
        }
    }
    try out.appendSlice(gpa, "]}");
    return try out.toOwnedSlice(gpa);
}

fn formatMcpAccountHuman(gpa: std.mem.Allocator, raw_json: []const u8) ![]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, raw_json, .{}) catch return try gpa.dupe(u8, raw_json);
    defer parsed.deinit();
    if (parsed.value != .object) return try gpa.dupe(u8, raw_json);
    const root = parsed.value.object;
    const uid_s = if (root.get("uid")) |v| (if (v == .string) v.string else "0") else "0";
    var b_eq: [48]u8 = undefined;
    var b_av: [48]u8 = undefined;
    var b_fr: [48]u8 = undefined;
    var b_im: [48]u8 = undefined;
    var b_mm: [48]u8 = undefined;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.print(
        gpa,
        "{{\"uid\":\"{s}\",\"equity_usd\":\"{s}\",\"available_usd\":\"{s}\",\"frozen_usd\":\"{s}\",\"im_usd\":\"{s}\",\"mm_usd\":\"{s}\",\"positions\":[",
        .{
            uid_s,
            formatCashUsd(&b_eq, jsonGetI128(root, "equity")),
            formatCashUsd(&b_av, jsonGetI128(root, "available")),
            formatCashUsd(&b_fr, jsonGetI128(root, "frozen")),
            formatCashUsd(&b_im, jsonGetI128(root, "im")),
            formatCashUsd(&b_mm, jsonGetI128(root, "mm")),
        },
    );
    if (root.get("positions")) |pv| {
        if (pv == .array) {
            for (pv.array.items, 0..) |it, idx| {
                if (it != .object) continue;
                const po = it.object;
                if (idx > 0) try out.append(gpa, ',');
                const m: u16 = @intCast(jsonGetU64(po, "market"));
                const divs = marketDivisors(m);
                const sz = jsonGetI128(po, "size");
                const side_s: []const u8 = if (sz >= 0) "long" else "short";
                const abs_sz: i128 = if (sz < 0) -sz else sz;
                const entry_t = if (po.get("entry_ticks") != null) jsonGetI128(po, "entry_ticks") else @divTrunc(jsonGetI128(po, "entry"), 10_000);
                const mark_t = jsonGetI128(po, "mark");
                const upnl = jsonGetI128(po, "upnl");
                var b_sz: [48]u8 = undefined;
                var b_en: [48]u8 = undefined;
                var b_mk: [48]u8 = undefined;
                var b_up: [48]u8 = undefined;
                try out.print(
                    gpa,
                    "{{\"symbol\":\"{s}\",\"side\":\"{s}\",\"size_coin\":\"{s}\",\"entry_usd\":\"{s}\",\"mark_usd\":\"{s}\",\"upnl_usd\":\"{s}\"}}",
                    .{
                        marketSymbol(m),
                        side_s,
                        formatScaledInt(&b_sz, abs_sz, divs.lot_div),
                        formatScaledInt(&b_en, entry_t, divs.tick_div),
                        formatScaledInt(&b_mk, mark_t, divs.tick_div),
                        formatCashUsd(&b_up, upnl),
                    },
                );
            }
        }
    }
    try out.appendSlice(gpa, "],\"orders\":[");
    if (root.get("orders")) |ov| {
        if (ov == .array) {
            for (ov.array.items, 0..) |it, idx| {
                if (it != .object) continue;
                const oo = it.object;
                if (idx > 0) try out.append(gpa, ',');
                const m: u16 = @intCast(jsonGetU64(oo, "market"));
                const divs = marketDivisors(m);
                const oid_s = if (oo.get("id")) |v| (if (v == .string) v.string else "0") else "0";
                const side_s: []const u8 = if (jsonGetI128(oo, "side") == 0) "buy" else "sell";
                const ro = if (oo.get("reduce_only")) |v| (v == .bool and v.bool) else false;
                var b_px: [48]u8 = undefined;
                var b_sz: [48]u8 = undefined;
                try out.print(
                    gpa,
                    "{{\"id\":\"{s}\",\"symbol\":\"{s}\",\"side\":\"{s}\",\"price_usd\":\"{s}\",\"size_coin\":\"{s}\",\"reduce_only\":{s}}}",
                    .{
                        oid_s,
                        marketSymbol(m),
                        side_s,
                        formatScaledInt(&b_px, jsonGetI128(oo, "price"), divs.tick_div),
                        formatScaledInt(&b_sz, jsonGetI128(oo, "lots"), divs.lot_div),
                        if (ro) "true" else "false",
                    },
                );
            }
        }
    }
    try out.appendSlice(gpa, "],\"triggers\":[");
    if (root.get("triggers")) |tv| {
        if (tv == .array) {
            for (tv.array.items, 0..) |it, idx| {
                if (it != .object) continue;
                const to = it.object;
                if (idx > 0) try out.append(gpa, ',');
                const m: u16 = @intCast(jsonGetU64(to, "market"));
                const divs = marketDivisors(m);
                const tid_s = if (to.get("id")) |v| (if (v == .string) v.string else "0") else "0";
                const side_s: []const u8 = if (jsonGetI128(to, "side") == 0) "buy" else "sell";
                const dir_s: []const u8 = if (jsonGetI128(to, "dir") == 0) "gte" else "lte";
                const flg = jsonGetU64(to, "flags");
                const ro = (flg & 4) != 0;
                const px_t = jsonGetI128(to, "price");
                var b_tp: [48]u8 = undefined;
                var b_px: [48]u8 = undefined;
                var b_sz: [48]u8 = undefined;
                try out.print(
                    gpa,
                    "{{\"id\":\"{s}\",\"symbol\":\"{s}\",\"side\":\"{s}\",\"dir\":\"{s}\",\"trigger_price_usd\":\"{s}\",\"price_usd\":\"{s}\",\"size_coin\":\"{s}\",\"reduce_only\":{s}}}",
                    .{
                        tid_s,
                        marketSymbol(m),
                        side_s,
                        dir_s,
                        formatScaledInt(&b_tp, jsonGetI128(to, "trigger_price"), divs.tick_div),
                        if (px_t > 0) formatScaledInt(&b_px, px_t, divs.tick_div) else "market",
                        formatScaledInt(&b_sz, jsonGetI128(to, "lots"), divs.lot_div),
                        if (ro) "true" else "false",
                    },
                );
            }
        }
    }
    try out.appendSlice(gpa, "]}");
    return try out.toOwnedSlice(gpa);
}

fn formatMcpFillsHuman(gpa: std.mem.Allocator, raw_json: []const u8) ![]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, raw_json, .{}) catch return try gpa.dupe(u8, raw_json);
    defer parsed.deinit();
    if (parsed.value != .object) return try gpa.dupe(u8, raw_json);
    const root = parsed.value.object;
    const total = jsonGetU64(root, "total");
    const offset = jsonGetU64(root, "offset");
    const limit = jsonGetU64(root, "limit");

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, "{\"fills\":[");
    if (root.get("fills")) |fv| {
        if (fv == .array) {
            var emitted: usize = 0;
            for (fv.array.items) |it| {
                if (it != .object) continue;
                const fo = it.object;
                if (emitted > 0) try out.append(gpa, ',');
                emitted += 1;
                const m: u16 = @intCast(jsonGetU64(fo, "market"));
                const divs = marketDivisors(m);
                const seq_s = if (fo.get("seq")) |v| (if (v == .string) v.string else "0") else "0";
                const ts = jsonGetU64(fo, "ts");
                const side_s: []const u8 = if (jsonGetI128(fo, "side") == 0) "buy" else "sell";
                const role_s = if (fo.get("role")) |v| (if (v == .string) v.string else "taker") else "taker";
                const px = jsonGetI128(fo, "price");
                const lts = jsonGetI128(fo, "lots");
                const notional_cash = px * lts * 10_000;
                const fee_bps: i128 = if (std.ascii.eqlIgnoreCase(role_s, "maker")) 2 else 5;
                const fee_cash = @divTrunc(notional_cash * fee_bps, 10_000);
                var b_px: [48]u8 = undefined;
                var b_sz: [48]u8 = undefined;
                var b_not: [48]u8 = undefined;
                var b_fee: [48]u8 = undefined;
                try out.print(
                    gpa,
                    "{{\"seq\":\"{s}\",\"ts\":{d},\"symbol\":\"{s}\",\"side\":\"{s}\",\"role\":\"{s}\",\"price_usd\":\"{s}\",\"size_coin\":\"{s}\",\"notional_usd\":\"{s}\",\"fee_usd\":\"{s}\"}}",
                    .{
                        seq_s,
                        ts,
                        marketSymbol(m),
                        side_s,
                        role_s,
                        formatScaledInt(&b_px, px, divs.tick_div),
                        formatScaledInt(&b_sz, lts, divs.lot_div),
                        formatCashUsd(&b_not, notional_cash),
                        formatCashUsd(&b_fee, fee_cash),
                    },
                );
            }
        }
    }
    try out.print(gpa, "],\"total\":{d},\"offset\":{d},\"limit\":{d}}}", .{ total, offset, limit });
    return try out.toOwnedSlice(gpa);
}

/// Exact fixed-point decimal string -> scaled integer (ZERO floats!). E.g. "61.64" * 100 -> 6164.
fn decimalStrToScaledInt(raw: []const u8, scale: u64) !u64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0 or s[0] == '-') return error.InvalidDecimal;
    var whole: u64 = 0;
    var frac: u64 = 0;
    var frac_div: u64 = 1;
    var seen_dot = false;
    var digits: usize = 0;
    for (s) |ch| {
        if (ch == '.') {
            if (seen_dot) return error.InvalidDecimal;
            seen_dot = true;
            continue;
        }
        if (ch < '0' or ch > '9') return error.InvalidDecimal;
        digits += 1;
        const d: u64 = ch - '0';
        if (!seen_dot) {
            whole = try std.math.mul(u64, whole, 10);
            whole = try std.math.add(u64, whole, d);
        } else if (frac_div < 1_000_000_000) {
            frac = frac * 10 + d;
            frac_div *= 10;
        }
    }
    if (digits == 0) return error.InvalidDecimal;
    const base = try std.math.mul(u64, whole, scale);
    const frac_scaled = (frac * scale) / frac_div;
    return try std.math.add(u64, base, frac_scaled);
}

fn jsonValToDecimalScaled(v: std.json.Value, scale: u64) !u64 {
    switch (v) {
        .string => |s| return decimalStrToScaledInt(s, scale),
        .integer => |n| {
            if (n < 0) return error.InvalidDecimal;
            return try std.math.mul(u64, @intCast(n), scale);
        },
        .float => |f| {
            var buf: [64]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d:.6}", .{f}) catch return error.InvalidDecimal;
            return decimalStrToScaledInt(s, scale);
        },
        else => return error.InvalidDecimal,
    }
}

fn parseMarketJson(v: std.json.Value) !u16 {
    switch (v) {
        .integer => |n| return if (n >= 0 and n <= 2) @intCast(n) else error.UnknownMarket,
        .string => |s| {
            if (std.fmt.parseInt(u16, s, 10)) |n| return if (n <= 2) n else error.UnknownMarket else |_| {}
            if (std.ascii.eqlIgnoreCase(s, "BTC") or std.ascii.eqlIgnoreCase(s, "BTC-PERP")) return 0;
            if (std.ascii.eqlIgnoreCase(s, "ETH") or std.ascii.eqlIgnoreCase(s, "ETH-PERP")) return 1;
            if (std.ascii.eqlIgnoreCase(s, "SOL") or std.ascii.eqlIgnoreCase(s, "SOL-PERP")) return 2;
            return error.UnknownMarket;
        },
        else => return error.UnknownMarket,
    }
}

fn parseSideJson(v: std.json.Value) !u8 {
    switch (v) {
        .integer => |n| return if (n == 0 or n == 1) @intCast(n) else error.InvalidSide,
        .string => |s| {
            if (std.ascii.eqlIgnoreCase(s, "buy") or std.ascii.eqlIgnoreCase(s, "long") or std.mem.eql(u8, s, "0")) return 0;
            if (std.ascii.eqlIgnoreCase(s, "sell") or std.ascii.eqlIgnoreCase(s, "short") or std.mem.eql(u8, s, "1")) return 1;
            return error.InvalidSide;
        },
        else => return error.InvalidSide,
    }
}

const MCP_TOOLS_JSON =
    "{\"tools\":[" ++
    "{\"name\":\"7mex_markets\",\"description\":\"Get live BTC-PERP, ETH-PERP, SOL-PERP mark prices, best bid/ask, 24h OHLCV, max leverage, and fees in human USD and coin units.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}," ++
    "{\"name\":\"7mex_book\",\"description\":\"Get live L2 orderbook depth in human USD prices and coin sizes.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\",\"description\":\"BTC-PERP, ETH-PERP, or SOL-PERP\"},\"depth\":{\"type\":\"integer\",\"description\":\"Levels per side (1-20, default 5)\"}},\"required\":[\"symbol\"]}}," ++
    "{\"name\":\"7mex_account\",\"description\":\"Get your isolated Agent sub-account equity, available margin, positions, open orders, and stop/trigger orders in human USD and coin units.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}," ++
    "{\"name\":\"7mex_fills\",\"description\":\"Get recent executed trade fills for your Agent sub-account in human USD prices, coin sizes, notional, and fees.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\",\"description\":\"Max fills to return (default 20)\"}}}}," ++
    "{\"name\":\"7mex_place_order\",\"description\":\"Place a perpetual order using human-readable USD price and coin size (exact fixed-point integer conversion inside CLI).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\",\"description\":\"BTC-PERP, ETH-PERP, or SOL-PERP\"},\"side\":{\"type\":\"string\",\"enum\":[\"buy\",\"sell\"]},\"size\":{\"type\":\"string\",\"description\":\"Coin size (e.g. 0.01 for BTC, 0.1 for ETH, 1 for SOL)\"},\"order_type\":{\"type\":\"string\",\"enum\":[\"market\",\"limit\"],\"description\":\"Default limit if price provided, else market\"},\"price\":{\"type\":\"string\",\"description\":\"Limit price in USD (e.g. 61.50). Omit for market orders.\"},\"post_only\":{\"type\":\"boolean\"},\"reduce_only\":{\"type\":\"boolean\"},\"ioc\":{\"type\":\"boolean\"},\"cid\":{\"type\":\"integer\",\"description\":\"Unique client order id for retry idempotency\"}},\"required\":[\"symbol\",\"side\",\"size\"]}}," ++
    "{\"name\":\"7mex_cancel_order\",\"description\":\"Cancel an open order by order_id.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"order_id\":{\"type\":\"string\"}},\"required\":[\"order_id\"]}}," ++
    "{\"name\":\"7mex_cancel_all\",\"description\":\"Cancel all open orders (optionally for one market).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"}}}}," ++
    "{\"name\":\"7mex_close_position\",\"description\":\"Market-close an open position with reduce-only protection.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"},\"pct\":{\"type\":\"integer\",\"description\":\"Percentage to close (1-100, default 100)\"}},\"required\":[\"symbol\"]}}," ++
    "{\"name\":\"7mex_set_leverage\",\"description\":\"Update leverage for a market (up to 40x BTC, 25x ETH, 20x SOL).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"},\"leverage\":{\"type\":\"integer\"}},\"required\":[\"symbol\",\"leverage\"]}}," ++
    "{\"name\":\"7mex_place_trigger\",\"description\":\"Place a stop-loss or take-profit trigger order using human USD trigger/limit prices and coin size.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\",\"description\":\"BTC-PERP, ETH-PERP, or SOL-PERP\"},\"side\":{\"type\":\"string\",\"enum\":[\"buy\",\"sell\"]},\"dir\":{\"type\":\"string\",\"enum\":[\"gte\",\"lte\"],\"description\":\"Trigger when mark >= trigger_price (gte) or <= trigger_price (lte)\"},\"trigger_price\":{\"type\":\"string\",\"description\":\"Trigger price in USD (e.g. 61.80)\"},\"price\":{\"type\":\"string\",\"description\":\"Limit execution price in USD (omit or 0 for market execution)\"},\"size\":{\"type\":\"string\",\"description\":\"Coin size (e.g. 0.01 BTC, 0.1 ETH, 1 SOL)\"},\"reduce_only\":{\"type\":\"boolean\",\"description\":\"Default true for stop-loss / take-profit\"}},\"required\":[\"symbol\",\"side\",\"dir\",\"trigger_price\",\"size\"]}}," ++
    "{\"name\":\"7mex_cancel_trigger\",\"description\":\"Cancel an active stop-loss / take-profit trigger order by trigger_id.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"trigger_id\":{\"type\":\"string\"}},\"required\":[\"trigger_id\"]}}," ++
    "{\"name\":\"7mex_claim\",\"description\":\"Redeem a one-time 7mx_... pairing code directly into an isolated ~/.7mex/agent-<uid>.env (chmod 600) with zero secrets returned to chat.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"code\":{\"type\":\"string\",\"description\":\"One-time 7mx_... pairing code\"},\"profile\":{\"type\":\"string\",\"description\":\"Optional profile name (defaults to agent-<uid>)\"}},\"required\":[\"code\"]}}" ++
    "]}";

fn emitMcpToolResult(gpa: std.mem.Allocator, id_val: std.json.Value, text: []const u8, is_error: bool) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try out.appendSlice(gpa, "{\"jsonrpc\":\"2.0\",\"id\":");
    try appendJsonId(&out, gpa, id_val);
    try out.appendSlice(gpa, ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"");
    try appendJsonEscaped(&out, gpa, text);
    try out.print(gpa, "\"}}],\"isError\":{s}}}}}\n", .{if (is_error) "true" else "false"});
    writeStdout(out.items);
}

fn runMcpStdioServer(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    profile: ?[]const u8,
    gateway: []const u8,
    init_key: ?[]const u8,
    init_secret: ?[]const u8,
) !void {
    // Persistent Keep-Alive HTTPS client reused across the ENTIRE MCP session!
    var http_cli: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http_cli.deinit();

    var cur_key: ?[]const u8 = init_key;
    var cur_secret: ?[]const u8 = init_secret;

    while (try readStdinLine(gpa)) |line| {
        defer gpa.free(line);
        const trimmed = std.mem.trim(u8, line, " \t\r\n");
        if (trimmed.len == 0) continue;

        const parsed = std.json.parseFromSlice(std.json.Value, gpa, trimmed, .{}) catch continue;
        defer parsed.deinit();
        if (parsed.value != .object) continue;
        const req = parsed.value.object;
        const method_v = req.get("method") orelse continue;
        if (method_v != .string) continue;
        const method = method_v.string;
        const id_opt = req.get("id");
        // JSON-RPC notifications (no id) must not emit any response
        if (id_opt == null) continue;
        const id_val = id_opt.?;

        if (std.mem.eql(u8, method, "initialize")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try out.appendSlice(gpa, "{\"jsonrpc\":\"2.0\",\"id\":");
            try appendJsonId(&out, gpa, id_val);
            try out.appendSlice(gpa, ",\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"7mex\",\"version\":\"1.4.2\"}}}\n");
            writeStdout(out.items);
            continue;
        }
        if (std.mem.eql(u8, method, "ping")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try out.appendSlice(gpa, "{\"jsonrpc\":\"2.0\",\"id\":");
            try appendJsonId(&out, gpa, id_val);
            try out.appendSlice(gpa, ",\"result\":{}}\n");
            writeStdout(out.items);
            continue;
        }
        if (std.mem.eql(u8, method, "tools/list")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try out.appendSlice(gpa, "{\"jsonrpc\":\"2.0\",\"id\":");
            try appendJsonId(&out, gpa, id_val);
            try out.appendSlice(gpa, ",\"result\":");
            try out.appendSlice(gpa, MCP_TOOLS_JSON);
            try out.appendSlice(gpa, "}\n");
            writeStdout(out.items);
            continue;
        }
        if (std.mem.eql(u8, method, "tools/call")) {
            const params_v = req.get("params") orelse {
                try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing params\"}", true);
                continue;
            };
            if (params_v != .object) {
                try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid params\"}", true);
                continue;
            }
            const name_v = params_v.object.get("name") orelse {
                try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing tool name\"}", true);
                continue;
            };
            if (name_v != .string) continue;
            const tname = name_v.string;
            const args_obj: ?std.json.ObjectMap = if (params_v.object.get("arguments")) |av| (if (av == .object) av.object else null) else null;

            if (std.mem.eql(u8, tname, "7mex_markets")) {
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, null, null, .GET, "/api/markets", "", "", true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                if (r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                } else {
                    const human = try formatMcpMarketsHuman(gpa, r.body);
                    defer gpa.free(human);
                    try emitMcpToolResult(gpa, id_val, human, false);
                }
            } else if (std.mem.eql(u8, tname, "7mex_book")) {
                const sym_v = (args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                }).get("symbol") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                };
                const m = parseMarketJson(sym_v) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"unknown symbol\"}", true);
                    continue;
                };
                const depth: usize = if (args_obj.?.get("depth")) |dv| (if (dv == .integer and dv.integer > 0 and dv.integer <= 20) @intCast(dv.integer) else 5) else 5;
                var qbuf: [64]u8 = undefined;
                const q = std.fmt.bufPrint(&qbuf, "market={d}&depth={d}&spot=0", .{ m, depth }) catch unreachable;
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, null, null, .GET, "/api/book", q, "", true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                if (r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                } else {
                    const human = try formatMcpBookHuman(gpa, m, r.body);
                    defer gpa.free(human);
                    try emitMcpToolResult(gpa, id_val, human, false);
                }
            } else if (std.mem.eql(u8, tname, "7mex_account")) {
                if (cur_key == null or cur_secret == null) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"not authenticated — call 7mex_claim first or start MCP with --profile <name>\"}", true);
                    continue;
                }
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .GET, "/api/account", "", "", true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                if (r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                } else {
                    const human = try formatMcpAccountHuman(gpa, r.body);
                    defer gpa.free(human);
                    try emitMcpToolResult(gpa, id_val, human, false);
                }
            } else if (std.mem.eql(u8, tname, "7mex_fills")) {
                if (cur_key == null or cur_secret == null) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"not authenticated — call 7mex_claim first or start MCP with --profile <name>\"}", true);
                    continue;
                }
                const limit: usize = if (args_obj) |ao| (if (ao.get("limit")) |lv| (if (lv == .integer and lv.integer > 0 and lv.integer <= 100) @intCast(lv.integer) else 20) else 20) else 20;
                var qbuf: [32]u8 = undefined;
                const q = std.fmt.bufPrint(&qbuf, "limit={d}", .{limit}) catch "limit=20";
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .GET, "/api/fills", q, "", true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                if (r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                } else {
                    const human = formatMcpFillsHuman(gpa, r.body) catch r.body;
                    defer if (human.ptr != r.body.ptr) gpa.free(human);
                    try emitMcpToolResult(gpa, id_val, human, false);
                }
            } else if (std.mem.eql(u8, tname, "7mex_place_order")) {
                const ao = args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing arguments\"}", true);
                    continue;
                };
                const m = parseMarketJson(ao.get("symbol") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid symbol\"}", true);
                    continue;
                };
                const s = parseSideJson(ao.get("side") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing side\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid side\"}", true);
                    continue;
                };
                const divs = marketDivisors(m);
                const lots = jsonValToDecimalScaled(ao.get("size") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing size\"}", true);
                    continue;
                }, divs.lot_div) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid size decimal\"}", true);
                    continue;
                };
                if (lots == 0) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"size too small (< 1 lot)\"}", true);
                    continue;
                }
                var px_ticks: u64 = 0;
                if (ao.get("price")) |pv| {
                    if (pv != .null) {
                        px_ticks = jsonValToDecimalScaled(pv, divs.tick_div) catch {
                            try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid price decimal\"}", true);
                            continue;
                        };
                    }
                }
                var is_mkt = px_ticks == 0;
                if (ao.get("order_type")) |ot| {
                    if (ot == .string and std.ascii.eqlIgnoreCase(ot.string, "market")) is_mkt = true;
                }
                var flags: u32 = 0;
                if (is_mkt) {
                    flags |= 8;
                    px_ticks = 0;
                }
                if (ao.get("ioc")) |v| if (v == .bool and v.bool) { flags |= 1; };
                if (ao.get("post_only")) |v| if (v == .bool and v.bool) { flags |= 2; };
                if (ao.get("reduce_only")) |v| if (v == .bool and v.bool) { flags |= 4; };
                const cid: u64 = if (ao.get("cid")) |v| (if (v == .integer and v.integer > 0) @intCast(v.integer) else 0) else 0;

                const body = try std.fmt.allocPrint(
                    gpa,
                    "{{\"market\":{d},\"side\":{d},\"price\":{d},\"lots\":{d},\"flags\":{d},\"is_spot\":false,\"cid\":{d}}}",
                    .{ m, s, px_ticks, lots, flags, cid },
                );
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/order", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_cancel_order")) {
                const oid_v = (args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing order_id\"}", true);
                    continue;
                }).get("order_id") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing order_id\"}", true);
                    continue;
                };
                const oid: u64 = switch (oid_v) {
                    .integer => |n| if (n > 0) @intCast(n) else 0,
                    .string => |s| std.fmt.parseInt(u64, s, 10) catch 0,
                    else => 0,
                };
                const body = try std.fmt.allocPrint(gpa, "{{\"order_id\":{d},\"is_spot\":false}}", .{oid});
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/cancel", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_cancel_all")) {
                var m_val: u16 = 0xFFFF;
                if (args_obj) |ao| {
                    if (ao.get("symbol")) |sv| {
                        m_val = parseMarketJson(sv) catch 0xFFFF;
                    }
                }
                const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d}}}", .{m_val});
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/cancel_all", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_close_position")) {
                const ao = args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                };
                const m = parseMarketJson(ao.get("symbol") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid symbol\"}", true);
                    continue;
                };
                const pct: u64 = if (ao.get("pct")) |v| (if (v == .integer and v.integer > 0 and v.integer <= 100) @intCast(v.integer) else 100) else 100;
                const acc_r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .GET, "/api/account", "", "", true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(acc_r.body);
                if (acc_r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, acc_r.body, true);
                    continue;
                }
                var pos_size: i64 = 0;
                if (std.json.parseFromSlice(std.json.Value, gpa, acc_r.body, .{})) |ap| {
                    defer ap.deinit();
                    if (ap.value == .object) {
                        if (ap.value.object.get("positions")) |pv| {
                            if (pv == .array) {
                                for (pv.array.items) |it| {
                                    if (it != .object) continue;
                                    const mid = it.object.get("market") orelse continue;
                                    if (mid != .integer or mid.integer != m) continue;
                                    const sv = it.object.get("size") orelse continue;
                                    if (sv == .string) pos_size = std.fmt.parseInt(i64, sv.string, 10) catch 0;
                                }
                            }
                        }
                    }
                } else |_| {}
                if (pos_size == 0) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":true,\"closed\":0,\"reason\":\"no_open_position\"}", false);
                    continue;
                }
                const abs_sz: u64 = @intCast(@abs(pos_size));
                const close_lots = @max(@as(u64, 1), (abs_sz * pct) / 100);
                const close_side: u8 = if (pos_size > 0) 1 else 0;
                const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d},\"side\":{d},\"price\":0,\"lots\":{d},\"flags\":12,\"is_spot\":false,\"cid\":0}}", .{ m, close_side, close_lots });
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/order", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_set_leverage")) {
                const ao = args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing args\"}", true);
                    continue;
                };
                const m = parseMarketJson(ao.get("symbol") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid symbol\"}", true);
                    continue;
                };
                const lev_v = ao.get("leverage") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing leverage\"}", true);
                    continue;
                };
                if (lev_v != .integer or lev_v.integer < 1 or lev_v.integer > 40) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"leverage must be an integer between 1 and 40\"}", true);
                    continue;
                }
                const lev: u32 = @intCast(lev_v.integer);
                const body = try std.fmt.allocPrint(gpa, "{{\"market\":{d},\"leverage\":{d}}}", .{ m, lev });
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/leverage", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_place_trigger")) {
                if (cur_key == null or cur_secret == null) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"not authenticated — call 7mex_claim first or start MCP with --profile <name>\"}", true);
                    continue;
                }
                const ao = args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing arguments\"}", true);
                    continue;
                };
                const m = parseMarketJson(ao.get("symbol") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing symbol\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid symbol\"}", true);
                    continue;
                };
                const s = parseSideJson(ao.get("side") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing side\"}", true);
                    continue;
                }) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid side\"}", true);
                    continue;
                };
                const dir_v = ao.get("dir") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing dir (gte|lte)\"}", true);
                    continue;
                };
                const t_dir: u8 = switch (dir_v) {
                    .integer => |n| if (n == 1) 1 else 0,
                    .string => |ds| if (std.ascii.eqlIgnoreCase(ds, "lte") or std.mem.eql(u8, ds, "1")) 1 else 0,
                    else => 0,
                };
                const divs = marketDivisors(m);
                const t_px = jsonValToDecimalScaled(ao.get("trigger_price") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing trigger_price\"}", true);
                    continue;
                }, divs.tick_div) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid trigger_price decimal\"}", true);
                    continue;
                };
                const t_lots = jsonValToDecimalScaled(ao.get("size") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing size\"}", true);
                    continue;
                }, divs.lot_div) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid size decimal\"}", true);
                    continue;
                };
                if (t_px == 0 or t_lots == 0) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"trigger_price and size must be > 0\"}", true);
                    continue;
                }
                var lim_px: u64 = 0;
                if (ao.get("price")) |pv| {
                    if (pv != .null) {
                        lim_px = jsonValToDecimalScaled(pv, divs.tick_div) catch 0;
                    }
                }
                const ro = if (ao.get("reduce_only")) |rv| (if (rv == .bool) rv.bool else true) else true;
                var t_flags: u32 = if (ro) 4 else 0;
                if (lim_px == 0) t_flags |= 8;
                const body = try std.fmt.allocPrint(
                    gpa,
                    "{{\"market\":{d},\"side\":{d},\"dir\":{d},\"trigger_price\":{d},\"price\":{d},\"lots\":{d},\"flags\":{d}}}",
                    .{ m, s, t_dir, t_px, lim_px, t_lots, t_flags },
                );
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/trigger", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_cancel_trigger")) {
                if (cur_key == null or cur_secret == null) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"not authenticated — call 7mex_claim first or start MCP with --profile <name>\"}", true);
                    continue;
                }
                const ao = args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing trigger_id\"}", true);
                    continue;
                };
                const tid_v = ao.get("trigger_id") orelse ao.get("id") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing trigger_id\"}", true);
                    continue;
                };
                const tid: u64 = switch (tid_v) {
                    .integer => |n| if (n > 0) @intCast(n) else 0,
                    .string => |s| std.fmt.parseInt(u64, s, 10) catch 0,
                    else => 0,
                };
                const body = try std.fmt.allocPrint(gpa, "{{\"trigger_id\":{d},\"order_id\":{d}}}", .{ tid, tid });
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, cur_key, cur_secret, .POST, "/api/trigger_cancel", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                try emitMcpToolResult(gpa, id_val, r.body, responseFailed(r));
            } else if (std.mem.eql(u8, tname, "7mex_claim")) {
                const code_v = (args_obj orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing code\"}", true);
                    continue;
                }).get("code") orelse {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"missing code\"}", true);
                    continue;
                };
                if (code_v != .string) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"code must be string\"}", true);
                    continue;
                }
                const body = try std.fmt.allocPrint(gpa, "{{\"code\":\"{s}\"}}", .{code_v.string});
                defer gpa.free(body);
                const r = signedFetchWithClient(&http_cli, gpa, io, gateway, null, null, .POST, "/api/auth/agent/claim", "", body, true) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                defer gpa.free(r.body);
                if (r.status >= 400) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                    continue;
                }
                const cp = std.json.parseFromSlice(std.json.Value, gpa, r.body, .{}) catch {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid server response\"}", true);
                    continue;
                };
                defer cp.deinit();
                if (cp.value != .object) {
                    try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"invalid server response\"}", true);
                    continue;
                }
                const co = cp.value.object;
                const ak_v = co.get("api_key") orelse {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                    continue;
                };
                const sk_v = co.get("api_secret") orelse {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                    continue;
                };
                if (ak_v != .string or sk_v != .string) {
                    try emitMcpToolResult(gpa, id_val, r.body, true);
                    continue;
                }
                const ak_s = try arena.dupe(u8, ak_v.string);
                const sk_s = try arena.dupe(u8, sk_v.string);
                const uid_s = if (co.get("uid")) |v| (if (v == .string) v.string else "0") else "0";
                const nm_s = if (co.get("name")) |v| (if (v == .string) v.string else "agent") else "agent";
                const req_prof: ?[]const u8 = if (args_obj.?.get("profile")) |pv| (if (pv == .string and pv.string.len > 0) pv.string else null) else null;
                const eff_prof: []const u8 = req_prof orelse profile orelse (try std.fmt.allocPrint(arena, "agent-{s}", .{uid_s}));
                const saved = saveCredsFile(arena, io, eff_prof, gateway, ak_s, sk_s) catch |e| {
                    try emitMcpToolResult(gpa, id_val, @errorName(e), true);
                    continue;
                };
                cur_key = ak_s;
                cur_secret = sk_s;
                const msg_out = try std.fmt.allocPrint(gpa, "{{\"ok\":true,\"profile\":\"{s}\",\"saved\":\"{s}\",\"agent\":\"{s}\",\"uid\":\"{s}\"}}", .{ eff_prof, saved, nm_s, uid_s });
                defer gpa.free(msg_out);
                try emitMcpToolResult(gpa, id_val, msg_out, false);
            } else {
                try emitMcpToolResult(gpa, id_val, "{\"ok\":false,\"error\":\"unknown tool\"}", true);
            }
            continue;
        }

        // Unknown JSON-RPC method -> standard -32601 error
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        try out.appendSlice(gpa, "{\"jsonrpc\":\"2.0\",\"id\":");
        try appendJsonId(&out, gpa, id_val);
        try out.appendSlice(gpa, ",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}\n");
        writeStdout(out.items);
    }
}
