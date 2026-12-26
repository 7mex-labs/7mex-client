#!/usr/bin/env python3
"""
7mex — Standalone Zero-Dependency Python Agent CLI & MCP Server (v1.4.3)
100% drop-in fallback for environments where endpoint security blocks downloaded native binaries.
Strictly zero floating-point arithmetic: all prices, sizes, and cash amounts use exact integer math.
"""

import hashlib
import hmac
import json
import os
import socket
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.4.3"
DEFAULT_GATEWAY = "https://7mex.ai"

MARKETS_META = {
    0: {"symbol": "BTC-PERP", "tick_div": 1, "lot_div": 100, "max_lev": 40, "maker_bps": 2, "taker_bps": 5},
    1: {"symbol": "ETH-PERP", "tick_div": 10, "lot_div": 10, "max_lev": 25, "maker_bps": 2, "taker_bps": 5},
    2: {"symbol": "SOL-PERP", "tick_div": 100, "lot_div": 1, "max_lev": 20, "maker_bps": 2, "taker_bps": 5},
}

MCP_TOOLS = {
    "tools": [
        {
            "name": "7mex_markets",
            "description": "Get live BTC-PERP, ETH-PERP, SOL-PERP mark prices, best bid/ask, 24h OHLCV, max leverage, and fees in human USD and coin units.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "7mex_book",
            "description": "Get live L2 orderbook depth in human USD prices and coin sizes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "BTC-PERP, ETH-PERP, or SOL-PERP"},
                    "depth": {"type": "integer", "description": "Levels per side (1-20, default 5)"},
                },
                "required": ["symbol"],
            },
        },
        {
            "name": "7mex_account",
            "description": "Get your isolated Agent sub-account equity, available margin, positions, open orders, and stop/trigger orders in human USD and coin units.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "7mex_fills",
            "description": "Get recent executed trade fills for your Agent sub-account in human USD prices, coin sizes, notional, and fees.",
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "description": "Max fills to return (default 20)"}},
            },
        },
        {
            "name": "7mex_place_order",
            "description": "Place a perpetual order using human-readable USD price and coin size (exact fixed-point integer conversion inside CLI).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "BTC-PERP, ETH-PERP, or SOL-PERP"},
                    "side": {"type": "string", "enum": ["buy", "sell"]},
                    "size": {"type": "string", "description": "Coin size (e.g. 0.01 for BTC, 0.1 for ETH, 1 for SOL)"},
                    "order_type": {"type": "string", "enum": ["market", "limit"], "description": "Default limit if price provided, else market"},
                    "price": {"type": "string", "description": "Limit price in USD (e.g. 61.50). Omit for market orders."},
                    "post_only": {"type": "boolean"},
                    "reduce_only": {"type": "boolean"},
                    "ioc": {"type": "boolean"},
                    "cid": {"type": "integer", "description": "Unique client order id for retry idempotency"},
                },
                "required": ["symbol", "side", "size"],
            },
        },
        {
            "name": "7mex_cancel_order",
            "description": "Cancel an open order by order_id.",
            "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        },
        {
            "name": "7mex_cancel_all",
            "description": "Cancel all open orders (optionally for one market).",
            "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}},
        },
        {
            "name": "7mex_close_position",
            "description": "Market-close an open position with reduce-only protection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string"},
                    "pct": {"type": "integer", "description": "Percentage to close (1-100, default 100)"},
                },
                "required": ["symbol"],
            },
        },
        {
            "name": "7mex_set_leverage",
            "description": "Update leverage for a market (up to 40x BTC, 25x ETH, 20x SOL).",
            "inputSchema": {
                "type": "object",
                "properties": {"symbol": {"type": "string"}, "leverage": {"type": "integer"}},
                "required": ["symbol", "leverage"],
            },
        },
        {
            "name": "7mex_place_trigger",
            "description": "Place a stop-loss or take-profit trigger order using human USD trigger/limit prices and coin size.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "BTC-PERP, ETH-PERP, or SOL-PERP"},
                    "side": {"type": "string", "enum": ["buy", "sell"]},
                    "dir": {"type": "string", "enum": ["gte", "lte"], "description": "Trigger when mark >= trigger_price (gte) or <= trigger_price (lte)"},
                    "trigger_price": {"type": "string", "description": "Trigger price in USD (e.g. 61.80)"},
                    "price": {"type": "string", "description": "Limit execution price in USD (omit or 0 for market execution)"},
                    "size": {"type": "string", "description": "Coin size (e.g. 0.01 BTC, 0.1 ETH, 1 SOL)"},
                    "reduce_only": {"type": "boolean", "description": "Default true for stop-loss / take-profit"},
                },
                "required": ["symbol", "side", "dir", "trigger_price", "size"],
            },
        },
        {
            "name": "7mex_cancel_trigger",
            "description": "Cancel an active stop-loss / take-profit trigger order by trigger_id.",
            "inputSchema": {"type": "object", "properties": {"trigger_id": {"type": "string"}}, "required": ["trigger_id"]},
        },
        {
            "name": "7mex_claim",
            "description": "Redeem a one-time 7mx_... pairing code directly into an isolated ~/.7mex/agent-<uid>.env (chmod 600) with zero secrets returned to chat.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "One-time 7mx_... pairing code"},
                    "profile": {"type": "string", "description": "Optional profile name (defaults to agent-<uid>)"},
                },
                "required": ["code"],
            },
        },
    ]
}


def json_loads_no_float(raw: str):
    return json.loads(raw, parse_float=str)


def json_dumps_compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def is_safe_profile(p: str) -> bool:
    if not p or len(p) > 48:
        return False
    return all(ch.isalnum() or ch in "-_" for ch in p)


def get_home_dir() -> str:
    if os.name == "nt":
        return os.environ.get("USERPROFILE") or os.environ.get("HOME") or os.path.expanduser("~")
    return os.environ.get("HOME") or os.environ.get("USERPROFILE") or os.path.expanduser("~")


def load_creds_file(profile):
    out = {"gateway": None, "api_key": None, "api_secret": None}
    if profile and not is_safe_profile(profile):
        return out
    home = get_home_dir()
    path = os.path.join(home, ".7mex", f"{profile}.env" if profile else "credentials")
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].lstrip()
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1]
                if not v:
                    continue
                if k == "MEX_GATEWAY":
                    out["gateway"] = v
                elif k == "MEX_API_KEY":
                    out["api_key"] = v
                elif k == "MEX_API_SECRET":
                    out["api_secret"] = v
    except OSError:
        pass
    return out


def save_creds_file(profile, gateway: str, api_key: str, api_secret: str) -> str:
    if profile and not is_safe_profile(profile):
        raise ValueError("invalid profile name")
    home = get_home_dir()
    dir_path = os.path.join(home, ".7mex")
    os.makedirs(dir_path, mode=0o700, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(dir_path, 0o700)
        except OSError:
            pass
    fname = f"{profile}.env" if profile else "credentials"
    full_path = os.path.join(dir_path, fname)
    content = f"MEX_GATEWAY={gateway}\nMEX_API_KEY={api_key}\nMEX_API_SECRET={api_secret}\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(full_path, flags, 0o600)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return f"~/.7mex/{fname}"


def compute_hmac_hex(secret: str, ts_str: str, method: str, path: str, body: str) -> str:
    msg = f"{ts_str}\n{method}\n{path}\n{body}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    for env_key in ("MEX_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"):
        ca_path = (os.environ.get(env_key) or "").strip()
        if ca_path and os.path.isfile(ca_path):
            try:
                ctx.load_verify_locations(cafile=ca_path)
            except ssl.SSLError:
                pass
    ca_dir = (os.environ.get("SSL_CERT_DIR") or "").strip()
    if ca_dir:
        for d in ca_dir.split(";" if os.name == "nt" else ":"):
            d = d.strip()
            if d and os.path.isdir(d):
                try:
                    ctx.load_verify_locations(capath=d)
                except ssl.SSLError:
                    pass
    return ctx


def build_url_opener(ctx: ssl.SSLContext):
    mex_proxy = (os.environ.get("MEX_PROXY") or "").strip()
    if mex_proxy:
        proxy_handler = urllib.request.ProxyHandler({"http": mex_proxy, "https": mex_proxy})
    else:
        # urllib.request.ProxyHandler() with no args auto-reads HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY
        # Also bridge HTTP_PROXY -> https if HTTPS_PROXY is unset
        proxies = urllib.request.getproxies()
        if "https" not in proxies and "http" in proxies:
            proxies = dict(proxies)
            proxies["https"] = proxies["http"]
        proxy_handler = urllib.request.ProxyHandler(proxies)
    https_handler = urllib.request.HTTPSHandler(context=ctx)
    return urllib.request.build_opener(proxy_handler, https_handler)


class MexClient:
    def __init__(self, gateway: str = DEFAULT_GATEWAY, api_key=None, api_secret=None):
        self.gateway = gateway.rstrip("/")
        self.api_key = api_key
        self.api_secret = api_secret
        self._ctx = build_ssl_context()
        self._opener = build_url_opener(self._ctx)

    def request(self, method: str, path: str, query: str = "", body: str = ""):
        url = f"{self.gateway}{path}?{query}" if query else f"{self.gateway}{path}"
        ts_str = str(int(time.time() * 1000))
        headers = {
            "User-Agent": f"7mex-cli/{VERSION}-py",
            "Accept-Encoding": "identity",
        }
        if method == "POST":
            headers["Content-Type"] = "application/json"
        if self.api_key and self.api_secret:
            sig = compute_hmac_hex(self.api_secret, ts_str, method, path, body)
            headers["X-7MEX-KEY"] = self.api_key
            headers["X-7MEX-TS"] = ts_str
            headers["X-7MEX-SIG"] = sig
        data = body.encode("utf-8") if method == "POST" else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=20) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace") if e.fp else ""
            return e.code, err_body


def response_failed(status: int, body: str) -> bool:
    return status >= 400 or '"ok":false' in body


def parse_market_arg(s) -> int:
    t = str(s).strip()
    if t.isdigit():
        v = int(t)
        if 0 <= v <= 2:
            return v
    u = t.upper()
    if u in ("BTC", "BTC-PERP"):
        return 0
    if u in ("ETH", "ETH-PERP"):
        return 1
    if u in ("SOL", "SOL-PERP"):
        return 2
    raise ValueError(f"unknown market '{s}' (use 0/BTC-PERP, 1/ETH-PERP, 2/SOL-PERP)")


def parse_side_arg(s) -> int:
    u = str(s).strip().lower()
    if u in ("buy", "long", "0"):
        return 0
    if u in ("sell", "short", "1"):
        return 1
    raise ValueError(f"invalid side '{s}' (use buy|sell)")


def format_scaled_int(val: int, div: int) -> str:
    neg = val < 0
    mag = -val if neg else val
    d = div if div > 0 else 1
    whole = mag // d
    frac = mag % d
    sign = "-" if neg else ""
    if div == 1:
        return f"{sign}{whole}"
    if div == 10:
        return f"{sign}{whole}.{frac:01d}"
    if div == 100:
        return f"{sign}{whole}.{frac:02d}"
    return f"{sign}{whole}"


def format_cash_usd(cash: int) -> str:
    neg = cash < 0
    mag = -cash if neg else cash
    whole = mag // 1_000_000
    rem = mag % 1_000_000
    sign = "-" if neg else ""
    if rem % 10_000 == 0:
        return f"{sign}{whole}.{rem // 10_000:02d}"
    frac_s = f"{rem:06d}".rstrip("0")
    if len(frac_s) < 2:
        frac_s = frac_s.ljust(2, "0")
    return f"{sign}{whole}.{frac_s}"


def decimal_str_to_scaled_int(raw, scale: int) -> int:
    s = str(raw).strip()
    if not s or s.startswith("-"):
        raise ValueError("invalid decimal")
    whole = 0
    frac = 0
    frac_div = 1
    seen_dot = False
    digits = 0
    for ch in s:
        if ch == ".":
            if seen_dot:
                raise ValueError("invalid decimal")
            seen_dot = True
            continue
        if ch < "0" or ch > "9":
            raise ValueError("invalid decimal")
        digits += 1
        d = ord(ch) - 48
        if not seen_dot:
            whole = whole * 10 + d
        elif frac_div < 1_000_000_000:
            frac = frac * 10 + d
            frac_div *= 10
    if digits == 0:
        raise ValueError("invalid decimal")
    return whole * scale + (frac * scale) // frac_div


def as_int(v, default: int = 0) -> int:
    if v is None or isinstance(v, bool):
        return default
    try:
        return int(str(v).strip(), 10)
    except ValueError:
        return default


def format_markets_human(raw_body: str) -> str:
    try:
        root = json_loads_no_float(raw_body)
    except Exception:
        return raw_body
    mkts = []
    for mo in root.get("markets", []):
        if not isinstance(mo, dict):
            continue
        mid = as_int(mo.get("id"), 0)
        meta = MARKETS_META.get(mid, {"symbol": f"MKT{mid}-PERP", "tick_div": 10, "lot_div": 10, "max_lev": 10, "maker_bps": 2, "taker_bps": 5})
        tdiv = as_int(mo.get("tick_div"), 0) or meta["tick_div"]
        ldiv = as_int(mo.get("lot_div"), 0) or meta["lot_div"]
        bid = as_int(mo.get("best_bid"), 0)
        ask = as_int(mo.get("best_ask"), 0)
        mkts.append({
            "id": mid,
            "symbol": mo.get("symbol") or meta["symbol"],
            "mark_usd": format_scaled_int(as_int(mo.get("mark"), 0), tdiv),
            "best_bid_usd": format_scaled_int(bid, tdiv) if bid > 0 else "0",
            "best_ask_usd": format_scaled_int(ask, tdiv) if ask > 0 else "0",
            "open_24h_usd": format_scaled_int(as_int(mo.get("open"), 0), tdiv),
            "high_24h_usd": format_scaled_int(as_int(mo.get("high"), 0), tdiv),
            "low_24h_usd": format_scaled_int(as_int(mo.get("low"), 0), tdiv),
            "vol_24h_coin": format_scaled_int(as_int(mo.get("vol"), 0), ldiv),
            "max_leverage": meta["max_lev"],
            "maker_fee_bps": meta["maker_bps"],
            "taker_fee_bps": meta["taker_bps"],
        })
    return json_dumps_compact({"stage": "public_beta", "chain": "arbitrum_one", "collateral": "USDC", "markets": mkts})


def format_book_human(market: int, raw_body: str) -> str:
    try:
        root = json_loads_no_float(raw_body)
    except Exception:
        return raw_body
    meta = MARKETS_META.get(market, {"symbol": "UNKNOWN", "tick_div": 10, "lot_div": 10})
    tdiv, ldiv = meta["tick_div"], meta["lot_div"]

    def conv_side(arr):
        out = []
        for lvl in arr or []:
            if isinstance(lvl, list) and len(lvl) >= 2:
                px, lts = as_int(lvl[0]), as_int(lvl[1])
            elif isinstance(lvl, dict):
                px, lts = as_int(lvl.get("price")), as_int(lvl.get("lots"))
            else:
                continue
            out.append({"price_usd": format_scaled_int(px, tdiv), "size_coin": format_scaled_int(lts, ldiv)})
        return out

    return json_dumps_compact({
        "symbol": meta["symbol"],
        "mark_usd": format_scaled_int(as_int(root.get("mark"), 0), tdiv),
        "bids": conv_side(root.get("bids")),
        "asks": conv_side(root.get("asks")),
    })


def format_account_human(raw_body: str) -> str:
    try:
        root = json_loads_no_float(raw_body)
    except Exception:
        return raw_body
    positions = []
    for po in root.get("positions") or []:
        if not isinstance(po, dict):
            continue
        m = as_int(po.get("market"), 0)
        meta = MARKETS_META.get(m, {"symbol": "UNKNOWN", "tick_div": 10, "lot_div": 10})
        sz = as_int(po.get("size"), 0)
        entry_t = as_int(po["entry_ticks"]) if "entry_ticks" in po else int(as_int(po.get("entry"), 0) / 10_000)
        positions.append({
            "symbol": meta["symbol"],
            "side": "long" if sz >= 0 else "short",
            "size_coin": format_scaled_int(abs(sz), meta["lot_div"]),
            "entry_usd": format_scaled_int(entry_t, meta["tick_div"]),
            "mark_usd": format_scaled_int(as_int(po.get("mark"), 0), meta["tick_div"]),
            "upnl_usd": format_cash_usd(as_int(po.get("upnl"), 0)),
        })
    orders = []
    for oo in root.get("orders") or []:
        if not isinstance(oo, dict):
            continue
        m = as_int(oo.get("market"), 0)
        meta = MARKETS_META.get(m, {"symbol": "UNKNOWN", "tick_div": 10, "lot_div": 10})
        orders.append({
            "id": str(oo.get("id", "0")),
            "symbol": meta["symbol"],
            "side": "buy" if as_int(oo.get("side"), 0) == 0 else "sell",
            "price_usd": format_scaled_int(as_int(oo.get("price"), 0), meta["tick_div"]),
            "size_coin": format_scaled_int(as_int(oo.get("lots"), 0), meta["lot_div"]),
            "reduce_only": bool(oo.get("reduce_only", False)),
        })
    triggers = []
    for to in root.get("triggers") or []:
        if not isinstance(to, dict):
            continue
        m = as_int(to.get("market"), 0)
        meta = MARKETS_META.get(m, {"symbol": "UNKNOWN", "tick_div": 10, "lot_div": 10})
        px_t = as_int(to.get("price"), 0)
        triggers.append({
            "id": str(to.get("id", "0")),
            "symbol": meta["symbol"],
            "side": "buy" if as_int(to.get("side"), 0) == 0 else "sell",
            "dir": "gte" if as_int(to.get("dir"), 0) == 0 else "lte",
            "trigger_price_usd": format_scaled_int(as_int(to.get("trigger_price"), 0), meta["tick_div"]),
            "price_usd": format_scaled_int(px_t, meta["tick_div"]) if px_t > 0 else "market",
            "size_coin": format_scaled_int(as_int(to.get("lots"), 0), meta["lot_div"]),
            "reduce_only": (as_int(to.get("flags"), 0) & 4) != 0,
        })
    return json_dumps_compact({
        "uid": str(root.get("uid", "0")),
        "equity_usd": format_cash_usd(as_int(root.get("equity"), 0)),
        "available_usd": format_cash_usd(as_int(root.get("available"), 0)),
        "frozen_usd": format_cash_usd(as_int(root.get("frozen"), 0)),
        "im_usd": format_cash_usd(as_int(root.get("im"), 0)),
        "mm_usd": format_cash_usd(as_int(root.get("mm"), 0)),
        "positions": positions,
        "orders": orders,
        "triggers": triggers,
    })


def format_fills_human(raw_body: str) -> str:
    try:
        root = json_loads_no_float(raw_body)
    except Exception:
        return raw_body
    fills = []
    for fo in root.get("fills") or []:
        if not isinstance(fo, dict):
            continue
        m = as_int(fo.get("market"), 0)
        meta = MARKETS_META.get(m, {"symbol": "UNKNOWN", "tick_div": 10, "lot_div": 10})
        px = as_int(fo.get("price"), 0)
        lts = as_int(fo.get("lots"), 0)
        role_s = str(fo.get("role", "taker"))
        notional_cash = px * lts * 10_000
        fee_bps = 2 if role_s.lower() == "maker" else 5
        fee_cash = (notional_cash * fee_bps) // 10_000
        fills.append({
            "seq": str(fo.get("seq", "0")),
            "ts": as_int(fo.get("ts"), 0),
            "symbol": meta["symbol"],
            "side": "buy" if as_int(fo.get("side"), 0) == 0 else "sell",
            "role": role_s,
            "price_usd": format_scaled_int(px, meta["tick_div"]),
            "size_coin": format_scaled_int(lts, meta["lot_div"]),
            "notional_usd": format_cash_usd(notional_cash),
            "fee_usd": format_cash_usd(fee_cash),
        })
    return json_dumps_compact({
        "fills": fills,
        "total": as_int(root.get("total"), 0),
        "offset": as_int(root.get("offset"), 0),
        "limit": as_int(root.get("limit"), 0),
    })


def emit_mcp_result(req_id, text: str, is_error: bool):
    msg = {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": bool(is_error)},
    }
    sys.stdout.write(json_dumps_compact(msg) + "\n")
    sys.stdout.flush()


def run_mcp_server(profile, gateway: str, init_key, init_secret):
    cli = MexClient(gateway, init_key, init_secret)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json_loads_no_float(line)
        except Exception:
            continue
        if not isinstance(req, dict) or "id" not in req:
            continue
        req_id = req["id"]
        method = req.get("method")
        if method == "initialize":
            out = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "7mex", "version": VERSION},
                },
            }
            sys.stdout.write(json_dumps_compact(out) + "\n")
            sys.stdout.flush()
            continue
        if method == "ping":
            sys.stdout.write(json_dumps_compact({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
            sys.stdout.flush()
            continue
        if method == "tools/list":
            sys.stdout.write(json_dumps_compact({"jsonrpc": "2.0", "id": req_id, "result": MCP_TOOLS}) + "\n")
            sys.stdout.flush()
            continue
        if method == "tools/call":
            params = req.get("params") if isinstance(req.get("params"), dict) else {}
            tname = params.get("name", "")
            ao = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                if tname == "7mex_markets":
                    st, b = cli.request("GET", "/api/markets")
                    emit_mcp_result(req_id, b if st >= 400 else format_markets_human(b), st >= 400)
                elif tname == "7mex_book":
                    m = parse_market_arg(ao["symbol"])
                    depth = min(max(as_int(ao.get("depth"), 5), 1), 20)
                    st, b = cli.request("GET", "/api/book", f"market={m}&depth={depth}&spot=0")
                    emit_mcp_result(req_id, b if st >= 400 else format_book_human(m, b), st >= 400)
                elif tname in ("7mex_account", "7mex_fills") and (not cli.api_key or not cli.api_secret):
                    emit_mcp_result(req_id, '{"ok":false,"error":"not authenticated — call 7mex_claim first or start MCP with --profile <name>"}', True)
                elif tname == "7mex_account":
                    st, b = cli.request("GET", "/api/account")
                    emit_mcp_result(req_id, b if st >= 400 else format_account_human(b), st >= 400)
                elif tname == "7mex_fills":
                    lim = min(max(as_int(ao.get("limit"), 20), 1), 100)
                    st, b = cli.request("GET", "/api/fills", f"limit={lim}")
                    emit_mcp_result(req_id, b if st >= 400 else format_fills_human(b), st >= 400)
                elif tname == "7mex_place_order":
                    m = parse_market_arg(ao["symbol"])
                    s = parse_side_arg(ao["side"])
                    meta = MARKETS_META[m]
                    lots = decimal_str_to_scaled_int(ao["size"], meta["lot_div"])
                    if lots <= 0:
                        emit_mcp_result(req_id, '{"ok":false,"error":"size too small (< 1 lot)"}', True)
                        continue
                    px_ticks = decimal_str_to_scaled_int(ao["price"], meta["tick_div"]) if ao.get("price") not in (None, "") else 0
                    is_mkt = px_ticks == 0 or str(ao.get("order_type", "")).lower() == "market"
                    flags = 8 if is_mkt else 0
                    if is_mkt:
                        px_ticks = 0
                    if ao.get("ioc"):
                        flags |= 1
                    if ao.get("post_only"):
                        flags |= 2
                    if ao.get("reduce_only"):
                        flags |= 4
                    cid = max(as_int(ao.get("cid"), 0), 0)
                    payload = json_dumps_compact({"market": m, "side": s, "price": px_ticks, "lots": lots, "flags": flags, "is_spot": False, "cid": cid})
                    st, b = cli.request("POST", "/api/order", "", payload)
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_cancel_order":
                    oid = max(as_int(ao.get("order_id"), 0), 0)
                    st, b = cli.request("POST", "/api/cancel", "", json_dumps_compact({"order_id": oid, "is_spot": False}))
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_cancel_all":
                    m_val = parse_market_arg(ao["symbol"]) if ao.get("symbol") else 0xFFFF
                    st, b = cli.request("POST", "/api/cancel_all", "", json_dumps_compact({"market": m_val}))
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_close_position":
                    m = parse_market_arg(ao["symbol"])
                    pct = min(max(as_int(ao.get("pct"), 100), 1), 100)
                    st_a, b_a = cli.request("GET", "/api/account")
                    if st_a >= 400:
                        emit_mcp_result(req_id, b_a, True)
                        continue
                    pos_sz = 0
                    for it in json_loads_no_float(b_a).get("positions") or []:
                        if isinstance(it, dict) and as_int(it.get("market"), -1) == m:
                            pos_sz = as_int(it.get("size"), 0)
                    if pos_sz == 0:
                        emit_mcp_result(req_id, '{"ok":true,"closed":0,"reason":"no_open_position"}', False)
                        continue
                    close_lots = max(1, (abs(pos_sz) * pct) // 100)
                    close_side = 1 if pos_sz > 0 else 0
                    payload = json_dumps_compact({"market": m, "side": close_side, "price": 0, "lots": close_lots, "flags": 12, "is_spot": False, "cid": 0})
                    st, b = cli.request("POST", "/api/order", "", payload)
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_set_leverage":
                    m = parse_market_arg(ao["symbol"])
                    lev = as_int(ao.get("leverage"), 0)
                    if lev < 1 or lev > 40:
                        emit_mcp_result(req_id, '{"ok":false,"error":"leverage must be an integer between 1 and 40"}', True)
                        continue
                    st, b = cli.request("POST", "/api/leverage", "", json_dumps_compact({"market": m, "leverage": lev}))
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_place_trigger":
                    if not cli.api_key or not cli.api_secret:
                        emit_mcp_result(req_id, '{"ok":false,"error":"not authenticated — call 7mex_claim first or start MCP with --profile <name>"}', True)
                        continue
                    m = parse_market_arg(ao["symbol"])
                    s = parse_side_arg(ao["side"])
                    t_dir = 1 if str(ao.get("dir", "")).lower() in ("lte", "1") else 0
                    meta = MARKETS_META[m]
                    t_px = decimal_str_to_scaled_int(ao["trigger_price"], meta["tick_div"])
                    t_lots = decimal_str_to_scaled_int(ao["size"], meta["lot_div"])
                    lim_px = decimal_str_to_scaled_int(ao["price"], meta["tick_div"]) if ao.get("price") not in (None, "") else 0
                    ro = bool(ao.get("reduce_only", True))
                    t_flags = (4 if ro else 0) | (8 if lim_px == 0 else 0)
                    payload = json_dumps_compact({"market": m, "side": s, "dir": t_dir, "trigger_price": t_px, "price": lim_px, "lots": t_lots, "flags": t_flags})
                    st, b = cli.request("POST", "/api/trigger", "", payload)
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_cancel_trigger":
                    tid = max(as_int(ao.get("trigger_id") or ao.get("id"), 0), 0)
                    st, b = cli.request("POST", "/api/trigger_cancel", "", json_dumps_compact({"trigger_id": tid, "order_id": tid}))
                    emit_mcp_result(req_id, b, response_failed(st, b))
                elif tname == "7mex_claim":
                    code = str(ao["code"]).strip()
                    st, b = cli.request("POST", "/api/auth/agent/claim", "", json_dumps_compact({"code": code}))
                    if st >= 400:
                        emit_mcp_result(req_id, b, True)
                        continue
                    co = json_loads_no_float(b)
                    ak_s, sk_s = co["api_key"], co["api_secret"]
                    uid_s = str(co.get("uid", "0"))
                    nm_s = str(co.get("name", "agent"))
                    eff_prof = ao.get("profile") or profile or f"agent-{uid_s}"
                    saved = save_creds_file(eff_prof, gateway, ak_s, sk_s)
                    cli.api_key = ak_s
                    cli.api_secret = sk_s
                    emit_mcp_result(req_id, json_dumps_compact({"ok": True, "profile": eff_prof, "saved": saved, "agent": nm_s, "uid": uid_s}), False)
                else:
                    emit_mcp_result(req_id, '{"ok":false,"error":"unknown tool"}', True)
            except Exception as ex:
                emit_mcp_result(req_id, json_dumps_compact({"ok": False, "error": str(ex)}), True)
            continue
        sys.stdout.write(json_dumps_compact({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}) + "\n")
        sys.stdout.flush()


def print_usage():
    sys.stderr.write(
        "7mex — Standalone Agent Trading CLI (https://7mex.ai)\n\n"
        "Commands:\n"
        "  mcp [--profile <name>]\n"
        "  claim <7mx_...> [--profile <name>] [--default]\n"
        "  schema | markets [--human] | book --market <sym> [--depth N] [--human]\n"
        "  account [--human] | fills [--limit N] [--human] | orders | ledger\n"
        "  place --market <sym> --side <buy|sell> --lots <N> [--price <T> | --market-order] [--post-only] [--ioc] [--reduce-only] [--cid N] [--dry-run]\n"
        "  amend --id <ID> --price <T> --lots <N> | cancel --id <ID> | cancel-all [--market <sym>]\n"
        "  close --market <sym> [--pct 100] | leverage --market <sym> --leverage <L>\n"
        "  trigger --market <sym> --side <buy|sell> --dir <gte|lte> --trigger-price <T> [--price <T>] --lots <N> [--reduce-only]\n"
        "  trigger-cancel --id <ID>\n"
    )


def main():
    args = sys.argv[1:]
    if not args:
        print_usage()
        return

    profile = os.environ.get("MEX_PROFILE") or None
    profile_explicit = False
    use_default_creds = False
    human_out = False
    claim_code = None
    gateway_flag = None
    api_key_flag = None
    api_secret_flag = None

    def next_val(idx_ref, flag):
        if idx_ref[0] + 1 >= len(args):
            sys.stderr.write(f"missing value for {flag}\n")
            sys.exit(2)
        idx_ref[0] += 1
        return args[idx_ref[0]]

    p = [0]
    while p[0] < len(args):
        a = args[p[0]]
        if a == "--profile":
            profile = next_val(p, a)
            profile_explicit = True
        elif a == "--gateway":
            gateway_flag = next_val(p, a)
        elif a == "--api-key":
            api_key_flag = next_val(p, a)
        elif a == "--api-secret":
            api_secret_flag = next_val(p, a)
        elif a == "--human":
            human_out = True
        else:
            break
        p[0] += 1

    if p[0] >= len(args):
        print_usage()
        return

    sub = args[p[0]]
    if sub in ("--help", "-h", "help"):
        print_usage()
        return
    if sub in ("version", "--version"):
        sys.stdout.write(f"7mex-cli {VERSION} (python)\n")
        return
    if sub == "trade":
        p[0] += 1
        if p[0] >= len(args) or args[p[0]] in ("--help", "-h"):
            print_usage()
            return
        sub = args[p[0]]

    market = 0
    has_market = False
    side = 0
    has_side = False
    price = 0
    lots = 0
    order_id = 0
    cid = 0
    flags = 0
    depth = 10
    limit = 50
    pct = 100
    leverage = 10
    trig_dir = 0
    trig_price = 0
    is_spot = False
    dry_run = False

    p[0] += 1
    try:
        while p[0] < len(args):
            a = args[p[0]]
            if a in ("--help", "-h"):
                print_usage()
                return
            elif a == "--json":
                pass
            elif a == "--human":
                human_out = True
            elif a == "--profile":
                profile = next_val(p, a)
                profile_explicit = True
            elif a == "--default":
                use_default_creds = True
            elif a == "--gateway":
                gateway_flag = next_val(p, a)
            elif a == "--api-key":
                api_key_flag = next_val(p, a)
            elif a == "--api-secret":
                api_secret_flag = next_val(p, a)
            elif a in ("--market", "-m"):
                market = parse_market_arg(next_val(p, a))
                has_market = True
            elif a in ("--side", "-s"):
                side = parse_side_arg(next_val(p, a))
                has_side = True
            elif a in ("--price", "-p"):
                price = int(next_val(p, a), 10)
            elif a in ("--lots", "-l"):
                lots = int(next_val(p, a), 10)
            elif a in ("--id", "--order-id", "--trigger-id"):
                order_id = int(next_val(p, a), 10)
            elif a == "--cid":
                cid = int(next_val(p, a), 10)
            elif a == "--depth":
                depth = int(next_val(p, a), 10)
            elif a == "--limit":
                limit = int(next_val(p, a), 10)
            elif a == "--pct":
                pct = int(next_val(p, a), 10)
            elif a == "--leverage":
                leverage = int(next_val(p, a), 10)
            elif a == "--trigger-price":
                trig_price = int(next_val(p, a), 10)
            elif a == "--dir":
                d = next_val(p, a)
                trig_dir = 1 if d.lower() in ("lte", "1") else 0
            elif a == "--ioc":
                flags |= 1
            elif a == "--post-only":
                flags |= 2
            elif a == "--reduce-only":
                flags |= 4
            elif a == "--market-order":
                flags |= 8
            elif a == "--fok":
                flags |= 16
            elif a == "--spot":
                is_spot = True
            elif a == "--dry-run":
                dry_run = True
            elif a == "--code":
                claim_code = next_val(p, a)
            elif sub == "claim" and not a.startswith("-") and claim_code is None:
                claim_code = a
            else:
                sys.stderr.write(f"unknown flag: {a}\n")
                sys.exit(2)
            p[0] += 1
    except ValueError as ve:
        sys.stderr.write(f"{ve}\n")
        sys.exit(2)

    file_creds = load_creds_file(profile)
    gateway = gateway_flag or os.environ.get("MEX_GATEWAY") or file_creds["gateway"] or DEFAULT_GATEWAY
    api_key = api_key_flag or os.environ.get("MEX_API_KEY") or file_creds["api_key"]
    api_secret = api_secret_flag or os.environ.get("MEX_API_SECRET") or file_creds["api_secret"]

    if sub == "mcp":
        run_mcp_server(profile, gateway, api_key, api_secret)
        return

    cli = MexClient(gateway, api_key, api_secret)

    if sub == "claim":
        if not claim_code:
            sys.stdout.write('{"ok":false,"error":"usage: 7mex claim <7mx_...>"}\n')
            sys.exit(2)
        anon_cli = MexClient(gateway)
        st, body = anon_cli.request("POST", "/api/auth/agent/claim", "", json_dumps_compact({"code": claim_code}))
        if st >= 400:
            sys.stdout.write(body + "\n")
            sys.exit(1)
        obj = json_loads_no_float(body)
        if not obj.get("ok"):
            sys.stdout.write(body + "\n")
            sys.exit(1)
        uid_s = str(obj.get("uid", "0"))
        name_s = str(obj.get("name", "agent"))
        target_profile = None if use_default_creds else (profile if (profile_explicit and profile) else f"agent-{uid_s}")
        saved_path = save_creds_file(target_profile, gateway, obj["api_key"], obj["api_secret"])
        sys.stdout.write(json_dumps_compact({
            "ok": True,
            "profile": target_profile or "default",
            "saved": saved_path,
            "agent": name_s,
            "uid": uid_s,
            "gateway": gateway,
        }) + "\n")
        return

    if sub == "schema":
        st, b = MexClient(gateway).request("GET", "/api/schema")
        sys.stdout.write(b + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub == "markets":
        st, b = MexClient(gateway).request("GET", "/api/markets")
        sys.stdout.write((format_markets_human(b) if (human_out and st < 400) else b) + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub == "book":
        st, b = MexClient(gateway).request("GET", "/api/book", f"market={market}&depth={depth}&spot={1 if is_spot else 0}")
        sys.stdout.write((format_book_human(market, b) if (human_out and st < 400) else b) + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if not api_key or not api_secret:
        sys.stdout.write('{"ok":false,"error":"not authenticated — run \'7mex claim <7mx_...> --profile <name>\' first, or pass --profile <name>"}\n')
        sys.exit(1)

    if sub == "account":
        st, b = cli.request("GET", "/api/account")
        sys.stdout.write((format_account_human(b) if (human_out and st < 400) else b) + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub in ("fills", "history"):
        st, b = cli.request("GET", "/api/fills", f"limit={limit}")
        sys.stdout.write((format_fills_human(b) if (human_out and st < 400) else b) + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub == "orders":
        st, b = cli.request("GET", "/api/history/orders", f"limit={limit}")
        sys.stdout.write(b + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub == "ledger":
        st, b = cli.request("GET", "/api/history/ledger", f"limit={limit}")
        sys.stdout.write(b + "\n")
        if st >= 400:
            sys.exit(1)
        return

    if sub == "place":
        if not has_side or lots <= 0:
            sys.stderr.write("place requires --side <buy|sell> --lots <N> (--price <T> or --market-order)\n")
            sys.exit(2)
        if dry_run:
            dr_payload = json_dumps_compact({"market": market, "side": side, "price": price, "lots": lots, "flags": flags, "is_spot": is_spot, "cid": cid, "dry_run": True})
            st_dr, b_dr = cli.request("POST", "/api/order", "", dr_payload)
            _, b_acc = cli.request("GET", "/api/account")
            _, b_bk = MexClient(gateway).request("GET", "/api/book", f"market={market}&depth=1&spot={1 if is_spot else 0}")
            would_succeed = st_dr < 400
            warn_val = None
            try:
                dp = json_loads_no_float(b_dr)
                if "would_succeed" in dp:
                    would_succeed = bool(dp["would_succeed"])
                warn_val = dp.get("warning") or dp.get("error")
                if dp.get("error"):
                    would_succeed = False
            except Exception:
                pass
            try:
                bk_obj = json_loads_no_float(b_bk)
            except Exception:
                bk_obj = {}
            try:
                acc_obj = json_loads_no_float(b_acc)
            except Exception:
                acc_obj = {}
            sys.stdout.write(json_dumps_compact({
                "dry_run": True,
                "would_succeed": would_succeed,
                "warning": warn_val,
                "market": market,
                "side": side,
                "price": price,
                "lots": str(lots),
                "flags": flags,
                "cid": str(cid),
                "book": bk_obj,
                "account": acc_obj,
            }) + "\n")
            if not would_succeed:
                sys.exit(1)
            return
        payload = json_dumps_compact({"market": market, "side": side, "price": price, "lots": lots, "flags": flags, "is_spot": is_spot, "cid": cid})
        st, b = cli.request("POST", "/api/order", "", payload)
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "amend":
        st, b = cli.request("POST", "/api/amend", "", json_dumps_compact({"order_id": order_id, "price": price, "lots": lots}))
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "cancel":
        st, b = cli.request("POST", "/api/cancel", "", json_dumps_compact({"order_id": order_id, "is_spot": is_spot}))
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "cancel-all":
        m_val = market if has_market else 0xFFFF
        st, b = cli.request("POST", "/api/cancel_all", "", json_dumps_compact({"market": m_val}))
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "leverage":
        st, b = cli.request("POST", "/api/leverage", "", json_dumps_compact({"market": market, "leverage": leverage}))
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "trigger":
        eff_flags = (flags | 8) if price == 0 else flags
        payload = json_dumps_compact({"market": market, "side": side, "dir": trig_dir, "trigger_price": trig_price, "price": price, "lots": lots, "flags": eff_flags})
        st, b = cli.request("POST", "/api/trigger", "", payload)
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "trigger-cancel":
        st, b = cli.request("POST", "/api/trigger_cancel", "", json_dumps_compact({"trigger_id": order_id, "order_id": order_id}))
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    if sub == "close":
        st_a, b_a = cli.request("GET", "/api/account")
        if st_a >= 400:
            sys.stdout.write(b_a + "\n")
            sys.exit(1)
        pos_size = 0
        for it in json_loads_no_float(b_a).get("positions") or []:
            if isinstance(it, dict) and as_int(it.get("market"), -1) == market:
                pos_size = as_int(it.get("size"), 0)
        if pos_size == 0:
            sys.stdout.write('{"ok":true,"closed":0,"reason":"no_open_position"}\n')
            return
        close_lots = max(1, (abs(pos_size) * min(pct, 100)) // 100)
        close_side = 1 if pos_size > 0 else 0
        if dry_run:
            sys.stdout.write(json_dumps_compact({"dry_run": True, "action": "close", "market": market, "side": close_side, "lots": close_lots, "flags": 12}) + "\n")
            return
        payload = json_dumps_compact({"market": market, "side": close_side, "price": 0, "lots": close_lots, "flags": 12, "is_spot": False, "cid": cid})
        st, b = cli.request("POST", "/api/order", "", payload)
        sys.stdout.write(b + "\n")
        if response_failed(st, b):
            sys.exit(1)
        return

    sys.stderr.write(f"unknown command: {sub}\n")
    print_usage()
    sys.exit(2)


if __name__ == "__main__":
    main()
