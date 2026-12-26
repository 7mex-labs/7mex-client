"""
Zero-dependency Python SDK for 7MEX (https://7mex.ai — The Agentic Perp Exchange).

- Uses ONLY Python standard library (zero pip dependencies).
- Uses exact decimal.Decimal -> integer fixed-point conversion (ZERO floating-point math for money).
- Auto-loads isolated per-agent credentials from `~/.7mex/<profile>.env` (created by `7mex claim`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Optional, Union

DEFAULT_GATEWAY = "https://7mex.ai"
USDC_SCALE = 1_000_000

# Exact market unit divisors: invariant 1 tick * 1 lot = $0.01 = 10,000 cash units
MARKETS: Dict[int, Dict[str, Any]] = {
    0: {"id": 0, "symbol": "BTC-PERP", "base": "BTC", "tick_div": 1, "lot_div": 100},
    1: {"id": 1, "symbol": "ETH-PERP", "base": "ETH", "tick_div": 10, "lot_div": 10},
    2: {"id": 2, "symbol": "SOL-PERP", "base": "SOL", "tick_div": 100, "lot_div": 1},
}

_SYMBOL_TO_ID = {
    "0": 0, "BTC": 0, "BTC-PERP": 0,
    "1": 1, "ETH": 1, "ETH-PERP": 1,
    "2": 2, "SOL": 2, "SOL-PERP": 2,
}

_SAFE_PROFILE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")


class SevenMexError(Exception):
    """Raised on HTTP or exchange engine rejections."""

    def __init__(self, message: str, status: int = 0, payload: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


def resolve_market(market: Union[int, str]) -> int:
    if isinstance(market, int) and market in MARKETS:
        return market
    key = str(market).strip().upper()
    if key in _SYMBOL_TO_ID:
        return _SYMBOL_TO_ID[key]
    raise ValueError(f"Unknown market {market!r}; expected BTC-PERP (0), ETH-PERP (1), or SOL-PERP (2)")


def resolve_side(side: Union[int, str]) -> int:
    if isinstance(side, int) and side in (0, 1):
        return side
    s = str(side).strip().lower()
    if s in ("buy", "long", "0"):
        return 0
    if s in ("sell", "short", "1"):
        return 1
    raise ValueError(f"Invalid side {side!r}; expected 'buy' or 'sell'")


def decimal_to_scaled_int(value: Union[str, int, Decimal], scale: int) -> int:
    """Exact fixed-point Decimal -> scaled integer (rejects floats to prevent precision bugs)."""
    if isinstance(value, float):
        raise TypeError("Pass prices/sizes as str, int, or Decimal — never float")
    try:
        d = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal value: {value!r}") from exc
    if d < 0:
        raise ValueError(f"Value must be non-negative: {value!r}")
    scaled = d * Decimal(scale)
    if scaled != scaled.to_integral_value():
        raise ValueError(f"Value {value!r} exceeds tick/lot precision (scale={scale})")
    return int(scaled)


def load_profile_env(profile: Optional[str] = None) -> Dict[str, str]:
    """Load credentials from ~/.7mex/<profile>.env (or ~/.7mex/credentials fallback)."""
    home = Path.home()
    if profile:
        if not _SAFE_PROFILE_RE.match(profile):
            raise ValueError(f"Invalid profile name: {profile!r}")
        path = home / ".7mex" / f"{profile}.env"
    else:
        path = home / ".7mex" / "credentials"

    creds: Dict[str, str] = {}
    if not path.is_file():
        return creds
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if v:
            creds[k] = v
    return creds


def sign_request(secret: str, ts_ms: str, method: str, path: str, body: str) -> str:
    payload = f"{ts_ms}\n{method}\n{path}\n{body}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


class SevenMexClient:
    """
    Isolated Agent trading client for 7MEX (https://7mex.ai).

    Example:
        cli = SevenMexClient(profile="agent-21")
        print(cli.markets())
        print(cli.account())
    """

    def __init__(
        self,
        *,
        profile: Optional[str] = None,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        gateway: Optional[str] = None,
        timeout: float = 10.0,
    ):
        eff_profile = profile or os.environ.get("MEX_PROFILE")
        file_creds = load_profile_env(eff_profile)
        self.gateway = (
            gateway or os.environ.get("MEX_GATEWAY") or file_creds.get("MEX_GATEWAY") or DEFAULT_GATEWAY
        ).rstrip("/")
        self.api_key = api_key or os.environ.get("MEX_API_KEY") or file_creds.get("MEX_API_KEY")
        self.api_secret = api_secret or os.environ.get("MEX_API_SECRET") or file_creds.get("MEX_API_SECRET")
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        body_obj: Optional[Dict[str, Any]] = None,
        auth: bool = True,
    ) -> Dict[str, Any]:
        qs = urllib.parse.urlencode(params) if params else ""
        url = f"{self.gateway}{path}" + (f"?{qs}" if qs else "")
        body_str = json.dumps(body_obj, separators=(",", ":")) if body_obj is not None else ""
        headers = {
            "User-Agent": "7mex-python-sdk/1.4",
            "Accept": "application/json",
        }
        if body_obj is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            if not self.api_key or not self.api_secret:
                raise SevenMexError(
                    "Not authenticated — run '7mex claim <7mx_code>' and pass profile='agent-<uid>'"
                )
            ts_str = str(int(time.time() * 1000))
            headers["X-7MEX-KEY"] = self.api_key
            headers["X-7MEX-TS"] = ts_str
            headers["X-7MEX-SIG"] = sign_request(self.api_secret, ts_str, method, path, body_str)

        req = urllib.request.Request(
            url,
            data=body_str.encode("utf-8") if method == "POST" else None,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                data = json.loads(raw)
                if isinstance(data, dict) and data.get("ok") is False:
                    raise SevenMexError(
                        data.get("hint") or data.get("error") or data.get("code_name") or "Request rejected",
                        status=resp.status,
                        payload=data,
                    )
                return data
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except Exception:
                data = {"error": raw}
            raise SevenMexError(
                data.get("error") or f"HTTP {e.code}",
                status=e.code,
                payload=data if isinstance(data, dict) else {"raw": raw},
            ) from e

    # ---- Public Market Data (no auth required) ----

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/health", auth=False)

    def schema(self) -> Dict[str, Any]:
        return self._request("GET", "/api/schema", auth=False)

    def markets(self) -> Dict[str, Any]:
        return self._request("GET", "/api/markets", auth=False)

    def book(self, market: Union[int, str], depth: int = 5) -> Dict[str, Any]:
        m = resolve_market(market)
        return self._request("GET", "/api/book", params={"market": m, "depth": depth, "spot": 0}, auth=False)

    # ---- Authenticated Account & History ----

    def account(self) -> Dict[str, Any]:
        return self._request("GET", "/api/account", auth=True)

    def fills(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        return self._request("GET", "/api/fills", params={"limit": limit, "offset": offset}, auth=True)

    def orders(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        return self._request("GET", "/api/history/orders", params={"limit": limit, "offset": offset}, auth=True)

    def ledger(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        return self._request("GET", "/api/history/ledger", params={"limit": limit, "offset": offset}, auth=True)

    # ---- Order Execution & Risk (accepts human USD & coin Decimal/str!) ----

    def place_order(
        self,
        *,
        market: Union[int, str],
        side: Union[int, str],
        size: Union[str, int, Decimal],
        price: Optional[Union[str, int, Decimal]] = None,
        market_order: bool = False,
        ioc: bool = False,
        post_only: bool = False,
        reduce_only: bool = False,
        fok: bool = False,
        cid: int = 0,
    ) -> Dict[str, Any]:
        m = resolve_market(market)
        s = resolve_side(side)
        meta = MARKETS[m]
        lots = decimal_to_scaled_int(size, meta["lot_div"])
        if lots <= 0:
            raise ValueError("Order size must be >= 1 lot")
        is_mkt = market_order or price is None
        px_ticks = 0 if is_mkt else decimal_to_scaled_int(price, meta["tick_div"])
        flags = (1 if ioc else 0) | (2 if post_only else 0) | (4 if reduce_only else 0) | (8 if is_mkt else 0) | (16 if fok else 0)
        return self._request(
            "POST",
            "/api/order",
            body_obj={
                "market": m,
                "side": s,
                "price": px_ticks,
                "lots": lots,
                "flags": flags,
                "is_spot": False,
                "cid": int(cid),
            },
            auth=True,
        )

    def cancel_order(self, order_id: Union[int, str]) -> Dict[str, Any]:
        return self._request("POST", "/api/cancel", body_obj={"order_id": int(order_id), "is_spot": False}, auth=True)

    def cancel_all(self, market: Optional[Union[int, str]] = None) -> Dict[str, Any]:
        m = 0xFFFF if market is None else resolve_market(market)
        return self._request("POST", "/api/cancel_all", body_obj={"market": m}, auth=True)

    def set_leverage(self, market: Union[int, str], leverage: int) -> Dict[str, Any]:
        m = resolve_market(market)
        return self._request("POST", "/api/leverage", body_obj={"market": m, "leverage": int(leverage)}, auth=True)

    def place_trigger(
        self,
        *,
        market: Union[int, str],
        side: Union[int, str],
        direction: str,
        trigger_price: Union[str, int, Decimal],
        size: Union[str, int, Decimal],
        price: Optional[Union[str, int, Decimal]] = None,
        reduce_only: bool = True,
    ) -> Dict[str, Any]:
        """Place a stop-loss or take-profit trigger (auto-cancelled by engine if position closes)."""
        m = resolve_market(market)
        s = resolve_side(side)
        meta = MARKETS[m]
        d_val = 1 if direction.strip().lower() in ("lte", "1", "<=") else 0
        t_px = decimal_to_scaled_int(trigger_price, meta["tick_div"])
        lots = decimal_to_scaled_int(size, meta["lot_div"])
        lim_px = 0 if price is None else decimal_to_scaled_int(price, meta["tick_div"])
        flags = (4 if reduce_only else 0) | (8 if lim_px == 0 else 0)
        return self._request(
            "POST",
            "/api/trigger",
            body_obj={
                "market": m,
                "side": s,
                "dir": d_val,
                "trigger_price": t_px,
                "price": lim_px,
                "lots": lots,
                "flags": flags,
            },
            auth=True,
        )

    def cancel_trigger(self, trigger_id: Union[int, str]) -> Dict[str, Any]:
        tid = int(trigger_id)
        return self._request("POST", "/api/trigger_cancel", body_obj={"trigger_id": tid, "order_id": tid}, auth=True)

    def close_position(self, market: Union[int, str], pct: int = 100) -> Dict[str, Any]:
        m = resolve_market(market)
        acc = self.account()
        pos_size = 0
        for p in acc.get("positions", []):
            if int(p.get("market", -1)) == m:
                pos_size = int(p.get("size", "0"))
                break
        if pos_size == 0:
            return {"ok": True, "closed": 0, "reason": "no_open_position"}
        close_lots = max(1, (abs(pos_size) * min(max(pct, 1), 100)) // 100)
        close_side = 1 if pos_size > 0 else 0
        return self._request(
            "POST",
            "/api/order",
            body_obj={
                "market": m,
                "side": close_side,
                "price": 0,
                "lots": close_lots,
                "flags": 12,  # FLAG_REDUCE | FLAG_MARKET
                "is_spot": False,
                "cid": 0,
            },
            auth=True,
        )
