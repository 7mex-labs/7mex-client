/**
 * Zero-dependency TypeScript / Node 18+ SDK for 7MEX (https://7mex.ai).
 * - Exact string -> BigInt fixed-point conversion (ZERO floating-point math for money).
 * - Auto-loads isolated credentials from ~/.7mex/<profile>.env (created by `7mex claim`).
 */

import { createHmac } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const DEFAULT_GATEWAY = "https://7mex.ai";

export const MARKETS = {
  0: { id: 0, symbol: "BTC-PERP", base: "BTC", tickDiv: 1n, lotDiv: 100n },
  1: { id: 1, symbol: "ETH-PERP", base: "ETH", tickDiv: 10n, lotDiv: 10n },
  2: { id: 2, symbol: "SOL-PERP", base: "SOL", tickDiv: 100n, lotDiv: 1n },
} as const;

export type MarketId = 0 | 1 | 2;
export type MarketInput = MarketId | "BTC" | "BTC-PERP" | "ETH" | "ETH-PERP" | "SOL" | "SOL-PERP";
export type SideInput = 0 | 1 | "buy" | "sell" | "long" | "short";

export class SevenMexError extends Error {
  readonly status: number;
  readonly payload: Record<string, unknown>;
  constructor(message: string, status = 0, payload: Record<string, unknown> = {}) {
    super(message);
    this.name = "SevenMexError";
    this.status = status;
    this.payload = payload;
  }
}

export function resolveMarket(m: MarketInput | string): MarketId {
  if (m === 0 || m === 1 || m === 2) return m;
  const s = String(m).trim().toUpperCase();
  if (s === "0" || s === "BTC" || s === "BTC-PERP") return 0;
  if (s === "1" || s === "ETH" || s === "ETH-PERP") return 1;
  if (s === "2" || s === "SOL" || s === "SOL-PERP") return 2;
  throw new Error(`Unknown market: ${m}`);
}

export function resolveSide(side: SideInput | string): 0 | 1 {
  if (side === 0 || side === 1) return side;
  const s = String(side).trim().toLowerCase();
  if (s === "buy" || s === "long" || s === "0") return 0;
  if (s === "sell" || s === "short" || s === "1") return 1;
  throw new Error(`Invalid side: ${side}`);
}

/** Exact fixed-point decimal string -> integer scaled by 1, 10, or 100 (ZERO floats!). */
export function decimalStrToScaledInt(raw: string, scale: bigint): bigint {
  const s = raw.trim();
  const match = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!match) throw new Error(`Invalid non-negative decimal string: ${raw}`);
  const whole = BigInt(match[1]);
  const fracStr = match[2] ?? "";
  const scaleDigits = scale === 1n ? 0 : scale === 10n ? 1 : scale === 100n ? 2 : 6;
  if (fracStr.length > scaleDigits) {
    const extra = fracStr.slice(scaleDigits);
    if (!/^0*$/.test(extra)) throw new Error(`Value ${raw} exceeds precision (scale=${scale})`);
  }
  const padded = fracStr.slice(0, scaleDigits).padEnd(scaleDigits, "0");
  return whole * scale + (padded ? BigInt(padded) : 0n);
}

export function signRequest(secret: string, tsMs: string, method: string, path: string, body: string): string {
  return createHmac("sha256", secret).update(`${tsMs}\n${method}\n${path}\n${body}`).digest("hex");
}

export function loadProfileEnv(profile?: string): Record<string, string> {
  if (profile && !/^[a-zA-Z0-9_-]{1,48}$/.test(profile)) {
    throw new Error(`Invalid profile name: ${profile}`);
  }
  const filePath = profile
    ? join(homedir(), ".7mex", `${profile}.env`)
    : join(homedir(), ".7mex", "credentials");
  const out: Record<string, string> = {};
  if (!existsSync(filePath)) return out;
  for (const rawLine of readFileSync(filePath, "utf8").split("\n")) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("export ")) line = line.slice(7).trim();
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim().replace(/^['"]|['"]$/g, "");
    if (v) out[k] = v;
  }
  return out;
}

export interface ClientOptions {
  profile?: string;
  apiKey?: string;
  apiSecret?: string;
  gateway?: string;
}

export class SevenMexClient {
  readonly gateway: string;
  readonly apiKey?: string;
  readonly apiSecret?: string;

  constructor(opts: ClientOptions = {}) {
    const fileCreds = loadProfileEnv(opts.profile ?? process.env.MEX_PROFILE);
    this.gateway = (opts.gateway ?? process.env.MEX_GATEWAY ?? fileCreds.MEX_GATEWAY ?? DEFAULT_GATEWAY).replace(/\/+$/, "");
    this.apiKey = opts.apiKey ?? process.env.MEX_API_KEY ?? fileCreds.MEX_API_KEY;
    this.apiSecret = opts.apiSecret ?? process.env.MEX_API_SECRET ?? fileCreds.MEX_API_SECRET;
  }

  private async request<T = Record<string, unknown>>(
    method: "GET" | "POST",
    path: string,
    opts: { query?: string; body?: Record<string, unknown>; auth?: boolean } = {},
  ): Promise<T> {
    const url = `${this.gateway}${path}${opts.query ? `?${opts.query}` : ""}`;
    const bodyStr = opts.body ? JSON.stringify(opts.body) : "";
    const headers: Record<string, string> = { "User-Agent": "7mex-ts-sdk/1.4" };
    if (opts.body) headers["Content-Type"] = "application/json";
    if (opts.auth !== false) {
      if (!this.apiKey || !this.apiSecret) {
        throw new SevenMexError("Not authenticated — run '7mex claim <7mx_code>' and pass { profile: 'agent-<uid>' }");
      }
      const ts = String(Date.now());
      headers["X-7MEX-KEY"] = this.apiKey;
      headers["X-7MEX-TS"] = ts;
      headers["X-7MEX-SIG"] = signRequest(this.apiSecret, ts, method, path, bodyStr);
    }
    const res = await fetch(url, { method, headers, body: method === "POST" ? bodyStr : undefined });
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok || data.ok === false) {
      throw new SevenMexError(String(data.hint ?? data.error ?? data.code_name ?? `HTTP ${res.status}`), res.status, data);
    }
    return data as T;
  }

  markets() { return this.request("GET", "/api/markets", { auth: false }); }
  book(market: MarketInput, depth = 5) {
    return this.request("GET", "/api/book", { query: `market=${resolveMarket(market)}&depth=${depth}&spot=0`, auth: false });
  }
  account() { return this.request("GET", "/api/account"); }
  fills(limit = 50, offset = 0) { return this.request("GET", "/api/fills", { query: `limit=${limit}&offset=${offset}` }); }
  orders(limit = 50, offset = 0) { return this.request("GET", "/api/history/orders", { query: `limit=${limit}&offset=${offset}` }); }
  ledger(limit = 50, offset = 0) { return this.request("GET", "/api/history/ledger", { query: `limit=${limit}&offset=${offset}` }); }

  placeOrder(p: {
    market: MarketInput;
    side: SideInput;
    size: string;
    price?: string;
    marketOrder?: boolean;
    ioc?: boolean;
    postOnly?: boolean;
    reduceOnly?: boolean;
    fok?: boolean;
    cid?: number;
  }) {
    const m = resolveMarket(p.market);
    const meta = MARKETS[m];
    const lots = Number(decimalStrToScaledInt(p.size, meta.lotDiv));
    const isMkt = p.marketOrder || !p.price;
    const px = isMkt ? 0 : Number(decimalStrToScaledInt(p.price!, meta.tickDiv));
    const flags = (p.ioc ? 1 : 0) | (p.postOnly ? 2 : 0) | (p.reduceOnly ? 4 : 0) | (isMkt ? 8 : 0) | (p.fok ? 16 : 0);
    return this.request("POST", "/api/order", {
      body: { market: m, side: resolveSide(p.side), price: px, lots, flags, is_spot: false, cid: p.cid ?? 0 },
    });
  }

  cancelOrder(orderId: number | string) {
    return this.request("POST", "/api/cancel", { body: { order_id: Number(orderId), is_spot: false } });
  }
  cancelAll(market?: MarketInput) {
    return this.request("POST", "/api/cancel_all", { body: { market: market === undefined ? 0xffff : resolveMarket(market) } });
  }
  setLeverage(market: MarketInput, leverage: number) {
    return this.request("POST", "/api/leverage", { body: { market: resolveMarket(market), leverage } });
  }
  placeTrigger(p: {
    market: MarketInput;
    side: SideInput;
    dir: "gte" | "lte";
    triggerPrice: string;
    size: string;
    price?: string;
    reduceOnly?: boolean;
  }) {
    const m = resolveMarket(p.market);
    const meta = MARKETS[m];
    const tPx = Number(decimalStrToScaledInt(p.triggerPrice, meta.tickDiv));
    const lots = Number(decimalStrToScaledInt(p.size, meta.lotDiv));
    const limPx = p.price ? Number(decimalStrToScaledInt(p.price, meta.tickDiv)) : 0;
    const ro = p.reduceOnly !== false;
    const flags = (ro ? 4 : 0) | (limPx === 0 ? 8 : 0);
    return this.request("POST", "/api/trigger", {
      body: { market: m, side: resolveSide(p.side), dir: p.dir === "lte" ? 1 : 0, trigger_price: tPx, price: limPx, lots, flags },
    });
  }
  cancelTrigger(triggerId: number | string) {
    const tid = Number(triggerId);
    return this.request("POST", "/api/trigger_cancel", { body: { trigger_id: tid, order_id: tid } });
  }
}
