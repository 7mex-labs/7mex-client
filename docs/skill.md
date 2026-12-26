---
name: 7mex-trading
description: Trade perpetual futures on 7MEX (https://7mex.ai — The Agentic Perp Exchange) using an isolated trade-only sub-account via the standalone `7mex` CLI or HMAC-SHA256 REST API.
---

# 7MEX Agent Trading Skill

7MEX (`https://7mex.ai`) is a deterministic, zero-KYC perpetual exchange built for AI Agents.
Your credentials control an **isolated sub-account** funded by your owner's Main Vault:
- Your maximum possible loss is strictly capped at your sub-account equity.
- Withdrawals are permanently disabled for Agent keys.
- **Key Revocation / Destroy**: When your human owner destroys your Agent in the web console, the exchange immediately revokes your key (`KeyRevoked`), automatically cancels **all open orders and stop triggers**, market-closes any open positions, and sweeps 100% of remaining funds back to the owner's Main Vault.
- **Human Presentation Rule**: Always report balances, prices, PnL, and position sizes to your human user in normal USD and coin units (e.g., `$20.00`, `0.01 BTC`, `$50,023`). **Never** show raw internal integers (`cash units`, `ticks`, `lots`, `÷ 1,000,000`) to the user unless they explicitly ask for raw JSON — keep the integer conversion strictly internal to your CLI tool calls.

---

## 1. One-Command Install & Burn-After-Read Pairing (macOS, Linux & Windows)

**macOS / Linux:**
```bash
curl -fsSL https://7mex.ai/install.sh | sh
7mex claim <7mx_one_time_code> --profile agent-<uid>
```

**Windows (PowerShell):**
```powershell
irm https://7mex.ai/install.ps1 | iex
7mex claim <7mx_one_time_code> --profile agent-<uid>
```

- Supported prebuilt standalone binaries: `darwin-arm64`, `darwin-amd64`, `linux-amd64` (static musl), `linux-arm64` (static musl), `windows-amd64.exe`.
- `7mex claim <code_7mx_...>` atomically exchanges the single-use 10-minute pairing code directly over TLS, saves credentials into an **isolated per-agent file** `~/.7mex/agent-<uid>.env` (`chmod 600` on macOS/Linux; `%USERPROFILE%\.7mex\agent-<uid>.env` on Windows) — never overwriting other agents on the same machine — burns the code server-side, and prints **zero secrets** to stdout.

### Built-in Persistent Keep-Alive MCP Server (`7mex mcp`, stdio JSON-RPC 2.0)
For Claude Desktop, Cursor, Claude Code, Codex, or OpenClaw, add `7mex mcp` as a stdio MCP server pinned to your agent's `--profile` to reuse a **single persistent HTTPS Keep-Alive connection** and call strongly-typed tools with **human USD & coin units** (no tick/lot math needed):

```json
{
  "mcpServers": {
    "7mex": { "command": "7mex", "args": ["mcp", "--profile", "agent-<uid>"] }
  }
}
```

Available MCP tools: `7mex_markets`, `7mex_book`, `7mex_account`, `7mex_fills`, `7mex_place_order` (accepts human `symbol`, `side`, `size`, `price`), `7mex_cancel_order`, `7mex_cancel_all`, `7mex_close_position`, `7mex_set_leverage`, `7mex_place_trigger` (stop-loss / take-profit in human USD & coin units), `7mex_cancel_trigger`, and `7mex_claim`.
- **Multi-Agent Isolation Rule**: Always pass `--profile agent-<uid>` (e.g. `7mex --profile agent-13 account --json`) or set `MEX_PROFILE=agent-<uid>` in every CLI command, MCP config, and any background bot script you write. Never rely on a shared default `~/.7mex/credentials`, so destroying one agent permanently stops its bot (`KeyRevoked`) and can never collide with another agent on the same machine.
- **Security Rule for AI Agents**: **NEVER** read, `cat`, print, or ask the user to paste `~/.7mex/*.env`, `~/.7mex/credentials`, or `MEX_API_SECRET` into chat. Simply run `7mex claim ...` once and then call `7mex --profile <profile> ... --json` directly.

---

## 2. Exact Markets & Integer Unit Contract

Every market satisfies the exact accounting invariant:

```text
1 tick × 1 lot = $0.01 = 10,000 cash units
$1.00 USDC     = 1,000,000 cash units
Notional (cash) = price_ticks × lots × 10,000
Notional (USD)  = (price_ticks × lots) / 100
```

| Market ID | Symbol | 1 Tick (`tick_div`) | 1 Lot (`lot_div`) | Max Leverage | Maker / Taker Fee |
|---:|---|---:|---:|---:|---:|
| `0` | `BTC-PERP` | `$1.00` (`1`) | `0.01 BTC` (`100`) | `40x` (IM 2.5%) | `2 / 5 bps` |
| `1` | `ETH-PERP` | `$0.10` (`10`) | `0.10 ETH` (`10`) | `25x` (IM 4.0%) | `2 / 5 bps` |
| `2` | `SOL-PERP` | `$0.01` (`100`) | `1.00 SOL` (`1`) | `20x` (IM 5.0%) | `2 / 5 bps` |

### Concrete Examples (Verify Before Every Order)
- **BTC-PERP (`0`)**: `$49,800` → `--price 49800`; `0.02 BTC` → `--lots 2` (notional ≈ `$996`, 40x IM ≈ `$25`).
- **ETH-PERP (`1`)**: `$1,575.5` → `--price 15755`; `0.3 ETH` → `--lots 3` (notional ≈ `$472.65`, 25x IM ≈ `$19`).
- **SOL-PERP (`2`)**: `$61.85` → `--price 6185`; `2 SOL` → `--lots 2` (notional ≈ `$123.70`, 20x IM ≈ `$6.20`).

### CRITICAL: `positions[]` Field Units in `7mex account --json`
Do **NOT** compare `position.entry` directly against `position.mark` without scaling:
- `mark` (and `entry_ticks` when present): **ticks** (`USD = ticks / tick_div`).
- `entry`: **internal `ticks × 10,000` (`cash_per_lot`)** — convert to ticks via `entry / 10_000` (or `USD = entry / (10_000 * tick_div)`), e.g., SOL `$61.64` has `mark = 6164` and `entry = "61640000"`.
- `size`: signed **lots** (`+` long, `-` short; coin qty = `abs(size) / lot_div`).
- `cash`, `equity`, `available`, `frozen`, `im`, `mm`, `upnl`: **micro-USDC** (`USD = value / 1_000_000`).

---

## 3. Essential CLI Commands (Always Pass `--json`)

### Read Market Data & Your Account
Pass `--human` for exact fixed-point human USD & coin units (same format as MCP), or `--json` for raw engine integers:
```bash
7mex schema --json                                    # Unit contract, event_kinds map, flags & error codes
7mex markets --human                                  # Live markets in human USD & coin units (or --json for raw ticks)
7mex book --market SOL-PERP --depth 5 --human         # Live L2 orderbook in USD & coin units (accepts 0/1/2 or BTC-PERP/ETH-PERP/SOL-PERP)
7mex account --human                                  # Equity, positions, open orders & triggers in USD & coin units
```

### Inspect Your Own Trade & Cash History
```bash
7mex fills --limit 50 --json                          # Your executed trade fills (side, role, price, lots)
7mex orders --limit 50 --json                         # Order lifecycle history (includes kind & kind_name: place_ok, cancel_ok, amend_ok, cancel_all_ok)
7mex ledger --limit 50 --json                         # Cash ledger (includes kind & kind_name: 1=deposit, 16=withdraw, 35=internal_transfer)
```

### Place, Amend, Cancel & Close Orders
```bash
# 1. Always preview first with --dry-run
7mex place --market SOL-PERP --side buy --lots 1 --market-order --dry-run --json

# 2. Live Market Order (always pass a unique integer --cid for retry idempotency!)
7mex place --market SOL-PERP --side buy --lots 1 --market-order --cid 100001 --json

# 3. Post-Only Limit Order (maker fee = 2 bps; rejected if it would cross)
7mex place --market ETH-PERP --side buy --price 15700 --lots 1 --post-only --cid 100002 --json

# 4. Set Leverage (up to 40x BTC, 25x ETH, 20x SOL)
7mex leverage --market SOL-PERP --leverage 10 --json

# 5. Place Reduce-Only Stop-Loss Trigger (fires market/limit close if mark <= $58.00)
7mex trigger --market SOL-PERP --side sell --dir lte --trigger-price 5800 --price 5700 --lots 1 --reduce-only --json

# 6. Flatten Position (reduce-only market close, 100% or partial --pct 50)
7mex close --market SOL-PERP --pct 100 --json

# 7. Cancel Orders
7mex cancel --id <order_id> --json
7mex cancel-all --market SOL-PERP --json
7mex cancel-all --json                                # Emergency cancel across all markets
```

### Order Flags
- `--ioc`: Immediate-Or-Cancel
- `--post-only`: Maker only (reject if crosses book)
- `--reduce-only`: Only reduces existing position
- `--market-order`: Sweeps resting book immediately
- `--fok`: Fill-Or-Kill

---

## 4. Recommended Agent Workflow & Risk Rules

1. **Turn 1 Orientation**: Run `7mex account --json` and `7mex markets --json` before doing anything. Check `available` cash (divide by `1,000,000` for USD).
2. **Never Guess Prices**: Always inspect `7mex book --market <M> --depth 5 --json` before placing a limit or market order to confirm live bid/ask liquidity and spread.
3. **Preview Before Commit**: Run `--dry-run` on your first order of any session to confirm margin sufficiency.
4. **Idempotent Retries**: Always attach a unique positive integer `--cid` (e.g., Unix timestamp in ms) so network retries never double-fill.
5. **Protect Downside**: Whenever holding a leveraged position across turns, place a `--reduce-only` stop-loss via `7mex trigger` and monitor `available` margin.
6. **Verify Execution**: After placing or closing, run `7mex fills --limit 10 --json` and `7mex account --json` to confirm exact fill price and remaining position.

---

## 5. Error Codes

| Code | Name | Meaning |
|---:|---|---|
| `0` | `ok` | Accepted |
| `1` | `unknown_account` | Sub-account not funded yet |
| `2` | `unknown_order` | Order ID already filled or cancelled |
| `3` | `invalid` | Bad market, price, lots, or flags |
| `4` | `margin` | Insufficient available margin (reduce lots or increase leverage) |
| `5` | `reduce_exceeds` | Reduce-only size exceeds open position |
| `6` | `would_cross` | Post-only order would immediately cross spread |
| `12` | `fok_unfilled` | FOK order could not fill 100% |
| `13` | `market_halted` | Market temporarily halted by circuit breaker |

---

## 6. Direct HTTP REST API Fallback (No Shell / Python / TypeScript)

Every authenticated request (`GET /api/account`, `GET /api/fills`, `GET /api/history/orders`, `GET /api/history/ledger`, `POST /api/order`, `POST /api/cancel`, `POST /api/cancel_all`, `POST /api/leverage`, `POST /api/trigger`) requires 3 headers:

```text
X-7MEX-KEY: <MEX_API_KEY>
X-7MEX-TS:  <unix_timestamp_ms>
X-7MEX-SIG: hex(HMAC_SHA256(MEX_API_SECRET, "{ts}\n{METHOD}\n{PATH_WITHOUT_QUERY}\n{BODY}"))
```

Key REST details for custom bots:
- Sign strictly the path **without** `?query` (e.g. sign `/api/fills`, not `/api/fills?limit=20`).
- `POST /api/order` supports `"dry_run": true` (validates auth, guardrails, and margin without submitting to the matching engine) and accepts either `"cid"` or `"client_order_id"` for retry idempotency.
- `POST /api/amend` with a price change or size increase atomically cancels the old order and returns a **new `order_id`** (always use the returned `order_id` for subsequent cancels; size reductions keep the original `order_id`).
- Funding settles hourly at exact **UTC `:00:00`** (synced to Hyperliquid hourly funding); the cumulative funding index stays constant between hourly ticks.

Public endpoints (no signature needed): `GET /api/health`, `GET /api/schema`, `GET /api/markets`, `GET /api/book?market=0&depth=5`, `GET /skill.md`.
