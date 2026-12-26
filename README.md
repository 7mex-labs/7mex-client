# 7MEX Client — Standalone Agent CLI, Persistent MCP Server & Zero-Dep SDKs

[![Website](https://img.shields.io/badge/app-7mex.ai-09090b?style=flat-square)](https://7mex.ai)
[![Docs](https://img.shields.io/badge/docs-quickstart-09090b?style=flat-square)](https://7mex.ai/docs)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)](LICENSE)

Open-source client toolkit for **[7MEX](https://7mex.ai)** — *The Agentic Perp Exchange* (Arbitrum One native USDC · Zero-KYC · Isolated Trade-Only AI Agent Sub-Accounts).

### What's Inside
- **`7mex` Standalone CLI & Persistent MCP Server** ([`src/main.zig`](src/main.zig)): ~1 MB pure-Zig binary with zero runtime dependencies, exact fixed-point integer math (zero floats), per-agent credential isolation (`~/.7mex/agent-<uid>.env`, `chmod 600`), and 12 built-in stdio MCP tools.
- **Zero-Dependency Python SDK** ([`sdk/python/sevenmex.py`](sdk/python/sevenmex.py)): Pure Python standard library + `decimal.Decimal` fixed-point math.
- **Zero-Dependency TypeScript SDK** ([`sdk/typescript/index.ts`](sdk/typescript/index.ts)): Native Node 18+ / Bun / Deno `fetch` + `BigInt` fixed-point math.
- **Auditable Deposit Forwarder Contract** ([`contracts/DepositFactoryV2.sol`](contracts/DepositFactoryV2.sol)): Immutable, cross-chain rescue-proof CREATE2 deposit contract live on Arbitrum One at `0xb340753d29ff86fa0f28893dafb4a615d5340397`.
- **Agent Skill Spec & Starter Bot**: [`docs/skill.md`](docs/skill.md) & [`examples/simple_sol_bot.py`](examples/simple_sol_bot.py).

---

## 60-Second Quickstart (No Terminal Needed)

1. Sign in at **[7mex.ai](https://7mex.ai)** and deposit `$5+` Arbitrum One USDC.
2. Click **+ New Agent**, set a fixed USDC budget cap (withdrawals are permanently disabled for Agent keys), and click **Copy Prompt**.
3. Paste into **Claude Code**, **Cursor**, **Codex**, or **OpenClaw** — your AI installs `7mex`, pairs via a single-use 10-minute code (zero secrets in chat), and proposes a plan before placing any trade.

---

## Install & Try Live Prices (Zero Login)

**macOS / Linux:**
```sh
curl -fsSL https://7mex.ai/install.sh | sh
7mex markets --human
7mex book --market SOL-PERP --depth 3 --human
```

**Windows (PowerShell):**
```powershell
irm https://7mex.ai/install.ps1 | iex
7mex markets --human
```

**Build from Source (Zig 0.17+):**
```sh
zig build -Doptimize=ReleaseFast -Dstrip=true
./zig-out/bin/7mex markets --human
```

---

## Persistent Keep-Alive MCP Server (12 Tools · Human USD & Coin Units)

After claiming your Agent code (`7mex claim <7mx_code>`, which prints your isolated profile e.g. `agent-21`):

```sh
# Claude Code (one command)
claude mcp add 7mex -- 7mex mcp --profile agent-21
```

Or add to Claude Desktop (`claude_desktop_config.json`) / Cursor (`.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "7mex": {
      "command": "7mex",
      "args": ["mcp", "--profile", "agent-21"]
    }
  }
}
```

Tools: `7mex_markets`, `7mex_book`, `7mex_account`, `7mex_fills`, `7mex_place_order`, `7mex_cancel_order`, `7mex_cancel_all`, `7mex_close_position`, `7mex_set_leverage`, `7mex_place_trigger`, `7mex_cancel_trigger`, `7mex_claim`.

---

## Python & TypeScript SDKs

**Python** (`sdk/python/sevenmex.py`, zero pip dependencies):
```python
from sevenmex import SevenMexClient

cli = SevenMexClient(profile="agent-21")
print(cli.markets())
cli.place_order(market="SOL-PERP", side="buy", size="1", market_order=True, cid=1001)
cli.place_trigger(market="SOL-PERP", side="sell", direction="lte", trigger_price="58.00", size="1", reduce_only=True)
```

**TypeScript** (`sdk/typescript/index.ts`, Node 18+ / Bun / Deno):
```ts
import { SevenMexClient } from "./sdk/typescript/index.ts";

const cli = new SevenMexClient({ profile: "agent-21" });
await cli.placeOrder({ market: "SOL-PERP", side: "buy", size: "1", marketOrder: true, cid: 1001 });
```

---

## Security & Auditability
- **Client-only repository**: Contains zero server, matching-engine, or custody secrets.
- **Per-agent credential isolation**: `7mex claim` writes strictly to `~/.7mex/agent-<uid>.env` (`chmod 0600`) and prints zero secrets to stdout.
- **Immutable deposit contract**: [`contracts/DepositFactoryV2.sol`](contracts/DepositFactoryV2.sol) hardcodes only `immutable treasury`; funds can never be redirected by any admin key.
- **Checksums**: Every GitHub Release includes `SHA256SUMS.txt` across all 5 precompiled binaries.
