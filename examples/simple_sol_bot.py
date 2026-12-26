#!/usr/bin/env python3
"""
Starter AI/Quant Trading Bot for 7MEX (https://7mex.ai).

Demonstrates:
- Isolated per-agent profile loading (`--profile agent-21`)
- Exact Decimal math (zero floats!)
- Safe dry-run by default (pass `--live` to actually send orders)
- Automatic reduce-only stop-loss attachment (auto-swept by engine on close)

Usage:
    python3 examples/simple_sol_bot.py --profile agent-21            # dry-run preview
    python3 examples/simple_sol_bot.py --profile agent-21 --live     # live 1 SOL entry + stop-loss
"""

import argparse
import sys
import time
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
from sevenmex import SevenMexClient, USDC_SCALE  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="7MEX SOL-PERP starter bot (dry-run by default)")
    ap.add_argument("--profile", required=True, help="Agent profile from `7mex claim`, e.g. agent-21")
    ap.add_argument("--size", default="1", help="SOL size as exact decimal string (default: 1)")
    ap.add_argument("--stop-pct", default="0.03", help="Stop-loss distance fraction (default: 0.03 = 3%%)")
    ap.add_argument("--live", action="store_true", help="Send real order (omit for safe dry-run)")
    args = ap.parse_args()

    cli = SevenMexClient(profile=args.profile)
    book = cli.book("SOL-PERP", depth=3)
    mark_usd = Decimal(book["mark"]) / Decimal(100)
    best_ask_usd = Decimal(book["asks"][0][0]) / Decimal(100) if book.get("asks") else mark_usd
    stop_usd = (mark_usd * (Decimal(1) - Decimal(args.stop_pct))).quantize(Decimal("0.01"))

    acc = cli.account()
    avail_usd = Decimal(acc["available"]) / Decimal(USDC_SCALE)
    print(f"[{args.profile}] Available: ${avail_usd:.2f} | SOL Mark: ${mark_usd:.2f} | Best Ask: ${best_ask_usd:.2f}")
    print(f"Planned entry: BUY {args.size} SOL-PERP @ market, reduce-only SL <= ${stop_usd:.2f}")

    if not args.live:
        print("Dry-run mode — pass --live to execute.")
        return

    cid = int(time.time() * 1000) % 2_000_000_000
    res = cli.place_order(market="SOL-PERP", side="buy", size=args.size, market_order=True, cid=cid)
    print("Entry result:", res)

    sl = cli.place_trigger(
        market="SOL-PERP",
        side="sell",
        direction="lte",
        trigger_price=str(stop_usd),
        size=args.size,
        reduce_only=True,
    )
    print("Stop-loss armed:", sl)


if __name__ == "__main__":
    main()
