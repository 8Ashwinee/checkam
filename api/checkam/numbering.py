"""Which network a Cameroon mobile number was first given out on.

A check belongs to an operator for two different reasons, and both matter:

  * the message speaks in an operator's name (a fake MTN prize), so that operator's brand is being abused;
  * a number in the message sits in an operator's number range, so that operator holds the SIM and is the one who can block it.

The first comes from reading the message. The second comes from this table. The table is data (data/numbering.json), not code, so it
can be corrected when the regulator publishes a change without touching the program. A number range shows where a number started
out: customers can move their number to another network, so the result is a lead for the fraud team to confirm, never proof."""
from __future__ import annotations

import json
from functools import lru_cache

import pathlib

PATH = pathlib.Path(__file__).parent / "data" / "numbering.json"


@lru_cache(maxsize=1)
def plan() -> dict[str, str]:
    """Three-digit prefix (after the country code) to operator."""
    p = PATH
    raw = json.loads(p.read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    for operator, ranges in raw["ranges"].items():
        for r in ranges:
            if "-" in r:
                a, b = r.split("-")
                for n in range(int(a), int(b) + 1):
                    out[str(n)] = operator
            else:
                out[r] = operator
    return out


def carrier(prefix: str) -> str:
    """The operator whose range holds this three-digit prefix, or "" when none is known."""
    return plan().get(prefix[:3], "")


def carriers(numbers: list[dict]) -> list[str]:
    """The distinct operators behind the numbers found in a message, in order."""
    seen: list[str] = []
    for n in numbers:
        c = carrier(str(n.get("prefix", "")))
        if c and c not in seen:
            seen.append(c)
    return seen
