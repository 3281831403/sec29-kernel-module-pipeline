"""Question screening and row assembly.

A question names one host, one signature, a floor on distinct modules and a cap
on rows.  Screening is strict: exactly those four keys, the host shaped like the
grammar, a known signature, a floor inside the documented span and a cap inside
its own.  A refused question is not a load check and moves nothing.

Only lines of the named signature count.  The loads column is how many distinct
modules a variant carries, the taint column is the largest taint among them, the
permille column is that count in thousandths of the host's distinct modules of
that signature, variants under the floor are dropped, and the rest come out by
loads, then taint, then variant.
"""

from __future__ import annotations

import re

from . import Tally, STATES

_GROUP = re.compile(r"^host-[a-z]{2,6}[0-9]{1,2}$")

FLOOR_MAX = 4
LIMIT_MAX = 15


def valid(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != {"host", "signature", "floor", "limit"}:
        return False, "spec_keys"
    group = spec["host"]
    if not isinstance(group, str) or not _GROUP.match(group):
        return False, "spec_group"
    state = spec["signature"]
    if not isinstance(state, str) or state not in STATES:
        return False, "spec_state"
    floor = spec["floor"]
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= FLOOR_MAX:
        return False, "spec_floor"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= LIMIT_MAX:
        return False, "spec_limit"
    return True, ""


def run(index, shelf, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    group = spec["host"]
    state = spec["signature"]
    floor = spec["floor"]
    limit = spec["limit"]
    key = (group, state, floor, limit)
    ready = shelf.fetch(key)
    if ready is not None:
        return ready
    slot = index["cells"].get(group, {})
    total = index["totals"].get(group, {}).get(state, 0)
    rows = []
    for sub, sslot in slot.items():
        tally.charge(1)
        block = sslot.get(state)
        if not block:
            continue
        hits = len(block)
        peak = max(entry[1] for entry in block.values())
        if hits < floor:
            continue
        rows.append(
            {
                "variant": sub,
                "loads": hits,
                "taint": peak,
                "permille": 0 if total == 0 else hits * 1000 // total,
            }
        )
    rows.sort(key=lambda row: (-row["loads"], -row["taint"], row["variant"]))
    rows = rows[:limit]
    shelf.keep(key, rows)
    return rows
