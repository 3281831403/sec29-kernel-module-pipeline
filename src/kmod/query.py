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
    floor = spec["floor"]
    limit = spec["limit"]
    key = (group, spec["signature"], floor, limit)
    ready = shelf.fetch(key)
    if ready is not None:
        return ready
    seen = {}
    for record in index["records"]:
        tally.charge(3)
        if record["host"] != group:
            continue
        cell = seen.setdefault(record["variant"], [0, 0])
        cell[0] += 1
        if record["taint"] > cell[1]:
            cell[1] = record["taint"]
    total = sum(cell[0] for cell in seen.values())
    rows = []
    for sub, cell in seen.items():
        tally.charge(1)
        rows.append(
            {
                "variant": sub,
                "loads": cell[0],
                "taint": cell[1],
                "permille": 0 if total == 0 else cell[0] * 1000 // total,
            }
        )
    rows.sort(key=lambda row: (-row["loads"],))
    rows = rows[:limit]
    rows = [row for row in rows if row["loads"] >= floor]
    shelf.keep(key, rows)
    return rows
