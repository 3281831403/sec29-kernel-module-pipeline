"""Intake for a kernel module load export.

One line is five ``|`` separated facts.  A line is taken whole or refused under
the first rule it broke, and a refused line never reaches the ledger.
"""

from __future__ import annotations

import re

from . import Tally, STATES

_GROUP = re.compile(r"^host-[a-z]{2,6}[0-9]{1,2}$")
_SUB = re.compile(r"^[a-z]{3,8}-[0-9a-f]{2}$")
_TAG = re.compile(r"^[a-z]{3,10}_[a-z]{2,10}$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split("|")
        if len(parts) != 5:
            refuse("shape")
            continue
        g, t, s, st, w_text = parts
        if not _GROUP.match(g):
            refuse("group")
            continue
        if not _SUB.match(s) or not _TAG.match(t):
            refuse("sub")
            continue
        if not w_text.isdigit():
            refuse("weight")
            continue
        w = int(w_text)
        if not 0 <= w <= 15:
            refuse("weight")
            continue
        if st not in STATES:
            refuse("state")
            continue
        tally.charge(2)
        records.append(
            {
                "id": len(records),
                "host": g,
                "variant": s,
                "module": t,
                "signature": st,
                "taint": w,
            }
        )
    return records, refused
