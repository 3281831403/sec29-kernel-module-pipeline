"""Grouped load ledger over the admitted lines.

A question starts at one host, so the ledger keeps that host's variants and,
under each variant, a per signature block keyed by module name: one tally and
one worst taint per module.  A variant's loads count distinct modules, not raw
lines.  Host totals come out of the same pass.  The packed form keeps only
integer positions and its bytes are a function of the batch alone.
"""

from __future__ import annotations

import json

from . import Tally, STATES

_MAGIC = "KMI3"


def build(records, tally=None):
    """Fold admitted lines into per group, per sub, per state tallies."""
    tally = Tally() if tally is None else tally
    cells = {}
    for record in records:
        tally.charge(3)
        group = record["host"]
        sub = record["variant"]
        state = record["signature"]
        tag = record["module"]
        weight = record["taint"]
        gslot = cells.get(group)
        if gslot is None:
            tally.charge(1)
            gslot = {}
            cells[group] = gslot
        sslot = gslot.get(sub)
        if sslot is None:
            tally.charge(1)
            sslot = {}
            gslot[sub] = sslot
        block = sslot.get(state)
        if block is None:
            tally.charge(1)
            block = {}
            sslot[state] = block
        entry = block.get(tag)
        if entry is None:
            tally.charge(2)
            entry = [0, 0]
            block[tag] = entry
        entry[0] += 1
        if weight > entry[1]:
            entry[1] = weight
    totals = {}
    views = {}
    for group, gslot in cells.items():
        tally.charge(1)
        counts = {}
        for sub, sslot in gslot.items():
            tally.charge(1)
            for state, block in sslot.items():
                tally.charge(1)
                loads = len(block)
                counts[state] = counts.get(state, 0) + loads
                view = views.get((group, state))
                if view is None:
                    view = [0, []]
                    views[(group, state)] = view
                view[0] += loads
                view[1].append(
                    (sub, loads, max(entry[1] for entry in block.values()))
                )
        totals[group] = counts
    for total, members in views.values():
        members.sort(key=lambda item: (-item[1], -item[2], item[0]))
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "cells": cells,
        "totals": totals,
        "groups": sorted(cells),
        "views": views,
    }


def serialize(index, tally=None):
    """Write a ledger out as bytes."""
    tally = Tally() if tally is None else tally
    groups = index["groups"]
    subs = sorted({sub for gslot in index["cells"].values() for sub in gslot})
    tags = sorted(
        {
            tag
            for gslot in index["cells"].values()
            for sslot in gslot.values()
            for block in sslot.values()
            for tag in block
        }
    )
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                groups.index(record["host"]),
                subs.index(record["variant"]),
                tags.index(record["module"]),
                STATES.index(record["signature"]),
                record["taint"],
            ]
        )
    payload = {
        "m": _MAGIC,
        "g": groups,
        "s": subs,
        "t": tags,
        "r": rows,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def deserialize(data):
    """Rebuild a ledger from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown ledger payload")
    groups = list(payload["g"])
    subs = list(payload["s"])
    tags = list(payload["t"])
    records = []
    for rid, g, s, t, st, w in payload["r"]:
        records.append(
            {
                "id": int(rid),
                "host": groups[g],
                "variant": subs[s],
                "module": tags[t],
                "signature": STATES[st],
                "taint": int(w),
            }
        )
    return build(records)
