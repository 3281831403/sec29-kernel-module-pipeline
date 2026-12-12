"""Batch summary.

Fourteen fixed keys and nothing else: what was loaded, what was refused and why,
how many hosts and variants the batch covers, the two store counters, the
signature split, the busiest hosts, the hosts leading the second signature and a
version.  The text form is the same document with sorted keys, so two passes
over one batch render one line.
"""

from __future__ import annotations

import json

from . import STATES


def _leaders(index, state, count=3):
    totals = index["totals"]
    ranked = sorted(
        ((group, counts.get(state, 0)) for group, counts in totals.items()),
        key=lambda item: (-item[1], item[0]),
    )
    return [group for group, value in ranked[:count] if value]


def build(state):
    """Collect the counters for one batch."""
    stats = state["stats"]
    store = state["shelf"].stats()
    index = state["index"]
    split = {}
    for record in index["records"]:
        split[record["signature"]] = split.get(record["signature"], 0) + 1
    for name in STATES:
        split.setdefault(name, 0)
    return {
        "loaded": int(stats.get("seen", 0)),
        "refused": int(stats.get("rejected", 0)),
        "refusal_codes": dict(sorted(stats.get("reject_reasons", {}).items())),
        "kept": int(stats.get("accepted", 0)),
        "hosts": len(index["groups"]),
        "variants": len({sub for gslot in index["cells"].values() for sub in gslot}),
        "asked": int(stats.get("requests", 0)),
        "answered": int(stats.get("served", 0)),
        "hits": int(store.get("hits", 0)),
        "misses": int(store.get("misses", 0)),
        "signature_split": split,
        "top_hosts": _leaders(index, STATES[0]),
        "taint_leaders": _leaders(index, STATES[1], 2),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
