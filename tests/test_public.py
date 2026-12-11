"""Public checks for the kernel module load audit export ledger.

The export is generated deterministically, so a failure is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a row looks like, how the floor and the cap trim a row list, and that
a broken line never reaches the ledger.
"""

from __future__ import annotations

import json
import random
import re

from kmod import STATES, pipeline

SEP = '|'

CORPUS = 240
BAD = 12
QUERIES = 18
CAPACITY = 6

LARGE_CORPUS = 2400
LARGE_BAD = 120
LARGE_QUERIES = 180

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

GROUPS = (
    "host-edge01",
    "host-gpu02",
    "host-db03",
    "host-plat04",
    "host-ci05",
    "host-bast06",
    "host-kube07",
    "host-nfs08",
    "host-mq09",
    "host-obs10",
    "host-vpn11",
    "host-web12",
    "host-cache13",
    "host-jump14",
    "host-log15",
    "host-idp16",
    "host-relay17",
    "host-scan18",
    "host-repo19",
    "host-lab20",
)
SUBS = (
    "smp-2a",
    "preempt-0c",
    "rtx-4e",
    "dbg-7b",
    "kasan-1f",
    "lts-9d",
    "ltsrt-3a",
    "cloud-6c",
)
TAGS = (
    "nfc_conntrack",
    "xfs_quota",
    "vfio_pci",
    "brd_netfilter",
    "dmc_crypt",
    "iscsi_tcp",
    "nvme_rdma",
    "xtc_conntrack",
    "ebt_arp",
    "tun_tap",
)
FLOORS = (0, 1, 2, 4)
LIMITS = (1, 2, 3, 6)
CAPACITIES = (0, 1, 2, 6)

GROUP_RE = re.compile(r"^host-[a-z]{2,6}[0-9]{1,2}$")
SUB_RE = re.compile(r"^[a-z]{3,8}-[0-9a-f]{2}$")
TAG_RE = re.compile(r"^[a-z]{3,10}_[a-z]{2,10}$")
SUBPOOL = 3
TAGPOOL = 5
ROLES = ("group", "tag", "sub", "state", "weight")


def line_of(group, sub, tag, state, weight):
    """Assemble one export line in the documented field order."""
    values = {
        "group": group,
        "sub": sub,
        "tag": tag,
        "state": state,
        "weight": weight,
    }
    return SEP.join([values[role] for role in ROLES])


def make_lines(seed, n):
    """Deterministic export for the checks: every group once, then a seeded spread."""
    rng = random.Random(seed)
    others = [name for name in STATES if name != STATES[0]]
    out = []
    for position in range(n):
        g = GROUPS[position] if position < len(GROUPS) else rng.choice(GROUPS)
        s = rng.choice(SUBS[:SUBPOOL])
        t = rng.choice(TAGS[:TAGPOOL])
        st = STATES[0] if rng.random() < 0.55 else rng.choice(others)
        weight = rng.randint(0, 15)
        out.append("|".join([g, t, s, st, str(weight)]))
    return out


def bad_lines():
    """Sixteen broken readings, spread over the five refusal codes."""
    return [
        "only-a-fragment",
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "9") + SEP + "surplus",
        line_of(GROUPS[0].upper(), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(stripped_group(), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0].replace("-", "_", 1), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0].swapcase(), TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0][:-1] + "#", TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0] + "-x", STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "x"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "-4"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], str(0 - 1)),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], str(15 + 1)),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], " 9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0].upper(), "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], "unknown", "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0] + "x", "9"),
    ]


def malformed_24():
    """Twenty four broken lines, still spread over the five refusal codes."""
    return [
        "",
        "   ",
        "single-token",
        SEP.join(["only", "two"]),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "9") + SEP + "surplus",
        line_of(GROUPS[0].upper(), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(stripped_group(), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0].replace("-", "_", 1), SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0].swapcase(), TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0][:-1] + "#", TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0] + "-x", STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0][:-1] + "#", STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "x"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], "-4"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], str(0 - 1)),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], str(15 + 1)),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], " 9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0].upper(), "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], "unknown", "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0] + "x", "9"),
        line_of("", SUBS[0], TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], "", TAGS[0], STATES[0], "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], "", "9"),
        line_of(GROUPS[0], SUBS[0], TAGS[0], STATES[0], ""),
    ]


def stripped_group():
    """The first group with its trailing digits cut off."""
    out = GROUPS[0]
    while out and out[-1].isdigit():
        out = out[:-1]
    return out


def batch_with_rejects(seed, total, bad):
    """Sound lines with a spread of broken ones mixed in, one per refusal code at least."""
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    pool = bad_lines()
    head = [0, 2, 5, 11, 13, 10]
    order = head + [i for i in range(len(pool)) if i not in head]
    noisy = [pool[order[i % len(order)]] for i in range(bad)]
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split(SEP)
        if len(parts) != 5:
            continue
        g, t, s, st, w_text = parts
        if not GROUP_RE.match(g):
            continue
        if not SUB_RE.match(s) or not TAG_RE.match(t):
            continue
        if not w_text.isdigit():
            continue
        weight = int(w_text)
        if not 0 <= weight <= 15:
            continue
        if st not in STATES:
            continue
        records.append(
            {
                "id": len(records),
                "host": g,
                "variant": s,
                "module": t,
                "signature": st,
                "taint": weight,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    stats = {}
    for record in records:
        if record["host"] != spec["host"]:
            continue
        if record["signature"] != spec["signature"]:
            continue
        block = stats.setdefault(record["variant"], {})
        entry = block.get(record["module"])
        if entry is None:
            entry = [0, 0]
            block[record["module"]] = entry
        entry[0] += 1
        if record["taint"] > entry[1]:
            entry[1] = record["taint"]
    total = 0
    for block in stats.values():
        total += len(block)
    rows = []
    for sub, block in stats.items():
        hits = len(block)
        peak = max(entry[1] for entry in block.values())
        if hits < spec["floor"]:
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
    return rows[: spec["limit"]]


def spec_at(group, state, floor, limit):
    return {"host": group, "signature": state, "floor": floor, "limit": limit}


def make_specs(seed, n, limit=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(
            spec_at(
                rng.choice(GROUPS),
                rng.choice(STATES),
                rng.choice(FLOORS),
                limit if limit is not None else rng.choice(LIMITS),
            )
        )
    return out


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"host": GROUPS[0], "floor": 1, "limit": 3},
    {"host": GROUPS[0], "signature": STATES[0], "floor": 1, "limit": 3, "extra": 1},
    {"host": "", "signature": STATES[0], "floor": 1, "limit": 3},
    {"host": STATES[0], "signature": STATES[0], "floor": 1, "limit": 3},
    {"host": GROUPS[0].upper(), "signature": STATES[0], "floor": 1, "limit": 3},
    {"host": GROUPS[0], "signature": STATES[0], "floor": -1, "limit": 3},
    {"host": GROUPS[0], "signature": STATES[0], "floor": 4 + 1, "limit": 3},
    {"host": GROUPS[0], "signature": STATES[0], "floor": True, "limit": 3},
    {"host": GROUPS[0], "signature": STATES[0], "floor": 1, "limit": 0},
    {"host": GROUPS[0], "signature": STATES[0], "floor": 1, "limit": 15 + 1},
    {"host": GROUPS[0], "signature": STATES[0], "floor": 1, "limit": True},
    {"host": GROUPS[0], "signature": STATES[0].upper(), "floor": 1, "limit": 3},
]

EXPECTED_FIELDS = {
    "loaded",
    "refused",
    "refusal_codes",
    "kept",
    "hosts",
    "variants",
    "asked",
    "answered",
    "hits",
    "misses",
    "signature_split",
    "top_hosts",
    "taint_leaders",
    "version",
}


def test_batch_reports_taken_and_refused():
    lines = make_lines(11, 48) + (bad_lines() * 2)[:BAD]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["kept"] == 48
    assert report["refused"] == BAD
    assert report["loaded"] == 48 + BAD
    assert sum(report["refusal_codes"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 240)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(GROUPS[0], STATES[0], FLOORS[0], 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == {"variant", "loads", "taint", "permille"}
        assert isinstance(row["loads"], int) and not isinstance(row["loads"], bool)
        assert isinstance(row["taint"], int)
        assert isinstance(row["permille"], int)
        assert row["loads"] >= 1
        assert row["taint"] >= 0
        assert 0 <= row["permille"] <= 1000
    assert rows == reference_rows(reference, spec)
    order = [(-row["loads"], -row["taint"], row["variant"]) for row in rows]
    assert order == sorted(order)


def test_floor_and_limit_trim_the_row_list():
    lines = make_lines(13, 200)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(GROUPS[1], STATES[0], floor, 15)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert len(got) <= 15
        assert all(row["loads"] >= spec["floor"] for row in got), floor


def test_refused_lines_stay_out_of_the_ledger():
    good = make_lines(14, 32)
    lines = good[:16] + (bad_lines() * 2)[:BAD] + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["kept"] == 32
    assert report["refused"] == BAD
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["kept"] == 64
    assert isinstance(report["top_hosts"], list)
    assert len(report["top_hosts"]) <= 3
    assert json.loads(pipeline.text(state)) == report
