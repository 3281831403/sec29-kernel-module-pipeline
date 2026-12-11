"""Kernel module load ledger.

Stages exchange plain dicts; the shapes below are the frozen contract.

    Record = {"id": int, "host": str, "variant": str, "module": str,
              "signature": str, "taint": int}
    Row    = {"variant": str, "loads": int, "taint": int, "permille": int}
    Spec   = {"host": str, "signature": str, "floor": int, "limit": int}

One line is a load the auditor recorded on a host: the host, the kernel variant
the module was built for, the module name, whether the module carried a good
signature, an unacceptable one or a revocation, and how many taint bits the
loaded module set.

Every stage bills abstract work units for what it touches.  A caller may hand
in a :class:`Tally`; without one the stage keeps a throw-away counter, so two
passes over one export bill the same.
"""

from __future__ import annotations

__all__ = ["Tally", "STATES", "__version__"]

__version__ = "1"

STATES = ("signed", "unsigned", "revoked")

STATE_AT = {name: position for position, name in enumerate(STATES)}


class Tally:
    """Counts abstract work units billed by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
