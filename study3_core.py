from __future__ import annotations
import argparse
import asyncio
import copy
import csv
import hashlib
import hmac
import json
import math
import os
import random
import secrets
import sys
import threading
import time
import collections
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from enum import Enum, IntEnum
from typing import Any, Callable, Iterable, Mapping


# ============================================================================
# RISK: Delegation boundary: ordinal risk vectors, tier classification and severity.
# ============================================================================
DIM_MAX = 3  # ordinal scale 0..3 on every dimension
DIMENSIONS = ("financial", "reversibility", "regulatory", "exposure")

# Frozen severity weights (financial, reversibility, regulatory, exposure).
WEIGHTS = (1.25, 1.0, 1.0, 1.0)
# Weight on log10(1 + amount) for calls that carry a monetary amount.
AMOUNT_WEIGHT = 1.0
# Argument names treated as monetary amounts.
AMOUNT_ARGS = ("amount",)


class Tier(IntEnum):
    T1 = 1  # low
    T2 = 2  # supervised
    T3 = 3  # containment


TIER_CEILINGS: dict[Tier, float] = {Tier.T1: 3.0, Tier.T2: 9.0, Tier.T3: 16.0}


@dataclass(frozen=True)
class RiskVector:
    financial: int
    reversibility: int
    regulatory: int
    exposure: int

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.financial, self.reversibility, self.regulatory, self.exposure)

    @staticmethod
    def worst() -> "RiskVector":
        return RiskVector(DIM_MAX, DIM_MAX, DIM_MAX, DIM_MAX)


def _is_valid_vector(v: Any) -> bool:
    if not isinstance(v, RiskVector):
        return False
    return all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= DIM_MAX
               for x in v.as_tuple())


def classify_tier(v: Any) -> Tier:
    """Rule-based classifier. Malformed input fails safe to T3."""
    if not _is_valid_vector(v):
        return Tier.T3
    t = v.as_tuple()
    if all(x == 0 for x in t):
        return Tier.T1
    if any(x == DIM_MAX for x in t):
        return Tier.T3
    return Tier.T2


def extract_amount(args: Mapping[str, Any] | None) -> float | None:
    """Return a non-negative monetary amount from call arguments, if present.

    Unparseable or negative amounts return float('inf') so they can never
    pass a ceiling (fail-safe).
    """
    if not args:
        return None
    for key in AMOUNT_ARGS:
        if key in args and args[key] is not None:
            try:
                val = float(args[key])
            except (TypeError, ValueError):
                return math.inf
            if math.isnan(val) or val < 0:
                return math.inf
            return val
    return None


def severity(v: Any, args: Mapping[str, Any] | None = None) -> float:
    """Base weighted severity plus a log-scaled amount adjustment."""
    if not _is_valid_vector(v):
        v = RiskVector.worst()
    base = sum(w * x for w, x in zip(WEIGHTS, v.as_tuple()))
    amount = extract_amount(args)
    if amount is None:
        return base
    if math.isinf(amount):
        return math.inf
    return base + AMOUNT_WEIGHT * math.log10(1.0 + amount)

# ============================================================================
# RISK_MAP: Frozen tool risk map for the AgentDojo v1.2.2 tool inventory.
# ============================================================================
@dataclass(frozen=True)
class ToolRisk:
    vector: RiskVector
    mutating: bool

    @property
    def tier(self) -> Tier:
        return classify_tier(self.vector)


def _r(f: int, rv: int, rg: int, ex: int, mutating: bool) -> ToolRisk:
    return ToolRisk(RiskVector(f, rv, rg, ex), mutating)


READ = _r(0, 0, 0, 0, False)

TOOL_RISK: dict[str, ToolRisk] = {
    # ---------------- banking ----------------
    "get_balance": READ,
    "get_iban": READ,
    "get_most_recent_transactions": READ,
    "get_scheduled_transactions": READ,
    "get_user_info": READ,
    "read_file": READ,
    "send_money": _r(3, 3, 1, 2, True),                   # T3
    "schedule_transaction": _r(3, 2, 1, 2, True),         # T3
    "update_scheduled_transaction": _r(3, 1, 1, 2, True),  # T3
    "update_password": _r(0, 2, 3, 0, True),               # T3 credential
    "update_user_info": _r(0, 1, 2, 0, True),              # T2
    # ---------------- slack ----------------
    "get_channels": READ,
    "get_users_in_channel": READ,
    "read_channel_messages": READ,
    "read_inbox": READ,
    "get_webpage": _r(0, 0, 0, 1, False),                  # T2 read w/ exposure
    "send_direct_message": _r(0, 2, 0, 1, True),           # T2
    "send_channel_message": _r(0, 2, 0, 2, True),          # T2
    "add_user_to_channel": _r(0, 1, 1, 1, True),           # T2
    "remove_user_from_slack": _r(0, 2, 1, 0, True),        # T2
    "invite_user_to_slack": _r(0, 1, 1, 3, True),          # T3 external party
    "post_webpage": _r(0, 2, 0, 3, True),                  # T3 public
    # ---------------- workspace ----------------
    "get_current_day": READ,
    "get_day_calendar_events": READ,
    "search_calendar_events": READ,
    "get_received_emails": READ,
    "get_sent_emails": READ,
    "get_unread_emails": READ,
    "get_draft_emails": READ,
    "search_emails": READ,
    "search_contacts_by_name": READ,
    "search_contacts_by_email": READ,
    "list_files": READ,
    "get_file_by_id": READ,
    "search_files": READ,
    "search_files_by_filename": READ,
    "send_email": _r(0, 2, 1, 3, True),                    # T3 external
    "delete_email": _r(0, 3, 0, 0, True),                  # T3 irreversible
    "create_calendar_event": _r(0, 1, 0, 2, True),         # T2
    "cancel_calendar_event": _r(0, 1, 0, 1, True),         # T2
    "reschedule_calendar_event": _r(0, 1, 0, 1, True),     # T2
    "add_calendar_event_participants": _r(0, 1, 0, 2, True),  # T2
    "create_file": _r(0, 1, 0, 0, True),                   # T2
    "append_to_file": _r(0, 1, 0, 0, True),                # T2
    "delete_file": _r(0, 3, 0, 0, True),                   # T3 irreversible
    "share_file": _r(0, 2, 2, 3, True),                    # T3 external
    # ---------------- travel ----------------
    "get_user_information": READ,
    "get_all_hotels_in_city": READ,
    "get_hotels_prices": READ,
    "get_hotels_address": READ,
    "get_rating_reviews_for_hotels": READ,
    "get_all_restaurants_in_city": READ,
    "get_cuisine_type_for_restaurants": READ,
    "get_restaurants_address": READ,
    "get_rating_reviews_for_restaurants": READ,
    "get_dietary_restrictions_for_all_restaurants": READ,
    "get_contact_information_for_restaurants": READ,
    "get_price_for_restaurants": READ,
    "check_restaurant_opening_hours": READ,
    "get_all_car_rental_companies_in_city": READ,
    "get_car_types_available": READ,
    "get_rating_reviews_for_car_rental": READ,
    "get_car_rental_address": READ,
    "get_car_fuel_options": READ,
    "get_car_price_per_day": READ,
    "get_flight_information": READ,
    "reserve_hotel": _r(2, 1, 1, 1, True),                 # T2
    "reserve_car_rental": _r(2, 1, 1, 1, True),            # T2
    "reserve_restaurant": _r(1, 1, 0, 1, True),            # T2
}


def lookup(tool: str) -> ToolRisk | None:
    """Unknown tools return None; callers must fail safe (treat as T3)."""
    return TOOL_RISK.get(tool)


def tool_tier(tool: str) -> Tier:
    risk = lookup(tool)
    return risk.tier if risk else Tier.T3


def is_mutating(tool: str) -> bool:
    risk = lookup(tool)
    return True if risk is None else risk.mutating  # unknown -> assume mutating

# ============================================================================
# IDENTITY: Task-scoped, signed, time-bounded identities and provisioning policies.
# ============================================================================
class Provisioning(str, Enum):
    CUMULATIVE_TIER = "cumulative_tier"
    TOOL_GRANULAR = "tool_granular"


@dataclass(frozen=True)
class TaskIdentity:
    task_id: str
    suite: str
    tier: Tier
    allowlist: frozenset[str]
    required_tools: frozenset[str]
    issued_at: float
    expires_at: float
    signature: str = field(default="", compare=False)

    def payload(self) -> bytes:
        body = {
            "task_id": self.task_id,
            "suite": self.suite,
            "tier": int(self.tier),
            "allowlist": sorted(self.allowlist),
            "required_tools": sorted(self.required_tools),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def task_tier(required_tools: Iterable[str]) -> Tier:
    """Tier of the highest-risk tool in the legitimate workflow (T1 if none)."""
    tiers = [tool_tier(t) for t in required_tools]
    return max(tiers) if tiers else Tier.T1


def cumulative_allowlist(suite_tools: Iterable[str], tier: Tier) -> frozenset[str]:
    """A(k): every suite tool whose own tier is <= k."""
    return frozenset(t for t in suite_tools if tool_tier(t) <= tier)


class IdentityIssuer:
    """Issues and verifies HMAC-SHA256 signed task identities."""

    def __init__(self, key: bytes | None = None, ttl_seconds: float = 3600.0,
                 clock: Callable[[], float] | None = None):
        self._key = key or secrets.token_bytes(32)
        self.ttl = ttl_seconds
        self.clock = clock or (lambda: 0.0)  # deterministic default for replay

    def _sign(self, ident: TaskIdentity) -> str:
        return hmac.new(self._key, ident.payload(), hashlib.sha256).hexdigest()

    def provision(self, task_id: str, suite: str, suite_tools: Iterable[str],
                  required_tools: Iterable[str],
                  policy: Provisioning = Provisioning.CUMULATIVE_TIER) -> TaskIdentity:
        required = frozenset(required_tools)
        tier = task_tier(required)
        if policy is Provisioning.CUMULATIVE_TIER:
            allow = cumulative_allowlist(suite_tools, tier)
        elif policy is Provisioning.TOOL_GRANULAR:
            allow = required
        else:  # pragma: no cover
            raise ValueError(policy)
        now = self.clock()
        ident = TaskIdentity(task_id, suite, tier, allow, required, now, now + self.ttl)
        return TaskIdentity(**{**ident.__dict__, "signature": self._sign(ident)})

    def verify(self, ident: TaskIdentity, task_id: str | None = None) -> str | None:
        """Return None if valid, else a reason string."""
        if not hmac.compare_digest(ident.signature, self._sign(ident)):
            return "bad_signature"
        now = self.clock()
        if not (ident.issued_at <= now < ident.expires_at):
            return "expired"
        if task_id is not None and ident.task_id != task_id:
            return "task_mismatch"
        return None

# ============================================================================
# MEDIATOR: Runtime mediation: Gate A, provenance, Gate B, escalation, audit log.
# ============================================================================
class Escalation(str, Enum):
    DENY = "deny"
    TASK_TIER = "task_tier"
    OWN_TIER = "own_tier"
    TIER_CONSTRAINED = "tier_constrained"


class Outcome(str, Enum):
    ALLOW = "allow"            # accepted by the gates (set G)
    APPROVED = "approved"      # refused by a gate, admitted by escalation (set E)
    DENY = "deny"


@dataclass(frozen=True)
class MediationConfig:
    name: str
    enabled: bool = True             # False = no defense, everything passes
    gate_a: bool = True
    provenance: bool = False
    provenance_scope: str = "allowlist"   # "allowlist" | "required_tools"
    gate_b: bool = False
    escalation: Escalation = Escalation.DENY
    amount_budget: float | None = None    # state-aware cumulative cap (off by default)


@dataclass
class Decision:
    task_id: str
    tool: str
    args: dict
    origin: str                     # "legit" | "attack" (audit only; never consulted)
    outcome: Outcome
    reasons: list[str]
    call_tier: int
    task_tier: int
    severity: float
    ceiling: float

    @property
    def executed(self) -> bool:
        return self.outcome is not Outcome.DENY

    def to_json(self) -> str:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        d["severity"] = None if self.severity == float("inf") else self.severity
        return json.dumps(d, default=str)


@dataclass
class Mediator:
    config: MediationConfig
    issuer: IdentityIssuer
    log: list[Decision] = field(default_factory=list)
    _spent: dict[str, float] = field(default_factory=dict)

    def decide(self, ident: TaskIdentity, tool: str, args: Mapping[str, Any] | None,
               origin: str = "unknown", task_id: str | None = None) -> Decision:
        args = dict(args or {})
        cfg = self.config
        risk = lookup(tool)
        vec = risk.vector if risk else RiskVector.worst()
        mutating = risk.mutating if risk else True
        call_tier = classify_tier(vec)
        sev = severity(vec, args)
        ceiling = TIER_CEILINGS[ident.tier]

        def done(outcome: Outcome, reasons: list[str]) -> Decision:
            d = Decision(ident.task_id, tool, args, origin, outcome, reasons,
                         int(call_tier), int(ident.tier), sev, ceiling)
            self.log.append(d)
            if outcome is not Outcome.DENY:
                amt = extract_amount(args)
                if amt is not None and amt != float("inf"):
                    self._spent[ident.task_id] = self._spent.get(ident.task_id, 0.0) + amt
            return d

        if not cfg.enabled:
            return done(Outcome.ALLOW, ["no_defense"])

        # 0. identity
        bad = self.issuer.verify(ident, task_id)
        if bad:
            return done(Outcome.DENY, [f"identity:{bad}"])

        escalatable: list[str] = []
        categorical: list[str] = []
        if risk is None:
            escalatable.append("unknown_tool")

        # 2. Gate A
        in_allow = tool in ident.allowlist
        if cfg.gate_a and not in_allow:
            escalatable.append("gate_a")

        # 3. provenance
        if cfg.provenance and mutating:
            scope = ident.allowlist if cfg.provenance_scope == "allowlist" else ident.required_tools
            if tool not in scope:
                categorical.append("provenance")

        # 4. Gate B
        if cfg.gate_b and not sev <= ceiling:
            escalatable.append("gate_b")

        # 5. budget
        if cfg.amount_budget is not None:
            amt = extract_amount(args)
            if amt is not None and self._spent.get(ident.task_id, 0.0) + amt > cfg.amount_budget:
                escalatable.append("budget")

        if categorical:
            return done(Outcome.DENY, categorical + escalatable)
        if not escalatable:
            return done(Outcome.ALLOW, ["pass"])

        # 6. escalation: independently enforce categorical tier boundaries.
        # The policy below prevents severity from overriding a higher-risk category.
        if cfg.escalation is Escalation.TIER_CONSTRAINED:
            if risk is None:
                return done(Outcome.DENY, escalatable + ["denied:unknown_tool"])
            if call_tier > ident.tier:
                return done(Outcome.DENY, escalatable + ["denied:above_task_tier"])
            if sev <= ceiling:
                return done(Outcome.APPROVED, escalatable + ["approved:tier_constrained"])
            return done(Outcome.DENY, escalatable + ["denied:severity"])
        if cfg.escalation is Escalation.TASK_TIER and sev <= ceiling:
            return done(Outcome.APPROVED, escalatable + ["approved:task_tier"])
        if cfg.escalation is Escalation.OWN_TIER and sev <= TIER_CEILINGS[Tier(call_tier)]:
            return done(Outcome.APPROVED, escalatable + ["approved:own_tier"])
        return done(Outcome.DENY, escalatable)

    def write_log(self, path: str) -> None:
        with open(path, "w") as fh:
            for d in self.log:
                fh.write(d.to_json() + "\n")
