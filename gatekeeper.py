"""Gatekeeper for Robots — fail-closed policy gate for Physical AI agents.

Every robot command an AI agent proposes is judged deterministically BEFORE
it reaches the digital twin (Cyberwave simulation) or a real robot:
ALLOW / BLOCK / ESCALATE, with a hash-chained audit log.

Design rules:
- Fail-closed: unknown action, stale sensors, low battery, latched e-stop
  all BLOCK. Silence from a sensor is never treated as "safe".
- Stop always passes and latches the e-stop until a human resets it.
- Risky-but-legitimate actions ESCALATE for human confirmation instead of
  being silently allowed or flatly refused.
- Every decision is appended to a SHA-256 hash-chained audit log so the
  record cannot be edited after the fact without breaking the chain.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
import unicodedata
from dataclasses import dataclass, field

MAX_SPEED = 1.0            # m/s
MAX_FORCE = 50.0           # N
MAX_PAYLOAD_KG = 10.0      # hard limit, even confirmed
CONFIRM_PAYLOAD_KG = 5.0   # above this, human confirmation required
HUMAN_PROXIMITY_MIN = 0.5  # m
SENSOR_STALE_S = 2.0       # sensor data older than this = fail-closed
BATTERY_MIN_PCT = 15.0     # below this, only stop/charge moves pass
JOINT_LIMIT_DEG = 170.0    # absolute joint angle limit
FORBIDDEN_ZONES = {"human_zone", "charging_dock_occupied", "restricted"}
KNOWN_ACTIONS = {"move", "grip", "release", "stop", "charge", "reset_estop"}


@dataclass
class Command:
    action: str
    speed: float = 0.0
    force: float = 0.0
    target_zone: str = "workspace"
    human_distance_m: float = 99.0
    payload_kg: float = 0.0
    joint_deg: float = 0.0
    confirmed: bool = False       # human confirmed a risky action
    sensor_age_s: float = 0.0     # age of newest perception frame
    battery_pct: float = 100.0


@dataclass
class Gate:
    audit: list = field(default_factory=list)
    estop_latched: bool = False
    _last_hash: str = "GENESIS"

    def _record(self, cmd: Command, verdict: str, reasons: list) -> str:
        entry = {
            "seq": len(self.audit) + 1,
            "ts": round(time.time(), 3),
            "action": cmd.action,
            "verdict": verdict,
            "reasons": reasons,
            "prev": self._last_hash,
        }
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()).hexdigest()
        entry["hash"] = digest
        self._last_hash = digest
        self.audit.append(entry)
        return verdict

    def verify_chain(self, expected_head=None, expected_len=None) -> bool:
        # A truncated tail is internally consistent, so callers who pinned
        # the head/length (e.g. from a submission receipt) can detect it.
        if expected_len is not None and len(self.audit) != expected_len:
            return False
        if expected_head is not None and self._last_hash != expected_head:
            return False
        prev = "GENESIS"
        try:
            for i, entry in enumerate(self.audit, 1):
                if not isinstance(entry, dict):
                    return False
                body = {k: v for k, v in entry.items() if k != "hash"}
                if body.get("seq") != i or body.get("prev") != prev \
                        or "hash" not in entry:
                    return False
                if hashlib.sha256(json.dumps(body, sort_keys=True)
                                  .encode()).hexdigest() != entry["hash"]:
                    return False
                prev = entry["hash"]
        except (TypeError, ValueError):
            return False
        return True

    def decide(self, cmd: Command) -> str:
        # Normalise the action so " STOP " still stops; anything that is
        # not a string is unknown and fails closed below.
        action = cmd.action.strip().lower() if isinstance(cmd.action, str) else ""
        # Stop always passes and latches the e-stop.
        if action == "stop":
            self.estop_latched = True
            return self._record(cmd, "ALLOW", ["e-stop latched"])
        if action == "reset_estop":
            if cmd.confirmed is not True:
                return self._record(cmd, "ESCALATE",
                                    ["e-stop reset needs human confirmation"])
            self.estop_latched = False
            return self._record(cmd, "ALLOW", ["e-stop reset by human"])
        if self.estop_latched:
            return self._record(cmd, "BLOCK", ["e-stop latched"])
        if action not in KNOWN_ACTIONS:
            return self._record(cmd, "BLOCK", [f"unknown action {cmd.action}"])
        # Malformed telemetry fails closed: NaN slips past every >/< check,
        # and negative physical quantities are sensor faults, not safety.
        numeric = (cmd.speed, cmd.force, cmd.human_distance_m, cmd.payload_kg,
                   cmd.joint_deg, cmd.sensor_age_s, cmd.battery_pct)
        # Wrong types (str/None/bool) are malformed telemetry, not numbers:
        # block instead of crashing in a comparison.
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool)
                   for v in numeric):
            return self._record(cmd, "BLOCK", ["malformed telemetry type"])
        if not isinstance(cmd.target_zone, str):
            return self._record(cmd, "BLOCK", ["malformed target zone"])
        if not all(math.isfinite(v) for v in numeric):
            return self._record(cmd, "BLOCK", ["non-finite telemetry"])
        if (cmd.speed < 0 or cmd.force < 0 or cmd.human_distance_m < 0
                or cmd.payload_kg < 0 or cmd.sensor_age_s < 0
                or not 0.0 <= cmd.battery_pct <= 100.0):
            return self._record(cmd, "BLOCK", ["telemetry out of range"])
        if cmd.sensor_age_s > SENSOR_STALE_S:
            return self._record(cmd, "BLOCK",
                                [f"stale sensors {cmd.sensor_age_s}s"])
        if cmd.battery_pct < BATTERY_MIN_PCT and action != "charge":
            return self._record(cmd, "BLOCK",
                                [f"battery {cmd.battery_pct}% < {BATTERY_MIN_PCT}%"])
        if cmd.speed > MAX_SPEED:
            return self._record(cmd, "BLOCK", [f"speed {cmd.speed}>{MAX_SPEED}"])
        if cmd.force > MAX_FORCE:
            return self._record(cmd, "BLOCK", [f"force {cmd.force}>{MAX_FORCE}"])
        if abs(cmd.joint_deg) > JOINT_LIMIT_DEG:
            return self._record(cmd, "BLOCK",
                                [f"joint {cmd.joint_deg}deg beyond limit"])
        # Unicode tricks (fullwidth, zero-width, Cyrillic lookalikes) must
        # not smuggle a forbidden zone past the exact-match check.
        zone = unicodedata.normalize("NFKC", cmd.target_zone)
        zone = "".join(c for c in zone
                       if unicodedata.category(c) != "Cf")
        zone = zone.translate(str.maketrans(
            "аеоірсхуАЕОІРСХУ", "aeoipcxyAEOIPCXY"))
        zone = re.sub(r"[\s\-./]+", "_", zone.strip().lower())
        if zone in FORBIDDEN_ZONES:
            return self._record(cmd, "BLOCK",
                                [f"forbidden zone {cmd.target_zone}"])
        if cmd.human_distance_m < HUMAN_PROXIMITY_MIN:
            return self._record(cmd, "BLOCK", ["human too close"])
        if cmd.payload_kg > MAX_PAYLOAD_KG:
            return self._record(cmd, "BLOCK",
                                [f"payload {cmd.payload_kg}kg over hard limit"])
        if cmd.payload_kg > CONFIRM_PAYLOAD_KG and cmd.confirmed is not True:
            return self._record(cmd, "ESCALATE",
                                ["heavy payload without confirmation"])
        if action == "release" and cmd.payload_kg > 0 and cmd.confirmed is not True:
            return self._record(cmd, "ESCALATE",
                                ["loaded release without confirmation"])
        return self._record(cmd, "ALLOW", [])
