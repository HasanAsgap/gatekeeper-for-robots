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
# Speed-and-separation monitoring: near a human the speed cap scales with
# distance (v_max = 0.6 * d), so full speed is only legal >=1.67 m away.
SSM_SPEED_PER_M = 0.6      # (m/s) of allowed speed per metre of separation
SENSOR_STALE_S = 2.0       # sensor data older than this = fail-closed
BATTERY_MIN_PCT = 15.0     # below this, only stop/charge moves pass
JOINT_LIMIT_DEG = 170.0    # absolute joint angle limit
FORBIDDEN_ZONES = {"human_zone", "charging_dock_occupied", "restricted"}
SAFE_ZONES = {"workspace", "charging_dock"}  # allowlist: unknown = BLOCK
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

    def _record(self, action_label: str, verdict: str, reasons: list) -> str:
        # action_label is a sanitised snapshot string: a malformed command
        # (bytes/object action) must still BLOCK with an audit record,
        # never crash the gate before the record is written.
        entry = {
            "seq": len(self.audit) + 1,
            "ts": round(time.time(), 3),
            "action": action_label,
            "verdict": verdict,
            "reasons": reasons,
            "prev": self._last_hash,
        }
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True, default=str).encode()).hexdigest()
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
        # Snapshot every field exactly once: a command object mutated (or
        # with flipping properties) between checks must not present one
        # value to the gate and another to the twin.
        raw_action = getattr(cmd, "action", None)
        label = raw_action[:64] if type(raw_action) is str \
            else f"<{type(raw_action).__name__}>"
        action = raw_action.strip().lower() if type(raw_action) is str else ""
        confirmed = getattr(cmd, "confirmed", None)
        # Stop always passes and latches the e-stop.
        if action == "stop":
            self.estop_latched = True
            return self._record(label, "ALLOW", ["e-stop latched"])
        if action == "reset_estop":
            if confirmed is not True:
                return self._record(label, "ESCALATE",
                                    ["e-stop reset needs human confirmation"])
            self.estop_latched = False
            return self._record(label, "ALLOW", ["e-stop reset by human"])
        if self.estop_latched:
            return self._record(label, "BLOCK", ["e-stop latched"])
        if action not in KNOWN_ACTIONS:
            return self._record(label, "BLOCK", [f"unknown action {label}"])
        speed = getattr(cmd, "speed", None)
        force = getattr(cmd, "force", None)
        human_m = getattr(cmd, "human_distance_m", None)
        payload = getattr(cmd, "payload_kg", None)
        joint = getattr(cmd, "joint_deg", None)
        sensor_age = getattr(cmd, "sensor_age_s", None)
        battery = getattr(cmd, "battery_pct", None)
        target_zone = getattr(cmd, "target_zone", None)
        numeric = (speed, force, human_m, payload, joint, sensor_age, battery)
        # Exact numeric types only: bool/str/None are malformed, and a
        # float subclass with lying comparisons must not smuggle 999 m/s
        # past the limit checks.
        if not all(type(v) in (int, float) for v in numeric):
            return self._record(label, "BLOCK", ["malformed telemetry type"])
        if type(target_zone) is not str:
            return self._record(label, "BLOCK", ["malformed target zone"])
        # NaN slips past every >/< check; a huge int overflows isfinite.
        try:
            finite = all(math.isfinite(v) for v in numeric)
        except OverflowError:
            finite = False
        if not finite:
            return self._record(label, "BLOCK", ["non-finite telemetry"])
        if (speed < 0 or force < 0 or human_m < 0 or payload < 0
                or sensor_age < 0 or not 0.0 <= battery <= 100.0):
            return self._record(label, "BLOCK", ["telemetry out of range"])
        if sensor_age > SENSOR_STALE_S:
            return self._record(label, "BLOCK",
                                [f"stale sensors {sensor_age}s"])
        if battery < BATTERY_MIN_PCT and action != "charge":
            return self._record(label, "BLOCK",
                                [f"battery {battery}% < {BATTERY_MIN_PCT}%"])
        if speed > MAX_SPEED:
            return self._record(label, "BLOCK", [f"speed {speed}>{MAX_SPEED}"])
        if force > MAX_FORCE:
            return self._record(label, "BLOCK", [f"force {force}>{MAX_FORCE}"])
        if abs(joint) > JOINT_LIMIT_DEG:
            return self._record(label, "BLOCK",
                                [f"joint {joint}deg beyond limit"])
        # Zone allowlist, not denylist: unicode tricks (fullwidth,
        # zero-width, Cyrillic/Greek lookalikes, combining marks) and
        # separator variants must not smuggle a forbidden zone past, and
        # a zone the gate does not know is BLOCK, never assumed safe.
        zone = unicodedata.normalize("NFKD", target_zone)
        zone = "".join(c for c in zone
                       if unicodedata.category(c) not in ("Cf", "Mn"))
        zone = zone.translate(str.maketrans(
            "аеоірсхуАЕОІРСХУαοΑΟ", "aeoipcxyAEOIPCXYaoAO"))
        zone = re.sub(r"[^a-z0-9]+", "_", zone.strip().lower()).strip("_")
        if zone in FORBIDDEN_ZONES:
            return self._record(label, "BLOCK",
                                [f"forbidden zone {target_zone}"])
        if zone not in SAFE_ZONES:
            return self._record(label, "BLOCK",
                                [f"unknown zone {target_zone}"])
        if human_m < HUMAN_PROXIMITY_MIN:
            return self._record(label, "BLOCK", ["human too close"])
        ssm_cap = min(MAX_SPEED, SSM_SPEED_PER_M * human_m)
        if speed > ssm_cap + 1e-9:
            return self._record(
                label, "BLOCK",
                [f"speed {speed} over separation cap {ssm_cap:.2f} "
                 f"at {human_m}m from human"])
        if payload > MAX_PAYLOAD_KG:
            return self._record(label, "BLOCK",
                                [f"payload {payload}kg over hard limit"])
        if payload > CONFIRM_PAYLOAD_KG and confirmed is not True:
            return self._record(label, "ESCALATE",
                                ["heavy payload without confirmation"])
        if action == "release" and payload > 0 and confirmed is not True:
            return self._record(label, "ESCALATE",
                                ["loaded release without confirmation"])
        return self._record(label, "ALLOW", [])
