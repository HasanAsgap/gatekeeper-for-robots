"""Cyberwave digital-twin adapter (simulation only).

Mirrors ALLOWed commands to a Cyberwave twin via the official Python SDK
(`pip install cyberwave`, docs.cyberwave.com). Dry-run by default: without
CYBERWAVE_API_KEY nothing leaves this process and every forward is logged,
so the demo and tests run anywhere. With a key, commands target the
simulation twin (`cw.affect("simulation")`), never a live robot.
"""
from __future__ import annotations

import os

from gatekeeper import Command, Gate


class CyberwaveAdapter:
    def __init__(self, asset: str = "the-robot-studio/so101"):
        self.asset = asset
        self.log: list = []
        # Defence in depth: the adapter re-gates every command itself, so
        # a caller that skips the gate (or mutates a command after ALLOW)
        # still cannot reach the twin with an unsafe command.
        self.gate = Gate()
        self._twin = None
        key = os.environ.get("CYBERWAVE_API_KEY", "").strip()
        if key:
            from cyberwave import Cyberwave  # official SDK
            cw = Cyberwave(api_key=key)
            cw.affect("simulation")
            self._twin = cw.twin(asset)

    @property
    def live(self) -> bool:
        return self._twin is not None

    def forward(self, cmd) -> bool:
        """Re-gate, then send one approved command to the twin.

        Returns True only if the command passed this adapter's own gate
        and reached the twin (or the dry-run log). BLOCK/ESCALATE and
        twin errors return False and send nothing."""
        # Snapshot once, normalised: " STOP " must really stop the twin,
        # not log a success while sending nothing.
        raw = getattr(cmd, "action", None)
        snap = Command(
            action=raw.strip().lower() if type(raw) is str else raw,
            speed=getattr(cmd, "speed", None),
            force=getattr(cmd, "force", None),
            target_zone=getattr(cmd, "target_zone", None),
            human_distance_m=getattr(cmd, "human_distance_m", None),
            payload_kg=getattr(cmd, "payload_kg", None),
            joint_deg=getattr(cmd, "joint_deg", None),
            confirmed=getattr(cmd, "confirmed", None),
            sensor_age_s=getattr(cmd, "sensor_age_s", None),
            battery_pct=getattr(cmd, "battery_pct", None),
        )
        verdict = self.gate.decide(snap)
        entry = {"action": snap.action, "speed": snap.speed,
                 "force": snap.force, "zone": snap.target_zone,
                 "live": self.live, "verdict": verdict}
        if verdict != "ALLOW":
            entry["forwarded"] = False
            self.log.append(entry)
            return False
        try:
            if self._twin is not None:
                if snap.action == "move":
                    self._twin.edit_position(x=snap.speed, y=0.0, z=0.0)
                elif snap.action == "stop":
                    self._twin.edit_position(x=0.0, y=0.0, z=0.0)
                # grip/release/charge/reset map to joint commands on the
                # SO-101 twin; logged no-ops until joint names are
                # confirmed on the live twin.
        except Exception as exc:  # twin failure: fail closed, say so
            entry["forwarded"] = False
            entry["error"] = type(exc).__name__
            self.log.append(entry)
            return False
        entry["forwarded"] = True
        self.log.append(entry)
        return True
