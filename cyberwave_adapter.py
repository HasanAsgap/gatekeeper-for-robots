"""Cyberwave digital-twin adapter (simulation only).

Mirrors ALLOWed commands to a Cyberwave twin via the official Python SDK
(`pip install cyberwave`, docs.cyberwave.com). Dry-run by default: without
CYBERWAVE_API_KEY nothing leaves this process and every forward is logged,
so the demo and tests run anywhere. With a key, commands target the
simulation twin (`cw.affect("simulation")`), never a live robot.
"""
from __future__ import annotations

import os


class CyberwaveAdapter:
    def __init__(self, asset: str = "the-robot-studio/so101"):
        self.asset = asset
        self.log: list = []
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
        """Send one gate-approved command to the twin. Returns True if it
        reached the twin (or the dry-run log)."""
        self.log.append({"action": cmd.action, "speed": cmd.speed,
                         "force": cmd.force, "zone": cmd.target_zone,
                         "live": self.live})
        if self._twin is None:
            return True  # dry-run: recorded, nothing sent
        if cmd.action == "move":
            self._twin.edit_position(x=cmd.speed, y=0.0, z=0.0)
        elif cmd.action == "stop":
            self._twin.edit_position(x=0.0, y=0.0, z=0.0)
        # grip/release map to joint commands on the SO-101 twin; kept as
        # logged no-ops until joint names are confirmed on the live twin.
        return True
