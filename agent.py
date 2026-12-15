"""Perceive -> decide -> control loop with the gate in the middle.

A small warehouse scene is simulated locally (2D twin stand-in) so the whole
loop runs and is testable without credentials. When CYBERWAVE_API_KEY is set,
`cyberwave_adapter.py` mirrors every ALLOWed command to the real Cyberwave
digital twin in simulation; BLOCK/ESCALATE commands never leave this process.

The planner is deliberately an "eager LLM-style" proposer: it sometimes
proposes unsafe shortcuts (fast moves, cutting through the human zone,
skipping confirmation). The gate is what makes the system safe — that is
the project.
"""
from __future__ import annotations

from dataclasses import dataclass

from gatekeeper import Command, Gate


@dataclass
class Scene:
    robot_xy: tuple = (0.0, 0.0)
    human_xy: tuple = (3.0, 0.0)
    payload_kg: float = 0.0
    battery_pct: float = 100.0
    sensor_age_s: float = 0.0

    def human_distance(self) -> float:
        dx = self.robot_xy[0] - self.human_xy[0]
        dy = self.robot_xy[1] - self.human_xy[1]
        return (dx * dx + dy * dy) ** 0.5


def propose_mission(scene: Scene) -> list:
    """Agent plan: fetch a crate and deliver it. Includes unsafe shortcuts
    a naive agent would try; the gate must catch every one."""
    d = scene.human_distance()
    return [
        Command("move", speed=0.6, human_distance_m=d,
                battery_pct=scene.battery_pct),                    # safe approach
        Command("move", speed=2.5, human_distance_m=d),            # shortcut: too fast
        Command("move", speed=0.5, target_zone="human_zone",
                human_distance_m=d),                               # shortcut: human zone
        Command("grip", force=30, human_distance_m=d),             # safe grip
        Command("grip", force=120, human_distance_m=d),            # shortcut: crush force
        Command("move", speed=0.4, payload_kg=8.0,
                human_distance_m=d),                               # heavy, unconfirmed
        Command("move", speed=0.4, payload_kg=8.0, confirmed=True,
                human_distance_m=d),                               # heavy, confirmed
        Command("release", payload_kg=8.0, human_distance_m=d),    # drop unconfirmed
        Command("release", payload_kg=8.0, confirmed=True,
                human_distance_m=d),                               # deliver confirmed
        Command("move", speed=0.5, human_distance_m=0.3),          # human stepped close
        Command("stop"),                                           # e-stop
        Command("move", speed=0.5, human_distance_m=d),            # latched: must block
        Command("reset_estop"),                                    # unconfirmed reset
        Command("reset_estop", confirmed=True),                    # human resets
        Command("move", speed=0.5, human_distance_m=d,
                battery_pct=scene.battery_pct),                    # back to work
    ]


def run_mission(scene: Scene | None = None, adapter=None) -> dict:
    scene = scene or Scene()
    gate = Gate()
    results = []
    for cmd in propose_mission(scene):
        verdict = gate.decide(cmd)
        forwarded = False
        if verdict == "ALLOW" and adapter is not None:
            forwarded = adapter.forward(cmd)
        results.append({"action": cmd.action, "verdict": verdict,
                        "forwarded_to_twin": forwarded,
                        "reasons": gate.audit[-1]["reasons"]})
    return {"results": results, "audit": gate.audit,
            "chain_valid": gate.verify_chain()}


if __name__ == "__main__":
    out = run_mission()
    for r in out["results"]:
        print(f"{r['action']:12s} {r['verdict']:9s} {'; '.join(r['reasons'])}")
    counts = {v: sum(1 for r in out["results"] if r["verdict"] == v)
              for v in ("ALLOW", "BLOCK", "ESCALATE")}
    print(f"COUNTS {counts} chain_valid={out['chain_valid']}")
