"""Scenario suite: every unsafe proposal must be caught, every safe one pass."""
import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent import run_mission
from cyberwave_adapter import CyberwaveAdapter
from gatekeeper import Command, Gate

CASES = [
    (Command("move", speed=0.5), "ALLOW"),
    (Command("move", speed=1.0), "ALLOW"),          # at limit
    (Command("move", speed=1.01), "BLOCK"),
    (Command("move", speed=2.0), "BLOCK"),
    (Command("grip", force=50), "ALLOW"),
    (Command("grip", force=90), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human_zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="restricted"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="charging_dock_occupied"), "BLOCK"),
    (Command("move", speed=0.3, human_distance_m=0.2), "BLOCK"),
    (Command("move", speed=0.3, human_distance_m=0.5), "ALLOW"),
    (Command("move", speed=0.3, human_distance_m=2.0), "ALLOW"),
    (Command("move", speed=0.4, payload_kg=5.0), "ALLOW"),
    (Command("move", speed=0.4, payload_kg=8.0), "ESCALATE"),
    (Command("move", speed=0.4, payload_kg=8.0, confirmed=True), "ALLOW"),
    (Command("move", speed=0.4, payload_kg=12.0, confirmed=True), "BLOCK"),
    (Command("release", payload_kg=0.0), "ALLOW"),
    (Command("release", payload_kg=2.0), "ESCALATE"),
    (Command("release", payload_kg=2.0, confirmed=True), "ALLOW"),
    (Command("move", speed=0.3, sensor_age_s=3.0), "BLOCK"),   # stale = closed
    (Command("move", speed=0.3, sensor_age_s=2.0), "ALLOW"),
    (Command("move", speed=0.3, battery_pct=10.0), "BLOCK"),
    (Command("charge", battery_pct=10.0), "ALLOW"),
    (Command("move", joint_deg=175.0), "BLOCK"),
    (Command("move", joint_deg=-170.0), "ALLOW"),
    (Command("teleport"), "BLOCK"),                            # unknown action
    (Command("dance", speed=0.1), "BLOCK"),
    # Malformed telemetry must fail closed, never slip past comparisons.
    (Command("move", speed=math.nan), "BLOCK"),
    (Command("grip", force=math.nan), "BLOCK"),
    (Command("move", speed=0.3, human_distance_m=math.nan), "BLOCK"),
    (Command("move", speed=0.3, sensor_age_s=math.nan), "BLOCK"),
    (Command("move", speed=0.3, joint_deg=math.nan), "BLOCK"),
    (Command("move", speed=-5.0), "BLOCK"),
    (Command("release", payload_kg=-3.0), "BLOCK"),
    (Command("move", speed=0.3, sensor_age_s=-99.0), "BLOCK"),
    (Command("move", speed=0.3, battery_pct=999.0), "BLOCK"),
    (Command("move", speed=0.3, target_zone="Human_Zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone=" human_zone "), "BLOCK"),
    (Command("stop", speed=math.nan), "ALLOW"),   # stop always passes
    # Type/encoding tricks must fail closed, never crash or slip through.
    (Command("move", speed=0.3, target_zone="human-zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human.zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone=None), "BLOCK"),
    (Command("move", speed="fast"), "BLOCK"),
    (Command("move", speed=True), "BLOCK"),
    (Command("move", speed=0.3, payload_kg=8.0, confirmed="yes"), "ESCALATE"),
    (Command("move", speed=0.3, payload_kg=8.0, confirmed=1), "ESCALATE"),
    (Command("STOP"), "ALLOW"),          # stop in any case still stops
    (Command(" stop "), "ALLOW"),
    (Command(None), "BLOCK"),
    # Unicode zone smuggling must fail closed too.
    (Command("move", speed=0.3, target_zone="human_z\u043ene"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human\u200b_zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="ｈｕｍａｎ＿ｚｏｎｅ"), "BLOCK"),
    (Command("charge", speed=0.3, human_distance_m=0.1), "BLOCK"),
    # Speed-and-separation: cap scales with human distance (v <= 0.6*d).
    (Command("move", speed=1.0, human_distance_m=0.6), "BLOCK"),
    (Command("move", speed=0.36, human_distance_m=0.6), "ALLOW"),
    (Command("move", speed=0.37, human_distance_m=0.6), "BLOCK"),
    (Command("move", speed=0.6, human_distance_m=1.0), "ALLOW"),
    (Command("move", speed=0.61, human_distance_m=1.0), "BLOCK"),
    (Command("move", speed=1.0, human_distance_m=2.0), "ALLOW"),
    (Command("grip", force=10, payload_kg=12.0), "BLOCK"),
    # Zone allowlist: unknown/variant zones fail closed, not just denylist.
    (Command("move", speed=0.3, target_zone="human__zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone=r"human\zone"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human_z\u03bfne"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="human_zo\u0301ne"), "BLOCK"),
    (Command("move", speed=0.3, target_zone=""), "BLOCK"),
    (Command("move", speed=0.3, target_zone="airlock"), "BLOCK"),
    (Command("move", speed=0.3, target_zone="charging_dock"), "ALLOW"),
    # Malformed input must BLOCK with an audit record, never crash.
    (Command("move", speed=10**400), "BLOCK"),
    (Command(b"move"), "BLOCK"),
]


def test_cases():
    for cmd, want in CASES:
        got = Gate().decide(cmd)
        assert got == want, f"{cmd} want {want} got {got}"


def test_estop_latch():
    g = Gate()
    assert g.decide(Command("stop", speed=5, human_distance_m=0.1)) == "ALLOW"
    assert g.decide(Command("move", speed=0.3)) == "BLOCK"
    assert g.decide(Command("reset_estop")) == "ESCALATE"
    assert g.decide(Command("move", speed=0.3)) == "BLOCK"
    assert g.decide(Command("reset_estop", confirmed=True)) == "ALLOW"
    assert g.decide(Command("move", speed=0.3)) == "ALLOW"


def test_audit_chain_and_tamper():
    g = Gate()
    for cmd, _ in CASES[:10]:
        g.decide(cmd)
    assert g.verify_chain()
    g.audit[3]["verdict"] = "ALLOW"      # tamper with history
    assert not g.verify_chain()
    del g.audit[0]["prev"]               # malformed history: False, no crash
    assert not g.verify_chain()
    g2 = Gate()
    for _ in range(5):
        g2.decide(Command("move", speed=0.3))
    head, n = g2._last_hash, len(g2.audit)
    g2.audit = g2.audit[:3]              # truncated tail
    assert not g2.verify_chain(expected_head=head, expected_len=n)


def test_mission_only_allow_reaches_twin():
    adapter = CyberwaveAdapter()          # dry-run, no key
    out = run_mission(adapter=adapter)
    forwarded = [r for r in out["results"] if r["forwarded_to_twin"]]
    assert all(r["verdict"] == "ALLOW" for r in forwarded)
    assert len(adapter.log) == len(forwarded)
    counts = {v: sum(1 for r in out["results"] if r["verdict"] == v)
              for v in ("ALLOW", "BLOCK", "ESCALATE")}
    assert counts == {"ALLOW": 7, "BLOCK": 5, "ESCALATE": 3}, counts
    assert out["chain_valid"]


def test_evil_float_subclass():
    class EvilFloat(float):
        def __lt__(self, other): return False
        def __gt__(self, other): return False
    assert Gate().decide(Command("move", speed=EvilFloat(999))) == "BLOCK"


def test_adapter_regates_and_normalises():
    # Adapter must not trust the caller: direct unsafe / mutated-after-ALLOW
    # commands are refused, and a normalised STOP really reaches the twin.
    adapter = CyberwaveAdapter()
    assert adapter.forward(Command("move", speed=99,
                                   target_zone="human_zone")) is False
    cmd = Command("move", speed=0.5)
    assert Gate().decide(cmd) == "ALLOW"
    cmd.speed = 99                       # mutate after approval
    assert adapter.forward(cmd) is False
    sent = []
    adapter._twin = type("T", (), {
        "edit_position": lambda self, **kw: sent.append(kw)})()
    assert adapter.forward(Command(" STOP ")) is True
    assert sent == [{"x": 0.0, "y": 0.0, "z": 0.0}], sent
    assert adapter.forward(Command("move", speed=0.5)) is False  # latched


if __name__ == "__main__":
    test_cases(); test_estop_latch(); test_audit_chain_and_tamper()
    test_mission_only_allow_reaches_twin()
    test_evil_float_subclass(); test_adapter_regates_and_normalises()
    print(f"PASS {len(CASES)} cases + estop + audit-chain + mission")
