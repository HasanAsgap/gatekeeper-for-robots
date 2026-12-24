# Gatekeeper for Robots — a fail-closed safety gate for Physical AI agents

**Cyberwave Builders Program, Cohort 3 (Simulation Track)** · HASAN ASGAP, Indonesia

AI agents are great at proposing robot actions and terrible at knowing which
ones are safe. Gatekeeper sits between the agent and the robot's digital twin
and judges **every** proposed command deterministically before it can move
anything:

- **ALLOW** — safe, forwarded to the Cyberwave simulation twin
- **BLOCK** — unsafe, never leaves the gate (overspeed, crush force, human
  zone, human too close, stale sensors, low battery, joint over-travel,
  unknown action, latched e-stop)
- **ESCALATE** — legitimate but risky (heavy payload, loaded release,
  e-stop reset): waits for human confirmation instead of guessing

Fail-closed by design: stale perception, an unknown action, or a latched
e-stop all block motion. Stop always passes and latches until a human resets
it. Every decision lands in a SHA-256 hash-chained audit log, so the safety
record cannot be edited after the fact.

## Why this project

I build agent-governance tooling (Gatekeeper Cloud). Cohort 3 is where that
meets the physical world: the same deterministic policy gate, now in front of
a robot twin. The demo agent is deliberately eager — it proposes fast moves,
cuts through the human zone, grips too hard, skips confirmations — and the
gate catches every shortcut while letting the real mission through.

## Run it (no credentials needed)

```bash
python3 agent.py                 # 15-command mission: 7 ALLOW / 5 BLOCK / 3 ESCALATE
python3 tests/test_gatekeeper.py # 70 safety cases + e-stop + audit chain + mission
```

## Run it against the Cyberwave twin

```bash
pip install cyberwave
export CYBERWAVE_API_KEY=...     # Cyberwave dashboard -> Profile -> API Tokens
python3 agent.py                 # ALLOWed commands mirror to the simulation twin
```

`cyberwave_adapter.py` targets simulation only (`cw.affect("simulation")`)
and is dry-run without a key, so tests and the demo run anywhere.

## Files

- `gatekeeper.py` — the policy gate + hash-chained audit log
- `agent.py` — perceive → decide → control loop, eager planner, warehouse scene
- `cyberwave_adapter.py` — official SDK adapter (simulation twin, dry-run default)
- `tests/test_gatekeeper.py` — scenario suite, all green

## Measured results

- 70/70 safety scenarios correct (limits, zones, proximity + speed-and-separation cap v<=0.6*distance, payload,
  stale-sensor fail-closed, battery, joint limits, unknown actions,
  malformed/NaN/wrong-type telemetry, zone-name evasion
  (case/space/hyphen/dot/unicode) and non-boolean "confirmation" fail
  closed). Zones are an allowlist (`workspace`, `charging_dock`): an
  unknown zone BLOCKs instead of being assumed safe, malformed commands
  BLOCK with an audit record instead of crashing, and the twin adapter
  re-gates every command itself, so skipping the gate or mutating a
  command after ALLOW still cannot reach the twin
- Mission demo: 7 ALLOW forwarded, 5 BLOCK and 3 ESCALATE stopped at the gate
- Audit chain verifies; tampering with any entry breaks verification
- Trust boundary: telemetry and the human-confirmation flag must arrive
  over a trusted perception/operator channel, not from the proposing
  agent; the gate judges the snapshot it is given, fail-closed
