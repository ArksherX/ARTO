import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'vestigia_dashboard_module',
    str(Path(__file__).resolve().parents[2] / 'vestigia' / 'dashboard.py'),
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
# Fixed sample events, so the surface renders the same in a clean checkout as
# on a machine that has a local ledger.
SAMPLE_EVENTS = [
    {"event_id": f"evt-{i}", "timestamp": f"2026-12-0{1 + i % 3}T10:0{i}:00+00:00",
     "actor_id": ["agent-a", "agent-b", "operator"][i % 3],
     "action_type": ["TOKEN_ISSUED", "ACCESS_DENIED", "TOOL_CALL"][i % 3],
     "status": ["SUCCESS", "BLOCKED", "SUCCESS"][i % 3],
     "severity": ["INFO", "WARNING", "INFO"][i % 3],
     "evidence": {"summary": f"sample event {i}"}}
    for i in range(9)
]
module.get_operational_events = lambda limit=200, **_: SAMPLE_EVENTS[:limit]
module.render_statistics()
