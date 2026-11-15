import json
import os
from datetime import datetime


class FlightRecorder:
    def __init__(self, log_file="logs/security_events.json", store=None):
        self.log_file = log_file
        self._store = store
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        if not store and not os.path.exists(self.log_file):
            with open(self.log_file, 'w') as f:
                json.dump([], f)

    def record_event(self, agent_state, firewall_decision):
        event = {
            "timestamp": datetime.now().isoformat(),
            "agent_state": agent_state,
            "firewall_decision": firewall_decision
        }
        logs = self.get_all_events()
        logs.append(event)

        if len(logs) > 1000:
            logs = logs[-1000:]

        if self._store:
            self._store.write(None, "cf_security_events.json", logs)
            return
        with open(self.log_file, 'w') as f:
            json.dump(logs, f, indent=2)

    def get_all_events(self):
        if self._store:
            try:
                doc = self._store.read(None, "cf_security_events.json")
                if isinstance(doc, list):
                    return doc
            except Exception:
                pass
            return []
        if not os.path.exists(self.log_file):
            return []
        try:
            with open(self.log_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return []
