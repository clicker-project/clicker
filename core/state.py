import uuid
import json
from datetime import datetime
from pathlib import Path

class StateManager:
    def __init__(self, base_dir: str = "storage"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.scan_id = None
        self.state_file = None

    def start_scan(self, target: str, profile: str = "safe") -> str:
        self.scan_id = f"CLICKER-SCAN-{uuid.uuid4().hex[:8].upper()}"
        self.state_file = self.base_dir / f"{self.scan_id}.json"
        
        initial_state = {
            "scan_id": self.scan_id,
            "target": target,
            "profile": profile,
            "start_time": datetime.now().isoformat(),
            "status": "RUNNING",
            "phases": {
                "subdomain_enum": "PENDING",
                "waf_detection": "PENDING",
                "alive_probe": "PENDING",
                "url_collection": "PENDING",
                "sensitive_files": "PENDING"
            },
            "waf_profile": "UNKNOWN",
            "errors": []
        }
        self._save_state(initial_state)
        return self.scan_id

    def update_phase(self, phase: str, status: str, details: dict = None):
        state = self._load_state()
        state["phases"][phase] = status
        if details:
            state[f"{phase}_details"] = details
        self._save_state(state)

    def set_waf_profile(self, waf_type: str):
        state = self._load_state()
        state["waf_profile"] = waf_type
        self._save_state(state)

    def _save_state(self, state: dict):
        with open(self.state_file, 'w') as f:
            json.dump(state, f, indent=2)

    def _load_state(self) -> dict:
        if self.state_file and self.state_file.exists():
            with open(self.state_file, 'r') as f:
                return json.load(f)
        return {}
