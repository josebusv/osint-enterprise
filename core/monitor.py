"""
Monitor orchestrates full audit cycles across all configured identities.
"""
from __future__ import annotations

import time
import yaml

from core.auditor    import Auditor
from core.collectors import Collectors
from core.reporter   import Reporter
from core.scorer     import RiskScorer


class Monitor:
    def __init__(self) -> None:
        with open("config.yaml") as f:
            self.config = yaml.safe_load(f)

        with open("identities.yaml") as f:
            self.identities: dict = yaml.safe_load(f)["identities"]

        demo = self.config.get("demo_mode", False)
        self.collectors = Collectors(demo_mode=demo)
        self.scorer = RiskScorer()

    # ── single identity ───────────────────────────────────────────────────────

    def run_identity(self, name: str, identity: dict) -> None:
        print(f"  → Auditing '{name}' ...", end=" ", flush=True)

        auditor = Auditor(identity, self.collectors)
        data    = auditor.run()
        score   = self.scorer.calculate(data)

        Reporter.save(name, score, data)

        print(
            f"{score.level_color} {score.level}  "
            f"(score={score.total}  "
            f"email={data.email.count}  "
            f"platforms={data.username.count}  "
            f"secrets={data.secrets.count})"
        )

    # ── public interface ──────────────────────────────────────────────────────

    def run_once(self) -> None:
        Reporter.init_db()
        print("\n🔍  OSINT Enterprise — starting audit cycle\n")
        for name, identity in self.identities.items():
            self.run_identity(name, identity)
        print("\n✅  Audit complete. Run: streamlit run dashboard/app.py\n")

    def run_forever(self) -> None:
        while True:
            self.run_once()
            hours = self.config.get("schedule_hours", 24)
            print(f"⏳  Next scan in {hours}h …")
            time.sleep(hours * 3600)
