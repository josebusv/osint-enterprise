"""
Risk scorer — converts audit findings into a 0-100 score.

Scoring is count-based, not binary:
  Email exposure   → 0-35 pts  (based on # services with that email)
  Username exposure → 0-25 pts  (based on # platforms found)
  Secrets exposure  → 0-40 pts  (based on count + severity)

Total is capped at 100.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.auditor import AuditData


@dataclass
class ScoreBreakdown:
    total: int
    level: str
    email_score: int
    username_score: int
    secrets_score: int

    @property
    def level_color(self) -> str:
        return {
            "LOW": "🟢",
            "MEDIUM": "🟡",
            "HIGH": "🟠",
            "CRITICAL": "🔴",
        }.get(self.level, "⚪")


class RiskScorer:
    """Count-aware risk scorer."""

    # ── Email: 0-35 ───────────────────────────────────────────────────────────
    @staticmethod
    def _email_score(count: int) -> int:
        if count == 0:   return 0
        if count <= 2:   return 10
        if count <= 5:   return 20
        if count <= 10:  return 28
        return 35

    # ── Username: 0-25 ────────────────────────────────────────────────────────
    @staticmethod
    def _username_score(count: int) -> int:
        if count == 0:   return 0
        if count <= 3:   return 8
        if count <= 10:  return 16
        if count <= 20:  return 21
        return 25

    # ── Secrets: 0-40 ────────────────────────────────────────────────────────
    @staticmethod
    def _secrets_score(count: int, high_severity: int) -> int:
        if count == 0:         return 0
        base = min(count * 8, 30)
        bonus = min(high_severity * 5, 10)
        return min(base + bonus, 40)

    # ── Main ─────────────────────────────────────────────────────────────────
    def calculate(self, data: AuditData) -> ScoreBreakdown:
        e_score = self._email_score(data.email.count)
        u_score = self._username_score(data.username.count)
        s_score = self._secrets_score(data.secrets.count, data.secrets.high_severity)

        total = min(e_score + u_score + s_score, 100)

        if total >= 70:   level = "CRITICAL"
        elif total >= 45: level = "HIGH"
        elif total >= 20: level = "MEDIUM"
        else:             level = "LOW"

        return ScoreBreakdown(
            total=total,
            level=level,
            email_score=e_score,
            username_score=u_score,
            secrets_score=s_score,
        )
