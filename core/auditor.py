"""
Orchestrates an OSINT audit for a single identity.
Returns structured results ready for scoring and storage.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.collectors import Collectors
from core.parsers import EmailResult, UsernameResult, SecretsResult, WhoisResult


@dataclass
class AuditData:
    email:    EmailResult
    username: UsernameResult
    secrets:  SecretsResult
    whois:    WhoisResult

    def to_dict(self) -> dict:
        return {
            "email": {
                "found": self.email.found,
                "services": self.email.services,
                "count": self.email.count,
            },
            "username": {
                "found": self.username.found,
                "platforms": self.username.platforms,
                "count": self.username.count,
            },
            "secrets": {
                "found": self.secrets.found,
                "count": self.secrets.count,
                "high_severity": self.secrets.high_severity,
                "items": self.secrets.secrets,
            },
            "whois": {
                "found": self.whois.found,
                "registrar": self.whois.registrar,
                "creation_date": self.whois.creation_date,
                "expiry_date": self.whois.expiry_date,
            },
        }


class Auditor:
    def __init__(self, identity: dict, collectors: Collectors):
        self.identity   = identity
        self.collectors = collectors

    def run(self) -> AuditData:
        email    = self.collectors.email(self.identity.get("email", ""))
        username = self.collectors.username(self.identity.get("username", ""))
        domain   = self.collectors.domain(self.identity.get("domain", ""))
        secrets  = self.collectors.github_secrets(self.identity.get("username", ""))

        return AuditData(
            email=email,
            username=username,
            secrets=secrets,
            whois=domain,
        )
