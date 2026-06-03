"""
Output parsers for OSINT CLI tools.
Each parser turns raw stdout into structured, scoreable data.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional


# ─── Result types ─────────────────────────────────────────────────────────────

@dataclass
class EmailResult:
    found: bool
    services: list[str] = field(default_factory=list)
    count: int = 0
    raw: str = ""


@dataclass
class UsernameResult:
    found: bool
    platforms: list[str] = field(default_factory=list)
    count: int = 0
    raw: str = ""


@dataclass
class SecretsResult:
    found: bool
    secrets: list[dict] = field(default_factory=list)
    count: int = 0
    high_severity: int = 0
    raw: str = ""


@dataclass
class WhoisResult:
    found: bool
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiry_date: Optional[str] = None
    raw: str = ""


# ─── Parsers ──────────────────────────────────────────────────────────────────

class HoleheParse:
    """Parse holehe output — lines starting with [+] indicate service exposure."""

    @staticmethod
    def parse(output: str) -> EmailResult:
        if not output:
            return EmailResult(found=False)

        services = []
        for line in output.splitlines():
            line = line.strip()
            # holehe uses [+] for found, [-] for not found
            if line.startswith("[+]") and ":" in line:
                # e.g. "[+] amazon.com : email found"
                service = line.split("]", 1)[1].split(":")[0].strip()
                if service:
                    services.append(service)

        return EmailResult(
            found=bool(services),
            services=services,
            count=len(services),
            raw=output,
        )


class SherlockParse:
    """Parse sherlock output — lines starting with [+] contain platform URLs."""

    @staticmethod
    def parse(output: str) -> UsernameResult:
        if not output:
            return UsernameResult(found=False)

        platforms = []
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("[+]"):
                # e.g. "[+] GitHub: https://github.com/user"
                after = line[3:].strip()
                if ":" in after:
                    platform = after.split(":")[0].strip()
                    if platform:
                        platforms.append(platform)

        return UsernameResult(
            found=bool(platforms),
            platforms=platforms,
            count=len(platforms),
            raw=output,
        )


class TrufflehogParse:
    """Parse trufflehog JSON-line output."""

    HIGH_SEVERITY_TYPES = {
        "AWS", "GCP", "Azure", "GitHub", "Stripe", "Twilio",
        "PrivateKey", "JWT", "DatabaseConnection",
    }

    @staticmethod
    def parse(output: str) -> SecretsResult:
        if not output:
            return SecretsResult(found=False)

        secrets = []
        high_severity = 0

        for line in output.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                detector = obj.get("DetectorName", "Unknown")
                verified = obj.get("Verified", False)
                raw_val = obj.get("Redacted") or obj.get("Raw", "")[:12] + "..."

                is_high = detector in TrufflehogParse.HIGH_SEVERITY_TYPES or verified
                if is_high:
                    high_severity += 1

                secrets.append({
                    "detector": detector,
                    "verified": verified,
                    "severity": "HIGH" if is_high else "MEDIUM",
                    "redacted": raw_val,
                })
            except json.JSONDecodeError:
                continue

        return SecretsResult(
            found=bool(secrets),
            secrets=secrets,
            count=len(secrets),
            high_severity=high_severity,
            raw=output,
        )


class WhoisParse:
    """Parse whois output for key registration fields."""

    _REGISTRAR_RE = re.compile(r"Registrar:\s*(.+)", re.IGNORECASE)
    _CREATION_RE  = re.compile(r"Creation Date:\s*(.+)", re.IGNORECASE)
    _EXPIRY_RE    = re.compile(r"(?:Expiry|Expiration) Date:\s*(.+)", re.IGNORECASE)

    @staticmethod
    def parse(output: str) -> WhoisResult:
        if not output:
            return WhoisResult(found=False)

        def _first(pattern, text) -> Optional[str]:
            m = pattern.search(text)
            return m.group(1).strip() if m else None

        registrar     = _first(WhoisParse._REGISTRAR_RE, output)
        creation_date = _first(WhoisParse._CREATION_RE,  output)
        expiry_date   = _first(WhoisParse._EXPIRY_RE,    output)

        return WhoisResult(
            found=bool(registrar or creation_date),
            registrar=registrar,
            creation_date=creation_date,
            expiry_date=expiry_date,
            raw=output,
        )
