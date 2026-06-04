"""
OSINT data collectors.
Wraps CLI tools (holehe, sherlock, trufflehog, whois) and
returns parsed, structured results.

Set DEMO_MODE=true in config.yaml or the OSINT_DEMO env var
to run with realistic mock data — no external tools required.
"""
from __future__ import annotations

import os
import subprocess

from core.parsers import (
    EmailResult, HoleheParse,
    UsernameResult, SherlockParse,
    SecretsResult, TrufflehogParse,
    WhoisResult, WhoisParse,
)


# ─── Mock data (demo mode) ────────────────────────────────────────────────────

_MOCK_HOLEHE = """\
[*] Checking email: demo@example.com
[+] amazon.com : email found
[+] github.com : email found
[+] spotify.com : email found
[+] twitter.com : email found
[+] netflix.com : email found
[+] dropbox.com : email found
[+] adobe.com : email found
[-] facebook.com : email not found
[-] instagram.com : email not found
[-] tiktok.com : email not found
[*] 7 services found
"""

_MOCK_SHERLOCK = """\
[*] Checking username: demo_user
[+] GitHub: https://github.com/demo_user
[+] Twitter: https://twitter.com/demo_user
[+] LinkedIn: https://linkedin.com/in/demo_user
[+] Reddit: https://reddit.com/user/demo_user
[+] HackerNews: https://news.ycombinator.com/user?id=demo_user
[+] Dev.to: https://dev.to/demo_user
[+] Medium: https://medium.com/@demo_user
[+] GitLab: https://gitlab.com/demo_user
[-] Instagram: Not Found!
[-] TikTok: Not Found!
[+] 8 sites found
"""

_MOCK_TRUFFLEHOG = """\
{"SourceMetadata":{"Data":{"Github":{"link":"https://github.com/demo_user/old-repo/commit/abc123","email":"demo@example.com","repository":"old-repo","timestamp":"2023-01-15T10:00:00Z","visibility":"public"}}},"SourceID":1,"SourceType":16,"SourceName":"trufflehog - github","DetectorType":2,"DetectorName":"AWS","DecoderName":"PLAIN","Verified":false,"Raw":"AKIAIOSFODNN7EXAMPLE","RawV2":"","Redacted":"AKIAIOSFODNN7EXAMPL...","ExtraData":null,"StructuredData":null}
{"SourceMetadata":{"Data":{"Github":{"link":"https://github.com/demo_user/config-dump/commit/def456","email":"demo@example.com","repository":"config-dump","timestamp":"2022-08-20T14:30:00Z","visibility":"public"}}},"SourceID":1,"SourceType":16,"SourceName":"trufflehog - github","DetectorType":17,"DetectorName":"PrivateKey","DecoderName":"PLAIN","Verified":false,"Raw":"-----BEGIN RSA PRIVATE KEY-----","RawV2":"","Redacted":"-----BEGIN RSA PRIVATE KEY...","ExtraData":null,"StructuredData":null}
"""

_MOCK_WHOIS = """\
Domain Name: EXAMPLE.COM
Registry Domain ID: 2138514_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.registrar.amazon.com
Registrar URL: https://registrar.amazon.com
Updated Date: 2023-08-14T07:01:44Z
Creation Date: 1995-08-14T04:00:00Z
Expiry Date: 2024-08-13T04:00:00Z
Registrar: Amazon Registrar, Inc.
Registrar IANA ID: 468
Name Server: A.IANA-SERVERS.NET
DNSSEC: signedDelegation
"""


# ─── Collectors ───────────────────────────────────────────────────────────────

class Collectors:
    """Run OSINT tools and return parsed result objects."""

    def __init__(self, demo_mode: bool = False):
        self.demo_mode = demo_mode or os.getenv("OSINT_DEMO", "").lower() in ("1", "true", "yes")

    # ── helpers ───────────────────────────────────────────────────────────────

    def _run(self, command: str) -> str:
        if self.demo_mode:
            return ""
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=300,
            )
            return result.stdout
        except Exception as exc:
            return str(exc)

    # ── public interface ──────────────────────────────────────────────────────

    def email(self, email: str) -> EmailResult:
        if not email:
            return EmailResult(found=False)
        if self.demo_mode:
            return HoleheParse.parse(_MOCK_HOLEHE)
        return HoleheParse.parse(self._run(f"holehe {email}"))

    def username(self, username: str) -> UsernameResult:
        if not username:
            return UsernameResult(found=False)
        if self.demo_mode:
            return SherlockParse.parse(_MOCK_SHERLOCK)
        return SherlockParse.parse(self._run(f"sherlock {username} --print-found"))

    def domain(self, domain: str) -> WhoisResult:
        if not domain:
            return WhoisResult(found=False)
        if self.demo_mode:
            return WhoisParse.parse(_MOCK_WHOIS)
        return WhoisParse.parse(self._run(f"whois {domain}"))

    def github_secrets(self, username: str) -> SecretsResult:
        if not username:
            return SecretsResult(found=False)
        if self.demo_mode:
            return TrufflehogParse.parse(_MOCK_TRUFFLEHOG)
        return TrufflehogParse.parse(self._run(f"trufflehog github --org={username} --json"))
