"""Strict Scope Guard, SSRF protection, redirect validation, and request budgets.

Design principle: Explicit policy controls what the agent is allowed to do.
Neither the crawler nor the LLM can override ScopeGuard decisions.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunparse

from sentinel.models import AuditEvent, ScopeConfig

_NON_CANONICAL_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")

ALWAYS_BLOCKED_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure metadata & link-local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / shared address space
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("::/128"),  # IPv6 unspecified
    ipaddress.ip_network("ff00::/8"),  # IPv6 multicast
]

PRIVATE_NON_LOOPBACK_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
]

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    normalized_url: str
    reason: str
    host: str = ""


def normalize_url(url: str) -> str:
    """Normalize scheme, host, default port, and strip fragments for deterministic dedup."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    bracketed_host = f"[{host}]" if ":" in host else host

    # Strip default ports while always bracketing IPv6 literals
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) or not port:
        netloc = bracketed_host
    else:
        netloc = f"{bracketed_host}:{port}"

    path = parsed.path or "/"
    # Collapse duplicate slashes inside path
    while "//" in path:
        path = path.replace("//", "/")

    # Keep query string (sorted params only if needed, preserve verbatim order for accuracy)
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


class ScopeGuard:
    """Enforces domain allowlists, path exclusions, SSRF guards, redirects, and budgets."""

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self.allowed_domains = set(config.effective_allowed_domains())
        self.excluded_paths = [
            p.strip().lower() for p in config.excluded_paths if p and p.strip()
        ]
        self.requests_made = 0
        self.blocked_records: list[dict[str, str]] = []
        self.audit_events: list[AuditEvent] = []
        self._last_request_ts = 0.0
        self._rate_lock = asyncio.Lock()
        self._dns_cache: dict[str, str | None] = {}

        self._record_audit(
            "scope_initialized",
            f"Scope guard armed for {sorted(self.allowed_domains)}",
            {
                "allowed_domains": sorted(self.allowed_domains),
                "excluded_paths": self.excluded_paths,
                "allow_subdomains": self.config.allow_subdomains,
                "allow_localhost": self.config.allow_localhost,
                "max_requests": self.config.max_requests,
                "max_pages": self.config.max_pages,
                "max_depth": self.config.max_depth,
                "written_authorization_confirmed": self.config.written_authorization_confirmed,
                "engagement_id": self.config.engagement_id,
                "operator": self.config.operator,
                "approver": self.config.approver,
            },
        )

    def _record_audit(self, event_type: str, message: str, details: dict | None = None) -> None:
        self.audit_events.append(
            AuditEvent(
                stage="scope_guard",
                event_type=event_type,
                message=message,
                details=details or {},
            )
        )

    def require_authorization(self) -> None:
        """Verify explicit written authorization before issuing any network traffic."""
        if not self.config.written_authorization_confirmed:
            self._record_audit(
                "authorization_rejected",
                "Scan blocked: written_authorization_confirmed is False.",
                {"target_url": self.config.target_url},
            )
            raise PermissionError(
                "Authorization required: set written_authorization_confirmed=True and document "
                "approval before running Sentinel against any target."
            )

    def _validate_ip_object(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, source_host: str) -> str | None:
        """Validate a parsed IP object (unwrapping IPv4-mapped IPv6 literals first)."""
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped

        if ip.is_unspecified:
            return f"Blocked unspecified IP address: {ip} (host '{source_host}')"

        for net in ALWAYS_BLOCKED_NETWORKS:
            if ip in net:
                return f"Blocked unsafe/metadata/reserved IP address: {ip} (host '{source_host}')"

        if ip.is_loopback:
            if not self.config.allow_localhost:
                return f"Loopback target {ip} blocked (allow_localhost=False)"
            return None

        for net in PRIVATE_NON_LOOPBACK_NETWORKS:
            if ip in net:
                return f"Private internal network IP {ip} blocked by SSRF guard (host '{source_host}')"

        return None

    def _is_non_canonical_numeric_host(self, host: str) -> bool:
        """Detect decimal, hex, octal, or short-form numeric IPv4 encodings (e.g. 2130706433, 0x7f000001)."""
        cleaned = host.strip("[]").rstrip(".")
        if not cleaned:
            return False
        labels = cleaned.split(".")
        return all(bool(_NON_CANONICAL_NUMERIC_LABEL_RE.match(lbl)) for lbl in labels)

    def _check_ip_safety(self, host: str) -> str | None:
        """Reject metadata/link-local/private/unspecified/non-canonical IPs and unsafe DNS resolutions."""
        lowered = host.strip("[]").lower().rstrip(".")
        if lowered in ("localhost", "localhost.localdomain"):
            if not self.config.allow_localhost:
                return "Localhost scanning is disabled by scope policy (allow_localhost=False)"
            return None

        try:
            ip = ipaddress.ip_address(lowered)
        except ValueError:
            if self._is_non_canonical_numeric_host(lowered):
                return f"Blocked non-canonical numeric IP host '{host}'"
            # Domain name: perform pre-flight DNS resolution when allow_localhost=False
            if not self.config.allow_localhost:
                if lowered in self._dns_cache:
                    return self._dns_cache[lowered]
                err: str | None = None
                try:
                    infos = socket.getaddrinfo(lowered, None, type=socket.SOCK_STREAM)
                except (socket.gaierror, OSError):
                    infos = []
                for info in infos:
                    sockaddr = info[4]
                    if not sockaddr:
                        continue
                    addr_str = str(sockaddr[0]).split("%", 1)[0]
                    try:
                        resolved_ip = ipaddress.ip_address(addr_str)
                    except ValueError:
                        continue
                    err = self._validate_ip_object(resolved_ip, source_host=lowered)
                    if err:
                        break
                self._dns_cache[lowered] = err
                return err
            return None

        return self._validate_ip_object(ip, source_host=lowered)

    def _host_in_allowlist(self, host: str) -> bool:
        if host in self.allowed_domains:
            return True
        if self.config.allow_subdomains:
            for domain in self.allowed_domains:
                if host.endswith(f".{domain}"):
                    return True
        return False

    def _path_excluded(self, path: str) -> str | None:
        lowered = (path or "/").lower()
        for excl in self.excluded_paths:
            clean_excl = excl.rstrip("/") or "/"
            if lowered == clean_excl or lowered.startswith(f"{clean_excl}/"):
                return excl
        return None

    def check_url(self, url: str, *, context: str = "discovery", record_block: bool = True) -> ScopeDecision:
        """Validate a URL against scheme, IP/SSRF, allowlist, and path exclusion rules."""
        raw = (url or "").strip()
        if not raw:
            return ScopeDecision(False, "", "Empty URL")

        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            reason = f"Disallowed URL scheme '{parsed.scheme or 'none'}'"
            if record_block:
                self._log_blocked(raw, reason, context)
            return ScopeDecision(False, raw, reason)

        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            reason = "Missing hostname"
            if record_block:
                self._log_blocked(raw, reason, context)
            return ScopeDecision(False, raw, reason)

        norm = normalize_url(raw)

        # SSRF / IP safety check FIRST
        ip_err = self._check_ip_safety(host)
        if ip_err:
            if record_block:
                self._log_blocked(norm, ip_err, context)
            return ScopeDecision(False, norm, ip_err, host=host)

        # Allowlist check
        if not self._host_in_allowlist(host):
            reason = f"Host '{host}' is outside approved allowlist {sorted(self.allowed_domains)}"
            if record_block:
                self._log_blocked(norm, reason, context)
            return ScopeDecision(False, norm, reason, host=host)

        # Excluded path check
        excluded_match = self._path_excluded(parsed.path)
        if excluded_match:
            reason = f"Path '{parsed.path}' matches excluded path rule '{excluded_match}'"
            if record_block:
                self._log_blocked(norm, reason, context)
            return ScopeDecision(False, norm, reason, host=host)

        return ScopeDecision(True, norm, "in_scope", host=host)

    def check_redirect(self, source_url: str, location_header: str) -> ScopeDecision:
        """Resolve and validate a redirect destination BEFORE following it."""
        resolved = urljoin(source_url, location_header.strip())
        decision = self.check_url(resolved, context="redirect", record_block=True)
        if not decision.allowed:
            self._record_audit(
                "redirect_blocked",
                f"Blocked out-of-scope redirect from {source_url} -> {resolved}: {decision.reason}",
                {"source_url": source_url, "target_url": resolved, "reason": decision.reason},
            )
        return decision

    def has_request_budget(self) -> bool:
        return self.requests_made < self.config.max_requests

    async def acquire_request_slot(self, url: str) -> bool:
        """Consume one request from budget while enforcing the rate limit."""
        async with self._rate_lock:
            if self.requests_made >= self.config.max_requests:
                self._record_audit(
                    "budget_exhausted",
                    f"Request budget ({self.config.max_requests}) reached before {url}",
                    {"url": url, "requests_made": self.requests_made},
                )
                return False

            min_interval = 1.0 / max(self.config.rate_limit_rps, 0.1)
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            if self._last_request_ts > 0 and elapsed < min_interval:
                await asyncio.sleep(min_interval - elapsed)

            self._last_request_ts = time.monotonic()
            self.requests_made += 1
            return True

    def _log_blocked(self, url: str, reason: str, context: str) -> None:
        entry = {"url": url, "reason": reason, "context": context}
        if entry not in self.blocked_records:
            self.blocked_records.append(entry)
            self._record_audit(
                "url_blocked",
                f"[{context}] Blocked {url}: {reason}",
                entry,
            )
