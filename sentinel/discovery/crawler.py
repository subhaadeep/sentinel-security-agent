"""Bounded, non-destructive web asset discovery and HTTP/TLS evidence collector."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from sentinel.config import get_settings
from sentinel.discovery.scope_guard import ScopeGuard, normalize_url
from sentinel.models import AssetRecord, AuditEvent, RedirectHop, TLSInfo

try:
    import certifi
except ImportError:  # pragma: no cover - optional fallback for minimal environments
    certifi = None  # type: ignore[assignment]

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


@dataclass
class DiscoveryResult:
    assets: list[AssetRecord] = field(default_factory=list)
    redirect_graph: list[RedirectHop] = field(default_factory=list)
    tls_info: TLSInfo | None = None
    robots_txt: str | None = None
    security_txt: dict[str, str | int | None] = field(default_factory=dict)
    well_known_observations: list[dict] = field(default_factory=list)
    audit_events: list[AuditEvent] = field(default_factory=list)


def _classify_page_type(url: str, content_type: str) -> str:
    ct = content_type.lower()
    path = urlparse(url).path.lower()
    if "html" in ct:
        return "html"
    if "json" in ct or path.startswith("/api"):
        return "api_json"
    if "xml" in ct or path.endswith(".xml"):
        return "xml"
    if "javascript" in ct or path.endswith(".js"):
        return "script"
    if "css" in ct or path.endswith(".css"):
        return "stylesheet"
    if "text/plain" in ct:
        return "text"
    return "other"


def compute_tls_grade(info: TLSInfo) -> str:
    """Compute a deterministic letter grade (A+/A/B/C/F) from TLS handshake and cert metadata."""
    if not info.https_enabled:
        return "F"

    proto = (info.protocol_version or "").strip()
    cipher = (info.cipher_name or "").upper()
    sig = (info.signature_algorithm or "").lower()
    key_alg = (info.key_algorithm or "").upper()
    key_bits = info.key_bits

    weak_cipher_tokens = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ADH", "AECDH")
    if (
        info.verified is False
        or (info.days_until_expiry is not None and info.days_until_expiry < 0)
        or proto in {"SSLv2", "SSLv3"}
        or "md5" in sig
        or "sha1" in sig
        or (key_alg == "RSA" and key_bits is not None and key_bits < 1024)
    ):
        return "F"

    if (
        proto in {"TLSv1", "TLSv1.0", "TLSv1.1"}
        or any(tok in cipher for tok in weak_cipher_tokens)
        or (key_alg in {"RSA", "DSA"} and key_bits is not None and key_bits < 2048)
        or (key_alg == "EC" and key_bits is not None and key_bits < 224)
    ):
        return "C"

    if (
        (info.days_until_expiry is not None and info.days_until_expiry <= 21)
        or info.http_redirects_to_https is False
    ):
        return "B"

    if proto == "TLSv1.3" and info.alpn_protocol == "h2":
        return "A+"
    if proto in {"TLSv1.2", "TLSv1.3"}:
        return "A"
    return "B"


def _populate_crypto_fields(info: TLSInfo, der_cert: bytes | None) -> None:
    """Parse DER-encoded X.509 certificate for key algorithm, key size, and signature hash."""
    if not der_cert:
        return
    try:
        cert = x509.load_der_x509_certificate(der_cert)
        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey):
            info.key_algorithm = "RSA"
            info.key_bits = pub_key.key_size
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            info.key_algorithm = "EC"
            info.key_bits = pub_key.key_size
        elif isinstance(pub_key, ed25519.Ed25519PublicKey):
            info.key_algorithm = "Ed25519"
            info.key_bits = 256
        elif isinstance(pub_key, ed448.Ed448PublicKey):
            info.key_algorithm = "Ed448"
            info.key_bits = 448
        elif isinstance(pub_key, dsa.DSAPublicKey):
            info.key_algorithm = "DSA"
            info.key_bits = pub_key.key_size
        else:
            info.key_algorithm = pub_key.__class__.__name__
            info.key_bits = getattr(pub_key, "key_size", None)

        sig_hash = cert.signature_hash_algorithm
        if sig_hash is not None:
            info.signature_algorithm = sig_hash.name.upper()
        else:
            info.signature_algorithm = cert.signature_algorithm_oid._name
    except Exception:
        pass


def _create_verified_ssl_context() -> ssl.SSLContext:
    """Create a verified TLS context using certifi's CA bundle when available."""
    if certifi is not None:
        cafile = certifi.where()
        if cafile:
            return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


def inspect_tls_sync(target_url: str, timeout: float = 6.0) -> TLSInfo:
    """Deterministically inspect TLS protocol, cipher, ALPN, crypto key strength, and certificate metadata."""
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if parsed.scheme != "https":
        return TLSInfo(
            host=host,
            port=port,
            https_enabled=False,
            tls_grade="F",
            error="Target scheme is plain HTTP (no TLS transport).",
        )

    info = TLSInfo(host=host, port=port, https_enabled=True)
    ctx = _create_verified_ssl_context()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                info.protocol_version = tls_sock.version()
                info.alpn_protocol = tls_sock.selected_alpn_protocol()
                cipher = tls_sock.cipher()
                if cipher:
                    info.cipher_name = cipher[0]
                    info.cipher_bits = cipher[2]
                cert = tls_sock.getpeercert()
                der_cert = tls_sock.getpeercert(binary_form=True)
                info.verified = True
                _populate_cert_fields(info, cert)
                _populate_crypto_fields(info, der_cert)
                info.tls_grade = compute_tls_grade(info)
                return info
    except ssl.SSLCertVerificationError as exc:
        info.verified = False
        info.error = f"Certificate verification failed: {exc.verify_message}"
        # Retry unverified handshake ONLY to inspect weak protocol / expired cert metadata
        try:
            unverified_ctx = ssl._create_unverified_context()
            try:
                unverified_ctx.set_alpn_protocols(["h2", "http/1.1"])
            except Exception:
                pass
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                    info.protocol_version = tls_sock.version()
                    info.alpn_protocol = tls_sock.selected_alpn_protocol()
                    cipher = tls_sock.cipher()
                    if cipher:
                        info.cipher_name = cipher[0]
                        info.cipher_bits = cipher[2]
                    _populate_crypto_fields(info, tls_sock.getpeercert(binary_form=True))
        except Exception:
            pass
        info.tls_grade = compute_tls_grade(info)
        return info
    except Exception as exc:
        info.error = f"TLS inspection failed: {exc}"
        return info


def _populate_cert_fields(info: TLSInfo, cert: dict | None) -> None:
    if not cert:
        return
    subject = {}
    for item in cert.get("subject", ()):
        for k, v in item:
            subject[k] = v
    issuer = {}
    for item in cert.get("issuer", ()):
        for k, v in item:
            issuer[k] = v
    info.cert_subject = subject
    info.cert_issuer = issuer
    info.san_hosts = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    info.not_before = not_before
    info.not_after = not_after
    if not_after:
        try:
            expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=UTC
            )
            delta = expiry_dt - datetime.now(UTC)
            info.days_until_expiry = delta.days
        except Exception:
            pass


class BoundedCrawler:
    """Discovers permitted web assets while strictly enforcing ScopeGuard limits."""

    def __init__(self, scope_guard: ScopeGuard, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.guard = scope_guard
        self.config = scope_guard.config
        self.transport = transport
        self.settings = get_settings()

    async def _safe_get_with_redirects(
        self,
        client: httpx.AsyncClient,
        start_url: str,
        *,
        depth: int = 0,
    ) -> tuple[AssetRecord, list[RedirectHop]]:
        """Fetch a single URL with manual per-hop redirect validation and size caps."""
        current_url = start_url
        hops: list[RedirectHop] = []
        max_hops = self.config.max_redirects if self.config.follow_redirects else 0
        t0 = time.perf_counter()

        for hop_idx in range(max_hops + 1):
            if not await self.guard.acquire_request_slot(current_url):
                return (
                    AssetRecord(
                        url=start_url,
                        final_url=current_url,
                        depth=depth,
                        redirect_chain=hops,
                        error="Request budget exhausted",
                    ),
                    hops,
                )

            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with client.stream("GET", current_url) as resp:
                        status = resp.status_code
                        headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                        set_cookies = resp.headers.get_list("set-cookie")

                        # Manual per-hop redirect validation
                        if status in REDIRECT_STATUS_CODES and "location" in headers_dict:
                            location = headers_dict["location"]
                            decision = self.guard.check_redirect(current_url, location)
                            src_scheme = urlparse(current_url).scheme
                            dst_scheme = urlparse(decision.normalized_url).scheme
                            downgrade = src_scheme == "https" and dst_scheme == "http"

                            hop = RedirectHop(
                                source_url=current_url,
                                target_url=decision.normalized_url or location,
                                status_code=status,
                                blocked=not decision.allowed,
                                block_reason=None if decision.allowed else decision.reason,
                                protocol_downgrade=downgrade,
                            )
                            hops.append(hop)

                            if not decision.allowed or hop_idx >= max_hops:
                                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                                return (
                                    AssetRecord(
                                        url=start_url,
                                        final_url=current_url,
                                        status_code=status,
                                        content_type=headers_dict.get("content-type", ""),
                                        page_type="redirect",
                                        depth=depth,
                                        response_time_ms=round(elapsed_ms, 2),
                                        headers=headers_dict,
                                        set_cookies=set_cookies,
                                        redirect_chain=hops,
                                        error=(
                                            f"Redirect blocked by scope guard: {decision.reason}"
                                            if not decision.allowed
                                            else "Max redirects reached"
                                        ),
                                    ),
                                    hops,
                                )

                            current_url = decision.normalized_url
                            continue

                        # Bounded streaming read (protects against oversized responses / OOM)
                        chunks: list[bytes] = []
                        total_bytes = 0
                        truncated = False
                        async for chunk in resp.aiter_bytes(chunk_size=16384):
                            remaining = self.config.max_response_bytes - total_bytes
                            if remaining <= 0:
                                truncated = True
                                break
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                total_bytes += remaining
                                truncated = True
                                break
                            chunks.append(chunk)
                            total_bytes += len(chunk)

                        raw_body = b"".join(chunks)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        content_type = headers_dict.get("content-type", "")
                        body_text = ""
                        if any(t in content_type.lower() for t in ("text", "html", "json", "xml", "javascript")):
                            body_text = raw_body.decode("utf-8", errors="replace")

                        asset = AssetRecord(
                            url=start_url,
                            final_url=current_url,
                            status_code=status,
                            content_type=content_type,
                            page_type=_classify_page_type(current_url, content_type),
                            depth=depth,
                            response_time_ms=round(elapsed_ms, 2),
                            response_bytes=total_bytes,
                            truncated=truncated,
                            headers=headers_dict,
                            set_cookies=set_cookies,
                            redirect_chain=hops,
                            body_excerpt=body_text,
                        )
                        return asset, hops

            except (httpx.TimeoutException, TimeoutError):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return (
                    AssetRecord(
                        url=start_url,
                        final_url=current_url,
                        depth=depth,
                        response_time_ms=round(elapsed_ms, 2),
                        redirect_chain=hops,
                        error=f"Request timed out after {self.config.timeout_seconds}s",
                    ),
                    hops,
                )
            except httpx.HTTPError as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return (
                    AssetRecord(
                        url=start_url,
                        final_url=current_url,
                        depth=depth,
                        response_time_ms=round(elapsed_ms, 2),
                        redirect_chain=hops,
                        error=f"HTTP client error: {exc.__class__.__name__}: {exc}",
                    ),
                    hops,
                )

        return (
            AssetRecord(
                url=start_url,
                final_url=current_url,
                depth=depth,
                redirect_chain=hops,
                error="Exceeded redirect limit",
            ),
            hops,
        )

    async def _check_http_to_https_redirect(
        self, client: httpx.AsyncClient, target_url: str, tls_info: TLSInfo
    ) -> None:
        parsed = urlparse(target_url)
        if parsed.scheme != "https":
            return
        host = (parsed.hostname or "").lower()
        bracketed_host = f"[{host}]" if ":" in host else host
        port_part = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
        http_url = f"http://{bracketed_host}{port_part}{parsed.path or '/'}"
        decision = self.guard.check_url(http_url, context="https_upgrade_check", record_block=False)
        if not decision.allowed or not await self.guard.acquire_request_slot(http_url):
            return
        try:
            resp = await client.get(http_url, timeout=min(self.config.timeout_seconds, 5.0))
            if resp.status_code in REDIRECT_STATUS_CODES:
                loc = resp.headers.get("location", "")
                resolved = urljoin(http_url, loc)
                tls_info.http_redirect_target = resolved
                tls_info.http_redirects_to_https = urlparse(resolved).scheme == "https"
            else:
                tls_info.http_redirects_to_https = False
                tls_info.http_redirect_target = f"HTTP {resp.status_code} (no redirect)"
            if tls_info.https_enabled and tls_info.tls_grade is not None:
                tls_info.tls_grade = compute_tls_grade(tls_info)
        except Exception:
            tls_info.http_redirects_to_https = None

    async def run(self) -> DiscoveryResult:
        """Execute bounded discovery starting from the authorized target URL."""
        self.guard.require_authorization()

        result = DiscoveryResult()
        seed_decision = self.guard.check_url(self.config.target_url, context="seed")
        if not seed_decision.allowed:
            raise PermissionError(f"Seed target URL rejected by ScopeGuard: {seed_decision.reason}")

        # Inspect TLS on target origin (skip when custom in-memory ASGI transport is used in tests)
        if self.transport is None:
            result.tls_info = await asyncio.to_thread(
                inspect_tls_sync, seed_decision.normalized_url, min(self.config.timeout_seconds, 6.0)
            )
        else:
            parsed_seed = urlparse(seed_decision.normalized_url)
            result.tls_info = TLSInfo(
                host=parsed_seed.hostname or "",
                port=parsed_seed.port or (443 if parsed_seed.scheme == "https" else 80),
                https_enabled=parsed_seed.scheme == "https",
                protocol_version="TLSv1.3" if parsed_seed.scheme == "https" else None,
                verified=True if parsed_seed.scheme == "https" else None,
                alpn_protocol="h2" if parsed_seed.scheme == "https" else None,
                tls_grade="A+" if parsed_seed.scheme == "https" else "F",
            )

        client_kwargs: dict = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(self.config.timeout_seconds),
            "headers": {"User-Agent": self.settings.default_user_agent},
            "verify": not self.config.allow_localhost,
        }
        if self.transport is not None:
            client_kwargs["transport"] = self.transport

        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(seed_decision.normalized_url, 0)])

        async with httpx.AsyncClient(**client_kwargs) as client:
            # Check HTTP -> HTTPS redirect for HTTPS origins
            if result.tls_info and result.tls_info.https_enabled and self.transport is None:
                await self._check_http_to_https_redirect(
                    client, seed_decision.normalized_url, result.tls_info
                )

            # Passive well-known discovery (robots.txt, sitemap.xml, security.txt)
            if self.config.check_well_known:
                origin = f"{urlparse(seed_decision.normalized_url).scheme}://{urlparse(seed_decision.normalized_url).netloc}"
                await self._discover_well_known(client, origin, queue, visited, result)

            # Bounded BFS crawl
            while queue and len(result.assets) < self.config.max_pages and self.guard.has_request_budget():
                current_url, depth = queue.popleft()
                norm = normalize_url(current_url)
                if norm in visited:
                    continue
                visited.add(norm)

                asset, hops = await self._safe_get_with_redirects(client, norm, depth=depth)
                result.redirect_graph.extend(hops)

                # Extract HTML metadata and links (if HTML and depth allows)
                if asset.page_type == "html" and asset.body_excerpt:
                    discovered_links = self._parse_html_asset(asset)
                    asset.links_discovered = len(discovered_links)
                    if depth < self.config.max_depth:
                        for link in discovered_links:
                            decision = self.guard.check_url(link, context="crawler_link")
                            if decision.allowed and decision.normalized_url not in visited:
                                queue.append((decision.normalized_url, depth + 1))

                result.assets.append(asset)

        result.audit_events.append(
            AuditEvent(
                stage="discover",
                event_type="discovery_completed",
                message=(
                    f"Discovered {len(result.assets)} in-scope assets, "
                    f"{len(self.guard.blocked_records)} out-of-scope URLs blocked."
                ),
                details={
                    "assets_count": len(result.assets),
                    "requests_made": self.guard.requests_made,
                    "blocked_count": len(self.guard.blocked_records),
                },
            )
        )
        return result

    async def _discover_well_known(
        self,
        client: httpx.AsyncClient,
        origin: str,
        queue: deque[tuple[str, int]],
        visited: set[str],
        result: DiscoveryResult,
    ) -> None:
        # 1. robots.txt
        robots_url = f"{origin}/robots.txt"
        if self.guard.check_url(robots_url, context="well_known", record_block=False).allowed:
            robots_asset, hops = await self._safe_get_with_redirects(client, robots_url, depth=0)
            result.redirect_graph.extend(hops)
            if robots_asset.status_code == 200 and robots_asset.body_excerpt:
                result.robots_txt = robots_asset.body_excerpt
                result.well_known_observations.append(
                    {"path": "/robots.txt", "status": 200, "bytes": robots_asset.response_bytes}
                )
                for line in robots_asset.body_excerpt.splitlines():
                    stripped = line.strip()
                    if stripped.lower().startswith("sitemap:"):
                        raw_sm = stripped.split(":", 1)[1].strip()
                        sm_url = urljoin(f"{origin}/", raw_sm)
                        await self._parse_sitemap(client, sm_url, queue, visited)

        # 2. /.well-known/security.txt (RFC 9116)
        sec_url = f"{origin}/.well-known/security.txt"
        if self.guard.check_url(sec_url, context="well_known", record_block=False).allowed:
            sec_asset, hops = await self._safe_get_with_redirects(client, sec_url, depth=0)
            result.redirect_graph.extend(hops)
            result.security_txt = {
                "url": sec_url,
                "status_code": sec_asset.status_code,
                "content": sec_asset.body_excerpt[:4096] if sec_asset.status_code == 200 else None,
            }

    async def _parse_sitemap(
        self,
        client: httpx.AsyncClient,
        sitemap_url: str,
        queue: deque[tuple[str, int]],
        visited: set[str],
    ) -> None:
        decision = self.guard.check_url(sitemap_url, context="sitemap")
        if not decision.allowed:
            return
        sm_asset, _ = await self._safe_get_with_redirects(client, decision.normalized_url, depth=0)
        if sm_asset.status_code != 200 or not sm_asset.body_excerpt:
            return
        soup = BeautifulSoup(sm_asset.body_excerpt, "xml")
        added = 0
        for loc in soup.find_all("loc"):
            if added >= 15:
                break
            candidate = loc.get_text(strip=True)
            cand_dec = self.guard.check_url(candidate, context="sitemap_entry")
            if cand_dec.allowed and cand_dec.normalized_url not in visited:
                queue.append((cand_dec.normalized_url, 1))
                added += 1

    def _parse_html_asset(self, asset: AssetRecord) -> list[str]:
        soup = BeautifulSoup(asset.body_excerpt, "html.parser")
        if soup.title and soup.title.string:
            asset.title = soup.title.string.strip()[:200]

        base_url = asset.final_url
        links: list[str] = []
        seen_local: set[str] = set()

        for anchor in soup.find_all("a", href=True):
            href = (anchor.get("href") or "").strip()
            if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            resolved = urljoin(base_url, href)
            if resolved not in seen_local:
                seen_local.add(resolved)
                links.append(resolved)

        ext_scripts: list[str] = []
        for script in soup.find_all("script", src=True):
            src = urljoin(base_url, (script.get("src") or "").strip())
            if urlparse(src).netloc and urlparse(src).netloc != urlparse(base_url).netloc:
                ext_scripts.append(src)
        asset.external_scripts = ext_scripts[:30]
        asset.forms_count = len(soup.find_all("form"))
        return links
