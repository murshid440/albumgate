"""AlbumGate core: pure rules over a normalised, redacted model."""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ["info", "low", "medium", "high", "critical"]
# Allowlist: path -> permitted query parameters and values. Immich requires
# the direction parameter on GET /partners (permission: partner.read).
# shared-by = partners I share my library with (outgoing, the risky one);
# shared-with = partners who share with me (incoming).
ALLOWED_GET = {
    "/api/shared-links": {},
    "/api/albums": {},
    "/api/partners": {"direction": {"shared-by", "shared-with"}},
}
ALLOWED_GET_PATHS = {"/api/shared-links", "/api/albums",
                     "/api/partners?direction=shared-by",
                     "/api/partners?direction=shared-with"}


class AuditError(Exception):
    """Audit could not complete. Never treat this as a pass."""


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    evidence: str
    remediation: str
    subject: str = ""


@dataclass
class Report:
    coverage: str
    complete: bool
    findings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"coverage": self.coverage, "complete": self.complete,
                "scope": "API-key user / supplied export only; other "
                         "instance users are not covered",
                "counts": self.counts,
                "findings": [asdict(f) for f in self.findings]}

    def render_text(self) -> str:
        lines = [f"AlbumGate audit — {self.coverage}",
                 f"Complete: {'yes' if self.complete else 'NO — result unknown'}",
                 f"Links: {self.counts.get('shared_links', 0)}  "
                 f"Albums: {self.counts.get('albums', 0)}  "
                 f"Partners: {self.counts.get('partners', 0)}", ""]
        if not self.findings:
            lines.append("No findings.")
        for f in self.findings:
            lines.append(f"[{f.severity.upper()}] {f.code} {f.title}")
            if f.subject:
                lines.append(f"  subject: {f.subject}")
            lines.append(f"  evidence: {f.evidence}")
            lines.append(f"  fix: {f.remediation}")
        return "\n".join(lines)


def _fingerprint(value: Any) -> str:
    if not value:
        return "unknown"
    return "sha256:" + hashlib.sha256(str(value).encode()).hexdigest()[:12]


def _parse_dt(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _bool_field(obj: dict, name: str) -> bool | None:
    value = obj.get(name, None)
    return value if isinstance(value, bool) else None


def audit(data: dict[str, Any], *, as_of: datetime | None = None,
          stale_days: int = 180, coverage: str = "offline export") -> Report:
    """Audit normalised/export data. Secrets are never copied to findings."""
    if not isinstance(data, dict):
        raise AuditError("export must be a JSON object")
    now = as_of or datetime.now(timezone.utc)
    if not any(k in data for k in ("sharedLinks", "shared_links")) or \
            "albums" not in data or "partners" not in data:
        raise AuditError("export is missing sharedLinks/albums/partners; audit incomplete")
    links = data.get("sharedLinks", data.get("shared_links"))
    albums = data.get("albums")
    partners = data.get("partners")
    for name, value in [("sharedLinks", links), ("albums", albums), ("partners", partners)]:
        if not isinstance(value, list):
            raise AuditError(f"{name} must be a list; audit incomplete")
    findings: list[Finding] = []

    for link in links:
        if not isinstance(link, dict):
            findings.append(Finding("medium", "UNKNOWN_LINK_SHAPE",
                            "Shared link could not be interpreted",
                            "Entry was not an object; treated as unknown, not safe.",
                            "Check this link manually in Immich."))
            continue
        subject = f"link {_fingerprint(link.get('key') or link.get('id'))}"
        expires = _parse_dt(link.get("expiresAt"))
        if link.get("expiresAt") and expires is None:
            findings.append(Finding(
                "medium", "UNKNOWN_FIELD", "expiresAt could not be parsed",
                "Expiry state unknown; treated as not safe.",
                "Check this link manually in Immich.", subject))
        if link.get("createdAt") and _parse_dt(link.get("createdAt")) is None:
            findings.append(Finding(
                "medium", "UNKNOWN_FIELD", "createdAt could not be parsed",
                "Link age unknown; stale check could not run.",
                "Check this link manually in Immich.", subject))
        expired = expires is not None and expires <= now
        has_password = bool(link.get("password"))
        download = _bool_field(link, "allowDownload")
        upload = _bool_field(link, "allowUpload")
        metadata = _bool_field(link, "showMetadata")
        created = _parse_dt(link.get("createdAt"))
        age_days = (now - created).days if created else None
        slug = link.get("slug")

        for field_name, value in [("allowDownload", download),
                                  ("allowUpload", upload),
                                  ("showMetadata", metadata)]:
            if value is None:
                findings.append(Finding(
                    "medium", "UNKNOWN_FIELD",
                    f"{field_name} missing or not boolean",
                    "Immich API shape may have changed; unknown is not safe.",
                    "Check this link manually and update AlbumGate fixtures.",
                    subject))
        if expired:
            findings.append(Finding("info", "EXPIRED_LINK", "Expired shared link",
                            "Link expiry has passed.",
                            "Delete it in Immich to keep the list clean.", subject))
            continue
        if upload and not has_password and expires is None:
            findings.append(Finding("critical", "PUBLIC_UPLOAD",
                            "Public link allows uploads with no password or expiry",
                            "Anyone with the link may upload into the owner's account.",
                            "Disable uploads, or add password and expiry, in the link settings.",
                            subject))
        elif upload:
            findings.append(Finding("high", "UPLOAD_ENABLED", "Shared link allows uploads",
                            "Uploads are enabled on a shared link.",
                            "Disable uploads unless contributors genuinely need them.", subject))
        if download and metadata:
            findings.append(Finding("high", "DOWNLOAD_METADATA",
                            "Downloads and metadata are both enabled",
                            "Downloaded originals may carry EXIF/GPS even beyond displayed metadata.",
                            "Disable download or metadata for this link.", subject))
        elif metadata:
            findings.append(Finding("medium", "METADATA_VISIBLE", "Metadata is visible",
                            "Viewers may see dates, camera and location metadata.",
                            "Turn off metadata unless recipients need it.", subject))
        if expires is None and not has_password:
            findings.append(Finding("high", "NO_EXPIRY_NO_PASSWORD",
                            "Link has no expiry and no password",
                            "The link works indefinitely for anyone who obtains it.",
                            "Add an expiry date and/or password, or delete the link.", subject))
        elif expires is None:
            findings.append(Finding("low", "NO_EXPIRY", "Link has no expiry",
                            "Password is set, but the link never expires.",
                            "Consider an expiry date for temporary shares.", subject))
        if isinstance(slug, str) and slug and len(slug) < 12 and not has_password:
            findings.append(Finding("high", "GUESSABLE_SLUG",
                            "Short custom slug with no password",
                            "A custom slug replaces the high-entropy key as the secret.",
                            "Use a long random slug or add a password.", subject))
        if age_days is not None and age_days >= stale_days:
            severity = "medium" if (expires is None or download or metadata) else "low"
            findings.append(Finding(severity, "STALE_LINK", "Old shared link still live",
                            f"Created about {age_days} days ago.",
                            "Confirm it is still needed; otherwise expire or delete it.", subject))

    for album in albums:
        if not isinstance(album, dict):
            findings.append(Finding("medium", "UNKNOWN_ALBUM_SHAPE",
                            "Album entry could not be interpreted",
                            "Entry was not an object; treated as unknown, not safe.",
                            "Check album sharing manually in Immich."))
            continue
        users = album.get("albumUsers")
        if not isinstance(users, list):
            findings.append(Finding("medium", "UNKNOWN_ALBUM_USERS",
                            "Album sharing could not be determined",
                            "albumUsers missing or malformed; treated as unknown, not safe.",
                            "Check album sharing manually in Immich.",
                            f"album {_fingerprint(album.get('id'))}"))
        if isinstance(users, list):
            for entry in users:
                if isinstance(entry, dict) and \
                        str(entry.get("role", "")).lower() == "editor" and \
                        not (album.get("ownerId") and entry.get("userId") == album.get("ownerId")):
                    findings.append(Finding(
                        "medium", "ALBUM_EDITOR", "Album shared with an editor",
                        "An instance user has editor access to an album.",
                        "Review album sharing in Immich; downgrade to viewer if edit access is not needed.",
                        f"album {_fingerprint(album.get('id'))}"))

    for partner in partners:
        if not isinstance(partner, dict):
            findings.append(Finding("medium", "UNKNOWN_PARTNER_SHAPE",
                            "Partner entry could not be interpreted",
                            "Entry was not an object; treated as unknown, not safe.",
                            "Check partner sharing manually in Immich."))
            continue
        # Outgoing partner sharing exposes the owner's library. Incoming does not.
        direction = str(partner.get("direction", "")).lower()
        direction = {"shared-by": "outgoing", "shared-with": "incoming"}.get(
            direction, direction)
        shared_by_me = partner.get("sharedByMe", partner.get("shared_by_me"))
        if direction not in ("outgoing", "incoming") and not isinstance(shared_by_me, bool):
            findings.append(Finding(
                "medium", "PARTNER_DIRECTION_UNKNOWN",
                "Partner sharing direction could not be determined",
                "API shape did not state outgoing/incoming; treated as unknown, not safe.",
                "Check partner sharing manually in Immich.",
                f"partner {_fingerprint(partner.get('id') or partner.get('sharedWithId'))}"))
            continue
        outgoing = direction == "outgoing" or shared_by_me is True
        if outgoing:
            findings.append(Finding(
                "medium", "PARTNER_LIBRARY", "Partner sharing exposes your library",
                "Outgoing partner sharing can expose the full library including metadata.",
                "Confirm this partner should still have access in Immich partner settings.",
                f"partner {_fingerprint(partner.get('id') or partner.get('sharedWithId'))}"))

    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.code, f.subject))
    # Fail closed: anything we could not interpret means coverage is
    # incomplete, whatever severity threshold the caller configured.
    complete = not any(f.code.startswith("UNKNOWN_") or
                       f.code == "PARTNER_DIRECTION_UNKNOWN" for f in findings)
    return Report(coverage=coverage, complete=complete, findings=findings,
                  counts={"shared_links": len(links), "albums": len(albums),
                          "partners": len(partners)})


class ImmichClient:
    """Read-only client: hardcoded GET allowlist, key from environment only."""

    def __init__(self, base_url: str, *, api_key: str | None = None,
                 timeout: float = 15, allow_http: bool = False) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise AuditError("base URL must be http(s)://host")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise AuditError("base URL must not contain credentials, query or fragment")
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1") \
                and not allow_http:
            raise AuditError("plain HTTP to a non-local host would expose the API key; "
                             "use HTTPS or pass --allow-http explicitly")
        self.base = base_url.rstrip("/")
        if self.base.endswith("/api"):
            self.base = self.base[:-4]  # accept the common .../api form
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.api_key = api_key if api_key is not None else os.environ.get("IMMICH_API_KEY", "")
        if not self.api_key:
            raise AuditError("set IMMICH_API_KEY in the environment (never as a CLI argument)")
        self.timeout = timeout

    def get(self, path: str) -> Any:
        split = urllib.parse.urlsplit(path)
        allowed_query = ALLOWED_GET.get(split.path)
        query = urllib.parse.parse_qs(split.query)
        if allowed_query is None or split.fragment or \
                set(query) != set(allowed_query) or \
                any(len(v) != 1 or v[0] not in allowed_query[k]
                    for k, v in query.items()):
            raise AuditError(f"refusing non-allowlisted request: {path}")
        request = urllib.request.Request(
            self.base + path, method="GET",
            headers={"x-api-key": self.api_key, "Accept": "application/json"})

        class NoCrossOriginRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                new = urllib.parse.urlparse(newurl)
                if f"{new.scheme}://{new.netloc}" != urllib.parse.urlparse(req.full_url).scheme + "://" + urllib.parse.urlparse(req.full_url).netloc:
                    raise AuditError("refusing cross-origin redirect with API key")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        # No proxy: env proxies must not see the API key.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoCrossOriginRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                body = response.read(10_000_001)
        except AuditError:
            raise
        except urllib.error.HTTPError as exc:
            hint = (" — check the API key permissions (sharedLink.read, "
                    "album.read, partner.read)"
                    if exc.code in (401, 403) else "")
            raise AuditError(
                f"request failed for {path}: HTTP {exc.code}{hint}") from exc
        except Exception as exc:
            raise AuditError(f"request failed for {path}: {type(exc).__name__}") from exc
        if len(body) > 10_000_000:
            raise AuditError(f"response too large for {path}; audit incomplete")
        try:
            return json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise AuditError(f"invalid JSON from {path}; audit incomplete") from exc

    def fetch(self) -> dict[str, Any]:
        links = self.get("/api/shared-links")
        albums = self.get("/api/albums")
        # direction is a required query parameter; failure of either call
        # means the audit is incomplete, never a pass.
        outgoing = self.get("/api/partners?direction=shared-by")
        incoming = self.get("/api/partners?direction=shared-with")
        if not isinstance(links, list) or not isinstance(albums, list) or \
                not isinstance(outgoing, list) or not isinstance(incoming, list):
            raise AuditError("unexpected Immich response shape; audit incomplete")
        partners = []
        for entry in outgoing:
            partners.append({**entry, "direction": "outgoing"}
                            if isinstance(entry, dict) else entry)
        for entry in incoming:
            partners.append({**entry, "direction": "incoming"}
                            if isinstance(entry, dict) else entry)
        return {"sharedLinks": links, "albums": albums, "partners": partners}
