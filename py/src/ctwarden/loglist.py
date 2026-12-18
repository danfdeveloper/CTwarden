"""Chrome's CT log list: the usable and qualified logs to monitor."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .net import make_client

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
LOG_LIST_SIG_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.sig"

# Google's key for signing the log list, from
# https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem. It is pinned
# here so a tampered list is caught even if the HTTPS connection is not to
# be trusted.
GOOGLE_LOG_LIST_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAsu0BHGnQ++W2CTdyZyxv
HHRALOZPlnu/VMVgo2m+JZ8MNbAOH2cgXb8mvOj8flsX/qPMuKIaauO+PwROMjiq
fUpcFm80Kl7i97ZQyBDYKm3MkEYYpGN+skAR2OebX9G2DfDqFY8+jUpOOWtBNr3L
rmVcwx+FcFdMjGDlrZ5JRmoJ/SeGKiORkbbu9eY1Wd0uVhz/xI5bQb0OgII7hEj+
i/IPbJqOHgB8xQ5zWAJJ0DmG+FM6o7gk403v6W3S8qRYiR84c50KppGwe4YqSMkF
bLDleGQWLoaDSpEWtESisb4JiLaY4H+Kk0EyAhPSb+49JfUozYl+lf7iFN3qRq/S
IXXTh6z0S7Qa8EYDhKGCrpI03/+qprwy+my6fpWHi6aUIk4holUCmWvFxZDfixox
K0RlqbFDl2JXMBquwlQpm8u5wrsic1ksIv9z8x9zh4PJqNpCah0ciemI3YGRQqSe
/mRRXBiSn9YQBUPcaeqCYan+snGADFwHuXCd9xIAdFBolw9R9HTedHGUfVXPJDiF
4VusfX6BRR/qaadB+bqEArF/TzuDUr6FvOR4o8lUUxgLuZ/7HO+bHnaPFKYHHSm+
+z1lVDhhYuSZ8ax3T0C3FZpb7HMjZtpEorSV5ElKJEJwrhrBCMOD8L01EoSPrGlS
1w22i9uGHMn/uGQKo28u7AsCAwEAAQ==
-----END PUBLIC KEY-----
"""

RFC6962 = "rfc6962"
STATIC = "static"

DEFAULT_STATES = ("usable", "qualified")


class LogListError(Exception):
    """The log list could not be fetched, verified or parsed."""


@dataclass(frozen=True)
class LogInfo:
    """One log from the list."""

    description: str
    operator: str
    log_id: bytes                 # SHA-256 of the key (RFC 6962 section 3.2)
    key: bytes                    # DER SubjectPublicKeyInfo
    kind: str                     # RFC6962 or STATIC
    state: str                    # usable, qualified, readonly, retired, pending, rejected
    url: str                      # RFC 6962: the log URL; static: the monitoring prefix
    submission_url: str | None    # static logs only
    mmd: int                      # maximum merge delay, seconds
    name: str | None = None       # short name, e.g. "google_argon2026h2", when the list has one
    interval_start: datetime | None = None
    interval_end: datetime | None = None

    # The log ID in base64, the form the log list and crt.sh use.
    @property
    def log_id_b64(self) -> str:
        return base64.b64encode(self.log_id).decode()

    # The checkpoint origin line of a static-ct-api log: the submission
    # prefix with no scheme and no trailing slash (c2sp.org/static-ct-api).
    @property
    def origin(self) -> str | None:
        if not self.submission_url:
            return None
        return self.submission_url.split("://", 1)[-1].rstrip("/")


# Parse an RFC 3339 time from the log list ("2026-07-01T00:00:00Z").
def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class LogList:
    """Chrome's v3 log list, fetched, verified and parsed into LogInfo."""

    # Set where to fetch the list and its signature, which key to verify
    # with, and optionally an httpx client to reuse (otherwise one is made,
    # IPv4-only if force_ipv4).
    def __init__(self, url: str = LOG_LIST_URL, sig_url: str | None = LOG_LIST_SIG_URL,
                 public_key_pem: bytes = GOOGLE_LOG_LIST_KEY_PEM, client: httpx.Client | None = None,
                 force_ipv4: bool = False):
        self.force_ipv4 = force_ipv4
        self.url = url
        self.sig_url = sig_url
        self.public_key_pem = public_key_pem
        self.client = client
        self.raw: bytes | None = None
        self.version: str | None = None
        self.timestamp: datetime | None = None
        self._logs: list[LogInfo] = []

    # Download the list (and its signature, if verify is set) and return the
    # raw JSON bytes. The list and signature are separate files that can
    # change between the two downloads, so a failed check is retried once
    # before raising LogListError.
    def fetch(self, verify: bool = True) -> bytes:
        client = self.client or make_client(force_ipv4=self.force_ipv4)
        try:
            for attempt in range(2):
                data = client.get(self.url).raise_for_status().content
                if not verify or not self.sig_url:
                    break
                sig = client.get(self.sig_url).raise_for_status().content
                if self.verify_signature(data, sig):
                    break
                if attempt == 1:
                    raise LogListError("log list signature does not verify")
        except httpx.HTTPError as exc:
            raise LogListError(f"cannot fetch log list: {exc}") from exc
        finally:
            if self.client is None:
                client.close()
        self.raw = data
        return data

    # Check the list's RSA signature (PKCS #1 v1.5, SHA-256) with the pinned key.
    def verify_signature(self, data: bytes, signature: bytes) -> bool:
        key = load_pem_public_key(self.public_key_pem)
        try:
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    # Turn the list JSON (bytes, str or an already-loaded dict; by default
    # what fetch() downloaded) into LogInfo objects, one per log, from both
    # the "logs" (RFC 6962) and "tiled_logs" (static-ct-api) arrays. Checks
    # that each log ID is the SHA-256 of its key.
    def parse(self, data: bytes | str | dict | None = None) -> list[LogInfo]:
        if data is None:
            data = self.raw
        if data is None:
            raise LogListError("nothing to parse: call fetch() first or pass data")
        doc = data if isinstance(data, dict) else json.loads(data)
        self.version = doc.get("version")
        self.timestamp = _parse_time(doc.get("log_list_timestamp"))
        logs = []
        for op in doc.get("operators", []):
            for kind, array in ((RFC6962, "logs"), (STATIC, "tiled_logs")):
                for entry in op.get(array, []):
                    logs.append(self._parse_log(entry, op.get("name", ""), kind))
        self._logs = logs
        return logs

    # Build one LogInfo from a log's JSON object.
    @staticmethod
    def _parse_log(entry: dict, operator: str, kind: str) -> LogInfo:
        key = base64.b64decode(entry["key"])
        log_id = base64.b64decode(entry["log_id"])
        if hashlib.sha256(key).digest() != log_id:
            raise LogListError(f"log {entry.get('description')}: log_id is not SHA-256 of key")
        state_obj = entry.get("state") or {}
        state = next(iter(state_obj), "pending")
        interval = entry.get("temporal_interval") or {}
        if kind == RFC6962:
            url, submission = entry["url"], None
        else:
            url, submission = entry["monitoring_url"], entry["submission_url"]
        return LogInfo(
            description=entry.get("description", ""),
            operator=operator,
            log_id=log_id,
            key=key,
            kind=kind,
            state=state,
            url=url if url.endswith("/") else url + "/",
            submission_url=submission,
            mmd=entry.get("mmd", 86400),
            name=entry.get("name"),
            interval_start=_parse_time(interval.get("start_inclusive")),
            interval_end=_parse_time(interval.get("end_exclusive")),
        )

    # The parsed logs whose state is one of `states` (usable and qualified
    # by default, the project's scope). Pass None for every log.
    def logs(self, states: tuple[str, ...] | list[str] | None = DEFAULT_STATES) -> list[LogInfo]:
        if states is None:
            return list(self._logs)
        return [log for log in self._logs if log.state in states]
