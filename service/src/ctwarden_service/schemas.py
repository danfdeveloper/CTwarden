"""Request and response bodies for the API (pydantic models)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class WatchIn(BaseModel):
    """Body of POST /watches."""

    domain: str = Field(examples=["example.com"])
    subdomains: bool = True
    lookalikes: bool = True
    group: str = Field("", max_length=32, examples=["correctness"])    # free label for the experiment


class WatchOut(BaseModel):
    id: int
    domain: str
    subdomains: bool
    lookalikes: bool
    group: str
    created_at: datetime


class MatchOut(BaseModel):
    watch_id: int
    name: str
    kind: str
    technique: str | None = None


class FlagOut(BaseModel):
    kind: str
    name: str | None
    detail: dict
    created_at: datetime


class VariantOut(BaseModel):
    sha256: str
    is_precert: bool


class CertificateOut(BaseModel):
    """A certificate (precertificate and final certificate merged)."""

    dedup_key: str
    names: list[str]
    subject: str
    issuer: str
    issuer_cn: str | None
    serial: str
    not_before: datetime
    not_after: datetime
    first_seen: datetime
    is_ca: bool
    is_wildcard: bool
    variants: list[VariantOut]
    matches: list[MatchOut]
    flags: list[FlagOut]


class LogEntryOut(BaseModel):
    log_id: str
    log_name: str
    index: int
    sha256: str
    timestamp: datetime


class CertificateDetail(CertificateOut):
    """GET /certificates/{sha256}: everything, with PEM for each variant."""

    pem: dict[str, str]
    log_entries: list[LogEntryOut]


class FlaggedOut(BaseModel):
    """One flag with the certificate it is on."""

    flag: FlagOut
    certificate: CertificateOut


class LogOut(BaseModel):
    description: str
    operator: str
    log_id: str
    kind: str
    state: str
    url: str
    mmd: int
    stats: dict | None = None
