"""SQLAlchemy models for the PostgreSQL database.

A precertificate and its final certificate are one Certificate row (merged
by the dedup key); each distinct DER encoding is a CertVariant, and each
appearance in a log is a LogEntryRow.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, BigInteger, Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


# The current time in UTC.
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Watch(Base):
    """A watched domain."""

    __tablename__ = "watches"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    subdomains: Mapped[bool] = mapped_column(Boolean, default=True)
    lookalikes: Mapped[bool] = mapped_column(Boolean, default=True)
    group: Mapped[str] = mapped_column(String(32), default="", index=True)   # e.g. "correctness", "lookalike"
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    matches: Mapped[list[MatchRow]] = relationship(back_populates="watch", cascade="all, delete-orphan",
                                                   passive_deletes=True)


class Certificate(Base):
    """One certificate, with its precertificate merged in."""

    __tablename__ = "certificates"
    id: Mapped[int] = mapped_column(primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True)
    names: Mapped[list] = mapped_column(JSON)
    subject: Mapped[str] = mapped_column(Text)
    issuer: Mapped[str] = mapped_column(Text)
    issuer_cn: Mapped[str | None] = mapped_column(Text, nullable=True)
    authority_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    serial: Mapped[str] = mapped_column(String(128))
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    is_ca: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_wildcard: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)  # earliest SCT time
    variants: Mapped[list[CertVariant]] = relationship(back_populates="certificate", cascade="all, delete-orphan")
    matches: Mapped[list[MatchRow]] = relationship(back_populates="certificate", cascade="all, delete-orphan")
    flags: Mapped[list[FlagRow]] = relationship(back_populates="certificate", cascade="all, delete-orphan")


class CertVariant(Base):
    """One DER encoding of a certificate: the precertificate or the final one."""

    __tablename__ = "cert_variants"
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificates.id", ondelete="CASCADE"), index=True)
    is_precert: Mapped[bool] = mapped_column(Boolean)
    der: Mapped[bytes] = mapped_column(LargeBinary)
    certificate: Mapped[Certificate] = relationship(back_populates="variants")
    entries: Mapped[list[LogEntryRow]] = relationship(back_populates="variant", cascade="all, delete-orphan")


class LogEntryRow(Base):
    """Where a certificate variant appeared: log and index."""

    __tablename__ = "log_entries"
    log_id: Mapped[str] = mapped_column(String(64), primary_key=True)        # base64 log ID
    entry_index: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    log_name: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(ForeignKey("cert_variants.sha256", ondelete="CASCADE"), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))       # SCT time
    seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # processed by ctwarden
    variant: Mapped[CertVariant] = relationship(back_populates="entries")


class MatchRow(Base):
    """A certificate name that matched a watch."""

    __tablename__ = "matches"
    __table_args__ = (UniqueConstraint("certificate_id", "watch_id", "name", "kind", "technique"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificates.id", ondelete="CASCADE"), index=True)
    watch_id: Mapped[int] = mapped_column(ForeignKey("watches.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(253))
    kind: Mapped[str] = mapped_column(String(16))
    technique: Mapped[str] = mapped_column(String(32), default="")   # "" unless kind is lookalike
    certificate: Mapped[Certificate] = relationship(back_populates="matches")
    watch: Mapped[Watch] = relationship(back_populates="matches")


class FlagRow(Base):
    """A flag on a certificate: wildcard, ca, caa or dname."""

    __tablename__ = "flags"
    __table_args__ = (UniqueConstraint("certificate_id", "kind", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificates.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    name: Mapped[str] = mapped_column(String(253), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    certificate: Mapped[Certificate] = relationship(back_populates="flags")


class RunRow(Base):
    """One start of the service; stats counters restart from zero with each run."""

    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)          # UUID
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    settings: Mapped[dict] = mapped_column(JSON, default=dict)


class StatsSnapshot(Base):
    """The monitor's stats at one moment: one row per log, plus one for the
    totals (log_id NULL). Written every CTWARDEN_STATS_INTERVAL seconds."""

    __tablename__ = "stats_snapshots"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    log_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    log_name: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[dict] = mapped_column(JSON)


class DnsObservation(Base):
    """CAA and DNAME for one watched domain (or extra name) at one moment.
    Written every CTWARDEN_DNS_INTERVAL seconds; DNS keeps no history, so
    this is the only record of how the records changed over the run."""

    __tablename__ = "dns_observations"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    name: Mapped[str] = mapped_column(String(253), index=True)
    caa_ok: Mapped[bool] = mapped_column(Boolean)                          # False: the lookup failed
    caa_owner: Mapped[str | None] = mapped_column(String(253), nullable=True)  # where the relevant CAA set is
    caa_records: Mapped[list] = mapped_column(JSON, default=list)
    caa_ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dname_owner: Mapped[str | None] = mapped_column(String(253), nullable=True)
    dname_target: Mapped[str | None] = mapped_column(String(253), nullable=True)
