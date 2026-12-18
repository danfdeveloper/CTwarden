"""FastAPI app. Run with: uvicorn ctwarden_service.main:app

Settings come from CTWARDEN_* environment variables (see config.py). On
startup the app creates the tables, loads the watches into a Watchlist and,
unless CTWARDEN_MONITOR=0, starts a ctwarden Monitor on every usable or
qualified log (spread over CTWARDEN_PROCESSES processes), writing results
to the database through DbSink.
"""

from __future__ import annotations

import base64
import dataclasses
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated

from cryptography import x509 as cx509
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ctwarden.caa import CaaChecker, CaaIdentifierDb
from ctwarden.dname import DnameChecker
from ctwarden.dns import DnsResolver
from ctwarden.loglist import LogList
from ctwarden.monitor import Monitor, StateStore
from ctwarden.names import normalize_dns_name
from ctwarden.net import ipv6_works
from ctwarden.sharded import ShardConfig, ShardedMonitor
from ctwarden.watch import Watchlist

from .config import Settings
from .db import make_engine, make_sessionmaker
from .models import Certificate, CertVariant, FlagRow, MatchRow, RunRow, Watch
from .recorder import Recorder
from .schemas import (CertificateDetail, CertificateOut, FlaggedOut, FlagOut, LogEntryOut, LogOut, MatchOut,
                      VariantOut, WatchIn, WatchOut)
from .sink import DbSink
from .version import code_version

log = logging.getLogger("ctwarden_service")

LAG_WARNING = 3600.0      # /health lists logs more than this many seconds behind
MATCH_KINDS = {"exact", "subdomain", "wildcard", "lookalike"}
FLAG_KINDS = {"wildcard", "ca", "caa", "dname"}


# One database session per request.
def get_session(request: Request):
    with request.app.state.sessions() as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


# Start the monitor: decide whether to use IPv4 only, fetch and verify the
# log list, set up the CAA and DNAME checkers (downloading the CCADB
# report), and start one worker per log: in this process, or spread over
# settings.processes child processes (ShardedMonitor), since one Python
# process cannot keep up with every log.
def start_monitor(settings: Settings, watchlist: Watchlist, sessions) -> tuple[Monitor | ShardedMonitor, DbSink, list]:
    force_ipv4 = settings.force_ipv4
    if force_ipv4 is None:
        force_ipv4 = not ipv6_works()
        log.info("IPv6 %s; using %s", "works" if not force_ipv4 else "does not work", "IPv4 only" if force_ipv4 else "both")
    log_list = LogList(force_ipv4=force_ipv4)
    log_list.fetch()
    log_list.parse()
    logs = log_list.logs(settings.log_states)
    ids = None
    if settings.caa_dname:
        ids = CaaIdentifierDb()
        ids.fetch(force_ipv4=force_ipv4)
    sink = DbSink(sessions, lookalike_sample=settings.lookalike_sample)
    reader_options = {"contact": settings.contact, "force_ipv4": force_ipv4}
    resolver_options = {"nameservers": list(settings.dns_servers)} if settings.dns_servers else {}
    monitor: Monitor | ShardedMonitor
    if settings.processes > 1:
        config = ShardConfig(state_dir=settings.state_dir, dns_checks=settings.caa_dname, caa_ids=ids,
                             poll_interval=settings.poll_interval, start_at=settings.start_at,
                             reader_options=reader_options, dns_names=list(settings.dns_names),
                             resolver_options=resolver_options)
        monitor = ShardedMonitor(watchlist, sink, processes=settings.processes, config=config)
    else:
        caa = dname = None
        if settings.caa_dname:
            resolver = DnsResolver(**resolver_options)
            caa = CaaChecker(resolver, ids)
            dname = DnameChecker(resolver, caa)
        monitor = Monitor(watchlist, sink, StateStore(settings.state_dir), caa=caa, dname=dname,
                          poll_interval=settings.poll_interval, start_at=settings.start_at,
                          reader_options=reader_options, dns_names=settings.dns_names)
    for info in logs:
        monitor.add_log(info)
    monitor.start()
    log.info("monitoring %d logs in %d process(es)", len(logs), settings.processes)
    return monitor, sink, logs


# Make the FastAPI app with the given settings (from the environment by default).
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    # Startup: database, watches, a new run (with its settings and the
    # code it runs), monitor, recorder. Shutdown: stop the monitor, write
    # what is queued, then save the last stats.
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = make_engine(settings.database_url)
        sessions = make_sessionmaker(engine)
        watchlist = Watchlist()
        with sessions() as s:
            for w in s.scalars(select(Watch)):
                watchlist.add(w.domain, w.subdomains, w.lookalikes, watch_id=w.id)
        app.state.sessions = sessions
        app.state.watchlist = watchlist
        app.state.run_id = str(uuid.uuid4())
        with sessions.begin() as s:
            s.add(RunRow(id=app.state.run_id, settings={**_settings_record(settings), "code": code_version()}))
        app.state.monitor, sink, app.state.logs = (start_monitor(settings, watchlist, sessions)
                                                   if settings.monitor else (None, None, []))
        recorder = None
        if app.state.monitor is not None:
            recorder = Recorder(sessions, app.state.monitor, watchlist, app.state.run_id,
                                settings.stats_interval, settings.dns_interval, settings.dns_names,
                                resolver=DnsResolver(nameservers=list(settings.dns_servers) or None))
            recorder.start()
        app.state.sink, app.state.recorder = sink, recorder
        yield
        if app.state.monitor is not None:
            app.state.monitor.stop()
            sink.close()          # write what is still queued
        if recorder is not None:
            recorder.stop()
        engine.dispose()

    app = FastAPI(title="ctwarden", description="Certificate Transparency log monitor", lifespan=lifespan)
    app.state.settings = settings
    app.state.monitor = app.state.sink = app.state.recorder = None

    # POST /watches: start watching a domain.
    @app.post("/watches", response_model=WatchOut, status_code=201)
    def create_watch(body: WatchIn, request: Request, session: SessionDep):
        domain = normalize_dns_name(body.domain)
        if not domain or domain.startswith("*.") or "." not in domain:
            raise HTTPException(422, f"not a domain name: {body.domain!r}")
        watch = Watch(domain=domain, subdomains=body.subdomains, lookalikes=body.lookalikes, group=body.group)
        session.add(watch)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            raise HTTPException(409, f"{domain} is already watched") from None
        request.app.state.watchlist.add(domain, body.subdomains, body.lookalikes, watch_id=watch.id)
        return watch

    # GET /watches: every watched domain.
    @app.get("/watches", response_model=list[WatchOut])
    def list_watches(session: SessionDep):
        return session.scalars(select(Watch).order_by(Watch.id)).all()

    # DELETE /watches/{watch_id}: stop watching (its matches are deleted too).
    @app.delete("/watches/{watch_id}", status_code=204)
    def delete_watch(watch_id: int, request: Request, session: SessionDep):
        watch = session.get(Watch, watch_id)
        if watch is None:
            raise HTTPException(404, "no such watch")
        session.delete(watch)
        session.commit()
        request.app.state.watchlist.remove(watch_id)
        return Response(status_code=204)

    # GET /watches/{watch_id}/certificates: certificates that matched a
    # watch, newest first, optionally only one match kind or since a time.
    @app.get("/watches/{watch_id}/certificates", response_model=list[CertificateOut])
    def watch_certificates(watch_id: int, session: SessionDep,
                           kind: str | None = Query(None, description="exact, subdomain, wildcard or lookalike"),
                           since: datetime | None = None, limit: int = Query(100, ge=1, le=1000),
                           offset: int = Query(0, ge=0)):
        if session.get(Watch, watch_id) is None:
            raise HTTPException(404, "no such watch")
        if kind is not None and kind not in MATCH_KINDS:
            raise HTTPException(422, f"kind must be one of {sorted(MATCH_KINDS)}")
        q = select(Certificate).join(MatchRow).where(MatchRow.watch_id == watch_id)
        if kind:
            q = q.where(MatchRow.kind == kind)
        if since:
            q = q.where(Certificate.first_seen >= since)
        q = q.distinct().order_by(Certificate.first_seen.desc(), Certificate.id.desc()).limit(limit).offset(offset)
        return [_cert_out(c, watch_id) for c in session.scalars(q)]

    # GET /certificates/{sha256}: one certificate by the SHA-256 of either
    # its precertificate or its final certificate, with PEM and log entries.
    @app.get("/certificates/{sha256}", response_model=CertificateDetail)
    def get_certificate(sha256: str, session: SessionDep):
        variant = session.get(CertVariant, sha256.lower())
        if variant is None:
            raise HTTPException(404, "no such certificate")
        cert = variant.certificate
        out = _cert_out(cert)
        pem = {v.sha256: _pem(v.der) for v in cert.variants}
        entries = [LogEntryOut(log_id=e.log_id, log_name=e.log_name, index=e.entry_index, sha256=e.sha256,
                               timestamp=e.timestamp)
                   for v in cert.variants for e in v.entries]
        return CertificateDetail(**out.model_dump(), pem=pem, log_entries=entries)

    # GET /flags: flagged certificates, newest first; filter by flag kind,
    # by watch (certificates that matched it), or since a time.
    @app.get("/flags", response_model=list[FlaggedOut])
    def list_flags(session: SessionDep,
                   kind: str | None = Query(None, description="wildcard, ca, caa or dname"),
                   watch_id: int | None = None, since: datetime | None = None,
                   limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        if kind is not None and kind not in FLAG_KINDS:
            raise HTTPException(422, f"kind must be one of {sorted(FLAG_KINDS)}")
        q = select(FlagRow).join(Certificate)
        if kind:
            q = q.where(FlagRow.kind == kind)
        if watch_id is not None:
            q = q.where(Certificate.id.in_(select(MatchRow.certificate_id).where(MatchRow.watch_id == watch_id)))
        if since:
            q = q.where(FlagRow.created_at >= since)
        q = q.order_by(FlagRow.created_at.desc(), FlagRow.id.desc()).limit(limit).offset(offset)
        return [FlaggedOut(flag=_flag_out(f), certificate=_cert_out(f.certificate)) for f in session.scalars(q)]

    # GET /logs: the logs being monitored, with each one's progress.
    @app.get("/logs", response_model=list[LogOut])
    def list_logs(request: Request):
        monitor = request.app.state.monitor
        stats = monitor.stats()["logs"] if monitor else {}
        return [LogOut(description=l.description, operator=l.operator, log_id=l.log_id_b64, kind=l.kind,
                       state=l.state, url=l.url, mmd=l.mmd, stats=stats.get(l.log_id_b64))
                for l in request.app.state.logs]

    # GET /stats: monitor totals (entries, certificates, wildcard and CA
    # counts, matches, flags) for the prevalence measurements.
    @app.get("/stats")
    def monitor_stats(request: Request):
        monitor = request.app.state.monitor
        return monitor.stats()["totals"] if monitor else {}

    # GET /health: is the service doing its job (for ops/check.sh)?
    # `problems` is empty when all is well. Logs behind (more than
    # LAG_WARNING seconds, with entries waiting) are listed but not a
    # problem: they catch up, e.g. after the service was down.
    @app.get("/health")
    def health(request: Request):
        st = request.app.state
        out: dict = {"run_id": getattr(st, "run_id", None), "monitor": st.monitor is not None, "problems": []}
        if st.monitor is None:
            return out
        logs = list(st.monitor.stats()["logs"].values())
        stopped = sorted(d["log"] for d in logs if d.get("failed"))
        behind = sorted(d["log"] for d in logs
                        if (d.get("lag_entries") or 0) > 0 and (d.get("lag_seconds") or 0) > LAG_WARNING)
        if st.sink is not None and st.sink.failed:
            out["problems"].append("database writes failed; restart the service to read the lost entries again")
        if stopped:
            out["problems"].append(f"{len(stopped)} log(s) stopped after a verification failure: {', '.join(stopped)}")
        stats_age = st.recorder.stats_age() if st.recorder is not None else None
        if stats_age is not None and stats_age > 3 * settings.stats_interval + 60:
            out["problems"].append(f"no stats snapshot saved for {stats_age:.0f} s")
        out.update(logs=len(logs), logs_behind=behind, db_queue=st.sink.queued() if st.sink else None,
                   stats_age_seconds=None if stats_age is None else round(stats_age))
        return out

    return app


# The settings to keep with a run, minus the database URL (it may hold a password).
def _settings_record(settings: Settings) -> dict:
    record = dataclasses.asdict(settings)
    record.pop("database_url", None)
    return record


# A FlagRow as a FlagOut.
def _flag_out(f: FlagRow) -> FlagOut:
    return FlagOut(kind=f.kind, name=f.name or None, detail=f.detail or {}, created_at=f.created_at)


# A Certificate row as a CertificateOut (matches limited to one watch if given).
def _cert_out(c: Certificate, watch_id: int | None = None) -> CertificateOut:
    return CertificateOut(
        dedup_key=c.dedup_key, names=c.names, subject=c.subject, issuer=c.issuer, issuer_cn=c.issuer_cn,
        serial=c.serial, not_before=c.not_before, not_after=c.not_after, first_seen=c.first_seen, is_ca=c.is_ca,
        is_wildcard=c.is_wildcard,
        variants=[VariantOut(sha256=v.sha256, is_precert=v.is_precert) for v in c.variants],
        matches=[MatchOut(watch_id=m.watch_id, name=m.name, kind=m.kind, technique=m.technique or None)
                 for m in c.matches if watch_id is None or m.watch_id == watch_id],
        flags=[_flag_out(f) for f in c.flags])


# DER to PEM text (falls back to base64 if the DER does not parse).
def _pem(der: bytes) -> str:
    try:
        return cx509.load_der_x509_certificate(der).public_bytes(Encoding.PEM).decode()
    except ValueError:
        return base64.b64encode(der).decode()


app = create_app()
