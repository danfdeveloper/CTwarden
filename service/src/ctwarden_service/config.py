"""Service settings, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


# Read a true/false environment variable ("1", "true", "yes" are true).
def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None else value.strip().lower() in ("1", "true", "yes", "on")


# Read the number of monitor processes: a number, or "auto" (or unset):
# one per CPU core, at most 4, which is about twice what all usable logs
# need.
def _processes(name: str) -> int:
    value = os.environ.get(name, "auto").strip().lower()
    if value in ("", "auto"):
        return min(4, os.cpu_count() or 1)
    return max(1, int(value))


# Read "1"/"0"/"auto" (or unset) as True/False/None.
def _tristate(name: str) -> bool | None:
    value = os.environ.get(name, "auto").strip().lower()
    return None if value in ("", "auto") else value in ("1", "true", "yes", "on")


@dataclass
class Settings:
    """Everything the service can be configured with."""

    database_url: str = "postgresql+psycopg://localhost/ctwarden"
    monitor: bool = True                  # run the CT monitor in the background
    state_dir: str = "ctwarden-state"     # where each log's position is saved
    log_states: tuple[str, ...] = ("usable", "qualified")
    start_at: str = "latest"              # or "beginning"
    poll_interval: float = 15.0
    caa_dname: bool = True                # run CAA and DNAME checks (downloads the CCADB report)
    contact: str | None = None            # added to the User-Agent; some logs require one
    force_ipv4: bool | None = None        # None ("auto"): use IPv4 only if IPv6 does not work here
    processes: int = 1                    # monitor processes; 1 runs the monitor in the app's process
    stats_interval: float = 60.0          # seconds between stats snapshots saved to the database (0: off)
    dns_interval: float = 3600.0          # seconds between CAA/DNAME observations saved (0: off)
    dns_names: tuple[str, ...] = ()       # extra names to observe, e.g. a test domain's DNAME owners
    dns_servers: tuple[str, ...] = ()     # resolver addresses for the CAA/DNAME checks (empty: the system's)
    lookalike_sample: float = 0.02        # share of lookalike-only results stored (all are counted)

    # Build settings from CTWARDEN_* environment variables.
    @classmethod
    def from_env(cls) -> Settings:
        d = cls()
        return cls(
            database_url=os.environ.get("CTWARDEN_DATABASE_URL", d.database_url),
            monitor=_flag("CTWARDEN_MONITOR", d.monitor),
            state_dir=os.environ.get("CTWARDEN_STATE_DIR", d.state_dir),
            log_states=tuple(s.strip() for s in os.environ.get("CTWARDEN_LOG_STATES", ",".join(d.log_states)).split(",")),
            start_at=os.environ.get("CTWARDEN_START_AT", d.start_at),
            poll_interval=float(os.environ.get("CTWARDEN_POLL_INTERVAL", d.poll_interval)),
            caa_dname=_flag("CTWARDEN_CAA_DNAME", d.caa_dname),
            contact=os.environ.get("CTWARDEN_CONTACT") or None,
            force_ipv4=_tristate("CTWARDEN_FORCE_IPV4"),
            processes=_processes("CTWARDEN_PROCESSES"),
            stats_interval=float(os.environ.get("CTWARDEN_STATS_INTERVAL", d.stats_interval)),
            dns_interval=float(os.environ.get("CTWARDEN_DNS_INTERVAL", d.dns_interval)),
            dns_names=tuple(n.strip() for n in os.environ.get("CTWARDEN_DNS_NAMES", "").split(",") if n.strip()),
            dns_servers=tuple(n.strip() for n in os.environ.get("CTWARDEN_DNS_SERVERS", "").split(",") if n.strip()),
            lookalike_sample=float(os.environ.get("CTWARDEN_LOOKALIKE_SAMPLE", d.lookalike_sample)),
        )
