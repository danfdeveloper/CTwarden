"""HTTP clients shared by the modules that download things (logs, log list, CCADB).

Some machines have broken IPv6: connections to a host's IPv6 address hang
until a timeout before falling back to IPv4. Every client made here has a
short connect timeout so such a hang costs seconds, not the whole request
timeout; force_ipv4 binds clients to IPv4 only; and ipv6_works() lets a
program decide that once at startup.
"""

from __future__ import annotations

import socket

import httpx

DEFAULT_USER_AGENT = "ctwarden/0.1"
CONNECT_TIMEOUT = 5.0
KEEPALIVE = 120.0

_ssl_context = None


# One TLS context (CA bundle loaded once) shared by every client; building
# one per client costs tens of milliseconds of CPU each.
def shared_ssl_context():
    global _ssl_context
    if _ssl_context is None:
        _ssl_context = httpx.create_ssl_context()
    return _ssl_context


# The User-Agent header to send: some logs answer 429 to clients that give
# no way to contact them, so a contact address can be added.
def make_user_agent(contact: str | None = None) -> str:
    return f"{DEFAULT_USER_AGENT} (+{contact})" if contact else DEFAULT_USER_AGENT


# An httpx client with the shared TLS context, a short connect timeout,
# redirects followed, and IPv4 only if force_ipv4 (binding to 0.0.0.0 makes
# the OS use IPv4 addresses). Idle connections are kept for KEEPALIVE
# seconds, longer than a poll interval, so polling a log reuses its
# connection instead of paying for a new TLS handshake each time.
def make_client(timeout: float = 30.0, force_ipv4: bool = False, contact: str | None = None) -> httpx.Client:
    transport = httpx.HTTPTransport(verify=shared_ssl_context(), local_address="0.0.0.0" if force_ipv4 else None,
                                    limits=httpx.Limits(keepalive_expiry=KEEPALIVE))
    return httpx.Client(timeout=httpx.Timeout(timeout, connect=min(timeout, CONNECT_TIMEOUT)), transport=transport,
                        follow_redirects=True, headers={"User-Agent": make_user_agent(contact)})


# Can this machine open a TCP connection over IPv6? Tries the IPv6
# addresses of `host` with a short timeout. False if the host has none, the
# network is unreachable, or the attempt hangs.
def ipv6_works(host: str = "www.gstatic.com", port: int = 443, timeout: float = 3.0) -> bool:
    try:
        addrs = socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return False
    for *_, sockaddr in addrs[:2]:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(sockaddr)
                return True
        except OSError:
            continue
    return False
