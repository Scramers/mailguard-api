"""Live DNS intelligence via dnspython with a thread-safe in-memory TTL cache.

Transport: standard DNS (UDP/TCP via dnspython) by default. If the configured resolver turns out
to be intercepted / broken (checked once with a canary MX query for gmail.com), or if
DNS_TRANSPORT=doh, queries are sent over DNS-over-HTTPS (JSON API, dnspython wire parsing).
Set DNS_TRANSPORT=udp to force plain DNS, DNS_TRANSPORT=doh to force DoH.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdatatype
import dns.resolver
import dns.rrset

from .data import DKIM_SELECTORS, MX_PROVIDERS

DNS_TIMEOUT = float(os.getenv("DNS_TIMEOUT", "3.0"))
CACHE_TTL = float(os.getenv("DNS_CACHE_TTL", "3600"))
CACHE_NEG_TTL = float(os.getenv("DNS_CACHE_NEG_TTL", "300"))
CACHE_MAX_ENTRIES = int(os.getenv("DNS_CACHE_MAX_ENTRIES", "20000"))
NAMESERVERS = [s.strip() for s in os.getenv("DNS_NAMESERVERS", "").split(",") if s.strip()]
DNS_TRANSPORT = os.getenv("DNS_TRANSPORT", "auto").strip().lower()  # auto | udp | doh
DOH_ENDPOINTS = [s.strip() for s in os.getenv(
    "DOH_ENDPOINTS", "https://cloudflare-dns.com/dns-query,https://dns.google/resolve").split(",") if s.strip()]


@dataclass
class Lookup:
    status: str  # ok | noanswer | nxdomain | timeout | error
    records: list[Any] = field(default_factory=list)
    ttl: int = 0
    cached: bool = False


class TTLCache:
    def __init__(self) -> None:
        self._data: dict[tuple[str, str], tuple[float, Lookup]] = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple[str, str]) -> Lookup | None:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                self.misses += 1
                return None
            expires, value = item
            if expires < now:
                del self._data[key]
                self.misses += 1
                return None
            self.hits += 1
            return Lookup(value.status, list(value.records), value.ttl, cached=True)

    def set(self, key: tuple[str, str], value: Lookup, ttl: float) -> None:
        with self._lock:
            if len(self._data) >= CACHE_MAX_ENTRIES:
                for k in list(self._data.keys())[: max(1, CACHE_MAX_ENTRIES // 10)]:
                    self._data.pop(k, None)
            self._data[key] = (time.monotonic() + ttl, Lookup(value.status, list(value.records), value.ttl))

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self.hits = self.misses = 0

    def __len__(self) -> int:
        return len(self._data)


cache = TTLCache()
_resolver: dns.asyncresolver.Resolver | None = None
_transport: str | None = {"udp": "udp", "doh": "doh"}.get(DNS_TRANSPORT)
_transport_lock: asyncio.Lock | None = None


def _get_resolver() -> dns.asyncresolver.Resolver:
    global _resolver
    if _resolver is None:
        r = dns.asyncresolver.Resolver()
        r.timeout = DNS_TIMEOUT
        r.lifetime = DNS_TIMEOUT
        if NAMESERVERS:
            r.nameservers = NAMESERVERS
        _resolver = r
    return _resolver


async def _udp_lookup(name: str, rdtype: str) -> Lookup:
    try:
        answer = await _get_resolver().resolve(name, rdtype, lifetime=DNS_TIMEOUT, raise_on_no_answer=False)
        ttl = int(getattr(answer.rrset, "ttl", CACHE_TTL) or CACHE_TTL)
        if answer.rrset is None:
            return Lookup("noanswer", [], ttl)
        return Lookup("ok", list(answer.rrset), ttl)
    except dns.resolver.NXDOMAIN:
        return Lookup("nxdomain", [])
    except dns.resolver.NoAnswer:
        return Lookup("noanswer", [])
    except dns.resolver.NoNameservers:
        return Lookup("error", [])
    except (dns.exception.Timeout, asyncio.TimeoutError):
        return Lookup("timeout", [])
    except Exception:  # noqa: BLE001 - DNS must never crash a request
        return Lookup("error", [])


def _doh_sync(endpoint: str, name: str, rdtype: str) -> Lookup:
    q = dns.message.make_query(name, rdtype)
    q.id = 0
    wire = base64.urlsafe_b64encode(q.to_wire()).rstrip(b"=").decode()
    url = endpoint + "?" + urllib.parse.urlencode({"dns": wire})
    req = urllib.request.Request(url, headers={"accept": "application/dns-message",
                                               "user-agent": "MailGuard/1.0"})
    with urllib.request.urlopen(req, timeout=DNS_TIMEOUT) as resp:  # noqa: S310
        data = resp.read()
    msg = dns.message.from_wire(data)
    rcode = msg.rcode()
    if rcode == dns.rcode.NXDOMAIN:
        return Lookup("nxdomain", [])
    if rcode != dns.rcode.NOERROR:
        return Lookup("error", [])
    want = dns.rdatatype.from_text(rdtype)
    rrset = None
    cname_target = None
    for rr in msg.answer:
        if rr.rdtype == want and rrset is None:
            rrset = rr
        elif rr.rdtype == dns.rdatatype.CNAME and rrset is None:
            cname_target = rr
    if rrset is None and rdtype == "CNAME" and cname_target is not None:
        rrset = cname_target
    if rrset is None:
        return Lookup("noanswer", [])
    return Lookup("ok", list(rrset), int(rrset.ttl))


async def _doh_lookup(name: str, rdtype: str) -> Lookup:
    last = Lookup("error", [])
    for ep in DOH_ENDPOINTS:
        try:
            return await asyncio.wait_for(asyncio.to_thread(_doh_sync, ep, name, rdtype), DNS_TIMEOUT + 1)
        except (asyncio.TimeoutError, TimeoutError):
            last = Lookup("timeout", [])
        except Exception:  # noqa: BLE001
            last = Lookup("error", [])
    return last


async def _choose_transport() -> str:
    """auto: use UDP unless a canary MX lookup for gmail.com (which always has MX) comes back empty."""
    global _transport, _transport_lock
    if _transport is not None:
        return _transport
    if _transport_lock is None:
        _transport_lock = asyncio.Lock()
    async with _transport_lock:
        if _transport is None:
            canary = await _udp_lookup("gmail.com", "MX")
            _transport = "udp" if canary.status == "ok" and canary.records else "doh"
    return _transport


def active_transport() -> str:
    return _transport or "auto"


async def lookup(name: str, rdtype: str) -> Lookup:
    """Resolve one (name, type). Never raises; failures are reported via status."""
    name = name.strip(".").lower()
    key = (name, rdtype)
    hit = cache.get(key)
    if hit is not None:
        return hit
    # Single-flight: concurrent lookups for the same (name, type) share one upstream query.
    task = _inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(_resolve_uncached(name, rdtype, key))
        _inflight[key] = task
        task.add_done_callback(lambda _t, k=key: _inflight.pop(k, None))
    res = await asyncio.shield(task)
    return Lookup(res.status, list(res.records), res.ttl, cached=res.cached)


_inflight: dict[tuple[str, str], "asyncio.Future[Lookup]"] = {}


async def _resolve_uncached(name: str, rdtype: str, key: tuple[str, str]) -> Lookup:
    transport = await _choose_transport()
    result = await (_doh_lookup(name, rdtype) if transport == "doh" else _udp_lookup(name, rdtype))
    if result.status in ("ok", "noanswer", "nxdomain"):
        ttl = CACHE_NEG_TTL if result.status != "ok" else max(30.0, min(float(result.ttl or CACHE_TTL), CACHE_TTL))
        cache.set(key, result, ttl)
    return result


def _txt_strings(records: list[Any]) -> list[str]:
    out = []
    for r in records:
        try:
            out.append(b"".join(r.strings).decode("utf-8", errors="replace"))
        except AttributeError:
            out.append(str(r).strip('"'))
    return out


def infer_provider(mx_hosts: list[str]) -> str | None:
    for host in mx_hosts:
        h = host.rstrip(".").lower()
        best: tuple[int, str] | None = None
        for suffix, pname in MX_PROVIDERS:
            if (h == suffix or h.endswith("." + suffix)) and (best is None or len(suffix) > best[0]):
                best = (len(suffix), pname)
        if best:
            return best[1]
    if mx_hosts:
        parts = mx_hosts[0].rstrip(".").lower().split(".")
        if len(parts) >= 2:
            return "Self-hosted / other (" + ".".join(parts[-2:]) + ")"
    return None


def parse_spf(records: list[str]) -> dict[str, Any]:
    spfs = [r for r in records if r.lower().startswith("v=spf1")]
    if not spfs:
        return {"present": False, "record": None, "policy": None, "multiple": False}
    rec = spfs[0]
    policy = None
    for term in rec.split():
        t = term.lower()
        if t in ("all", "+all", "-all", "~all", "?all"):
            policy = t if t != "all" else "+all"
        elif t.startswith("redirect="):
            policy = policy or "redirect"
    return {"present": True, "record": rec, "policy": policy or "none", "multiple": len(spfs) > 1}


def parse_dmarc(records: list[str]) -> dict[str, Any]:
    dm = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dm:
        return {"present": False, "record": None, "policy": None, "subdomain_policy": None,
                "pct": None, "rua": [], "ruf": []}
    rec = dm[0]
    tags: dict[str, str] = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]
    pct = tags.get("pct")
    try:
        pct_val: int | None = int(pct) if pct is not None else 100
    except ValueError:
        pct_val = None
    return {"present": True, "record": rec, "policy": tags.get("p", "").lower() or None,
            "subdomain_policy": tags.get("sp", "").lower() or None, "pct": pct_val,
            "rua": rua, "ruf": ruf}


def parse_bimi(records: list[str]) -> dict[str, Any]:
    bm = [r for r in records if r.lower().replace(" ", "").startswith("v=bimi1")]
    return {"present": bool(bm), "record": bm[0] if bm else None}


async def domain_mail_intel(domain: str) -> dict[str, Any]:
    """MX / A / SPF / DMARC / BIMI for a domain (parallel lookups, cached)."""
    domain = domain.strip(".").lower()
    mx_l, a_l, aaaa_l, txt_l, dmarc_l, bimi_l = await asyncio.gather(
        lookup(domain, "MX"),
        lookup(domain, "A"),
        lookup(domain, "AAAA"),
        lookup(domain, "TXT"),
        lookup("_dmarc." + domain, "TXT"),
        lookup("default._bimi." + domain, "TXT"),
    )
    mx_records: list[dict[str, Any]] = []
    null_mx = False
    if mx_l.status == "ok":
        for r in mx_l.records:
            host = str(r.exchange).rstrip(".").lower()
            if host == "":
                null_mx = True  # RFC 7505 null MX
                continue
            mx_records.append({"priority": int(r.preference), "host": host})
        mx_records.sort(key=lambda x: (x["priority"], x["host"]))
    domain_exists = not (mx_l.status == "nxdomain" or a_l.status == "nxdomain")
    has_a = a_l.status == "ok" or aaaa_l.status == "ok"
    dns_error = any(x.status in ("timeout", "error") for x in (mx_l, a_l, txt_l))
    spf = parse_spf(_txt_strings(txt_l.records) if txt_l.status == "ok" else [])
    dmarc = parse_dmarc(_txt_strings(dmarc_l.records) if dmarc_l.status == "ok" else [])
    bimi = parse_bimi(_txt_strings(bimi_l.records) if bimi_l.status == "ok" else [])
    hosts = [m["host"] for m in mx_records]
    return {
        "domain_exists": domain_exists,
        "dns_error": dns_error,
        "null_mx": null_mx,
        "mx_records": mx_records,
        "has_mx": bool(mx_records),
        "has_a_record": has_a,
        "mail_provider": infer_provider(hosts),
        "spf": spf,
        "dmarc": dmarc,
        "bimi": bimi,
        "cached": all(x.cached for x in (mx_l, a_l, txt_l, dmarc_l)),
    }


async def probe_dkim(domain: str, selectors: tuple[str, ...] = DKIM_SELECTORS) -> list[dict[str, Any]]:
    results = await asyncio.gather(*(lookup(f"{s}._domainkey.{domain}", "TXT") for s in selectors))
    found = []
    for sel, res in zip(selectors, results):
        if res.status != "ok":
            continue
        txts = _txt_strings(res.records)
        rec = next((t for t in txts if "p=" in t or "v=dkim1" in t.lower().replace(" ", "")), None)
        if rec is None:
            continue
        revoked = "p=" in rec and rec.split("p=", 1)[1].split(";", 1)[0].strip() == ""
        found.append({"selector": sel, "record": rec[:512], "revoked": revoked})
    return found


async def ns_records(domain: str) -> list[str]:
    res = await lookup(domain, "NS")
    if res.status != "ok":
        return []
    return sorted(str(r.target).rstrip(".").lower() for r in res.records)
