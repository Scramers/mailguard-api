"""Domain email security & deliverability audit with A+..F grading."""
from __future__ import annotations

import asyncio
from typing import Any

from .dns_intel import domain_mail_intel, ns_records, probe_dkim
from .verify import is_disposable, is_free_provider, to_ascii_domain


def _grade(score: int) -> str:
    for threshold, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= threshold:
            return g
    return "F"


def _dmarc_grade(dm: dict[str, Any]) -> tuple[str, int]:
    if not dm["present"]:
        return "F", 0
    pol = dm["policy"]
    if pol == "reject":
        return ("A", 30) if dm["rua"] else ("A-", 27)
    if pol == "quarantine":
        return "B", 22
    if pol == "none":
        return "D", 10
    return "E", 5


async def audit_domain(domain: str) -> dict[str, Any]:
    d = to_ascii_domain(domain) or domain.lower()
    intel, ns, dkim = await asyncio.gather(domain_mail_intel(d), ns_records(d), probe_dkim(d))
    recs: list[str] = []
    score = 0

    if not intel["domain_exists"]:
        return {
            "domain": d, "domain_exists": False, "security_score": 0, "security_grade": "F",
            "mx_records": [], "has_mx": False, "mail_provider": None, "spf": intel["spf"],
            "dmarc": intel["dmarc"], "bimi": intel["bimi"], "dkim_selectors_found": [],
            "ns_records": ns, "recommendations": ["Domain does not exist (NXDOMAIN)."],
        }

    if intel["has_mx"]:
        score += 20
    elif intel["null_mx"]:
        recs.append("Domain publishes a null MX (RFC 7505): it declares that it accepts no email.")
    else:
        recs.append("Publish MX records pointing to your mail provider so mail is routed reliably.")
        if intel["has_a_record"]:
            score += 5

    spf = intel["spf"]
    if not spf["present"]:
        spf_grade = "F"
        recs.append("Add an SPF TXT record, e.g. 'v=spf1 include:<your-mail-provider> -all', to authorize your senders.")
    else:
        spf_grade, pts = {"-all": ("A", 25), "~all": ("B", 22), "redirect": ("B", 20), "?all": ("D", 10),
                          "+all": ("F", 0)}.get(spf["policy"], ("C", 15))
        score += pts
        if spf["policy"] == "~all":
            recs.append("SPF uses softfail '~all'; consider '-all' once all legitimate senders are listed.")
        elif spf["policy"] in ("+all", "?all"):
            recs.append(f"SPF policy '{spf['policy']}' offers no protection; change it to '-all' or '~all'.")
        elif spf["policy"] == "none":
            recs.append("SPF record has no 'all' mechanism; add '-all' or '~all' at the end.")
        if spf.get("multiple"):
            spf_grade = "F"
            recs.append("Multiple SPF records found - RFC 7208 allows only one; merge them into a single record.")

    dm = intel["dmarc"]
    if not dm["present"]:
        dmarc_grade = "F"
        recs.append("Publish a DMARC record at _dmarc." + d + ", starting with 'v=DMARC1; p=none; rua=mailto:dmarc@" + d + "'.")
    else:
        dmarc_grade, pts = _dmarc_grade(dm)
        score += pts
        if dm["policy"] == "none":
            recs.append("DMARC policy is 'none' (monitoring only); move to 'quarantine' and then 'reject' after reviewing reports.")
        elif dm["policy"] == "quarantine":
            recs.append("DMARC policy is 'quarantine'; consider moving to 'reject' for full spoofing protection.")
        if not dm["rua"]:
            recs.append("Add a DMARC 'rua' address to receive aggregate authentication reports.")
        if dm.get("pct") is not None and dm["pct"] < 100:
            recs.append(f"DMARC pct={dm['pct']} applies the policy to only part of mail; raise it to 100.")

    active_dkim = [k for k in dkim if not k["revoked"]]
    if active_dkim:
        score += 20
    else:
        recs.append("No DKIM key found on common selectors (" + ", ".join(k for k in
                    ("default", "google", "selector1", "selector2", "k1", "s1", "s2")) +
                    "); enable DKIM signing at your mail provider.")

    if intel["bimi"]["present"]:
        score += 5
    elif dm.get("policy") in ("quarantine", "reject"):
        recs.append("Optional: publish a BIMI record (default._bimi) with a VMC to show your brand logo in inboxes.")

    if not ns:
        recs.append("No NS records found for this domain.")

    disposable, _ = is_disposable(d)
    if disposable:
        recs.append("Domain is listed as a disposable email provider.")

    score = max(0, min(100, score))
    if not recs:
        recs.append("Email authentication is well configured. Keep monitoring DMARC reports.")
    return {
        "domain": d,
        "domain_exists": True,
        "dns_error": intel["dns_error"],
        "mx_records": intel["mx_records"],
        "has_mx": intel["has_mx"],
        "null_mx": intel["null_mx"],
        "has_a_record": intel["has_a_record"],
        "mail_provider": intel["mail_provider"],
        "free_provider": is_free_provider(d),
        "disposable": disposable,
        "spf": {**spf, "grade": spf_grade},
        "dmarc": {**dm, "grade": dmarc_grade, "rua_reporting": bool(dm["rua"])},
        "dkim_selectors_found": dkim,
        "dkim_detected": bool(active_dkim),
        "bimi": intel["bimi"],
        "ns_records": ns,
        "security_score": score,
        "security_grade": _grade(score),
        "recommendations": recs,
    }
