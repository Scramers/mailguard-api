"""Email syntax validation, local intelligence and deliverability scoring."""
from __future__ import annotations

import re
from typing import Any

from .data import (
    DISPOSABLE_ALLOWLIST, DISPOSABLE_DOMAINS, DISPOSABLE_KEYWORDS, FREE_PROVIDERS,
    KNOWN_TYPOS, ROLE_ACCOUNTS, TYPO_EXCLUDE, TYPO_TARGETS,
)
from .dns_intel import domain_mail_intel

_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_" + "\u0060" + r"{|}~-]"
_LOCAL_RE = re.compile(rf"^{_ATEXT}+(?:\.{_ATEXT}+)*$")
_QUOTED_LOCAL_RE = re.compile(r'^"(?:[^"\\\r\n]|\\.)+"$')
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


def to_ascii_domain(domain: str) -> str | None:
    d = domain.strip().rstrip(".").lower()
    if not d:
        return None
    try:
        d = d.encode("idna").decode("ascii") if any(ord(c) > 127 for c in d) else d
    except UnicodeError:
        return None
    return d


def is_valid_domain(domain: str) -> bool:
    d = to_ascii_domain(domain)
    return bool(d and _DOMAIN_RE.match(d))


def parse_email(raw: str) -> dict[str, Any]:
    """Validate syntax (RFC 5321/5322 dot-atom subset + quoted local part)."""
    errors: list[str] = []
    email = (raw or "").strip()
    # tolerate "Name <user@example.com>"
    m = re.match(r"^.*<\s*([^<>\s]+)\s*>$", email)
    if m:
        email = m.group(1)
    if email.lower().startswith("mailto:"):
        email = email[7:]
    result: dict[str, Any] = {
        "input": raw, "email": email, "local_part": None, "domain": None,
        "normalized_email": None, "syntax_valid": False, "syntax_errors": errors,
    }
    if not email:
        errors.append("Email is empty")
        return result
    if len(email) > 254:
        errors.append("Email exceeds 254 characters")
    if email.count("@") != 1:
        errors.append("Email must contain exactly one '@'")
        return result
    local, domain = email.rsplit("@", 1)
    if not local:
        errors.append("Local part is empty")
    elif len(local) > 64:
        errors.append("Local part exceeds 64 characters")
    elif not (_LOCAL_RE.match(local) or _QUOTED_LOCAL_RE.match(local)):
        if local.startswith(".") or local.endswith("."):
            errors.append("Local part cannot start or end with a dot")
        elif ".." in local:
            errors.append("Local part cannot contain consecutive dots")
        elif any(c.isspace() for c in local):
            errors.append("Local part contains whitespace")
        else:
            errors.append("Local part contains invalid characters")
    ascii_domain = to_ascii_domain(domain)
    if not domain:
        errors.append("Domain is empty")
    elif ascii_domain is None:
        errors.append("Domain cannot be encoded as IDN")
    elif not _DOMAIN_RE.match(ascii_domain):
        if "." not in ascii_domain:
            errors.append("Domain has no top-level domain")
        else:
            errors.append("Domain is not a valid hostname")
    elif re.match(r"^\d+\.\d+\.\d+\.\d+$", ascii_domain):
        errors.append("Domain cannot be an IP address")
    result["local_part"] = local
    result["domain"] = ascii_domain or domain.lower()
    if not errors:
        result["syntax_valid"] = True
        result["normalized_email"] = f"{local}@{ascii_domain}"
    return result


def is_disposable(domain: str) -> tuple[bool, str | None]:
    d = domain.lower()
    if d in DISPOSABLE_ALLOWLIST:
        return False, None
    labels = d.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in DISPOSABLE_DOMAINS:
            return True, ("listed" if i == 0 else "listed_parent")
    for kw in DISPOSABLE_KEYWORDS:
        if kw in d:
            return True, "heuristic"
    return False, None


def is_role_account(local: str) -> tuple[bool, str | None]:
    base = local.lower().split("+", 1)[0]
    if base in ROLE_ACCOUNTS:
        return True, base
    stripped = re.sub(r"[._-]?\d+$", "", base)
    if stripped and stripped in ROLE_ACCOUNTS:
        return True, stripped
    return False, None


def is_free_provider(domain: str) -> bool:
    return domain.lower() in FREE_PROVIDERS


def _levenshtein(a: str, b: str, max_d: int = 3) -> int:
    if abs(len(a) - len(b)) > max_d:
        return max_d + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        row_min = i
        for j, cb in enumerate(b, 1):
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            cur.append(v)
            row_min = min(row_min, v)
        if row_min > max_d:
            return max_d + 1
        prev = cur
    return prev[-1]


def _damerau(a: str, b: str) -> int:
    """Optimal string alignment distance (adjacent transposition = 1)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def suggest_domain(domain: str) -> str | None:
    d = domain.lower()
    if d in FREE_PROVIDERS or d in TYPO_EXCLUDE:
        return None
    if d in KNOWN_TYPOS:
        return KNOWN_TYPOS[d]
    # Entries on the disposable list are real throwaway domains, not typos - except the
    # hand-curated typo list above. Otherwise e.g. yopmail.com would be "corrected" to ymail.com.
    if d in DISPOSABLE_DOMAINS:
        return None
    best: tuple[int, str] | None = None
    for target in TYPO_TARGETS:
        dist = _damerau(d, target)
        limit = 1 if len(target) <= 8 else 2
        if 0 < dist <= limit and (best is None or dist < best[0]):
            best = (dist, target)
    if best is None:
        # TLD-only typo, e.g. gmail.con / gmail.cm / gmail.cmo
        name, _, tld = d.rpartition(".")
        for target in TYPO_TARGETS:
            tname, _, ttld = target.rpartition(".")
            if name == tname and tld != ttld and _levenshtein(tld, ttld, 1) <= 1:
                return target
    return best[1] if best else None


def _spf_points(spf: dict[str, Any]) -> tuple[int, str | None]:
    if not spf["present"]:
        return 0, "No SPF record published"
    pol = spf["policy"]
    if pol == "-all":
        return 15, None
    if pol == "~all":
        return 12, None
    if pol == "redirect":
        return 10, None
    if pol == "?all":
        return 6, "SPF uses neutral '?all' policy"
    if pol == "+all":
        return 0, "SPF uses '+all' which authorizes any sender (misconfiguration)"
    return 8, "SPF record has no terminating 'all' mechanism"


def score_email(local_intel: dict[str, Any], dns: dict[str, Any] | None) -> tuple[int, str, list[str]]:
    reasons: list[str] = []
    if not local_intel["syntax_valid"]:
        return 0, "undeliverable", ["Invalid email syntax: " + e for e in local_intel["syntax_errors"]]

    if local_intel["disposable"]:
        reasons.append("Domain is a known disposable / temporary email provider"
                       + (" (heuristic match)" if local_intel.get("disposable_match") == "heuristic" else ""))
    if local_intel["role_account"]:
        reasons.append(f"Role-based address ('{local_intel['role']}') - shared mailbox, not a person")
    if local_intel["did_you_mean_domain"]:
        reasons.append(f"Possible domain typo - did you mean {local_intel['did_you_mean']}?")
    if local_intel["free_provider"]:
        reasons.append("Free consumer email provider")

    if local_intel["disposable"]:
        return 5 if not local_intel["role_account"] else 3, "disposable", reasons

    if dns is None:
        # Local-only mode
        score = 70
        if local_intel["did_you_mean_domain"]:
            score -= 35
        if local_intel["role_account"]:
            score -= 15
        reasons.append("DNS checks skipped (check_dns=false)")
        verdict = "risky" if (local_intel["did_you_mean_domain"] or local_intel["role_account"]) else "deliverable"
        return max(0, score), verdict, reasons

    if dns["dns_error"] and not dns["has_mx"] and not dns["has_a_record"]:
        reasons.append("DNS lookup failed or timed out - could not confirm mail servers")
        return 40, "risky", reasons
    typo = bool(local_intel["did_you_mean_domain"])
    if not dns["domain_exists"]:
        reasons.append("Domain does not exist (NXDOMAIN)")
        return (10, "risky", reasons) if typo else (0, "undeliverable", reasons)
    if dns["null_mx"]:
        reasons.append("Domain publishes a null MX (RFC 7505) - it accepts no email")
        return (10, "risky", reasons) if typo else (0, "undeliverable", reasons)
    if not dns["has_mx"] and not dns["has_a_record"]:
        reasons.append("Domain has no MX records and no A/AAAA record")
        return (10, "risky", reasons) if typo else (0, "undeliverable", reasons)

    score = 50
    if dns["has_mx"]:
        score += 25
        reasons.append(f"Domain has {len(dns['mx_records'])} MX record(s)"
                       + (f" hosted by {dns['mail_provider']}" if dns["mail_provider"] else ""))
    else:
        score += 5
        reasons.append("No MX records; mail would fall back to the domain's A/AAAA record (implicit MX)")
    pts, why = _spf_points(dns["spf"])
    score += pts
    if why:
        reasons.append(why)
    dm = dns["dmarc"]
    if not dm["present"]:
        reasons.append("No DMARC record published")
    elif dm["policy"] == "reject":
        score += 10
    elif dm["policy"] == "quarantine":
        score += 8
    elif dm["policy"] == "none":
        score += 4
        reasons.append("DMARC policy is 'none' (monitoring only)")
    else:
        score += 3
    if dns["bimi"]["present"]:
        score += 2

    risky = False
    if local_intel["did_you_mean_domain"]:
        score -= 40
        risky = True
    if local_intel["role_account"]:
        score -= 15
        risky = True
    if not dns["has_mx"]:
        risky = True
    if dns["spf"]["present"] and dns["spf"]["policy"] == "+all":
        risky = True
    score = max(0, min(100, score))
    if risky or score < 60:
        return score, "risky", reasons
    return score, "deliverable", reasons


async def verify_email(raw: str, check_dns: bool = True) -> dict[str, Any]:
    parsed = parse_email(raw)
    out: dict[str, Any] = {
        "email": parsed["email"],
        "normalized_email": parsed["normalized_email"],
        "local_part": parsed["local_part"],
        "domain": parsed["domain"],
        "syntax_valid": parsed["syntax_valid"],
        "syntax_errors": parsed["syntax_errors"],
    }
    disposable = role = free = False
    dmatch = rname = None
    suggestion = None
    if parsed["syntax_valid"]:
        domain = parsed["domain"]
        disposable, dmatch = is_disposable(domain)
        role, rname = is_role_account(parsed["local_part"])
        free = is_free_provider(domain)
        suggestion = suggest_domain(domain)
        if suggestion and domain in KNOWN_TYPOS:
            # A curated typo of a major provider (e.g. gmial.com) is a typo, not a throwaway inbox.
            disposable, dmatch = False, None
    out.update({
        "disposable": disposable,
        "disposable_match": dmatch,
        "role_account": role,
        "role": rname,
        "free_provider": free,
        "did_you_mean_domain": suggestion,
        "did_you_mean": f"{parsed['local_part']}@{suggestion}" if suggestion else None,
    })
    dns = None
    if parsed["syntax_valid"] and check_dns:
        dns = await domain_mail_intel(parsed["domain"])
    score, verdict, reasons = score_email({**parsed, **out}, dns)
    out.update({
        "dns_checked": dns is not None,
        "domain_exists": dns["domain_exists"] if dns else None,
        "mx_records": dns["mx_records"] if dns else [],
        "has_mx": dns["has_mx"] if dns else None,
        "has_a_record": dns["has_a_record"] if dns else None,
        "mail_provider": dns["mail_provider"] if dns else None,
        "spf": dns["spf"] if dns else None,
        "dmarc": dns["dmarc"] if dns else None,
        "bimi": dns["bimi"] if dns else None,
        "score": score,
        "verdict": verdict,
        "safe_to_send": verdict == "deliverable",
        "reasons": reasons,
    })
    out.pop("role", None)
    return out
