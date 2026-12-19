"""MailGuard API - email verification, disposable detection & domain deliverability intel."""
from __future__ import annotations

import asyncio
import hmac
import os
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .audit import audit_domain
from .data import DISPOSABLE_DOMAINS
from .dns_intel import cache
from .verify import is_valid_domain, parse_email, to_ascii_domain, verify_email

VERSION = "1.0.0"
BATCH_LIMIT = 50
BATCH_CONCURRENCY = int(os.getenv("BATCH_CONCURRENCY", "10"))

DESCRIPTION = """
**MailGuard** verifies email addresses and audits domain email security using pure DNS
and a built-in intelligence database - no paid upstream APIs, no mailbox probing.

* Syntax validation (RFC 5321/5322) and normalization
* Disposable / temporary email detection (11,000+ known domains + heuristics)
* Role-based and free-provider detection
* Typo detection with *did-you-mean* suggestions
* Live MX / SPF / DMARC / BIMI lookups (cached)
* Deliverability score (0-100), verdict and explainable reasons
* Batch verification (up to 50 emails) and full domain security audits (SPF, DKIM, DMARC, BIMI, grade A+..F)
"""

app = FastAPI(
    title="MailGuard - Email Verification & Domain Deliverability API",
    version=VERSION,
    description=DESCRIPTION,
    contact={"name": "MailGuard API"},
    license_info={"name": "Proprietary"},
)


# ---------------------------------------------------------------- auth
def _auth_configured() -> tuple[str, str]:
    return os.getenv("RAPIDAPI_PROXY_SECRET", "").strip(), os.getenv("API_KEY", "").strip()


async def require_auth(request: Request) -> None:
    proxy_secret, api_key = _auth_configured()
    if not proxy_secret and not api_key:
        return  # open mode (local development)
    got_proxy = request.headers.get("x-rapidapi-proxy-secret", "")
    got_key = request.headers.get("x-api-key", "")
    if not got_proxy and not got_key:
        raise HTTPException(status_code=401, detail="Missing credentials: send X-RapidAPI-Proxy-Secret or X-API-Key")
    if proxy_secret and got_proxy and hmac.compare_digest(got_proxy, proxy_secret):
        return
    if api_key and got_key and hmac.compare_digest(got_key, api_key):
        return
    raise HTTPException(status_code=403, detail="Invalid credentials")


# ---------------------------------------------------------------- models
class VerifyRequest(BaseModel):
    email: str = Field(..., description="Email address to verify", examples=["jane.doe@gmail.com"])
    check_dns: bool = Field(True, description="Perform live DNS lookups (MX, SPF, DMARC, BIMI)")


class BatchRequest(BaseModel):
    emails: list[str] = Field(..., description=f"Up to {BATCH_LIMIT} email addresses",
                              examples=[["jane@gmail.com", "admin@example.com"]])
    check_dns: bool = Field(True, description="Perform live DNS lookups")


class HealthResponse(BaseModel):
    status: str
    version: str


# ---------------------------------------------------------------- public
@app.get("/health", response_model=HealthResponse, tags=["System"], summary="Health check")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": VERSION}


LANDING_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MailGuard API - Email Verification &amp; Domain Deliverability</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#0b1220;color:#e6edf7}
.wrap{max-width:860px;margin:0 auto;padding:48px 20px}
h1{font-size:2.2rem;margin:0 0 8px}h1 span{color:#4fd1c5}
p.lead{color:#a9b6cc;font-size:1.1rem}
.card{background:#121b2e;border:1px solid #22304d;border-radius:12px;padding:18px 22px;margin:16px 0}
code{background:#1c2942;padding:2px 6px;border-radius:4px;color:#9ae6b4}
a{color:#63b3ed}ul{line-height:1.7}
.btn{display:inline-block;background:#4fd1c5;color:#06201d;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600;margin-right:8px}
</style></head><body><div class="wrap">
<h1>Mail<span>Guard</span> API <small style="font-size:1rem;color:#a9b6cc">v__VERSION__</small></h1>
<p class="lead">Email verification, disposable-email detection and domain deliverability intelligence - powered by pure DNS and a built-in database of __COUNT__ disposable domains.</p>
<p><a class="btn" href="/docs">Swagger UI</a><a class="btn" href="/redoc">ReDoc</a><a class="btn" href="/openapi.json">OpenAPI JSON</a></p>
<div class="card"><h3>Endpoints</h3><ul>
<li><code>GET /health</code> - health check</li>
<li><code>GET /v1/verify?email=...</code> - verify a single email</li>
<li><code>POST /v1/verify</code> - verify a single email (JSON body)</li>
<li><code>POST /v1/verify/batch</code> - verify up to 50 emails</li>
<li><code>GET /v1/domain/{domain}</code> - domain email security audit (SPF, DKIM, DMARC, BIMI, grade)</li>
</ul></div>
<div class="card"><h3>Example</h3><code>GET /v1/verify?email=jane.doe@gmial.com</code>
<p>Returns syntax status, disposable / role / free-provider flags, a did-you-mean suggestion,
MX records, mail provider, SPF / DMARC / BIMI, a 0-100 score, a verdict
(<code>deliverable</code>, <code>risky</code>, <code>undeliverable</code>, <code>disposable</code>) and explainable reasons.</p></div>
</div></body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def landing() -> HTMLResponse:
    html = LANDING_HTML.replace("__VERSION__", VERSION).replace("__COUNT__", f"{len(DISPOSABLE_DOMAINS):,}")
    return HTMLResponse(html)


# ---------------------------------------------------------------- v1
@app.get("/v1/verify", tags=["Verification"], summary="Verify an email address (GET)",
         dependencies=[Depends(require_auth)])
async def verify_get(
    email: str = Query(..., description="Email address to verify", max_length=320),
    check_dns: bool = Query(True, description="Perform live DNS lookups"),
) -> dict[str, Any]:
    return await verify_email(email, check_dns)


@app.post("/v1/verify", tags=["Verification"], summary="Verify an email address (POST)",
          dependencies=[Depends(require_auth)])
async def verify_post(body: VerifyRequest) -> dict[str, Any]:
    if len(body.email) > 320:
        raise HTTPException(status_code=422, detail="email too long")
    return await verify_email(body.email, body.check_dns)


@app.post("/v1/verify/batch", tags=["Verification"], summary="Verify up to 50 email addresses",
          dependencies=[Depends(require_auth)])
async def verify_batch(body: BatchRequest) -> dict[str, Any]:
    if not body.emails:
        raise HTTPException(status_code=422, detail="emails must contain at least one address")
    if len(body.emails) > BATCH_LIMIT:
        raise HTTPException(status_code=422, detail=f"Maximum {BATCH_LIMIT} emails per batch request")
    started = time.perf_counter()
    sem = asyncio.Semaphore(BATCH_CONCURRENCY)

    # Deduplicate identical inputs; domain DNS results are shared through the TTL cache.
    unique: dict[str, dict[str, Any]] = {}

    async def run(e: str) -> None:
        async with sem:
            unique[e] = await verify_email(e, body.check_dns)

    await asyncio.gather(*(run(e) for e in dict.fromkeys(body.emails)))
    results = [unique[e] for e in body.emails]
    summary = {"total": len(results), "deliverable": 0, "risky": 0, "disposable": 0, "undeliverable": 0}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    return {
        "summary": summary,
        "unique_emails": len(unique),
        "check_dns": body.check_dns,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "results": results,
    }


@app.get("/v1/domain/{domain}", tags=["Domain Audit"], summary="Domain email security & deliverability audit",
         dependencies=[Depends(require_auth)])
async def domain_audit(domain: str) -> dict[str, Any]:
    d = to_ascii_domain(domain)
    if not d or not is_valid_domain(d):
        raise HTTPException(status_code=422, detail="Invalid domain name")
    return await audit_domain(d)


@app.get("/v1/stats", tags=["System"], summary="Service statistics", dependencies=[Depends(require_auth)])
async def stats() -> dict[str, Any]:
    return {
        "version": VERSION,
        "disposable_domains_loaded": len(DISPOSABLE_DOMAINS),
        "dns_cache_entries": len(cache),
        "dns_cache_hits": cache.hits,
        "dns_cache_misses": cache.misses,
    }


# ---------------------------------------------------------------- OpenAPI 3.0.3 export
def _downgrade_nullable(node: Any) -> Any:
    """Convert JSON-Schema 2020 'anyOf: [X, null]' (OpenAPI 3.1 style) to 3.0 'nullable'."""
    if isinstance(node, list):
        return [_downgrade_nullable(n) for n in node]
    if not isinstance(node, dict):
        return node
    node = {k: _downgrade_nullable(v) for k, v in node.items()}
    if "anyOf" in node and isinstance(node["anyOf"], list):
        variants = node["anyOf"]
        non_null = [v for v in variants if v != {"type": "null"}]
        if len(non_null) == len(variants) - 1:
            rest = {k: v for k, v in node.items() if k != "anyOf"}
            if len(non_null) == 1 and isinstance(non_null[0], dict) and "$ref" not in non_null[0]:
                return {**non_null[0], **rest, "nullable": True}
            return {**rest, "anyOf": non_null, "nullable": True}
    return node


def _fix_30(node: Any, in_example: bool = False) -> Any:
    """Make a schema strictly OpenAPI 3.0 compatible.

    * JSON-Schema 'examples: [...]' -> 'example: <first>'
    * drop 3.1-only keywords (const -> enum, prefixItems, $schema, ...)
    * exclusiveMinimum/Maximum as numbers -> boolean form
    """
    if isinstance(node, list):
        return [_fix_30(n, in_example) for n in node]
    if not isinstance(node, dict) or in_example:
        return node
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k in ("$schema", "prefixItems", "unevaluatedProperties", "dependentSchemas", "patternProperties"):
            continue
        if k == "examples" and isinstance(v, list):
            if v and "example" not in node:
                out["example"] = v[0]
            continue
        if k == "const":
            out["enum"] = [v]
            continue
        out[k] = _fix_30(v, in_example=(k in ("example", "default")))
    for bound, key in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
        if bound in out and not isinstance(out[bound], bool):
            out.setdefault(key, out[bound])
            out[bound] = True
    return out


def build_openapi_30() -> dict[str, Any]:
    from fastapi.openapi.utils import get_openapi

    schema = get_openapi(title=app.title, version=app.version, description=app.description,
                         routes=app.routes, contact=app.contact, license_info=app.license_info)
    schema = _fix_30(_downgrade_nullable(schema))
    schema["openapi"] = "3.0.3"
    schema.setdefault("servers", [{"url": "/", "description": "Current host"}])
    schema["components"] = schema.get("components", {})
    schema["components"]["securitySchemes"] = {
        "RapidAPIProxySecret": {"type": "apiKey", "in": "header", "name": "X-RapidAPI-Proxy-Secret"},
        "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
    }
    for path, ops in schema.get("paths", {}).items():
        if path.startswith("/v1/"):
            for op in ops.values():
                if isinstance(op, dict):
                    op["security"] = [{"RapidAPIProxySecret": []}, {"ApiKeyAuth": []}, {}]
    return schema


def custom_openapi() -> dict[str, Any]:
    if app.openapi_schema is None:
        app.openapi_schema = build_openapi_30()
    return app.openapi_schema


app.openapi = custom_openapi  # type: ignore[method-assign]


@app.exception_handler(404)
async def not_found(_: Request, __: Exception) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": "Not found"})
