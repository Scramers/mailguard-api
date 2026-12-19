# MailGuard API

Email verification, disposable-email detection and domain deliverability intelligence - built for
**RapidAPI Hub** and **Zyla API Hub**. Pure DNS + a built-in intelligence database:
no paid upstream APIs, no mailbox probing (no SMTP callbacks), no scraping.

## Features

- RFC 5321/5322 syntax validation, normalization, local/domain split, IDN domains
- Disposable / temporary email detection: **11,752** domains from the CC0
  [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) blocklist
  (see data/LICENSE-disposable-domains.txt), subdomain matching and keyword heuristics
- Role-account detection (admin, support, info, sales, billing, noreply, postmaster, hr, security, ...)
- Free-provider detection (Gmail, Outlook/Hotmail/Live, Yahoo, iCloud, Proton, QQ, 163, Yandex, GMX, Mail.ru, Zoho, ...)
- Typo detection with did-you-mean suggestions (Damerau-Levenshtein vs. 45 top providers + curated typo map)
- Live DNS: MX (sorted by priority, RFC 7505 null MX), A/AAAA fallback, mail-provider inference,
  SPF (+ policy), DMARC (+ policy, rua), BIMI
- Deliverability score 0-100, verdict (deliverable | risky | undeliverable | disposable), explainable reasons
- Batch verification (up to 50 emails, bounded concurrency, single-flight + TTL-cached DNS)
- Domain email security audit: MX, provider, SPF/DMARC grades, DKIM selector probing, BIMI, NS, grade A+..F, recommendations

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | /health | {"status":"ok","version":"1.0.0"} |
| GET | / | Landing page with links to /docs and /openapi.json |
| GET | /v1/verify?email=...&check_dns=true | Verify one email |
| POST | /v1/verify | Body: {"email": "...", "check_dns": true} |
| POST | /v1/verify/batch | Body: {"emails": [...], "check_dns": true} (max 50) |
| GET | /v1/domain/{domain} | Domain email security audit |
| GET | /v1/stats | Loaded list size and DNS cache stats |

## Authentication (optional)

If RAPIDAPI_PROXY_SECRET and/or API_KEY are set, every /v1/* request must send either
X-RapidAPI-Proxy-Secret: <RAPIDAPI_PROXY_SECRET> or X-API-Key: <API_KEY>.
Missing credentials -> 401, wrong credentials -> 403. /health, /, /docs and /openapi.json stay public.
If neither variable is set, the API is open (local development).

## Run locally

    python -m venv .venv && . .venv/bin/activate
    pip install -r requirements-dev.txt
    uvicorn app.main:app --reload --port 8000
    pytest -q

Docker:

    docker build -t mailguard-api . && docker run -p 8000:8000 mailguard-api

## Deploy on Render

Push this folder to a GitHub repository and create a Blueprint from render.yaml
(or a Web Service with build pip install -r requirements.txt and start
uvicorn app.main:app --host 0.0.0.0 --port $PORT, health check /health).
Then set RAPIDAPI_PROXY_SECRET in the Render dashboard once the RapidAPI listing exists.

## Marketplace import

openapi.json is OpenAPI **3.0.3** (RapidAPI's importer does not accept 3.1). Import it in
RapidAPI Studio (Add API > Import OpenAPI) or in Zyla API Hub, set the base URL to the Render URL.

## DNS notes

DNS_TRANSPORT=auto (default) uses dnspython over standard DNS with a 3 s timeout and falls back to
DNS-over-HTTPS (Cloudflare / Google public resolvers) only if a canary MX lookup shows UDP DNS is
intercepted. Results are cached in memory (TTLCache, default up to 1 h, negatives 5 min).

## Example response (GET /v1/verify?email=jane@gmial.com)

    {
      "email": "jane@gmial.com",
      "normalized_email": "jane@gmial.com",
      "domain": "gmial.com",
      "syntax_valid": true,
      "disposable": false,
      "role_account": false,
      "free_provider": false,
      "did_you_mean": "jane@gmail.com",
      "score": 15,
      "verdict": "risky",
      "reasons": ["Possible domain typo - did you mean jane@gmail.com?", "..."]
    }
