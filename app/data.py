"""Static intelligence lists: disposable domains, role accounts, providers, typo targets."""
from __future__ import annotations

import os
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DISPOSABLE_FILE = Path(os.getenv("DISPOSABLE_LIST_PATH", str(DATA_DIR / "disposable_domains.txt")))


def _load_disposable() -> frozenset[str]:
    domains: set[str] = set()
    with open(DISPOSABLE_FILE, encoding="utf-8") as fh:
        for line in fh:
            d = line.strip().lower()
            if not d or d.startswith("#"):
                continue
            domains.add(d)
    return frozenset(domains)


DISPOSABLE_DOMAINS: frozenset[str] = _load_disposable()

# Heuristic keywords: catches brand-new disposable services not yet on the list.
DISPOSABLE_KEYWORDS: tuple[str, ...] = (
    "tempmail", "temp-mail", "tmpmail", "throwaway", "disposable", "trashmail",
    "10minutemail", "10minute", "guerrillamail", "mailinator", "yopmail", "fakeinbox",
    "fakemail", "spamgourmet", "maildrop", "getnada", "sharklasers", "mailnesia",
    "minuteinbox", "emailondeck", "mohmal", "burnermail", "discardmail", "spam4",
    "tempr.", "tempinbox", "mintemail", "mytemp", "tmpbox", "mailtemp",
)

# Allowlist: never flag these as disposable even if a heuristic matches.
DISPOSABLE_ALLOWLIST: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "icloud.com", "proton.me", "protonmail.com", "qq.com", "163.com",
})

ROLE_ACCOUNTS: frozenset[str] = frozenset({
    "admin", "administrator", "support", "info", "sales", "billing", "noreply", "no-reply",
    "no_reply", "donotreply", "do-not-reply", "postmaster", "hr", "security", "abuse",
    "contact", "help", "helpdesk", "webmaster", "hostmaster", "marketing", "office",
    "team", "jobs", "careers", "privacy", "legal", "compliance", "accounts", "accounting",
    "finance", "invoices", "invoice", "payments", "orders", "service", "services",
    "customerservice", "customer-service", "feedback", "enquiries", "enquiry", "inquiries",
    "hello", "hi", "mail", "email", "root", "sysadmin", "ops", "it", "dev", "tech",
    "media", "press", "partners", "newsletter", "notifications", "notification", "alerts",
    "mailer-daemon", "bounce", "bounces", "ftp", "usenet", "www", "all", "everyone",
    "staff", "reception", "booking", "bookings", "reservations", "registrar", "recruiting",
    "recruitment", "talent", "complaints", "returns", "shipping", "purchasing",
})

FREE_PROVIDERS: frozenset[str] = frozenset({
    # Google
    "gmail.com", "googlemail.com",
    # Microsoft
    "outlook.com", "outlook.co.uk", "outlook.de", "outlook.fr", "outlook.es", "outlook.it",
    "outlook.jp", "outlook.in", "outlook.com.br", "outlook.com.au",
    "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de", "hotmail.it", "hotmail.es",
    "hotmail.co.jp", "hotmail.com.br", "hotmail.com.au", "hotmail.ca", "hotmail.nl",
    "live.com", "live.co.uk", "live.fr", "live.de", "live.it", "live.nl", "live.ca",
    "live.com.au", "live.com.mx", "live.cn", "live.jp", "msn.com", "passport.com",
    # Yahoo
    "yahoo.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.es", "yahoo.it", "yahoo.ca",
    "yahoo.com.br", "yahoo.com.au", "yahoo.co.in", "yahoo.in", "yahoo.co.jp", "yahoo.com.mx",
    "yahoo.com.ar", "yahoo.com.sg", "yahoo.com.hk", "yahoo.co.id", "ymail.com", "rocketmail.com",
    # Apple
    "icloud.com", "me.com", "mac.com",
    # Privacy
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me", "tutanota.com", "tutanota.de",
    "tuta.io", "tuta.com", "tutamail.com", "keemail.me", "hushmail.com", "mailfence.com",
    "startmail.com", "posteo.de", "posteo.net", "disroot.org", "riseup.net",
    # China
    "qq.com", "vip.qq.com", "foxmail.com", "163.com", "126.com", "yeah.net", "188.com",
    "sina.com", "sina.cn", "vip.sina.com", "sohu.com", "139.com", "aliyun.com", "tom.com",
    "21cn.com", "189.cn", "wo.cn", "88.com",
    # Russia / Eastern Europe
    "yandex.com", "yandex.ru", "yandex.ua", "yandex.kz", "yandex.by", "ya.ru",
    "mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru", "rambler.ru", "ukr.net", "i.ua",
    "seznam.cz", "wp.pl", "o2.pl", "interia.pl", "onet.pl", "abv.bg", "freemail.hu",
    # Germany / Europe
    "gmx.com", "gmx.net", "gmx.de", "gmx.at", "gmx.ch", "gmx.fr", "gmx.es",
    "web.de", "t-online.de", "freenet.de", "arcor.de", "online.de", "orange.fr", "wanadoo.fr",
    "free.fr", "laposte.net", "sfr.fr", "neuf.fr", "libero.it", "virgilio.it", "alice.it",
    "tin.it", "tiscali.it", "tiscali.co.uk", "terra.es", "telefonica.net", "sapo.pt",
    "ziggo.nl", "kpnmail.nl", "planet.nl", "home.nl", "hetnet.nl", "telenet.be", "skynet.be",
    "bluewin.ch", "aon.at", "btinternet.com", "btopenworld.com", "sky.com", "talktalk.net",
    "virginmedia.com", "ntlworld.com", "blueyonder.co.uk",
    # Other global
    "zoho.com", "zohomail.com", "aol.com", "aim.com", "fastmail.com", "fastmail.fm",
    "hey.com", "mail.com", "email.com", "usa.com", "rediffmail.com", "rediff.com",
    "naver.com", "daum.net", "hanmail.net", "nate.com", "kakao.com",
    "comcast.net", "att.net", "sbcglobal.net", "verizon.net", "bellsouth.net", "cox.net",
    "charter.net", "earthlink.net", "optonline.net", "juno.com", "rocketmail.com",
    "rogers.com", "shaw.ca", "sympatico.ca", "telus.net", "bigpond.com", "optusnet.com.au",
    "uol.com.br", "bol.com.br", "terra.com.br", "ig.com.br", "globo.com", "globomail.com",
    "yandex.com.tr", "mynet.com", "windowslive.com",
})

# Top providers used as typo-correction targets (~45).
TYPO_TARGETS: tuple[str, ...] = (
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "yahoo.fr",
    "yahoo.de", "ymail.com", "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de",
    "outlook.com", "outlook.de", "outlook.fr", "live.com", "live.co.uk", "msn.com",
    "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com",
    "protonmail.ch", "pm.me", "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com",
    "zoho.com", "yandex.ru", "yandex.com", "mail.ru", "qq.com", "foxmail.com",
    "163.com", "126.com", "sina.com", "fastmail.com", "tutanota.com", "comcast.net",
    "rediffmail.com", "naver.com",
)

# Well-known real domains that are close to a big provider but are NOT typos.
TYPO_EXCLUDE: frozenset[str] = frozenset({
    "email.com", "mail.com", "gmx.com", "gmx.net", "gmx.de", "gmx.at", "gmx.ch", "gmx.fr",
    "gamil.com.au", "hmail.com", "gmail.co", "gmali.com", "yaho.com.br", "inbox.com",
    "live.com", "me.com", "mac.com", "pm.me", "aim.com", "google.com",
    "outlook.live.com", "hotmail.com.br", "proton.me", "mail.ru",
})

# Hand-curated common typos -> correction (checked before edit distance).
KNOWN_TYPOS: dict[str, str] = {
    "gmial.com": "gmail.com", "gamil.com": "gmail.com", "gmai.com": "gmail.com",
    "gmail.co": "gmail.com", "gmail.con": "gmail.com", "gmail.cm": "gmail.com",
    "gmail.om": "gmail.com", "gmail.comm": "gmail.com", "gmaill.com": "gmail.com",
    "gnail.com": "gmail.com", "gmaul.com": "gmail.com", "gmail.cim": "gmail.com",
    "gmail.vom": "gmail.com", "gmail.xom": "gmail.com", "gmal.com": "gmail.com",
    "gmsil.com": "gmail.com", "gmeil.com": "gmail.com", "gmailcom": "gmail.com",
    "googlemail.co": "googlemail.com",
    "hotmial.com": "hotmail.com", "hotmal.com": "hotmail.com", "hotmail.co": "hotmail.com",
    "hotmail.con": "hotmail.com", "hotmai.com": "hotmail.com", "hotmil.com": "hotmail.com",
    "homail.com": "hotmail.com", "hotamil.com": "hotmail.com",
    "outlok.com": "outlook.com", "outloo.com": "outlook.com", "outlook.con": "outlook.com",
    "outlool.com": "outlook.com", "outook.com": "outlook.com", "outlook.co": "outlook.com",
    "outlock.com": "outlook.com",
    "yaho.com": "yahoo.com", "yahooo.com": "yahoo.com", "yahoo.con": "yahoo.com",
    "yhaoo.com": "yahoo.com", "yahoo.co": "yahoo.com", "yahoo.cm": "yahoo.com",
    "yhoo.com": "yahoo.com", "tahoo.com": "yahoo.com",
    "iclod.com": "icloud.com", "icloud.con": "icloud.com", "icoud.com": "icloud.com",
    "iclould.com": "icloud.com", "icloud.co": "icloud.com",
    "protonmail.con": "protonmail.com", "proton.con": "proton.me",
    "aol.con": "aol.com", "live.con": "live.com", "qq.con": "qq.com", "163.con": "163.com",
}

# MX host suffix -> mail provider name (longest match wins).
MX_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("smtp.google.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Outlook"),
    ("hotmail.com", "Microsoft 365 / Outlook"),
    ("olc.protection.outlook.com", "Microsoft 365 / Outlook"),
    ("protection.outlook.com", "Microsoft 365 / Outlook"),
    ("protonmail.ch", "Proton Mail"),
    ("proton.me", "Proton Mail"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("zoho.in", "Zoho Mail"),
    ("zohomail.com", "Zoho Mail"),
    ("messagingengine.com", "Fastmail"),
    ("fastmail.com", "Fastmail"),
    ("amazonaws.com", "Amazon SES / WorkMail"),
    ("awsapps.com", "Amazon WorkMail"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("mailgun.org", "Mailgun"),
    ("sendgrid.net", "SendGrid"),
    ("yahoodns.net", "Yahoo Mail"),
    ("yahoo.com", "Yahoo Mail"),
    ("icloud.com", "Apple iCloud Mail"),
    ("me.com", "Apple iCloud Mail"),
    ("yandex.net", "Yandex Mail"),
    ("yandex.ru", "Yandex Mail"),
    ("qq.com", "Tencent QQ Mail / Exmail"),
    ("exmail.qq.com", "Tencent Exmail"),
    ("163.com", "NetEase Mail"),
    ("126.com", "NetEase Mail"),
    ("qiye.163.com", "NetEase Qiye Mail"),
    ("mail.ru", "Mail.ru"),
    ("gmx.net", "GMX"),
    ("mimecast.com", "Mimecast"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint Essentials"),
    ("barracudanetworks.com", "Barracuda"),
    ("messagelabs.com", "Broadcom / Symantec Email Security"),
    ("iphmx.com", "Cisco IronPort"),
    ("arsmtp.com", "AppRiver"),
    ("secureserver.net", "GoDaddy"),
    ("emailsrvr.com", "Rackspace Email"),
    ("improvmx.com", "ImprovMX (forwarding)"),
    ("forwardemail.net", "Forward Email (forwarding)"),
    ("tutanota.de", "Tuta"),
    ("tuta.io", "Tuta"),
    ("ovh.net", "OVHcloud"),
    ("ionos.com", "IONOS"),
    ("kundenserver.de", "IONOS"),
    ("1and1.com", "IONOS"),
    ("registrar-servers.com", "Namecheap Private Email"),
    ("privateemail.com", "Namecheap Private Email"),
    ("migadu.com", "Migadu"),
    ("mxroute.com", "MXroute"),
    ("mailhostbox.com", "Hostinger Mail"),
    ("titan.email", "Titan Email"),
    ("hostinger.com", "Hostinger Mail"),
    ("aliyun.com", "Alibaba Mail"),
    ("mxhichina.com", "Alibaba Mail"),
    ("feishu.cn", "Feishu / Lark Mail"),
    ("larksuite.com", "Feishu / Lark Mail"),
    ("qq.com.cn", "Tencent QQ Mail"),
)

DKIM_SELECTORS: tuple[str, ...] = (
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2",
    "mail", "dkim", "smtp", "mandrill", "sendgrid", "zoho", "protonmail", "protonmail2",
    "protonmail3", "fm1", "fm2", "fm3", "mxvault",
)
