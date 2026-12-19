// MailGuard API - Deno Deploy edition (zero dependencies, DNS-over-HTTPS only).
// Response schemas mirror the reference FastAPI implementation 1:1.
import disposableList from "../deno/disposable_domains.json";

const VERSION = "1.0.0";
const BATCH_LIMIT = 50;
const BATCH_CONCURRENCY = 10;
const DNS_TIMEOUT_MS = 4000;
const CACHE_TTL_MS = 3600_000;
const CACHE_NEG_TTL_MS = 300_000;
const CACHE_MAX_ENTRIES = 20000;
const DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];

const DISPOSABLE_DOMAINS = new Set<string>(
  (disposableList as string[]).map((d) => d.toLowerCase()),
);
const DISPOSABLE_KEYWORDS: string[] = [
  "tempmail",
  "temp-mail",
  "tmpmail",
  "throwaway",
  "disposable",
  "trashmail",
  "10minutemail",
  "10minute",
  "guerrillamail",
  "mailinator",
  "yopmail",
  "fakeinbox",
  "fakemail",
  "spamgourmet",
  "maildrop",
  "getnada",
  "sharklasers",
  "mailnesia",
  "minuteinbox",
  "emailondeck",
  "mohmal",
  "burnermail",
  "discardmail",
  "spam4",
  "tempr.",
  "tempinbox",
  "mintemail",
  "mytemp",
  "tmpbox",
  "mailtemp",
];
const DISPOSABLE_ALLOWLIST = new Set<string>([
  "163.com",
  "gmail.com",
  "googlemail.com",
  "hotmail.com",
  "icloud.com",
  "live.com",
  "outlook.com",
  "proton.me",
  "protonmail.com",
  "qq.com",
  "yahoo.com",
]);
const ROLE_ACCOUNTS = new Set<string>([
  "abuse",
  "accounting",
  "accounts",
  "admin",
  "administrator",
  "alerts",
  "all",
  "billing",
  "booking",
  "bookings",
  "bounce",
  "bounces",
  "careers",
  "complaints",
  "compliance",
  "contact",
  "customer-service",
  "customerservice",
  "dev",
  "do-not-reply",
  "donotreply",
  "email",
  "enquiries",
  "enquiry",
  "everyone",
  "feedback",
  "finance",
  "ftp",
  "hello",
  "help",
  "helpdesk",
  "hi",
  "hostmaster",
  "hr",
  "info",
  "inquiries",
  "invoice",
  "invoices",
  "it",
  "jobs",
  "legal",
  "mail",
  "mailer-daemon",
  "marketing",
  "media",
  "newsletter",
  "no-reply",
  "no_reply",
  "noreply",
  "notification",
  "notifications",
  "office",
  "ops",
  "orders",
  "partners",
  "payments",
  "postmaster",
  "press",
  "privacy",
  "purchasing",
  "reception",
  "recruiting",
  "recruitment",
  "registrar",
  "reservations",
  "returns",
  "root",
  "sales",
  "security",
  "service",
  "services",
  "shipping",
  "staff",
  "support",
  "sysadmin",
  "talent",
  "team",
  "tech",
  "usenet",
  "webmaster",
  "www",
]);
const FREE_PROVIDERS = new Set<string>([
  "126.com",
  "139.com",
  "163.com",
  "188.com",
  "189.cn",
  "21cn.com",
  "88.com",
  "abv.bg",
  "aim.com",
  "alice.it",
  "aliyun.com",
  "aol.com",
  "aon.at",
  "arcor.de",
  "att.net",
  "bellsouth.net",
  "bigpond.com",
  "bk.ru",
  "bluewin.ch",
  "blueyonder.co.uk",
  "bol.com.br",
  "btinternet.com",
  "btopenworld.com",
  "charter.net",
  "comcast.net",
  "cox.net",
  "daum.net",
  "disroot.org",
  "earthlink.net",
  "email.com",
  "fastmail.com",
  "fastmail.fm",
  "foxmail.com",
  "free.fr",
  "freemail.hu",
  "freenet.de",
  "globo.com",
  "globomail.com",
  "gmail.com",
  "gmx.at",
  "gmx.ch",
  "gmx.com",
  "gmx.de",
  "gmx.es",
  "gmx.fr",
  "gmx.net",
  "googlemail.com",
  "hanmail.net",
  "hetnet.nl",
  "hey.com",
  "home.nl",
  "hotmail.ca",
  "hotmail.co.jp",
  "hotmail.co.uk",
  "hotmail.com",
  "hotmail.com.au",
  "hotmail.com.br",
  "hotmail.de",
  "hotmail.es",
  "hotmail.fr",
  "hotmail.it",
  "hotmail.nl",
  "hushmail.com",
  "i.ua",
  "icloud.com",
  "ig.com.br",
  "inbox.ru",
  "interia.pl",
  "internet.ru",
  "juno.com",
  "kakao.com",
  "keemail.me",
  "kpnmail.nl",
  "laposte.net",
  "libero.it",
  "list.ru",
  "live.ca",
  "live.cn",
  "live.co.uk",
  "live.com",
  "live.com.au",
  "live.com.mx",
  "live.de",
  "live.fr",
  "live.it",
  "live.jp",
  "live.nl",
  "mac.com",
  "mail.com",
  "mail.ru",
  "mailfence.com",
  "me.com",
  "msn.com",
  "mynet.com",
  "nate.com",
  "naver.com",
  "neuf.fr",
  "ntlworld.com",
  "o2.pl",
  "onet.pl",
  "online.de",
  "optonline.net",
  "optusnet.com.au",
  "orange.fr",
  "outlook.co.uk",
  "outlook.com",
  "outlook.com.au",
  "outlook.com.br",
  "outlook.de",
  "outlook.es",
  "outlook.fr",
  "outlook.in",
  "outlook.it",
  "outlook.jp",
  "passport.com",
  "planet.nl",
  "pm.me",
  "posteo.de",
  "posteo.net",
  "proton.me",
  "protonmail.ch",
  "protonmail.com",
  "qq.com",
  "rambler.ru",
  "rediff.com",
  "rediffmail.com",
  "riseup.net",
  "rocketmail.com",
  "rogers.com",
  "sapo.pt",
  "sbcglobal.net",
  "seznam.cz",
  "sfr.fr",
  "shaw.ca",
  "sina.cn",
  "sina.com",
  "sky.com",
  "skynet.be",
  "sohu.com",
  "startmail.com",
  "sympatico.ca",
  "t-online.de",
  "talktalk.net",
  "telefonica.net",
  "telenet.be",
  "telus.net",
  "terra.com.br",
  "terra.es",
  "tin.it",
  "tiscali.co.uk",
  "tiscali.it",
  "tom.com",
  "tuta.com",
  "tuta.io",
  "tutamail.com",
  "tutanota.com",
  "tutanota.de",
  "ukr.net",
  "uol.com.br",
  "usa.com",
  "verizon.net",
  "vip.qq.com",
  "vip.sina.com",
  "virgilio.it",
  "virginmedia.com",
  "wanadoo.fr",
  "web.de",
  "windowslive.com",
  "wo.cn",
  "wp.pl",
  "ya.ru",
  "yahoo.ca",
  "yahoo.co.id",
  "yahoo.co.in",
  "yahoo.co.jp",
  "yahoo.co.uk",
  "yahoo.com",
  "yahoo.com.ar",
  "yahoo.com.au",
  "yahoo.com.br",
  "yahoo.com.hk",
  "yahoo.com.mx",
  "yahoo.com.sg",
  "yahoo.de",
  "yahoo.es",
  "yahoo.fr",
  "yahoo.in",
  "yahoo.it",
  "yandex.by",
  "yandex.com",
  "yandex.com.tr",
  "yandex.kz",
  "yandex.ru",
  "yandex.ua",
  "yeah.net",
  "ymail.com",
  "ziggo.nl",
  "zoho.com",
  "zohomail.com",
]);
const TYPO_TARGETS: string[] = [
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "yahoo.co.uk",
  "yahoo.co.jp",
  "yahoo.fr",
  "yahoo.de",
  "ymail.com",
  "hotmail.com",
  "hotmail.co.uk",
  "hotmail.fr",
  "hotmail.de",
  "outlook.com",
  "outlook.de",
  "outlook.fr",
  "live.com",
  "live.co.uk",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "aol.com",
  "proton.me",
  "protonmail.com",
  "protonmail.ch",
  "pm.me",
  "gmx.com",
  "gmx.net",
  "gmx.de",
  "web.de",
  "mail.com",
  "zoho.com",
  "yandex.ru",
  "yandex.com",
  "mail.ru",
  "qq.com",
  "foxmail.com",
  "163.com",
  "126.com",
  "sina.com",
  "fastmail.com",
  "tutanota.com",
  "comcast.net",
  "rediffmail.com",
  "naver.com",
];
const TYPO_EXCLUDE = new Set<string>([
  "aim.com",
  "email.com",
  "gamil.com.au",
  "gmail.co",
  "gmali.com",
  "gmx.at",
  "gmx.ch",
  "gmx.com",
  "gmx.de",
  "gmx.fr",
  "gmx.net",
  "google.com",
  "hmail.com",
  "hotmail.com.br",
  "inbox.com",
  "live.com",
  "mac.com",
  "mail.com",
  "mail.ru",
  "me.com",
  "outlook.live.com",
  "pm.me",
  "proton.me",
  "yaho.com.br",
]);
const KNOWN_TYPOS: Record<string, string> = {
  "gmial.com": "gmail.com",
  "gamil.com": "gmail.com",
  "gmai.com": "gmail.com",
  "gmail.co": "gmail.com",
  "gmail.con": "gmail.com",
  "gmail.cm": "gmail.com",
  "gmail.om": "gmail.com",
  "gmail.comm": "gmail.com",
  "gmaill.com": "gmail.com",
  "gnail.com": "gmail.com",
  "gmaul.com": "gmail.com",
  "gmail.cim": "gmail.com",
  "gmail.vom": "gmail.com",
  "gmail.xom": "gmail.com",
  "gmal.com": "gmail.com",
  "gmsil.com": "gmail.com",
  "gmeil.com": "gmail.com",
  "gmailcom": "gmail.com",
  "googlemail.co": "googlemail.com",
  "hotmial.com": "hotmail.com",
  "hotmal.com": "hotmail.com",
  "hotmail.co": "hotmail.com",
  "hotmail.con": "hotmail.com",
  "hotmai.com": "hotmail.com",
  "hotmil.com": "hotmail.com",
  "homail.com": "hotmail.com",
  "hotamil.com": "hotmail.com",
  "outlok.com": "outlook.com",
  "outloo.com": "outlook.com",
  "outlook.con": "outlook.com",
  "outlool.com": "outlook.com",
  "outook.com": "outlook.com",
  "outlook.co": "outlook.com",
  "outlock.com": "outlook.com",
  "yaho.com": "yahoo.com",
  "yahooo.com": "yahoo.com",
  "yahoo.con": "yahoo.com",
  "yhaoo.com": "yahoo.com",
  "yahoo.co": "yahoo.com",
  "yahoo.cm": "yahoo.com",
  "yhoo.com": "yahoo.com",
  "tahoo.com": "yahoo.com",
  "iclod.com": "icloud.com",
  "icloud.con": "icloud.com",
  "icoud.com": "icloud.com",
  "iclould.com": "icloud.com",
  "icloud.co": "icloud.com",
  "protonmail.con": "protonmail.com",
  "proton.con": "proton.me",
  "aol.con": "aol.com",
  "live.con": "live.com",
  "qq.con": "qq.com",
  "163.con": "163.com",
};
const MX_PROVIDERS: [string, string][] = [
  ["google.com", "Google Workspace / Gmail"],
  ["googlemail.com", "Google Workspace / Gmail"],
  ["smtp.google.com", "Google Workspace / Gmail"],
  ["outlook.com", "Microsoft 365 / Outlook"],
  ["hotmail.com", "Microsoft 365 / Outlook"],
  ["olc.protection.outlook.com", "Microsoft 365 / Outlook"],
  ["protection.outlook.com", "Microsoft 365 / Outlook"],
  ["protonmail.ch", "Proton Mail"],
  ["proton.me", "Proton Mail"],
  ["zoho.com", "Zoho Mail"],
  ["zoho.eu", "Zoho Mail"],
  ["zoho.in", "Zoho Mail"],
  ["zohomail.com", "Zoho Mail"],
  ["messagingengine.com", "Fastmail"],
  ["fastmail.com", "Fastmail"],
  ["amazonaws.com", "Amazon SES / WorkMail"],
  ["awsapps.com", "Amazon WorkMail"],
  ["mx.cloudflare.net", "Cloudflare Email Routing"],
  ["mailgun.org", "Mailgun"],
  ["sendgrid.net", "SendGrid"],
  ["yahoodns.net", "Yahoo Mail"],
  ["yahoo.com", "Yahoo Mail"],
  ["icloud.com", "Apple iCloud Mail"],
  ["me.com", "Apple iCloud Mail"],
  ["yandex.net", "Yandex Mail"],
  ["yandex.ru", "Yandex Mail"],
  ["qq.com", "Tencent QQ Mail / Exmail"],
  ["exmail.qq.com", "Tencent Exmail"],
  ["163.com", "NetEase Mail"],
  ["126.com", "NetEase Mail"],
  ["qiye.163.com", "NetEase Qiye Mail"],
  ["mail.ru", "Mail.ru"],
  ["gmx.net", "GMX"],
  ["mimecast.com", "Mimecast"],
  ["pphosted.com", "Proofpoint"],
  ["ppe-hosted.com", "Proofpoint Essentials"],
  ["barracudanetworks.com", "Barracuda"],
  ["messagelabs.com", "Broadcom / Symantec Email Security"],
  ["iphmx.com", "Cisco IronPort"],
  ["arsmtp.com", "AppRiver"],
  ["secureserver.net", "GoDaddy"],
  ["emailsrvr.com", "Rackspace Email"],
  ["improvmx.com", "ImprovMX (forwarding)"],
  ["forwardemail.net", "Forward Email (forwarding)"],
  ["tutanota.de", "Tuta"],
  ["tuta.io", "Tuta"],
  ["ovh.net", "OVHcloud"],
  ["ionos.com", "IONOS"],
  ["kundenserver.de", "IONOS"],
  ["1and1.com", "IONOS"],
  ["registrar-servers.com", "Namecheap Private Email"],
  ["privateemail.com", "Namecheap Private Email"],
  ["migadu.com", "Migadu"],
  ["mxroute.com", "MXroute"],
  ["mailhostbox.com", "Hostinger Mail"],
  ["titan.email", "Titan Email"],
  ["hostinger.com", "Hostinger Mail"],
  ["aliyun.com", "Alibaba Mail"],
  ["mxhichina.com", "Alibaba Mail"],
  ["feishu.cn", "Feishu / Lark Mail"],
  ["larksuite.com", "Feishu / Lark Mail"],
  ["qq.com.cn", "Tencent QQ Mail"],
];
const DKIM_SELECTORS: string[] = [
  "default",
  "google",
  "selector1",
  "selector2",
  "k1",
  "k2",
  "k3",
  "s1",
  "s2",
  "mail",
  "dkim",
  "smtp",
  "mandrill",
  "sendgrid",
  "zoho",
  "protonmail",
  "protonmail2",
  "protonmail3",
  "fm1",
  "fm2",
  "fm3",
  "mxvault",
];

type Dict = Record<string, any>;

// ------------------------------------------------------------------ syntax
const ATEXT = "A-Za-z0-9!#$%&'*+/=?^_\`{|}~-";
const LOCAL_RE = new RegExp("^[" + ATEXT + "]+(?:\\.[" + ATEXT + "]+)*$");
const QUOTED_LOCAL_RE = /^"(?:[^"\\\r\n]|\\.)+"$/;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

// Python str.strip() whitespace set (differs slightly from JS trim).
const PY_WS =
  "\\u0009-\\u000d\\u001c-\\u0020\\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const PY_STRIP_RE = new RegExp("^[" + PY_WS + "]+|[" + PY_WS + "]+$", "g");
const PY_SPACE_RE = new RegExp("[" + PY_WS + "]");
function pyStrip(s: string): string {
  return s.replace(PY_STRIP_RE, "");
}
function cpLen(s: string): number {
  return [...s].length;
}

function toAsciiDomain(domain: string): string | null {
  let d = pyStrip(domain).replace(/\.+$/, "").toLowerCase();
  if (!d) return null;
  if ([...d].some((c) => c.codePointAt(0)! > 127)) {
    try {
      const host = new URL("http://" + d + "/").hostname;
      if (!host) return null;
      d = host;
    } catch {
      return null;
    }
  }
  return d;
}

function isValidDomain(domain: string): boolean {
  const d = toAsciiDomain(domain);
  return Boolean(d && DOMAIN_RE.test(d));
}

function parseEmail(raw: string): Dict {
  const errors: string[] = [];
  let email = pyStrip(raw ?? "");
  const m = /^.*<\s*([^<>\s]+)\s*>$/.exec(email);
  if (m) email = m[1];
  if (email.toLowerCase().startsWith("mailto:")) {
    email = [...email].slice(7).join("");
  }
  const result: Dict = {
    input: raw,
    email,
    local_part: null,
    domain: null,
    normalized_email: null,
    syntax_valid: false,
    syntax_errors: errors,
  };
  if (!email) {
    errors.push("Email is empty");
    return result;
  }
  if (cpLen(email) > 254) errors.push("Email exceeds 254 characters");
  if (email.split("@").length - 1 !== 1) {
    errors.push("Email must contain exactly one '@'");
    return result;
  }
  const at = email.lastIndexOf("@");
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (!local) errors.push("Local part is empty");
  else if (cpLen(local) > 64) errors.push("Local part exceeds 64 characters");
  else if (!(LOCAL_RE.test(local) || QUOTED_LOCAL_RE.test(local))) {
    if (local.startsWith(".") || local.endsWith(".")) {
      errors.push("Local part cannot start or end with a dot");
    } else if (local.includes("..")) {
      errors.push("Local part cannot contain consecutive dots");
    } else if ([...local].some((c) => PY_SPACE_RE.test(c))) {
      errors.push("Local part contains whitespace");
    } else errors.push("Local part contains invalid characters");
  }
  const asciiDomain = toAsciiDomain(domain);
  if (!domain) errors.push("Domain is empty");
  else if (asciiDomain === null) errors.push("Domain cannot be encoded as IDN");
  else if (!DOMAIN_RE.test(asciiDomain)) {
    if (!asciiDomain.includes(".")) {
      errors.push("Domain has no top-level domain");
    } else errors.push("Domain is not a valid hostname");
  } else if (/^\d+\.\d+\.\d+\.\d+$/.test(asciiDomain)) {
    errors.push("Domain cannot be an IP address");
  }
  result.local_part = local;
  result.domain = asciiDomain || domain.toLowerCase();
  if (errors.length === 0) {
    result.syntax_valid = true;
    result.normalized_email = local + "@" + asciiDomain;
  }
  return result;
}

// ------------------------------------------------------------------ local intel
function isDisposable(domain: string): [boolean, string | null] {
  const d = domain.toLowerCase();
  if (DISPOSABLE_ALLOWLIST.has(d)) return [false, null];
  const labels = d.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const candidate = labels.slice(i).join(".");
    if (DISPOSABLE_DOMAINS.has(candidate)) {
      return [true, i === 0 ? "listed" : "listed_parent"];
    }
  }
  for (const kw of DISPOSABLE_KEYWORDS) {
    if (d.includes(kw)) return [true, "heuristic"];
  }
  return [false, null];
}

function isRoleAccount(local: string): [boolean, string | null] {
  const base = local.toLowerCase().split("+")[0];
  if (ROLE_ACCOUNTS.has(base)) return [true, base];
  const stripped = base.replace(/[._-]?\d+$/, "");
  if (stripped && ROLE_ACCOUNTS.has(stripped)) return [true, stripped];
  return [false, null];
}

function isFreeProvider(domain: string): boolean {
  return FREE_PROVIDERS.has(domain.toLowerCase());
}

function levenshtein(a: string, b: string, maxD = 3): number {
  if (Math.abs(a.length - b.length) > maxD) return maxD + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const v = Math.min(
        prev[j] + 1,
        cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0),
      );
      cur.push(v);
      rowMin = Math.min(rowMin, v);
    }
    if (rowMin > maxD) return maxD + 1;
    prev = cur;
  }
  return prev[b.length];
}

function damerau(a: string, b: string): number {
  const la = a.length, lb = b.length;
  const d: number[][] = Array.from(
    { length: la + 1 },
    () => new Array(lb + 1).fill(0),
  );
  for (let i = 0; i <= la; i++) d[i][0] = i;
  for (let j = 0; j <= lb; j++) d[0][j] = j;
  for (let i = 1; i <= la; i++) {
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1,
        d[i][j - 1] + 1,
        d[i - 1][j - 1] + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[la][lb];
}

function suggestDomain(domain: string): string | null {
  const d = domain.toLowerCase();
  if (FREE_PROVIDERS.has(d) || TYPO_EXCLUDE.has(d)) return null;
  if (Object.prototype.hasOwnProperty.call(KNOWN_TYPOS, d)) {
    return KNOWN_TYPOS[d];
  }
  if (DISPOSABLE_DOMAINS.has(d)) return null;
  let best: [number, string] | null = null;
  for (const target of TYPO_TARGETS) {
    const dist = damerau(d, target);
    const limit = target.length <= 8 ? 1 : 2;
    if (dist > 0 && dist <= limit && (best === null || dist < best[0])) {
      best = [dist, target];
    }
  }
  if (best === null) {
    const idx = d.lastIndexOf(".");
    if (idx >= 0) {
      const name = d.slice(0, idx);
      const tld = d.slice(idx + 1);
      for (const target of TYPO_TARGETS) {
        const ti = target.lastIndexOf(".");
        const tname = ti >= 0 ? target.slice(0, ti) : "";
        const ttld = ti >= 0 ? target.slice(ti + 1) : target;
        if (name === tname && tld !== ttld && levenshtein(tld, ttld, 1) <= 1) {
          return target;
        }
      }
    }
  }
  return best ? best[1] : null;
}

// ------------------------------------------------------------------ DNS over HTTPS
interface Lookup {
  status: "ok" | "noanswer" | "nxdomain" | "timeout" | "error";
  records: { type: number; data: string; TTL: number }[];
  ttl: number;
  cached: boolean;
}

const TYPE_NUM: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
};
const dnsCache = new Map<string, { expires: number; value: Lookup }>();
const inflight = new Map<string, Promise<Lookup>>();
const stats = { hits: 0, misses: 0 };

function cacheGet(key: string): Lookup | null {
  const item = dnsCache.get(key);
  if (!item) {
    stats.misses++;
    return null;
  }
  if (item.expires < Date.now()) {
    dnsCache.delete(key);
    stats.misses++;
    return null;
  }
  stats.hits++;
  return { ...item.value, records: [...item.value.records], cached: true };
}

function cacheSet(key: string, value: Lookup, ttlMs: number) {
  if (dnsCache.size >= CACHE_MAX_ENTRIES) {
    const drop = Math.max(1, Math.floor(CACHE_MAX_ENTRIES / 10));
    let n = 0;
    for (const k of dnsCache.keys()) {
      dnsCache.delete(k);
      if (++n >= drop) break;
    }
  }
  dnsCache.set(key, {
    expires: Date.now() + ttlMs,
    value: { ...value, records: [...value.records], cached: false },
  });
}

async function dohQuery(
  endpoint: string,
  name: string,
  rdtype: string,
): Promise<Lookup> {
  const url = endpoint + "?name=" + encodeURIComponent(name) + "&type=" +
    encodeURIComponent(rdtype);
  const resp = await fetch(url, {
    headers: { accept: "application/dns-json", "user-agent": "MailGuard/1.0" },
    signal: AbortSignal.timeout(DNS_TIMEOUT_MS),
  });
  if (!resp.ok) {
    await resp.body?.cancel();
    throw new Error("DoH HTTP " + resp.status);
  }
  const msg = await resp.json();
  const status = Number(msg.Status);
  if (status === 3) {
    return { status: "nxdomain", records: [], ttl: 0, cached: false };
  }
  if (status !== 0) {
    return { status: "error", records: [], ttl: 0, cached: false };
  }
  const want = TYPE_NUM[rdtype];
  const answers: any[] = Array.isArray(msg.Answer) ? msg.Answer : [];
  let recs = answers.filter((a) => Number(a.type) === want);
  if (recs.length === 0 && rdtype === "CNAME") {
    recs = answers.filter((a) => Number(a.type) === 5);
  }
  if (recs.length === 0) {
    return { status: "noanswer", records: [], ttl: 0, cached: false };
  }
  return {
    status: "ok",
    records: recs.map((a) => ({
      type: Number(a.type),
      data: String(a.data ?? ""),
      TTL: Number(a.TTL ?? 0),
    })),
    ttl: Number(recs[0].TTL ?? 0),
    cached: false,
  };
}

async function resolveUncached(
  name: string,
  rdtype: string,
  key: string,
): Promise<Lookup> {
  let last: Lookup = { status: "error", records: [], ttl: 0, cached: false };
  for (const ep of DOH_ENDPOINTS) {
    try {
      const result = await dohQuery(ep, name, rdtype);
      if (
        result.status === "ok" || result.status === "noanswer" ||
        result.status === "nxdomain"
      ) {
        const ttl = result.status !== "ok" ? CACHE_NEG_TTL_MS : Math.max(
          30_000,
          Math.min((result.ttl || 3600) * 1000, CACHE_TTL_MS),
        );
        cacheSet(key, result, ttl);
      }
      return result;
    } catch (e) {
      const isTimeout = e instanceof Error &&
        (e.name === "TimeoutError" || e.name === "AbortError");
      last = {
        status: isTimeout ? "timeout" : "error",
        records: [],
        ttl: 0,
        cached: false,
      };
    }
  }
  return last;
}

function lookup(rawName: string, rdtype: string): Promise<Lookup> {
  const name = rawName.replace(/^\.+|\.+$/g, "").toLowerCase();
  const key = name + "|" + rdtype;
  const hit = cacheGet(key);
  if (hit) return Promise.resolve(hit);
  let task = inflight.get(key);
  if (!task) {
    task = resolveUncached(name, rdtype, key).finally(() =>
      inflight.delete(key)
    );
    inflight.set(key, task);
  }
  return task.then((r) => ({ ...r, records: [...r.records] }));
}

// Split a DNS JSON TXT presentation ("\"a\" \"b\"") into its character-strings.
function txtChunks(data: string): string[] {
  const s = data.trim();
  if (!s.startsWith('"')) return [s];
  const chunks: string[] = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;
    if (s[i] !== '"') {
      chunks.push(s.slice(i));
      break;
    }
    i++;
    let cur = "";
    while (i < s.length && s[i] !== '"') {
      if (s[i] === "\\" && i + 1 < s.length) {
        const nxt = s.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(nxt)) {
          cur += String.fromCharCode(parseInt(nxt, 10));
          i += 4;
          continue;
        }
        cur += s[i + 1];
        i += 2;
        continue;
      }
      cur += s[i];
      i++;
    }
    i++;
    chunks.push(cur);
  }
  return chunks;
}

function txtStrings(records: Lookup["records"]): string[] {
  return records.map((r) => txtChunks(r.data).join(""));
}

function stripDot(s: string): string {
  return s.replace(/\.+$/, "");
}

function inferProvider(mxHosts: string[]): string | null {
  for (const host of mxHosts) {
    const h = stripDot(host).toLowerCase();
    let best: [number, string] | null = null;
    for (const [suffix, pname] of MX_PROVIDERS) {
      if (
        (h === suffix || h.endsWith("." + suffix)) &&
        (best === null || suffix.length > best[0])
      ) {
        best = [suffix.length, pname];
      }
    }
    if (best) return best[1];
  }
  if (mxHosts.length) {
    const parts = stripDot(mxHosts[0]).toLowerCase().split(".");
    if (parts.length >= 2) {
      return "Self-hosted / other (" + parts.slice(-2).join(".") + ")";
    }
  }
  return null;
}

function parseSpf(records: string[]): Dict {
  const spfs = records.filter((r) => r.toLowerCase().startsWith("v=spf1"));
  if (!spfs.length) {
    return { present: false, record: null, policy: null, multiple: false };
  }
  const rec = spfs[0];
  let policy: string | null = null;
  for (const term of rec.split(/\s+/).filter(Boolean)) {
    const t = term.toLowerCase();
    if (["all", "+all", "-all", "~all", "?all"].includes(t)) {
      policy = t !== "all" ? t : "+all";
    } else if (t.startsWith("redirect=")) policy = policy || "redirect";
  }
  return {
    present: true,
    record: rec,
    policy: policy || "none",
    multiple: spfs.length > 1,
  };
}

function parseDmarc(records: string[]): Dict {
  const dm = records.filter((r) =>
    r.toLowerCase().replace(/ /g, "").startsWith("v=dmarc1")
  );
  if (!dm.length) {
    return {
      present: false,
      record: null,
      policy: null,
      subdomain_policy: null,
      pct: null,
      rua: [],
      ruf: [],
    };
  }
  const rec = dm[0];
  const tags: Record<string, string> = {};
  for (const part of rec.split(";")) {
    if (part.includes("=")) {
      const i = part.indexOf("=");
      tags[pyStrip(part.slice(0, i)).toLowerCase()] = pyStrip(
        part.slice(i + 1),
      );
    }
  }
  const rua = (tags.rua ?? "").split(",").map(pyStrip).filter(Boolean);
  const ruf = (tags.ruf ?? "").split(",").map(pyStrip).filter(Boolean);
  const pct = tags.pct;
  let pctVal: number | null;
  if (pct === undefined) pctVal = 100;
  else {
    const p = pyStrip(pct).replace(/_/g, "");
    pctVal = /^[+-]?\d+$/.test(p) ? parseInt(p, 10) : null;
  }
  return {
    present: true,
    record: rec,
    policy: (tags.p ?? "").toLowerCase() || null,
    subdomain_policy: (tags.sp ?? "").toLowerCase() || null,
    pct: pctVal,
    rua,
    ruf,
  };
}

function parseBimi(records: string[]): Dict {
  const bm = records.filter((r) =>
    r.toLowerCase().replace(/ /g, "").startsWith("v=bimi1")
  );
  return { present: bm.length > 0, record: bm.length ? bm[0] : null };
}

async function domainMailIntel(rawDomain: string): Promise<Dict> {
  const domain = rawDomain.replace(/^\.+|\.+$/g, "").toLowerCase();
  const [mxL, aL, aaaaL, txtL, dmarcL, bimiL] = await Promise.all([
    lookup(domain, "MX"),
    lookup(domain, "A"),
    lookup(domain, "AAAA"),
    lookup(domain, "TXT"),
    lookup("_dmarc." + domain, "TXT"),
    lookup("default._bimi." + domain, "TXT"),
  ]);
  const mxRecords: { priority: number; host: string }[] = [];
  let nullMx = false;
  if (mxL.status === "ok") {
    for (const r of mxL.records) {
      const mm = /^\s*(\d+)\s+(\S*)\s*$/.exec(r.data);
      if (!mm) continue;
      const host = stripDot(mm[2]).toLowerCase();
      if (host === "") {
        nullMx = true;
        continue;
      }
      mxRecords.push({ priority: parseInt(mm[1], 10), host });
    }
    mxRecords.sort((x, y) =>
      x.priority - y.priority ||
      (x.host < y.host ? -1 : x.host > y.host ? 1 : 0)
    );
  }
  const domainExists = !(mxL.status === "nxdomain" || aL.status === "nxdomain");
  const hasA = aL.status === "ok" || aaaaL.status === "ok";
  const dnsError = [mxL, aL, txtL].some((x) =>
    x.status === "timeout" || x.status === "error"
  );
  const spf = parseSpf(txtL.status === "ok" ? txtStrings(txtL.records) : []);
  const dmarc = parseDmarc(
    dmarcL.status === "ok" ? txtStrings(dmarcL.records) : [],
  );
  const bimi = parseBimi(
    bimiL.status === "ok" ? txtStrings(bimiL.records) : [],
  );
  return {
    domain_exists: domainExists,
    dns_error: dnsError,
    null_mx: nullMx,
    mx_records: mxRecords,
    has_mx: mxRecords.length > 0,
    has_a_record: hasA,
    mail_provider: inferProvider(mxRecords.map((m) => m.host)),
    spf,
    dmarc,
    bimi,
    cached: [mxL, aL, txtL, dmarcL].every((x) => x.cached),
  };
}

async function probeDkim(domain: string): Promise<Dict[]> {
  const results = await Promise.all(
    DKIM_SELECTORS.map((s) => lookup(s + "._domainkey." + domain, "TXT")),
  );
  const found: Dict[] = [];
  DKIM_SELECTORS.forEach((sel, i) => {
    const res = results[i];
    if (res.status !== "ok") return;
    const txts = txtStrings(res.records);
    const rec = txts.find((t) =>
      t.includes("p=") || t.toLowerCase().replace(/ /g, "").includes("v=dkim1")
    );
    if (rec === undefined) return;
    const revoked = rec.includes("p=") &&
      pyStrip(rec.split("p=").slice(1).join("p=").split(";")[0]) === "";
    found.push({
      selector: sel,
      record: [...rec].slice(0, 512).join(""),
      revoked,
    });
  });
  return found;
}

async function nsRecords(domain: string): Promise<string[]> {
  const res = await lookup(domain, "NS");
  if (res.status !== "ok") return [];
  return res.records.map((r) => stripDot(r.data).toLowerCase()).sort();
}

// ------------------------------------------------------------------ scoring
function spfPoints(spf: Dict): [number, string | null] {
  if (!spf.present) return [0, "No SPF record published"];
  const pol = spf.policy;
  if (pol === "-all") return [15, null];
  if (pol === "~all") return [12, null];
  if (pol === "redirect") return [10, null];
  if (pol === "?all") return [6, "SPF uses neutral '?all' policy"];
  if (pol === "+all") {
    return [
      0,
      "SPF uses '+all' which authorizes any sender (misconfiguration)",
    ];
  }
  return [8, "SPF record has no terminating 'all' mechanism"];
}

function scoreEmail(li: Dict, dns: Dict | null): [number, string, string[]] {
  const reasons: string[] = [];
  if (!li.syntax_valid) {
    return [
      0,
      "undeliverable",
      li.syntax_errors.map((e: string) => "Invalid email syntax: " + e),
    ];
  }
  if (li.disposable) {
    reasons.push(
      "Domain is a known disposable / temporary email provider" +
        (li.disposable_match === "heuristic" ? " (heuristic match)" : ""),
    );
  }
  if (li.role_account) {
    reasons.push(
      "Role-based address ('" + li.role + "') - shared mailbox, not a person",
    );
  }
  if (li.did_you_mean_domain) {
    reasons.push(
      "Possible domain typo - did you mean " + li.did_you_mean + "?",
    );
  }
  if (li.free_provider) reasons.push("Free consumer email provider");

  if (li.disposable) return [li.role_account ? 3 : 5, "disposable", reasons];

  if (dns === null) {
    let score = 70;
    if (li.did_you_mean_domain) score -= 35;
    if (li.role_account) score -= 15;
    reasons.push("DNS checks skipped (check_dns=false)");
    const verdict = (li.did_you_mean_domain || li.role_account)
      ? "risky"
      : "deliverable";
    return [Math.max(0, score), verdict, reasons];
  }

  if (dns.dns_error && !dns.has_mx && !dns.has_a_record) {
    reasons.push(
      "DNS lookup failed or timed out - could not confirm mail servers",
    );
    return [40, "risky", reasons];
  }
  const typo = Boolean(li.did_you_mean_domain);
  if (!dns.domain_exists) {
    reasons.push("Domain does not exist (NXDOMAIN)");
    return typo ? [10, "risky", reasons] : [0, "undeliverable", reasons];
  }
  if (dns.null_mx) {
    reasons.push("Domain publishes a null MX (RFC 7505) - it accepts no email");
    return typo ? [10, "risky", reasons] : [0, "undeliverable", reasons];
  }
  if (!dns.has_mx && !dns.has_a_record) {
    reasons.push("Domain has no MX records and no A/AAAA record");
    return typo ? [10, "risky", reasons] : [0, "undeliverable", reasons];
  }

  let score = 50;
  if (dns.has_mx) {
    score += 25;
    reasons.push(
      "Domain has " + dns.mx_records.length + " MX record(s)" +
        (dns.mail_provider ? " hosted by " + dns.mail_provider : ""),
    );
  } else {
    score += 5;
    reasons.push(
      "No MX records; mail would fall back to the domain's A/AAAA record (implicit MX)",
    );
  }
  const [pts, why] = spfPoints(dns.spf);
  score += pts;
  if (why) reasons.push(why);
  const dm = dns.dmarc;
  if (!dm.present) reasons.push("No DMARC record published");
  else if (dm.policy === "reject") score += 10;
  else if (dm.policy === "quarantine") score += 8;
  else if (dm.policy === "none") {
    score += 4;
    reasons.push("DMARC policy is 'none' (monitoring only)");
  } else score += 3;
  if (dns.bimi.present) score += 2;

  let risky = false;
  if (li.did_you_mean_domain) {
    score -= 40;
    risky = true;
  }
  if (li.role_account) {
    score -= 15;
    risky = true;
  }
  if (!dns.has_mx) risky = true;
  if (dns.spf.present && dns.spf.policy === "+all") risky = true;
  score = Math.max(0, Math.min(100, score));
  if (risky || score < 60) return [score, "risky", reasons];
  return [score, "deliverable", reasons];
}

async function verifyEmail(raw: string, checkDns = true): Promise<Dict> {
  const parsed = parseEmail(raw);
  const out: Dict = {
    email: parsed.email,
    normalized_email: parsed.normalized_email,
    local_part: parsed.local_part,
    domain: parsed.domain,
    syntax_valid: parsed.syntax_valid,
    syntax_errors: parsed.syntax_errors,
  };
  let disposable = false, role = false, free = false;
  let dmatch: string | null = null, rname: string | null = null;
  let suggestion: string | null = null;
  if (parsed.syntax_valid) {
    const domain = parsed.domain;
    [disposable, dmatch] = isDisposable(domain);
    [role, rname] = isRoleAccount(parsed.local_part);
    free = isFreeProvider(domain);
    suggestion = suggestDomain(domain);
    if (
      suggestion && Object.prototype.hasOwnProperty.call(KNOWN_TYPOS, domain)
    ) {
      disposable = false;
      dmatch = null;
    }
  }
  Object.assign(out, {
    disposable,
    disposable_match: dmatch,
    role_account: role,
    role: rname,
    free_provider: free,
    did_you_mean_domain: suggestion,
    did_you_mean: suggestion ? parsed.local_part + "@" + suggestion : null,
  });
  let dns: Dict | null = null;
  if (parsed.syntax_valid && checkDns) {
    dns = await domainMailIntel(parsed.domain);
  }
  const [score, verdict, reasons] = scoreEmail({ ...parsed, ...out }, dns);
  Object.assign(out, {
    dns_checked: dns !== null,
    domain_exists: dns ? dns.domain_exists : null,
    mx_records: dns ? dns.mx_records : [],
    has_mx: dns ? dns.has_mx : null,
    has_a_record: dns ? dns.has_a_record : null,
    mail_provider: dns ? dns.mail_provider : null,
    spf: dns ? dns.spf : null,
    dmarc: dns ? dns.dmarc : null,
    bimi: dns ? dns.bimi : null,
    score,
    verdict,
    safe_to_send: verdict === "deliverable",
    reasons,
  });
  delete out.role;
  return out;
}

// ------------------------------------------------------------------ domain audit
function grade(score: number): string {
  const table: [number, string][] = [
    [95, "A+"],
    [85, "A"],
    [75, "B"],
    [60, "C"],
    [45, "D"],
    [30, "E"],
  ];
  for (const [threshold, g] of table) {
    if (score >= threshold) return g;
  }
  return "F";
}

function dmarcGrade(dm: Dict): [string, number] {
  if (!dm.present) return ["F", 0];
  const pol = dm.policy;
  if (pol === "reject") return dm.rua.length ? ["A", 30] : ["A-", 27];
  if (pol === "quarantine") return ["B", 22];
  if (pol === "none") return ["D", 10];
  return ["E", 5];
}

async function auditDomain(domain: string): Promise<Dict> {
  const d = toAsciiDomain(domain) || domain.toLowerCase();
  const [intel, ns, dkim] = await Promise.all([
    domainMailIntel(d),
    nsRecords(d),
    probeDkim(d),
  ]);
  const recs: string[] = [];
  let score = 0;

  if (!intel.domain_exists) {
    return {
      domain: d,
      domain_exists: false,
      security_score: 0,
      security_grade: "F",
      mx_records: [],
      has_mx: false,
      mail_provider: null,
      spf: intel.spf,
      dmarc: intel.dmarc,
      bimi: intel.bimi,
      dkim_selectors_found: [],
      ns_records: ns,
      recommendations: ["Domain does not exist (NXDOMAIN)."],
    };
  }

  if (intel.has_mx) score += 20;
  else if (intel.null_mx) {
    recs.push(
      "Domain publishes a null MX (RFC 7505): it declares that it accepts no email.",
    );
  } else {
    recs.push(
      "Publish MX records pointing to your mail provider so mail is routed reliably.",
    );
    if (intel.has_a_record) score += 5;
  }

  const spf = intel.spf;
  let spfGrade: string;
  if (!spf.present) {
    spfGrade = "F";
    recs.push(
      "Add an SPF TXT record, e.g. 'v=spf1 include:<your-mail-provider> -all', to authorize your senders.",
    );
  } else {
    const table: Record<string, [string, number]> = {
      "-all": ["A", 25],
      "~all": ["B", 22],
      "redirect": ["B", 20],
      "?all": ["D", 10],
      "+all": ["F", 0],
    };
    let pts: number;
    [spfGrade, pts] = Object.prototype.hasOwnProperty.call(table, spf.policy)
      ? table[spf.policy]
      : ["C", 15];
    score += pts;
    if (spf.policy === "~all") {
      recs.push(
        "SPF uses softfail '~all'; consider '-all' once all legitimate senders are listed.",
      );
    } else if (spf.policy === "+all" || spf.policy === "?all") {
      recs.push(
        "SPF policy '" + spf.policy +
          "' offers no protection; change it to '-all' or '~all'.",
      );
    } else if (spf.policy === "none") {
      recs.push(
        "SPF record has no 'all' mechanism; add '-all' or '~all' at the end.",
      );
    }
    if (spf.multiple) {
      spfGrade = "F";
      recs.push(
        "Multiple SPF records found - RFC 7208 allows only one; merge them into a single record.",
      );
    }
  }

  const dm = intel.dmarc;
  let dmarcGradeStr: string;
  if (!dm.present) {
    dmarcGradeStr = "F";
    recs.push(
      "Publish a DMARC record at _dmarc." + d +
        ", starting with 'v=DMARC1; p=none; rua=mailto:dmarc@" + d + "'.",
    );
  } else {
    let pts: number;
    [dmarcGradeStr, pts] = dmarcGrade(dm);
    score += pts;
    if (dm.policy === "none") {
      recs.push(
        "DMARC policy is 'none' (monitoring only); move to 'quarantine' and then 'reject' after reviewing reports.",
      );
    } else if (dm.policy === "quarantine") {
      recs.push(
        "DMARC policy is 'quarantine'; consider moving to 'reject' for full spoofing protection.",
      );
    }
    if (!dm.rua.length) {
      recs.push(
        "Add a DMARC 'rua' address to receive aggregate authentication reports.",
      );
    }
    if (dm.pct !== null && dm.pct < 100) {
      recs.push(
        "DMARC pct=" + dm.pct +
          " applies the policy to only part of mail; raise it to 100.",
      );
    }
  }

  const activeDkim = dkim.filter((k) => !k.revoked);
  if (activeDkim.length) score += 20;
  else {
    recs.push(
      "No DKIM key found on common selectors (" +
        ["default", "google", "selector1", "selector2", "k1", "s1", "s2"].join(
          ", ",
        ) +
        "); enable DKIM signing at your mail provider.",
    );
  }

  if (intel.bimi.present) score += 5;
  else if (dm.policy === "quarantine" || dm.policy === "reject") {
    recs.push(
      "Optional: publish a BIMI record (default._bimi) with a VMC to show your brand logo in inboxes.",
    );
  }

  if (!ns.length) recs.push("No NS records found for this domain.");

  const [disposable] = isDisposable(d);
  if (disposable) recs.push("Domain is listed as a disposable email provider.");

  score = Math.max(0, Math.min(100, score));
  if (!recs.length) {
    recs.push(
      "Email authentication is well configured. Keep monitoring DMARC reports.",
    );
  }
  return {
    domain: d,
    domain_exists: true,
    dns_error: intel.dns_error,
    mx_records: intel.mx_records,
    has_mx: intel.has_mx,
    null_mx: intel.null_mx,
    has_a_record: intel.has_a_record,
    mail_provider: intel.mail_provider,
    free_provider: isFreeProvider(d),
    disposable,
    spf: { ...spf, grade: spfGrade },
    dmarc: {
      ...dm,
      grade: dmarcGradeStr,
      rua_reporting: Boolean(dm.rua.length),
    },
    dkim_selectors_found: dkim,
    dkim_detected: activeDkim.length > 0,
    bimi: intel.bimi,
    ns_records: ns,
    security_score: score,
    security_grade: grade(score),
    recommendations: recs,
  };
}

// ------------------------------------------------------------------ HTTP
const CORS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers":
    "Content-Type, Authorization, X-API-Key, X-RapidAPI-Proxy-Secret, X-RapidAPI-Key, X-RapidAPI-Host",
  "access-control-max-age": "86400",
};

function json(
  body: unknown,
  status = 200,
  extra: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...CORS, ...extra },
  });
}

class HttpError extends Error {
  constructor(public status: number, public detail: unknown) {
    super(typeof detail === "string" ? detail : "error");
  }
}

function envGet(name: string): string {
  try {
    return (((globalThis as any).__CF_ENV__ ?? {})[name] ?? "").trim();
  } catch {
    return "";
  }
}

function timingSafeEqual(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a), eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

function requireAuth(req: Request) {
  const proxySecret = envGet("RAPIDAPI_PROXY_SECRET"),
    apiKey = envGet("API_KEY");
  if (!proxySecret && !apiKey) return;
  const gotProxy = req.headers.get("x-rapidapi-proxy-secret") ?? "";
  const gotKey = req.headers.get("x-api-key") ?? "";
  if (!gotProxy && !gotKey) {
    throw new HttpError(
      401,
      "Missing credentials: send X-RapidAPI-Proxy-Secret or X-API-Key",
    );
  }
  if (proxySecret && gotProxy && timingSafeEqual(gotProxy, proxySecret)) return;
  if (apiKey && gotKey && timingSafeEqual(gotKey, apiKey)) return;
  throw new HttpError(403, "Invalid credentials");
}

function parseBool(v: unknown, loc: string[]): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") {
    if (v === 1) return true;
    if (v === 0) return false;
  }
  if (typeof v === "string") {
    const s = v.toLowerCase();
    if (["1", "true", "t", "yes", "y", "on"].includes(s)) return true;
    if (["0", "false", "f", "no", "n", "off"].includes(s)) return false;
  }
  throw new HttpError(422, [{
    type: "bool_parsing",
    loc,
    msg: "Input should be a valid boolean, unable to interpret input",
    input: v,
  }]);
}

async function readJsonBody(req: Request): Promise<any> {
  const text = await req.text();
  if (!text) {
    throw new HttpError(422, [{
      type: "missing",
      loc: ["body"],
      msg: "Field required",
      input: null,
    }]);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(422, [{
      type: "json_invalid",
      loc: ["body", 1],
      msg: "JSON decode error",
      input: {},
    }]);
  }
}

function requireField(body: any, field: string, type: "string" | "array") {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(422, [{
      type: "model_attributes_type",
      loc: ["body"],
      msg:
        "Input should be a valid dictionary or object to extract fields from",
      input: body,
    }]);
  }
  if (!(field in body)) {
    throw new HttpError(422, [{
      type: "missing",
      loc: ["body", field],
      msg: "Field required",
      input: body,
    }]);
  }
  const v = body[field];
  if (type === "string" && typeof v !== "string") {
    throw new HttpError(422, [{
      type: "string_type",
      loc: ["body", field],
      msg: "Input should be a valid string",
      input: v,
    }]);
  }
  if (
    type === "array" &&
    (!Array.isArray(v) || v.some((e: unknown) => typeof e !== "string"))
  ) {
    throw new HttpError(422, [{
      type: "list_type",
      loc: ["body", field],
      msg: "Input should be a valid list of strings",
      input: v,
    }]);
  }
  return v;
}

function round2(x: number): number {
  return Math.round(x * 100) / 100;
}

async function route(req: Request): Promise<Response> {
  const url = new URL(req.url);
  let path = url.pathname;
  if (path.length > 1) path = path.replace(/\/+$/, "") || "/";
  const method = req.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS });
  }

  if (path === "/health" && (method === "GET" || method === "HEAD")) {
    return json({ status: "ok", version: VERSION });
  }

  if (path === "/" && (method === "GET" || method === "HEAD")) {
    return json({
      service: "MailGuard API",
      name: "MailGuard - Email Verification & Domain Deliverability API",
      version: VERSION,
      status: "ok",
      description:
        "Email verification, disposable-email detection and domain deliverability intelligence - powered by pure DNS and a built-in database of " +
        DISPOSABLE_DOMAINS.size.toLocaleString("en-US") +
        " disposable domains.",
      disposable_domains_loaded: DISPOSABLE_DOMAINS.size,
      endpoints: [
        "GET /health",
        "GET /v1/verify?email=...",
        "POST /v1/verify",
        "POST /v1/verify/batch",
        "GET /v1/domain/{domain}",
        "GET /v1/stats",
        "GET /openapi.json",
      ],
    });
  }

  if (path === "/openapi.json" && method === "GET") return json(openApi());

  if (path === "/v1/verify" && method === "GET") {
    requireAuth(req);
    if (!url.searchParams.has("email")) {
      throw new HttpError(422, [{
        type: "missing",
        loc: ["query", "email"],
        msg: "Field required",
        input: null,
      }]);
    }
    const email = url.searchParams.get("email")!;
    if (cpLen(email) > 320) {
      throw new HttpError(422, [{
        type: "string_too_long",
        loc: ["query", "email"],
        msg: "String should have at most 320 characters",
        input: email,
      }]);
    }
    const checkDns = url.searchParams.has("check_dns")
      ? parseBool(url.searchParams.get("check_dns"), ["query", "check_dns"])
      : true;
    return json(await verifyEmail(email, checkDns));
  }

  if (path === "/v1/verify" && method === "POST") {
    requireAuth(req);
    const body = await readJsonBody(req);
    const email = requireField(body, "email", "string");
    const checkDns = "check_dns" in body && body.check_dns !== null
      ? parseBool(body.check_dns, ["body", "check_dns"])
      : true;
    if (cpLen(email) > 320) throw new HttpError(422, "email too long");
    return json(await verifyEmail(email, checkDns));
  }

  if (path === "/v1/verify/batch" && method === "POST") {
    requireAuth(req);
    const body = await readJsonBody(req);
    const emails: string[] = requireField(body, "emails", "array");
    const checkDns = "check_dns" in body && body.check_dns !== null
      ? parseBool(body.check_dns, ["body", "check_dns"])
      : true;
    if (!emails.length) {
      throw new HttpError(422, "emails must contain at least one address");
    }
    if (emails.length > BATCH_LIMIT) {
      throw new HttpError(
        422,
        "Maximum " + BATCH_LIMIT + " emails per batch request",
      );
    }
    const started = performance.now();
    const unique = new Map<string, Dict>();
    const todo = [...new Set(emails)];
    let idx = 0;
    const worker = async () => {
      while (idx < todo.length) {
        const e = todo[idx++];
        unique.set(e, await verifyEmail(e, checkDns));
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(BATCH_CONCURRENCY, todo.length) }, worker),
    );
    const results = emails.map((e) => unique.get(e)!);
    const summary: Dict = {
      total: results.length,
      deliverable: 0,
      risky: 0,
      disposable: 0,
      undeliverable: 0,
    };
    for (const r of results) summary[r.verdict] = (summary[r.verdict] ?? 0) + 1;
    return json({
      summary,
      unique_emails: unique.size,
      check_dns: checkDns,
      elapsed_ms: round2(performance.now() - started),
      results,
    });
  }

  if (path.startsWith("/v1/domain/") && method === "GET") {
    requireAuth(req);
    let domain = path.slice("/v1/domain/".length);
    try {
      domain = decodeURIComponent(domain);
    } catch { /* keep raw */ }
    const d = toAsciiDomain(domain);
    if (!d || !isValidDomain(d)) {
      throw new HttpError(422, "Invalid domain name");
    }
    return json(await auditDomain(d));
  }

  if (path === "/v1/stats" && method === "GET") {
    requireAuth(req);
    return json({
      version: VERSION,
      disposable_domains_loaded: DISPOSABLE_DOMAINS.size,
      dns_cache_entries: dnsCache.size,
      dns_cache_hits: stats.hits,
      dns_cache_misses: stats.misses,
    });
  }

  const known = [
    "/",
    "/health",
    "/openapi.json",
    "/v1/verify",
    "/v1/verify/batch",
    "/v1/stats",
  ];
  if (known.includes(path) || path.startsWith("/v1/domain/")) {
    return json({ detail: "Method Not Allowed" }, 405);
  }
  return json({ detail: "Not found" }, 404);
}

export async function handler(req: Request): Promise<Response> {
  try {
    return await route(req);
  } catch (e) {
    if (e instanceof HttpError) return json({ detail: e.detail }, e.status);
    console.error(e);
    return json({ detail: "Internal server error" }, 500);
  }
}

function openApi(): Dict {
  const ok = {
    description: "Successful Response",
    content: { "application/json": { schema: { type: "object" } } },
  };
  const err = {
    description: "Validation Error",
    content: { "application/json": { schema: { type: "object" } } },
  };
  const sec = [{ RapidAPIProxySecret: [] }, { ApiKeyAuth: [] }, {}];
  return {
    openapi: "3.0.3",
    info: {
      title: "MailGuard - Email Verification & Domain Deliverability API",
      version: VERSION,
      contact: { name: "MailGuard API" },
      license: { name: "Proprietary" },
    },
    servers: [{ url: "/", description: "Current host" }],
    paths: {
      "/health": {
        get: {
          tags: ["System"],
          summary: "Health check",
          responses: { "200": ok },
        },
      },
      "/v1/verify": {
        get: {
          tags: ["Verification"],
          summary: "Verify an email address (GET)",
          security: sec,
          parameters: [
            {
              name: "email",
              in: "query",
              required: true,
              schema: { type: "string", maxLength: 320 },
            },
            {
              name: "check_dns",
              in: "query",
              required: false,
              schema: { type: "boolean", default: true },
            },
          ],
          responses: { "200": ok, "422": err },
        },
        post: {
          tags: ["Verification"],
          summary: "Verify an email address (POST)",
          security: sec,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { "$ref": "#/components/schemas/VerifyRequest" },
                example: { email: "jane.doe@gmail.com" },
              },
            },
          },
          responses: { "200": ok, "422": err },
        },
      },
      "/v1/verify/batch": {
        post: {
          tags: ["Verification"],
          summary: "Verify up to 50 email addresses",
          security: sec,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { "$ref": "#/components/schemas/BatchRequest" },
                example: { emails: ["jane@gmail.com", "admin@example.com"] },
              },
            },
          },
          responses: { "200": ok, "422": err },
        },
      },
      "/v1/domain/{domain}": {
        get: {
          tags: ["Domain Audit"],
          summary: "Domain email security & deliverability audit",
          security: sec,
          parameters: [{
            name: "domain",
            in: "path",
            required: true,
            schema: { type: "string" },
          }],
          responses: { "200": ok, "422": err },
        },
      },
      "/v1/stats": {
        get: {
          tags: ["System"],
          summary: "Service statistics",
          security: sec,
          responses: { "200": ok },
        },
      },
    },
    components: {
      schemas: {
        VerifyRequest: {
          type: "object",
          required: ["email"],
          properties: {
            email: {
              type: "string",
              description: "Email address to verify",
              example: "jane.doe@gmail.com",
            },
            check_dns: {
              type: "boolean",
              default: true,
              description: "Perform live DNS lookups (MX, SPF, DMARC, BIMI)",
            },
          },
        },
        BatchRequest: {
          type: "object",
          required: ["emails"],
          properties: {
            emails: {
              type: "array",
              items: { type: "string" },
              description: "Up to 50 email addresses",
              example: ["jane@gmail.com", "admin@example.com"],
            },
            check_dns: {
              type: "boolean",
              default: true,
              description: "Perform live DNS lookups",
            },
          },
        },
      },
      securitySchemes: {
        RapidAPIProxySecret: {
          type: "apiKey",
          in: "header",
          name: "X-RapidAPI-Proxy-Secret",
        },
        ApiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" },
      },
    },
  };
}

export default {
  async fetch(request: Request, env: Record<string, string>): Promise<Response> {
    (globalThis as any).__CF_ENV__ = env ?? {};
    return handler(request);
  },
};
