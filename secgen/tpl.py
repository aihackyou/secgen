"""Template engine + default assets.

Placeholders look like {{name}} or {{name:arg}}.
  {{int:1-100}}  {{choice:a|b|c}}  {{hex:8}}  {{uuid}}
  {{ts_iso}} {{ts_syslog}} {{ts_date}} {{ts_time}} {{ts_epoch}} {{ts_epoch_ms}} {{ts_epoch_ns}}
  {{ts_pan}} {{ts_snare}} {{ts_cef}}
Anything else is looked up in the event context, then in the generic defaults.
"""
import re, random, uuid as _uuid, datetime as dt

PH = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z_0-9]*)(?::([^{}]*?))?\s*\}\}")
MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
DOW = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

DEFAULT_ASSETS = {
    "org": "Corp",
    "ad_domain": "CORP",
    "domain": "corp.example",
    "users": [
        {"name": n, "email": f"{n}@corp.example", "dept": d}
        for n, d in [("jsmith", "Finance"), ("mlopez", "Engineering"), ("akhan", "HR"), ("twilson", "Sales"),
                     ("rchen", "Engineering"), ("dnovak", "Legal"), ("lmartin", "Finance"), ("pgarcia", "IT"),
                     ("sbrown", "Marketing"), ("kito", "Engineering"), ("ejones", "Executive"), ("hali", "Support"),
                     ("cdubois", "Sales"), ("nrossi", "Finance"), ("vpatel", "Engineering"), ("owalker", "IT"),
                     ("ysato", "Marketing"), ("bmoreau", "Legal"), ("fnguyen", "Support"), ("gschmidt", "HR"),
                     ("tkowalski", "Engineering"), ("aibrahim", "Executive"), ("mfernandez", "Sales"), ("lthompson", "Finance")]
    ],
    "hosts": [
        {"name": f"WKS-{i:02d}", "ip": f"10.20.{1 + i // 6}.{10 + i}", "os": o}
        for i, o in enumerate(["Windows 11", "Windows 11", "Windows 10", "macOS 15", "Windows 11", "Ubuntu 24.04"] * 2)
    ],
    "servers": [
        {"name": "DC01", "ip": "10.20.0.10", "role": "dc"}, {"name": "DC02", "ip": "10.20.0.11", "role": "dc"},
        {"name": "FS01", "ip": "10.20.0.20", "role": "file"}, {"name": "SQL01", "ip": "10.20.0.30", "role": "db"},
        {"name": "WEB01", "ip": "10.20.0.40", "role": "web"}, {"name": "DNS01", "ip": "10.20.0.53", "role": "dns"},
        {"name": "ERP01", "ip": "10.20.0.60", "role": "app"},
    ],
    "attacker_ips": ["203.0.113.14", "203.0.113.77", "198.51.100.23", "198.51.100.99", "192.0.2.45", "192.0.2.201"],
    "external_ips": ["93.184.216.34", "151.101.1.69", "104.18.32.7", "142.250.80.46", "52.96.108.2", "13.107.42.14"],
    "bad_domains": ["login-micros0ft-secure.test", "invoice-portal-update.test", "cdn-static-sync.test",
                    "update-service-check.test", "docs-share-secure.test"],
    "ai_apps": [
        {"name": "ChatGPT", "domain": "chatgpt.com", "fg": "OpenAI.ChatGPT", "uc": "Conversational Assistant"},
        {"name": "Claude", "domain": "claude.ai", "fg": "Anthropic.Claude", "uc": "Conversational Assistant"},
        {"name": "Google Gemini", "domain": "gemini.google.com", "fg": "Google.Gemini", "uc": "Conversational Assistant"},
        {"name": "Perplexity", "domain": "perplexity.ai", "fg": "Perplexity.AI", "uc": "Enterprise Search"},
        {"name": "DeepSeek", "domain": "chat.deepseek.com", "fg": "DeepSeek", "uc": "Conversational Assistant"},
        {"name": "Microsoft Copilot", "domain": "copilot.microsoft.com", "fg": "Microsoft.Copilot", "uc": "Productivity Assistant"},
        {"name": "Azure OpenAI", "domain": "openai.azure.com", "fg": "Microsoft.Azure.AI", "uc": "Productivity Assistant"},
        {"name": "Azure AI Search", "domain": "search.windows.net", "fg": "Microsoft.Azure.AI.Search", "uc": "Enterprise Search"},
        {"name": "GitHub Copilot", "domain": "copilot.github.com", "fg": "GitHub.Copilot", "uc": "Productivity Assistant"},
        {"name": "Character.AI", "domain": "character.ai", "fg": "Character.AI", "uc": "Conversational Assistant"},
        {"name": "Hugging Face", "domain": "huggingface.co", "fg": "Hugging.Face", "uc": "Productivity Assistant"},
    ],
    "geos": [
        {"country": "United States", "cc": "US", "city": "New York", "lat": 40.71, "lon": -74.0, "ip": "198.51.100.20"},
        {"country": "Germany", "cc": "DE", "city": "Frankfurt", "lat": 50.11, "lon": 8.68, "ip": "203.0.113.50"},
        {"country": "Brazil", "cc": "BR", "city": "Sao Paulo", "lat": -23.55, "lon": -46.63, "ip": "192.0.2.80"},
        {"country": "Singapore", "cc": "SG", "city": "Singapore", "lat": 1.35, "lon": 103.82, "ip": "198.51.100.140"},
        {"country": "Russia", "cc": "RU", "city": "Moscow", "lat": 55.75, "lon": 37.61, "ip": "203.0.113.200"},
        {"country": "Japan", "cc": "JP", "city": "Tokyo", "lat": 35.68, "lon": 139.69, "ip": "192.0.2.150"},
    ],
}

SUBJECTS = ["Invoice overdue - action required", "Updated payroll schedule", "Shared document: Q4 budget",
            "Password expires today", "DHL delivery notice", "Wire transfer request", "Voicemail from +1 555 0100",
            "Your mailbox is almost full"]
FILES = ["Q4_Financials.xlsx", "customer_list.csv", "source_dump.zip", "payroll_2026.xlsx", "roadmap.pptx",
         "contracts.zip", "hr_records.xlsx", "pricing_model.xlsx"]


class Ctx(dict):
    pass


def clean(v):
    return str(v).replace("\\", "/").replace('"', "'").replace("\n", " ").replace("\r", " ")


def _ts(name, t):
    if name == "ts_syslog": return f"{MON[t.month-1]} {t.day:2d} {t:%H:%M:%S}"
    if name == "ts_iso": return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond//1000:03d}Z"
    if name == "ts_iso_s": return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    if name == "ts_date": return t.strftime("%Y-%m-%d")
    if name == "ts_time": return t.strftime("%H:%M:%S")
    if name == "ts_epoch": return str(int(t.timestamp()))
    if name == "ts_epoch_ms": return str(int(t.timestamp() * 1000))
    if name == "ts_epoch_ns": return str(int(t.timestamp() * 1e9))
    if name == "ts_pan": return t.strftime("%Y/%m/%d %H:%M:%S")
    if name == "ts_snare": return f"{DOW[t.weekday()]} {MON[t.month-1]} {t.day:02d} {t:%H:%M:%S %Y}"
    if name == "ts_edr": return f"{t.day:02d}-{MON[t.month-1]}-{t.year}, {t:%H:%M:%S}"
    if name == "ts_cef": return f"{MON[t.month-1]} {t.day:02d} {t.year} {t:%H:%M:%S}"
    return None


def rand_ip(r, internal=True):
    return f"10.20.{r.randint(1,8)}.{r.randint(10,250)}" if internal else f"{r.choice([34,52,104,151,172,185])}.{r.randint(1,254)}.{r.randint(1,254)}.{r.randint(1,254)}"


def defaults(A, r):
    u = r.choice(A["users"]); h = r.choice(A["hosts"]); ai = r.choice(A["ai_apps"]); g = r.choice(A["geos"])
    dc = [s for s in A["servers"] if s.get("role") == "dc"] or A["servers"]
    return {
        "src_ip": lambda: h["ip"], "dst_ip": lambda: r.choice(A["external_ips"]), "src_port": lambda: r.randint(32768, 65000),
        "dst_port": lambda: r.choice([443, 443, 443, 80, 8443]), "session": lambda: r.randint(100000, 9999999),
        "bytes": lambda: r.randint(300, 80000), "rbytes": lambda: r.randint(1000, 900000), "pkts": lambda: r.randint(4, 400),
        "country": lambda: g["country"], "cc": lambda: g["cc"], "city": lambda: g["city"], "lat": lambda: g["lat"], "lon": lambda: g["lon"],
        "user": lambda: u["name"], "user2": lambda: r.choice(A["users"])["name"], "email_to": lambda: u["email"],
        "email_from": lambda: f"{r.choice(['noreply','billing','hr','it-support'])}@{r.choice(['vendor-mail.example','partner.example'])}",
        "subject": lambda: r.choice(SUBJECTS), "dept": lambda: u["dept"], "os": lambda: h["os"], "host": lambda: h["name"],
        "dst_host": lambda: r.choice(A["servers"])["name"], "domain": lambda: r.choice(["www.example.com", "cdn.jsdelivr.net", "outlook.office365.com", "github.com", "login.microsoftonline.com", "slack.com"]),
        "url": lambda: "https://" + r.choice(["www.example.com", "github.com", "docs.example.org"]) + "/" + r.choice(["index.html", "login", "download"]),
        "path": lambda: r.choice(["index.html", "login", "download", "api/v1/items"]), "file": lambda: r.choice(FILES),
        "sha256": lambda: "%064x" % r.getrandbits(256), "md5": lambda: "%032x" % r.getrandbits(128),
        "ai_app": lambda: ai["name"], "ai_domain": lambda: ai["domain"], "ai_fg": lambda: ai["fg"], "ai_uc": lambda: ai["uc"],
        "attack": lambda: r.choice(["Novell.NetBasic.Scripting.Server.Directory.Traversal", "Web.Server.Password.Files.Access", "Bash.Function.Definitions.Remote.Code.Execution", "Apache.Struts.2.REST.Plugin.Remote.Code.Execution", "Apache.Struts.2.DefaultActionMapper.Remote.Command.Execution", "Apache.Struts.2.ParametersInterceptor.Remote.Command.Execution", "HTTP.URI.Script.XSS", "Apache.Struts.2.OGNL.Script.Injection", "Php.Exe.Disclosure", "Adobe.XML.Entity.Injection", "HTTP.URI.SQL.Injection"]), "attackid": lambda: r.randint(10000, 60000), "dos_attack": lambda: "tcp_syn_flood",
        "dc": lambda: r.choice(dc)["name"], "ad_domain": lambda: A.get("ad_domain", "CORP"), "org": lambda: A.get("org", "Corp"), "org_domain": lambda: A.get("domain", "corp.example"),
        "logon_type": lambda: 3, "data_class": lambda: "Confidential", "ztna_app": lambda: r.choice(["hr-portal", "finance-erp", "git", "wiki"]),
        "ztna_tag": lambda: "Corporate-Managed", "sid": lambda: "%s%s" % (r.choice("abcdefgh"), "%012x" % r.getrandbits(48)),
        "ext_ip": lambda: r.choice(A["external_ips"]), "ip": lambda: r.choice(A["external_ips"]),
        "ip2": lambda: r.choice(A["external_ips"]), "ip3": lambda: r.choice(A["external_ips"]), "email_from2": lambda: u["email"],
        "proc": lambda: "powershell.exe", "cmd": lambda: "powershell.exe -nop -w hidden", "dev_name": lambda: "DEVICE", "serial": lambda: "SN0000000001",
        "uuid": lambda: str(_uuid.UUID(int=r.getrandbits(128), version=4)), "mail_gw": lambda: "mail.partner.example",
        "title": lambda: "", "severity": lambda: "medium", "message": lambda: "",
    }


def render(template, ctx, A, r, t, devmeta=None):
    """Render a template. ctx wins over devmeta wins over defaults."""
    dflt = defaults(A, r)
    cache = {}
    if "user" in ctx and "email_to" not in ctx: ctx = dict(ctx, email_to="%s@%s" % (ctx["user"], A.get("domain", "corp.example")))
    meta = devmeta or {}
    if "ai_app" in ctx and "ai_fg" not in ctx:
        hit = next((x for x in A["ai_apps"] if x["name"] == ctx["ai_app"]), None)
        if hit: ctx = dict(ctx, ai_fg=hit["fg"], ai_uc=hit["uc"])

    def sub(m):
        name, arg = m.group(1), m.group(2)
        if name.startswith("ts_"):
            v = _ts(name, ctx.get("ts", t))
            return v if v is not None else m.group(0)
        if name == "int":
            a, b = (arg or "0-100").split("-"); return str(r.randint(int(a), int(b)))
        if name == "choice": return clean(r.choice((arg or "").split("|")))
        if name == "hex": return "".join(r.choice("0123456789abcdef") for _ in range(int(arg or 8)))
        if name == "uuid" and "uuid" not in ctx: return dflt["uuid"]()
        if name in cache: return cache[name]
        if name in ctx: v = ctx[name]
        elif name in meta: v = meta[name]
        elif name in dflt: v = dflt[name]()
        else: v = ""
        v = clean(v); cache[name] = v
        return v

    return PH.sub(sub, template)
