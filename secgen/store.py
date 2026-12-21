"""JSON persistence for settings (targets, assets, template overrides, custom devices)."""
import json, os, threading, copy
from . import tpl, devices

DATA = os.environ.get("SECGEN_DATA", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"))
os.makedirs(os.path.join(DATA, "pcaps"), exist_ok=True)
_lock = threading.Lock()

SOAR_BODY = ('{"name":"{{title}}","description":"{{description}}","severity":"{{severity}}","source":"SecGen",'
             '"sourceIp":"{{src_ip}}","destinationIp":"{{dst_ip}}","type":"{{category}}","scenario":"{{scenario}}",'
             '"mitre":"{{mitre}}","device":"{{device}}"}')

DEFAULT_TARGETS = [
    {"id": "fortisiem", "name": "FortiSIEM", "type": "fortisiem", "enabled": True, "host": "192.168.1.10",
     "syslog": {"proto": "udp", "port": 514, "tls_verify": False},
     "api": {"scheme": "https", "port": 443, "path": "/api/events", "auth_header": "Authorization", "auth_value": "", "verify": False, "body": ""}},
    {"id": "fortianalyzer", "name": "FortiAnalyzer", "type": "fortianalyzer", "enabled": True, "host": "192.168.1.20",
     "syslog": {"proto": "udp", "port": 514, "tls_verify": False},
     "api": {"scheme": "https", "port": 443, "path": "/api/events", "auth_header": "Authorization", "auth_value": "", "verify": False, "body": ""}},
    {"id": "fortisoar", "name": "FortiSOAR", "type": "fortisoar", "enabled": True, "host": "192.168.1.30",
     "syslog": {"proto": "udp", "port": 514, "tls_verify": False},
     "api": {"scheme": "https", "port": 443, "path": "/api/3/alerts", "auth_header": "Authorization", "auth_value": "Bearer <token>", "verify": False, "body": SOAR_BODY}},
]


def _path(n): return os.path.join(DATA, n)


def load(name, default):
    try:
        with open(_path(name)) as f: return json.load(f)
    except Exception:
        return copy.deepcopy(default)


def save(name, obj):
    with _lock:
        tmp = _path(name) + ".tmp"
        with open(tmp, "w") as f: json.dump(obj, f, indent=1)
        os.replace(tmp, _path(name))


def targets(): return load("targets.json", DEFAULT_TARGETS)
def assets(): return load("assets.json", tpl.DEFAULT_ASSETS)
def overrides(): return load("overrides.json", {})
def custom(): return load("custom_devices.json", {})


def catalog():
    """Built-in devices (with user template overrides applied) + custom devices."""
    cat = devices.builtin(); ov = overrides()
    for did, evs in ov.items():
        if did in cat:
            for en, t in evs.items():
                if en in cat[did]["events"]:
                    sev = cat[did]["events"][en][0]; cat[did]["events"][en] = (sev, t); cat[did].setdefault("edited", []).append(en)
    for cid, c in custom().items():
        c = dict(c); c["builtin"] = False; c["id"] = cid
        c["events"] = {k: (v.get("sev", "medium"), v["template"]) for k, v in c.get("events", {}).items()}
        c.setdefault("benign", [k for k, v in c.get("events", {}).items() if v[0] in ("low",)] or list(c["events"].keys()))
        c.setdefault("meta", {"dev_name": c.get("product", "custom"), "serial": "CUSTOM0001"})
        cat[cid] = c
    return cat
