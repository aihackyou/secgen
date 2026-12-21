#!/usr/bin/env python3
"""SecGen - security event generator for FortiSIEM / FortiAnalyzer / FortiSOAR lab use.
Run:  python3 app.py [--host 127.0.0.1] [--port 8088]
"""
import os, sys, json, re, argparse, random, datetime as dt, urllib.parse, mimetypes
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from secgen import store, tpl, runner, custom, pcapkit
from secgen.scenarios import INFO
from secgen.senders import test_target

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PCAPS = os.path.join(store.DATA, "pcaps"); pcapkit.PCAP_DIR = PCAPS
SAFE = re.compile(r"[^A-Za-z0-9._-]")


def pcap_list():
    out = []
    for n in sorted(os.listdir(PCAPS)):
        p = os.path.join(PCAPS, n)
        if os.path.isfile(p):
            try: i = pcapkit.info(p)
            except Exception as e: i = {"error": str(e)}
            out.append(dict(name=n, size=os.path.getsize(p), **i))
    return out


def scen_info():
    from secgen.scenarios import SCEN
    A = store.assets(); out = []
    for k, v in INFO.items():
        try: dur = max(x["off"] for x in SCEN[k](A, random.Random(1)))
        except Exception: dur = 0
        out.append(dict(v, duration=dur))
    return out


def summary(cat):
    return {k: dict(id=k, vendor=v["vendor"], product=v["product"], category=v.get("category", ""), fmt=v["fmt"], mode=v["mode"], builtin=v.get("builtin", False),
                    benign=v["benign"], edited=v.get("edited", []), events=[dict(name=n, sev=s) for n, (s, _) in v["events"].items()]) for k, v in cat.items()}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    def send(self, obj, code=200, ctype="application/json", extra=None):
        body = obj if isinstance(obj, bytes) else (obj if isinstance(obj, str) else json.dumps(obj)).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def json(self):
        b = self.body(); return json.loads(b) if b else {}

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query); p = u.path
        try:
            if p == "/api/state":
                cat = store.catalog()
                return self.send(dict(targets=store.targets(), assets=store.assets(), devices=summary(cat), scenarios=scen_info(),
                                      pcap_kinds=pcapkit.KINDS, ifaces=pcapkit.ifaces(), pcaps=pcap_list(), root=(os.geteuid() == 0 if hasattr(os, "geteuid") else False)))
            if p == "/api/device":
                d = store.catalog()[q["id"][0]]
                return self.send(dict(id=d["id"], vendor=d["vendor"], product=d["product"], fmt=d["fmt"], builtin=d.get("builtin", False), tag=d.get("tag"),
                                      events=[dict(name=n, sev=s, template=t, edited=n in d.get("edited", [])) for n, (s, t) in d["events"].items()]))
            if p == "/api/job":
                j = runner.CURRENT["job"]; return self.send(j.st if j else {"status": "idle"})
            if p == "/api/pcap/status":
                j = pcapkit.CUR["job"]; return self.send(j.st if j else {"status": "idle"})
            if p == "/api/pcap/download":
                n = SAFE.sub("_", q["name"][0]); data = open(os.path.join(PCAPS, n), "rb").read()
                return self.send(data, ctype="application/vnd.tcpdump.pcap", extra={"Content-Disposition": 'attachment; filename="%s"' % n})
            # static
            f = "index.html" if p in ("/", "") else p.lstrip("/")
            fp = os.path.normpath(os.path.join(STATIC, f))
            if not fp.startswith(STATIC) or not os.path.isfile(fp): return self.send({"error": "not found"}, 404)
            return self.send(open(fp, "rb").read(), ctype=mimetypes.guess_type(fp)[0] or "application/octet-stream")
        except Exception as e:
            return self.send({"error": str(e)}, 500)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path); p = u.path; q = urllib.parse.parse_qs(u.query)
        try:
            if p == "/api/pcap/upload":
                n = SAFE.sub("_", os.path.basename(q.get("name", ["upload.pcap"])[0])) or "upload.pcap"
                data = self.body()
                if len(data) > 300 * 1024 * 1024: return self.send({"error": "file too large"}, 413)
                path = os.path.join(PCAPS, n); open(path, "wb").write(data)
                try: pcapkit.info(path)
                except Exception as e: os.remove(path); return self.send({"error": str(e)}, 400)
                return self.send({"ok": True, "name": n})
            d = self.json()
            if p == "/api/targets": store.save("targets.json", d["targets"]); return self.send({"ok": True})
            if p == "/api/assets": store.save("assets.json", d["assets"]); return self.send({"ok": True})
            if p == "/api/assets/reset":
                try: os.remove(os.path.join(store.DATA, "assets.json"))
                except OSError: pass
                return self.send({"ok": True, "assets": store.assets()})
            if p == "/api/targets/test":
                t = next(x for x in d["targets"] if x["id"] == d["id"]); return self.send(test_target(t, d["kind"]))
            if p == "/api/preview": return self.send(runner.preview(d["job"], int(d.get("n", 40))))
            if p == "/api/export": return self.send(runner.export(d["job"]), ctype="text/plain; charset=utf-8", extra={"Content-Disposition": 'attachment; filename="secgen-events.log"'})
            if p == "/api/run": runner.start(d["job"]); return self.send({"ok": True})
            if p == "/api/job/pause": runner.CURRENT["job"].resume.clear(); return self.send({"ok": True})
            if p == "/api/job/resume": runner.CURRENT["job"].resume.set(); return self.send({"ok": True})
            if p == "/api/job/stop":
                j = runner.CURRENT["job"]
                if j: j.stop.set(); j.resume.set()
                return self.send({"ok": True})
            if p == "/api/override":
                ov = store.overrides(); ov.setdefault(d["dev"], {})
                if d.get("reset"): ov[d["dev"]].pop(d["event"], None)
                else: ov[d["dev"]][d["event"]] = d["template"]
                store.save("overrides.json", ov); return self.send({"ok": True})
            if p == "/api/render":
                cat = store.catalog(); dv = cat.get(d.get("dev")); r = random.Random(); now = dt.datetime.now(dt.timezone.utc)
                t = d.get("template") or dv["events"][d["event"]][1]
                return self.send({"out": tpl.render(t, {"ts": now}, store.assets(), r, now, dv["meta"] if dv else {"dev_name": "device", "serial": "SN0001"})})
            if p == "/api/custom/analyze": return self.send(custom.analyze(d["sample"], d.get("format")))
            if p == "/api/custom/save":
                cid = custom.save_event(d.get("id"), d["vendor"], d["product"], d.get("log_type", "syslog"), d.get("format", "text"), d.get("tag"), d["event"],
                                        d.get("sev", "medium"), d["template"], d.get("category", "Custom"), d.get("benign", True))
                return self.send({"ok": True, "id": cid})
            if p == "/api/custom/delete": custom.delete(d["id"], d.get("event")); return self.send({"ok": True})
            if p == "/api/pcap/generate":
                n = SAFE.sub("_", d.get("name") or "gen-%s.pcap" % d["kind"]);
                if not n.endswith((".pcap", ".cap")): n += ".pcap"
                k = pcapkit.generate(d["kind"], os.path.join(PCAPS, n), d.get("src", "10.20.1.15"), d.get("dst", "203.0.113.77"), int(d.get("count") or 0), float(d.get("interval") or 30), domain=d.get("domain") or "cdn-static-sync.test")
                return self.send({"ok": True, "name": n, "packets": k})
            if p == "/api/pcap/delete": os.remove(os.path.join(PCAPS, SAFE.sub("_", d["name"]))); return self.send({"ok": True})
            if p == "/api/pcap/replay":
                j = pcapkit.CUR["job"]
                if j and j.th.is_alive(): return self.send({"error": "A replay is already running"}, 409)
                ipmap = {}
                for line in (d.get("ipmap") or "").splitlines():
                    m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s*(?:->|=|,|\s)\s*(\d+\.\d+\.\d+\.\d+)", line)
                    if m: ipmap[m.group(1)] = m.group(2)
                j = pcapkit.Replay(os.path.join(PCAPS, SAFE.sub("_", d["name"])), d["iface"], d.get("speed", 1), d.get("loops", 1), d.get("pps", 0), ipmap, d.get("smac"), d.get("dmac"))
                pcapkit.CUR["job"] = j; j.th.start(); return self.send({"ok": True})
            if p == "/api/pcap/stop":
                j = pcapkit.CUR["job"]
                if j: j.stop.set()
                return self.send({"ok": True})
            return self.send({"error": "not found"}, 404)
        except RuntimeError as e:
            return self.send({"error": str(e)}, 409)
        except Exception as e:
            return self.send({"error": "%s: %s" % (type(e).__name__, e)}, 500)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("SECGEN_HOST", "127.0.0.1")); ap.add_argument("--port", type=int, default=int(os.environ.get("SECGEN_PORT", "8088")))
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), H)
    print("SecGen listening on http://%s:%d  (data: %s)" % (a.host, a.port, store.DATA))
    if a.host not in ("127.0.0.1", "localhost"): print("WARNING: no authentication - expose only on a trusted lab network.")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass


if __name__ == "__main__":
    main()
