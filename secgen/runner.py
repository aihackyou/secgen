"""Event planning, rendering and delivery."""
import random, threading, time, json, datetime as dt
from . import tpl, store
from .scenarios import SCEN, INFO
from .senders import Sender

MAX_EVENTS = 2_000_000
PRI = {"low": 134, "medium": 132, "high": 131, "critical": 130}


class Ev:
    __slots__ = ("ts", "dev", "ev", "ctx", "scen", "title", "mitre", "alert", "sev")

    def __init__(self, ts, dev, ev, ctx, scen="", title="", mitre="", alert=False, sev=None):
        self.ts, self.dev, self.ev, self.ctx, self.scen, self.title, self.mitre, self.alert, self.sev = ts, dev, ev, ctx, scen, title, mitre, alert, sev


def plan(job, A, cat, r):
    now = dt.datetime.now(dt.timezone.utc)
    window = max(1, int(job.get("window_minutes", 60))) * 60
    evs, warn = [], []
    for sid, n in (job.get("scenarios") or {}).items():
        if sid not in SCEN: continue
        for _ in range(int(n or 0)):
            steps = SCEN[sid](A, r)
            dur = max(s["off"] for s in steps)
            t0 = now - dt.timedelta(seconds=dur + r.random() * max(0, window - dur))
            for s in steps:
                d = cat.get(s["dev"])
                if not d or s["ev"] not in d["events"]:
                    warn.append("%s: missing %s/%s" % (sid, s["dev"], s["ev"])); continue
                ts = t0 + dt.timedelta(seconds=s["off"] + r.random())
                if ts > now: ts = now - dt.timedelta(milliseconds=r.randint(0, 900))
                evs.append(Ev(ts, s["dev"], s["ev"], s["ctx"], sid, s["title"], s["mitre"], s["alert"], s["sev"]))
    for did, q in (job.get("streams") or {}).items():
        d = cat.get(did)
        if not d: continue
        pool = [e for e in d["benign"] if e in d["events"]] or list(d["events"])
        for _ in range(int(q or 0)):
            ev = r.choice(pool)
            evs.append(Ev(now - dt.timedelta(seconds=r.random() * window), did, ev, {}, "stream", ev))
    nz = int(job.get("noise", 0) or 0)
    if nz:
        nd = [i for i in (job.get("noise_devices") or [k for k, v in cat.items() if v["benign"]]) if i in cat]
        for _ in range(nz):
            did = r.choice(nd); d = cat[did]
            pool = [e for e in d["benign"] if e in d["events"]] or list(d["events"])
            ev = r.choice(pool)
            evs.append(Ev(now - dt.timedelta(seconds=r.random() * window), did, ev, {}, "noise", ev))
    # "twin" devices: the same event in a second wire format (e.g. CrowdStrike JSON for FortiSIEM + CEF for FortiAnalyzer).
    # The twin never raises its own FortiSOAR alert, so each detection still opens only one.
    for e in list(evs):
        tw = (cat.get(e.dev) or {}).get("twin")
        if tw and tw in cat and e.ev in cat[tw]["events"]:
            evs.append(Ev(e.ts, tw, e.ev, e.ctx, e.scen, e.title, e.mitre, False, e.sev))
    evs.sort(key=lambda e: e.ts)
    return evs[:MAX_EVENTS], warn


def render_event(e, cat, A, r):
    d = cat[e.dev]; sev, t = d["events"][e.ev]
    ctx = dict(e.ctx); ctx["ts"] = e.ts
    raw = tpl.render(t, ctx, A, r, e.ts, d["meta"])
    return raw, (e.sev or sev), ctx, d


def wire_syslog(raw, d, e, sev, ctx):
    if raw.startswith("<"): return raw
    host = d["meta"].get("dev_name", "secgen")
    return "<%d>%s %s %s: %s" % (PRI.get(sev, 134), tpl._ts("ts_syslog", e.ts), host, d.get("tag", "secgen"), raw)


def wire_api(raw, d):
    if d.get("fmt") == "json": return raw
    return json.dumps({"device": d["product"], "vendor": d["vendor"], "message": raw})


def fill(template, vals):
    return tpl.PH.sub(lambda m: str(vals.get(m.group(1), "")).replace("\\", "/").replace('"', "'").replace("\n", " "), template)


def soar_body(target, e, sev, ctx, d, raw):
    cat_ = d.get("category", "")
    vals = dict(title=e.title or e.ev, description="%s (%s / %s). %s" % (e.title or e.ev, d["vendor"], d["product"], ("ATT&CK: " + e.mitre) if e.mitre else ""),
                severity=sev, src_ip=ctx.get("src_ip") or ctx.get("ext_ip", ""), dst_ip=ctx.get("dst_ip", ""), category=cat_, scenario=INFO.get(e.scen, {}).get("name", e.scen),
                mitre=e.mitre, device="%s %s" % (d["vendor"], d["product"]), user=ctx.get("user", ""), host=ctx.get("host", ""), raw=raw[:500])
    return fill(target["api"].get("body") or store.SOAR_BODY, vals)


def preview(job, n=40):
    A, cat = store.assets(), store.catalog()
    r = random.Random(job.get("seed"))
    evs, warn = plan(job, A, cat, r)
    if job.get("timeline"):  # compact plan for the UI timeline (nothing is rendered)
        step = max(1, -(-len(evs) // 6000)); out = []
        for e in evs[::step]:
            out.append([round(e.ts.timestamp(), 2), e.scen, e.sev or cat[e.dev]["events"][e.ev][0], 1 if e.alert else 0,
                        "%s %s" % (cat[e.dev]["vendor"], cat[e.dev]["product"]), e.ev, e.title])
        return dict(total=len(evs), alerts=sum(1 for e in evs if e.alert), step=step, t0=evs[0].ts.timestamp() if evs else 0,
                    t1=evs[-1].ts.timestamp() if evs else 0, warnings=warn[:10], events=out)
    out = []
    for e in evs[:n] if not job.get("preview_sample") else r.sample(evs, min(n, len(evs))):
        raw, sev, ctx, d = render_event(e, cat, A, r)
        rt = (job.get("routes") or {}).get(e.dev, {}); mode = rt.get("mode") or d["mode"]
        wire = wire_syslog(raw, d, e, sev, ctx) if mode in ("syslog", "both") else wire_api(raw, d)
        out.append(dict(ts=e.ts.isoformat(), device="%s %s" % (d["vendor"], d["product"]), dev=e.dev, event=e.ev, scenario=e.scen, title=e.title,
                        mitre=e.mitre, alert=e.alert, severity=sev, mode=mode, wire=wire))
    return dict(total=len(evs), warnings=warn[:10], events=out)


def export(job, fmt="log", limit=200000):
    A, cat = store.assets(), store.catalog(); r = random.Random(job.get("seed"))
    evs, _ = plan(job, A, cat, r); lines = []
    for e in evs[:limit]:
        raw, sev, ctx, d = render_event(e, cat, A, r)
        rt = (job.get("routes") or {}).get(e.dev, {}); mode = rt.get("mode") or d["mode"]
        lines.append(wire_syslog(raw, d, e, sev, ctx) if mode in ("syslog", "both") else wire_api(raw, d))
    return "\n".join(lines) + "\n"


class Job:
    def __init__(self, spec):
        self.spec = spec
        self.stop = threading.Event(); self.resume = threading.Event(); self.resume.set()
        self.st = dict(status="starting", total=0, sent=0, failed=0, soar=0, by_dev={}, by_target={}, errors=[], started=time.time(), ended=None, warnings=[], rate=0)
        self.th = threading.Thread(target=self.run, daemon=True)

    def err(self, m):
        e = self.st["errors"]
        if m not in e[-5:]: e.append(m)
        del e[:-15]

    def bump(self, tid, ok):
        b = self.st["by_target"].setdefault(tid, {"ok": 0, "fail": 0}); b["ok" if ok else "fail"] += 1

    def run(self):
        try:
            A, cat = store.assets(), store.catalog(); tg = [t for t in store.targets() if t.get("enabled")]
            tmap = {t["id"]: t for t in tg}; r = random.Random(self.spec.get("seed"))
            evs, warn = plan(self.spec, A, cat, r); self.st["warnings"] = warn[:10]; self.st["total"] = len(evs)
            snd = Sender(tg); routes = self.spec.get("routes") or {}
            soar = self.spec.get("soar") or {}; soar_id = soar.get("target") if soar.get("enabled") else None
            default_t = [t["id"] for t in tg if t["type"] != "fortisoar"]
            eps = max(0.1, float(self.spec.get("rate", 50))); t_start = time.time(); self.st["status"] = "running"
            for i, e in enumerate(evs):
                if self.stop.is_set(): self.st["status"] = "stopped"; break
                while not self.resume.is_set():
                    self.st["status"] = "paused"
                    if self.stop.wait(0.2): break
                if self.stop.is_set(): self.st["status"] = "stopped"; break
                self.st["status"] = "running"
                if eps < 5000:
                    due = t_start + i / eps; now = time.time()
                    if due > now: time.sleep(min(due - now, 2))
                raw, sev, ctx, d = render_event(e, cat, A, r)
                rt = routes.get(e.dev) or {}; mode = rt.get("mode") or d["mode"]; tids = rt.get("targets", default_t)
                dn = "%s %s" % (d["vendor"], d["product"]); self.st["by_dev"][dn] = self.st["by_dev"].get(dn, 0) + 1
                for tid in tids:
                    if tid not in tmap or tid == soar_id: continue
                    try:
                        if mode in ("syslog", "both"): snd.syslog(tid, wire_syslog(raw, d, e, sev, ctx)); self.bump(tid, True)
                        if mode in ("api", "both"): snd.api(tid, wire_api(raw, d)); self.bump(tid, True)
                    except Exception as ex:
                        self.st["failed"] += 1; self.bump(tid, False); self.err("%s: %s" % (tmap[tid]["name"], ex))
                if soar_id and e.alert and soar_id in tmap:
                    try:
                        snd.api(soar_id, soar_body(tmap[soar_id], e, sev, ctx, d, raw)); self.st["soar"] += 1; self.bump(soar_id, True)
                    except Exception as ex:
                        self.st["failed"] += 1; self.bump(soar_id, False); self.err("%s: %s" % (tmap[soar_id]["name"], ex))
                self.st["sent"] = i + 1
                el = time.time() - t_start; self.st["rate"] = round((i + 1) / el, 1) if el > 0 else 0
            else:
                self.st["status"] = "done"
            snd.close()
        except Exception as ex:
            self.st["status"] = "error"; self.err("fatal: %r" % ex)
        self.st["ended"] = time.time()


CURRENT = {"job": None}


def start(spec):
    j = CURRENT["job"]
    if j and j.th.is_alive() and not j.stop.is_set(): raise RuntimeError("A job is already running - stop it first")
    j = Job(spec); CURRENT["job"] = j; j.th.start(); return j
