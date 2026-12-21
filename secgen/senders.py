"""Transport: syslog (UDP/TCP/TLS) and HTTP(S) API delivery."""
import socket, ssl, json, http.client, threading, time


class Sender:
    """One instance per run; keeps connections open per target."""

    def __init__(self, targets):
        self.targets = {t["id"]: t for t in targets}
        self.udp = None
        self.tcp = {}
        self.http = {}
        self.lock = threading.Lock()

    # ---- syslog
    def syslog(self, tid, line):
        t = self.targets[tid]; cfg = t["syslog"]; proto = cfg.get("proto", "udp"); port = int(cfg.get("port", 514))
        data = line.encode("utf-8", "replace")
        if proto == "udp":
            if self.udp is None: self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.sendto(data[:65000], (t["host"], port))
            return
        key = tid
        for attempt in (0, 1):
            s = self.tcp.get(key)
            try:
                if s is None:
                    s = socket.create_connection((t["host"], port), timeout=10)
                    if proto == "tls":
                        ctx = ssl.create_default_context()
                        if not cfg.get("tls_verify"): ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                        s = ctx.wrap_socket(s, server_hostname=t["host"])
                    self.tcp[key] = s
                s.sendall(data + b"\n")
                return
            except Exception:
                try: s and s.close()
                except Exception: pass
                self.tcp.pop(key, None)
                if attempt: raise

    # ---- HTTP API
    def api(self, tid, body, path=None, method="POST"):
        t = self.targets[tid]; cfg = t["api"]
        path = path or cfg.get("path", "/")
        hdrs = {"Content-Type": "application/json", "User-Agent": "SecGen/1.0"}
        if cfg.get("auth_value"): hdrs[cfg.get("auth_header") or "Authorization"] = cfg["auth_value"]
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        for attempt in (0, 1):
            c = self.http.get(tid)
            try:
                if c is None:
                    port = int(cfg.get("port", 443))
                    if cfg.get("scheme", "https") == "https":
                        ctx = ssl.create_default_context()
                        if not cfg.get("verify"): ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                        c = http.client.HTTPSConnection(t["host"], port, timeout=15, context=ctx)
                    else:
                        c = http.client.HTTPConnection(t["host"], port, timeout=15)
                    self.http[tid] = c
                c.request(method, path, body=data if method != "GET" else None, headers=hdrs)
                resp = c.getresponse(); rb = resp.read(2000)
                if resp.status >= 400: raise RuntimeError("HTTP %s %s: %s" % (resp.status, resp.reason, rb[:120].decode("utf-8", "replace")))
                return resp.status
            except RuntimeError:
                raise
            except Exception:
                try: c and c.close()
                except Exception: pass
                self.http.pop(tid, None)
                if attempt: raise

    def close(self):
        for s in list(self.tcp.values()):
            try: s.close()
            except Exception: pass
        for c in list(self.http.values()):
            try: c.close()
            except Exception: pass
        if self.udp: self.udp.close()


def test_target(t, kind):
    """Quick connectivity test. kind: syslog|api"""
    s = Sender([t])
    try:
        if kind == "syslog":
            s.syslog(t["id"], "<14>%s secgen: SecGen connectivity test" % time.strftime("%b %d %H:%M:%S"))
            return {"ok": True, "msg": "Sent test line to %s:%s/%s%s" % (t["host"], t["syslog"]["port"], t["syslog"]["proto"], " (UDP is fire-and-forget: check the receiver)" if t["syslog"]["proto"] == "udp" else "")}
        code = s.api(t["id"], "{}", method="GET")
        return {"ok": True, "msg": "API reachable, HTTP %s" % code}
    except Exception as e:
        return {"ok": False, "msg": str(e)}
    finally:
        s.close()
