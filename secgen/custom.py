"""Custom device builder: turn an example log into an editable template."""
import re, json, copy
from . import store

KEYMAP = {}
for ph, keys in {
    "src_ip": "srcip src src_ip sourceip source_ip client_ip clientip sip c-ip cs-ip source_address src_addr sourceaddress callerip ipaddress ip_address remote_ip remoteip",
    "dst_ip": "dstip dst dst_ip destinationip destination_ip dest_ip destip dip s-ip dest destination_address dst_addr destinationaddress",
    "src_port": "srcport sport src_port spt source_port sourceport",
    "dst_port": "dstport dport dst_port dpt dest_port destination_port destinationport",
    "user": "user username usr suser account accountname srcuser user_name userid user_id upn userprincipalname login",
    "user2": "duser dstuser targetuser target_user",
    "host": "host hostname devname computername computer shost dvchost machine workstation host_name computer_name",
    "session": "sessionid session session_id sid sessionID",
    "bytes": "sentbyte bytes bytes_out out bytesout sent_bytes bytes_sent",
    "rbytes": "rcvdbyte bytes_in in bytesin received_bytes bytes_received",
    "domain": "domain qname query fqdn dnsname",
    "url": "url request uri requesturl",
    "file": "filename file file_name fname",
    "sha256": "sha256 sha256string filehash filesha256",
    "md5": "md5 md5string",
    "email_from": "from sender mailfrom senderaddress",
    "email_to": "to recipient rcptto email mail",
    "subject": "subject",
    "ai_app": "app application appname app_name",
    "country": "country srccountry dstcountry",
}.items():
    for k in keys.split(): KEYMAP[k.lower()] = ph

RX_TS = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "{{ts_iso}}"),
    (re.compile(r"\b\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\b"), "{{ts_pan}}"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\b"), "{{ts_date}} {{ts_time}}"),
    (re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2} \d{2}:\d{2}:\d{2} \d{4}\b"), "{{ts_snare}}"),
    (re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d{2}:\d{2}:\d{2}\b"), "{{ts_syslog}}"),
    (re.compile(r"\b1[5-9]\d{11}\b"), "{{ts_epoch_ms}}"),
    (re.compile(r"\b1[5-9]\d{8}\b"), "{{ts_epoch}}"),
]
RX_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RX_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
RX_SHA = re.compile(r"\b[0-9a-fA-F]{64}\b"); RX_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
RX_MAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
RX_KV = re.compile(r'(?<![\w.])([A-Za-z_][\w.-]*)=("[^"]*"|\S+)')
RX_JSON = re.compile(r'("[\w.@-]+"\s*:\s*)("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?)')


def detect(sample):
    s = sample.strip()
    if s.startswith("{") or s.startswith("["):
        try: json.loads(s); return "json"
        except Exception: pass
    if "CEF:" in s[:60]: return "cef"
    if len(RX_KV.findall(s)) >= 3: return "kv"
    if s.count(",") >= 8: return "csv"
    return "text"


def _segments(text):
    """Yield (is_placeholder, chunk) so regex passes never touch existing placeholders."""
    pos = 0
    from .tpl import PH
    for m in PH.finditer(text):
        if m.start() > pos: yield False, text[pos:m.start()]
        yield True, m.group(0); pos = m.end()
    if pos < len(text): yield False, text[pos:]


def analyze(sample, fmt=None):
    sample = sample.strip("\r\n")
    fmt = fmt if fmt and fmt != "auto" else detect(sample)
    found = []
    text = sample

    def key_sub(m, quoted_json=False):
        pass

    if fmt in ("kv", "cef", "json"):
        if fmt == "json":
            def jr(m):
                key = m.group(1); val = m.group(2); k = re.match(r'\s*"([^"]+)"', key).group(1).lower()
                ph = KEYMAP.get(k)
                if not ph: return m.group(0)
                found.append((k, ph))
                return key + ("{{%s}}" % ph if not val.startswith('"') else '"{{%s}}"' % ph)
            text = RX_JSON.sub(jr, text)
        else:
            def kr(m):
                k = m.group(1); v = m.group(2); ph = KEYMAP.get(k.lower())
                if not ph: return m.group(0)
                found.append((k, ph))
                return '%s="{{%s}}"' % (k, ph) if v.startswith('"') else "%s={{%s}}" % (k, ph)
            text = RX_KV.sub(kr, text)
    # FortiGate-style separate date= / time= keys
    text = re.sub(r"\b(date=)\"?\d{4}-\d{2}-\d{2}\"?", lambda m: m.group(1) + "{{ts_date}}", text)
    text = re.sub(r"\b(time=)\"?\d{2}:\d{2}:\d{2}\"?", lambda m: m.group(1) + "{{ts_time}}", text)
    # value-pattern pass
    ipmap = {}; names = ["src_ip", "dst_ip", "ip", "ip2", "ip3"]

    def ip_sub(m):
        ip = m.group(0)
        if ip not in ipmap:
            if m.group(0).startswith(("0.", "255.")) or ip == "0.0.0.0": return ip
            ipmap[ip] = names[min(len(ipmap), len(names) - 1)]; found.append((ip, ipmap[ip]))
        return "{{%s}}" % ipmap[ip]

    out = []
    for is_ph, chunk in _segments(text):
        if is_ph: out.append(chunk); continue
        for rx, ph in RX_TS:
            n = rx.findall(chunk)
            if n: found.append((n[0], ph.strip("{}")))
            chunk = rx.sub(ph, chunk)
        # protect placeholders added by ts replacement from the IP pass
        parts = []
        for ip_ph, c2 in _segments(chunk):
            if ip_ph: parts.append(c2); continue
            c2 = RX_UUID.sub(lambda m: (found.append((m.group(0), "uuid")), "{{uuid}}")[1], c2)
            c2 = RX_SHA.sub(lambda m: (found.append((m.group(0), "sha256")), "{{sha256}}")[1], c2)
            c2 = RX_MD5.sub(lambda m: (found.append((m.group(0), "md5")), "{{md5}}")[1], c2)
            c2 = RX_MAIL.sub(lambda m: (found.append((m.group(0), "email_to")), "{{email_to}}")[1], c2)
            c2 = RX_IP.sub(ip_sub, c2)
            parts.append(c2)
        out.append("".join(parts))
    tmpl = "".join(out)
    seen = []
    for a, b in found:
        if (a, b) not in seen: seen.append((a, b))
    return {"format": fmt, "template": tmpl, "replacements": [{"from": a, "to": "{{%s}}" % b} for a, b in seen[:60]]}


def save_event(dev_id, vendor, product, log_type, fmt, tag, event, sev, template, category="Custom", benign=True):
    import re as _re
    cid = dev_id or "custom_" + _re.sub(r"[^a-z0-9]+", "_", ("%s_%s" % (vendor, product)).lower()).strip("_")
    cs = store.custom(); c = cs.get(cid) or {"vendor": vendor, "product": product, "events": {}, "benign": []}
    c.update(vendor=vendor, product=product, category=category, fmt=fmt, mode=log_type, tag=tag or product.replace(" ", "-").lower(),
             meta={"dev_name": product.replace(" ", "-")[:24], "serial": "CUSTOM0001"})
    c["events"][event] = {"sev": sev, "template": template}
    if benign and event not in c["benign"]: c["benign"].append(event)
    if not benign and event in c["benign"]: c["benign"].remove(event)
    cs[cid] = c; store.save("custom_devices.json", cs); return cid


def delete(cid, event=None):
    cs = store.custom()
    if cid in cs:
        if event: cs[cid]["events"].pop(event, None); cs[cid]["benign"] = [b for b in cs[cid]["benign"] if b != event]
        if not event or not cs[cid]["events"]: cs.pop(cid)
        store.save("custom_devices.json", cs)
