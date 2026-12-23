"""Attack scenarios. Each builder returns a list of steps; a step is
{off: seconds from start, dev, ev, title, mitre, alert, sev, ctx...}.
Steps flagged alert=True are also pushed to FortiSOAR (when enabled)."""
import random

SCEN = {}
INFO = {}


def scenario(id, name, desc, tags):
    def deco(fn):
        SCEN[id] = fn
        INFO[id] = dict(id=id, name=name, desc=desc, tags=tags)
        return fn
    return deco


def actor(A, r):
    u = r.choice(A["users"]); h = r.choice(A["hosts"])
    u2 = r.choice([x for x in A["users"] if x["name"] != u["name"]])
    dcs = [s for s in A["servers"] if s.get("role") == "dc"] or A["servers"]
    dc = r.choice(dcs); srv = r.choice(A["servers"]); ai = r.choice(A["ai_apps"])
    geos = r.sample(A["geos"], 2)
    return dict(user=u["name"], email_to=u["email"], dept=u["dept"], user2=u2["name"], host=h["name"], os=h["os"],
                src_ip=h["ip"], dc=dc["name"], dc_ip=dc["ip"], srv=srv["name"], srv_ip=srv["ip"],
                attacker_ip=r.choice(A["attacker_ips"]), c2_ip=r.choice(A["attacker_ips"]),
                c2_domain=r.choice(A["bad_domains"]), ai_app=ai["name"], ai_domain=ai["domain"],
                geo_a=geos[0], geo_b=geos[1], other_hosts=[x for x in A["hosts"] if x["name"] != h["name"]],
                servers=A["servers"], ad_domain=A.get("ad_domain", "CORP"))


class B:
    def __init__(self, a): self.a = a; self.steps = []

    def s(self, off, dev, ev, title=None, mitre="", alert=False, sev=None, **ctx):
        self.steps.append(dict(off=off, dev=dev, ev=ev, title=title or ev, mitre=mitre, alert=alert, sev=sev, ctx=ctx))


def geo_ctx(g): return dict(country=g["country"], cc=g["cc"], city=g["city"], lat=g["lat"], lon=g["lon"], src_ip=g["ip"])


@scenario("ai_attack", "AI: prompt injection and jailbreak",
          "FortiAIGate detects prompt injection, jailbreak, indirect injection via RAG, agent tool abuse and data leakage in responses.",
          ["AI", "FortiAIGate"])
def ai_attack(A, r):
    a = actor(A, r); b = B(a); k = dict(src_ip=a["src_ip"], user=a["user"], host=a["host"])
    for i in range(r.randint(3, 6)): b.s(i * 20, "fortiaigate", "allowed", "Normal AI request", **k)
    b.s(150, "fortiaigate", "prompt_injection", "Prompt injection blocked by FortiAIGate", "AML.T0051 / LLM01", True, **k)
    b.s(165, "fortiaigate", "prompt_injection", "Prompt injection blocked by FortiAIGate", "AML.T0051 / LLM01", False, **k)
    b.s(190, "fortiaigate", "jailbreak", "Jailbreak attempt blocked", "AML.T0054 / LLM01", True, **k)
    b.s(260, "fortiaigate", "indirect_injection", "Indirect prompt injection in RAG document", "AML.T0051.001 / LLM01", True, **k)
    b.s(300, "fortiaigate", "agent_tool_abuse", "AI agent tool call outside policy blocked", "AML.T0053 / LLM08", True, sev="critical", **k)
    b.s(340, "fortiaigate", "pii_in_response", "Sensitive data in model response blocked", "LLM06", True, **k)
    b.s(345, "fortiaigate", "dlp_block", "FortiAIGate DLP blocked a prompt with card, email and password", "LLM06", True, **k)
    b.s(350, "fortiaigate", "dlp_block_source", "FortiAIGate DLP blocked an API key in a prompt", "LLM06", True, **k)
    b.s(355, "fortiaigate", "dlp_redact", "FortiAIGate redacted an email address", "LLM06", False, **k)
    b.s(380, "fortiaigate", "token_abuse", "Token quota abuse", "LLM10", False, **k)
    b.s(395, "fortiaigate", "model_denied", "Request to unapproved model", "", False, **k)
    b.s(150, "fortigate", "traffic", "Traffic to AI gateway", **k)
    return b.steps


@scenario("shadow_ai", "AI: shadow AI and data leakage to GenAI",
          "User pastes/uploads sensitive data to an unsanctioned AI app: FortiDLP, FortiGate AI app control, FortiSASE/Zscaler, DNS, FortiNDR.",
          ["AI", "FortiDLP", "DLP"])
def shadow_ai(A, r):
    a = actor(A, r); b = B(a); k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], ai_app=a["ai_app"], ai_domain=a["ai_domain"], email_to=a["email_to"], dept=a["dept"], os=a["os"])
    b.s(0, "dns", "query", "DNS lookup of AI service", domain=a["ai_domain"], src_ip=a["src_ip"])
    b.s(2, "fortigate", "appctrl_ai", "AI application usage seen on FortiGate", "", False, **k)
    b.s(5, "fortisase", "swg_ai_allow", "GenAI site allowed (monitor)", "", False, **k)
    b.s(5, "fortidlp", "shadow_ai_use", "Shadow AI usage detected", "", False, **k)
    b.s(90, "fortidlp", "shadow_ai_paste", "Sensitive data pasted into unsanctioned AI app", "T1567", True, **k)
    b.s(95, "zscaler", "dlp_ai", "DLP engine blocked source code to AI app", "T1567", False, **k)
    b.s(180, "fortidlp", "shadow_ai_upload", "Confidential file upload to unsanctioned AI app", "T1567", True, **k)
    b.s(100, "fortiaigate", "dlp_block", "FortiAIGate DLP blocked sensitive prompt", "LLM06", False, **k)
    b.s(182, "fortisase", "dlp_block", "FortiSASE DLP blocked upload to GenAI", "T1567", True, **k)
    b.s(185, "fortigate", "appctrl_ai_block", "FortiGate blocked AI application", "", False, **k)
    b.s(92, "fortigate", "dlp_ai_block", "FortiGate DLP blocked sensitive data sent to GenAI", "T1567", True, **k)
    b.s(184, "fortigate", "dlp_ai_log", "FortiGate DLP logged customer data sent to GenAI", "T1567", False, **k)
    b.s(200, "fortindr", "det_ai_exfil", "Large upload to generative AI service", "T1567", True, **k)
    return b.steps


@scenario("ransomware", "Ransomware attack chain",
          "Phish > macro > C2 > credential dumping > lateral movement > shadow-copy deletion > encryption.",
          ["Ransomware", "Phishing", "Lateral movement"])
def ransomware(A, r):
    a = actor(A, r); b = B(a)
    k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], email_to=a["email_to"])
    mail = dict(email_from=f"accounts@{a['c2_domain']}", subject="Invoice overdue - action required", file="Invoice_8841.xlsm", ext_ip=a["attacker_ip"], email_to=a["email_to"])
    b.s(0, "fortimail", "mail_phish_delivered", "Phishing email delivered with macro attachment", "T1566.001", True, **mail)
    b.s(30, "fortimail_ws", "detect_malware", "Malicious attachment detected post-delivery", "T1566.001", True, **mail, sha256="%064x" % r.getrandbits(256))
    b.s(120, "fortimail", "url_click", "User clicked malicious link", "T1204.001", False, url=f"https://{a['c2_domain']}/inv", **k)
    b.s(125, "dns", "query", "DNS lookup of malicious domain", domain=a["c2_domain"], src_ip=a["src_ip"])
    b.s(128, "fortigate", "dnsfilter", "Malicious domain query", "", False, domain=a["c2_domain"], **k)
    b.s(129, "fortigate", "dns_botnet", "DNS botnet C&C domain blocked", "T1071.004", False, domain=a["c2_domain"], dst_ip=a["c2_ip"], **k)
    b.s(131, "fortigate", "ssl_anomaly", "SSL certificate and SNI mismatch on C2 channel", "T1573", False, domain=a["c2_domain"], dst_ip=a["c2_ip"], **k)
    b.s(165, "fortindr_app", "ml_botnet", "FortiNDR ML: suspected command and control", "T1071", True, src_ip=a["src_ip"], dst_ip=a["c2_ip"])
    b.s(215, "fortindr_app", "ml_detect", "FortiNDR ML: anomalous internal connection", "T1021", False, src_ip=a["src_ip"])
    b.s(130, "fortigate", "webfilter_malicious", "Malicious website request blocked", "T1189", False, domain=a["c2_domain"], dst_ip=a["c2_ip"], **k)
    b.s(134, "fortigate", "av_blocked", "Malicious macro document blocked by antivirus", "T1204.002", True, file="Invoice_8841.xlsm", domain=a["c2_domain"], dst_ip=a["c2_ip"], **k)
    b.s(138, "fortigate", "sandbox_submit", "Suspicious file submitted to FortiSandbox", "", False, file="Invoice_8841.xlsm", domain=a["c2_domain"], dst_ip=a["c2_ip"], **k)
    b.s(150, "fortisandbox", "job_high", "FortiSandbox rated the macro document High Risk", "T1204.002", True, file="Invoice_8841.xlsm", user=a["user"], src_ip=a["src_ip"], dst_ip=a["c2_ip"])
    b.s(240, "fortideceptor", "decoy_ssh", "Host probed a decoy file server", "T1018", True, src_ip=a["src_ip"], host=a["host"])
    b.s(250, "fortideceptor", "lure_cred_used", "Planted credential used", "T1078", True, src_ip=a["src_ip"], user=a["user"])
    b.s(255, "fortideceptor", "lateral_move", "Lateral movement between decoys", "T1021", True, src_ip=a["src_ip"])
    b.s(256, "fortideceptor", "decoy_smb", "SMB session to a decoy file server", "T1021.002", True, src_ip=a["src_ip"])
    b.s(257, "fortideceptor", "decoy_rdp", "RDP session to a decoy server", "T1021.001", True, src_ip=a["src_ip"])
    b.s(260, "fortideceptor", "incident", "Correlated deception incident", "T1021", True, src_ip=a["src_ip"])
    b.s(150, "crowdstrike", "det_macro", "Office spawned PowerShell", "T1059.001", True, **k)
    b.s(152, "fortiedr", "script_exec", "FortiEDR blocked a suspicious script launched by Office", "T1059.001", True, **k)
    b.s(155, "fortiedr", "malicious_file", "FortiEDR blocked a malicious dropped file", "T1204.002", False, **k)
    b.s(158, "fortiedr", "c2_connect", "FortiEDR blocked a connection to a suspicious destination", "T1071.001", False, dst_ip=a["c2_ip"], **k)
    b.s(160, "fortigate", "ips", "C2 communication blocked", "T1071.001", True, attack="Botnet.C&C.Communication", dst_ip=a["c2_ip"], **k)
    b.s(170, "paloalto", "threat_spyware", "C2 traffic dropped", "T1071.001", False, dst_ip=a["c2_ip"], domain=a["c2_domain"], **k)
    for i in range(6): b.s(200 + i * 60, "fortindr", "obs_flow", "Beacon flow", dst_ip=a["c2_ip"], src_ip=a["src_ip"], dst_port=443)
    b.s(420, "fortindr", "det_c2_beacon", "Suspicious HTTP beaconing", "T1071.001", True, dst_ip=a["c2_ip"], domain=a["c2_domain"], src_ip=a["src_ip"])
    b.s(600, "crowdstrike", "det_cred_dump", "LSASS credential dumping", "T1003.001", True, **k)
    b.s(601, "fortiedr", "cred_dump", "FortiEDR blocked LSASS memory read", "T1003.001", False, **k)
    b.s(605, "ad", "special_priv", "Special privileges assigned", "", False, dc=a["dc"], user=a["user"])
    t = 700
    for h in r.sample(a["other_hosts"], min(6, len(a["other_hosts"]))):
        b.s(t, "ad", "logon_ok", "Network logon to remote host", "T1021.002", False, dc=a["dc"], user=a["user"], src_ip=a["src_ip"], host=h["name"], logon_type=3)
        b.s(t + 5, "fortindr", "obs_flow", "SMB flow", src_ip=a["src_ip"], dst_ip=h["ip"], dst_port=445)
        b.s(t + 6, "fortigate", "traffic_smb", "SMB session across the firewall", "", False, src_ip=a["src_ip"], dst_ip=h["ip"], user=a["user"], host=a["host"])
        t += 40
    b.s(t, "fortindr", "det_smb_lateral", "SMB lateral movement", "T1021.002", True, src_ip=a["src_ip"])
    b.s(t + 120, "ad", "proc_create", "Shadow copies deleted", "T1490", False, proc="vssadmin.exe", cmd="vssadmin.exe delete shadows /all /quiet", host=a["host"], user=a["user"], dc=a["host"])
    b.s(t + 125, "crowdstrike", "det_shadow_delete", "Inhibit system recovery", "T1490", True, **k)
    b.s(t + 180, "crowdstrike", "det_ransomware", "Ransomware encryption detected", "T1486", True, sev="critical", **k)
    b.s(t + 181, "fortiedr", "ransomware", "FortiEDR blocked file encryption", "T1486", False, **k)
    b.s(t + 185, "forticlient", "ztna_tag_change", "Endpoint tagged Malicious-File-Detected", "", True, ztna_tag="Malicious-File-Detected", **k)
    b.s(t + 190, "fortindr", "det_ransomware", "Ransomware behavior on network", "T1486", True, src_ip=a["src_ip"], dst_ip=a["srv_ip"])
    b.s(t + 200, "forticlient", "ztna_deny", "ZTNA access denied for infected endpoint", "", False, ztna_tag="Malicious-File-Detected", **k)
    b.s(t + 210, "fortigate", "traffic_deny", "Infected host quarantined", "", False, **k)
    for i in range(4): b.s(t + 215 + i * 6, "fortigate", "traffic_client_rst", "Connections reset after quarantine", "", False, **k)
    return b.steps


@scenario("phishing", "Phishing and credential theft",
          "FortiMail and FortiMail Workspace detections, URL click, DNS/web filter, then a risky Entra sign-in and a mailbox forwarding rule.",
          ["Phishing", "Email", "Identity"])
def phishing(A, r):
    a = actor(A, r); b = B(a)
    mail = dict(email_from=f"security@{a['c2_domain']}", subject="Password expires today", ext_ip=a["attacker_ip"], email_to=a["email_to"])
    b.s(0, "fortimail", "mail_phish_blocked", "Phishing blocked (impersonation)", "T1566.002", True, **mail)
    b.s(10, "fortimail", "mail_phish_delivered", "Phishing email delivered to a second user", "T1566.002", False, **mail)
    b.s(20, "fortimail_ws", "detect_phish", "Phishing detected by FortiMail Workspace Security", "T1566.002", True, url=f"https://{a['c2_domain']}/login", **mail)
    b.s(300, "fortimail", "url_click", "User clicked phishing link", "T1204.001", True, url=f"https://{a['c2_domain']}/login", user=a["user"], src_ip=a["src_ip"], email_to=a["email_to"])
    b.s(302, "dns", "query", "DNS lookup of phishing site", domain=a["c2_domain"], src_ip=a["src_ip"])
    b.s(303, "fortigate", "dns_redirect", "Phishing domain redirected to block page", "", False, domain=a["c2_domain"], user=a["user"], src_ip=a["src_ip"])
    b.s(250, "fortisandbox", "url_verdict", "FortiSandbox rated the link in the email Malicious", "T1566.002", True, user=a["user"], src_ip=a["src_ip"])
    b.s(260, "fortisandbox", "job_medium", "FortiSandbox rated the attachment Medium Risk", "T1566.001", False, file="Invoice_8841.xlsm", user=a["user"], src_ip=a["src_ip"])
    b.s(304, "fortigate", "webfilter_nod", "Newly observed domain blocked", "T1566.002", False, domain=a["c2_domain"], user=a["user"], src_ip=a["src_ip"])
    b.s(305, "fortigate", "webfilter", "Phishing site blocked by web filter", "", False, domain=a["c2_domain"], user=a["user"], src_ip=a["src_ip"])
    b.s(306, "paloalto", "threat_url", "URL filtering - phishing", "", False, domain=a["c2_domain"], user=a["user"], src_ip=a["src_ip"])
    b.s(900, "entra", "signin_risky", "Sign-in from anonymous/unfamiliar location after phish", "T1078.004", True, **geo_ctx(a["geo_b"]), user=a["user"], email_to=a["email_to"])
    b.s(960, "m365", "new_inbox_rule", "Suspicious inbox forwarding rule", "T1114.003", True, **geo_ctx(a["geo_b"]), email_to=a["email_to"], user=a["user"])
    b.s(980, "m365", "mail_accessed", "Bulk mailbox access", "T1114", False, **geo_ctx(a["geo_b"]), email_to=a["email_to"])
    b.s(1000, "fortimail_ws", "user_reported", "User reported phish", "", False, **mail)
    b.s(1010, "fortimail_ws", "post_delivery_remediation", "Message clawed back after verdict change", "", False, email_to=a["email_to"])
    return b.steps


@scenario("data_leak", "Information leak / data exfiltration",
          "FortiDLP USB, cloud upload and email events, bulk downloads, large outbound transfers, S3 reads and anonymous sharing.",
          ["DLP", "Exfiltration", "Insider"])
def data_leak(A, r):
    a = actor(A, r); b = B(a)
    k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], email_to=a["email_to"], dept=a["dept"], os=a["os"])
    b.s(0, "fortidlp", "bulk_download", "Bulk document download", "T1530", True, **k)
    b.s(60, "m365", "file_download", "SharePoint file download", "T1530", False, **k)
    b.s(120, "fortidlp", "usb_copy", "Sensitive files copied to USB", "T1052.001", True, **k)
    b.s(300, "fortidlp", "cloud_upload", "Upload to personal cloud storage", "T1567.002", True, **k)
    b.s(305, "fortigate", "appctrl_upload", "File upload to external site seen by application control", "T1567", False, bytes=r.randint(50000000, 200000000), dst_ip=r.choice(A["external_ips"]), **k)
    b.s(310, "fortigate", "traffic", "Large outbound transfer", "T1048", False, bytes=r.randint(200000000, 900000000), dst_ip=r.choice(A["external_ips"]), **k)
    b.s(312, "fortigate", "dlp_cc_block", "FortiGate DLP blocked credit card numbers", "T1048", True, **k)
    b.s(80, "fortideceptor", "decoy_login_fail", "Failed logins to a decoy file server", "T1110", False, src_ip=a["src_ip"])
    b.s(90, "fortideceptor", "decoy_login_ok", "Successful login to a decoy file server", "T1078", True, src_ip=a["src_ip"])
    b.s(316, "fortindr_app", "ml_detect", "FortiNDR ML: anomalous outbound transfer", "T1048", True, src_ip=a["src_ip"], dst_ip=r.choice(A["external_ips"]))
    b.s(314, "fortigate", "dlp_ssn_log", "FortiGate DLP logged SSN pattern leaving the network", "T1048", False, **k)
    b.s(330, "fortimail", "mail_out_big", "Large attachment sent to a personal mailbox", "T1567", False, **k)
    b.s(320, "fortindr", "det_exfil", "Large outbound data transfer", "T1041", True, src_ip=a["src_ip"], dst_ip=r.choice(A["external_ips"]))
    b.s(400, "fortidlp", "email_exfil", "Sensitive data to personal email", "T1048.003", False, **k)
    b.s(480, "m365", "anon_link", "Anonymous sharing link created", "T1567", True, **k)
    b.s(520, "aws", "s3_bulk_get", "Large S3 data read", "T1530", True, **k)
    b.s(600, "fortidlp", "print_sensitive", "Sensitive document printed", "", False, **k)
    return b.steps


@scenario("ddos", "DDoS attack",
          "Volumetric and application-layer flood: Cloudflare mitigation, FortiGate DoS policy hits, IPS signatures and NDR flow spikes.",
          ["DDoS", "Network"])
def ddos(A, r):
    a = actor(A, r); b = B(a); atk = r.sample(A["attacker_ips"], 4)
    b.s(0, "cloudflare", "ddos_l4", "Layer 4 DDoS mitigated", "T1498", True)
    for i in range(r.randint(8, 16)):
        b.s(10 + i * 8, "fortigate", "anomaly_dos", "DoS policy triggered", "T1498.001", i % 4 == 0, src_ip=atk[i % 4], dst_ip=a["srv_ip"], dos_attack=r.choice(["tcp_syn_flood", "udp_flood", "icmp_flood", "tcp_src_session"]))
    for i in range(6): b.s(30 + i * 15, "cloudflare", "ddos_l7", "HTTP DDoS mitigated", "T1499.002", i == 0)
    for i in range(4): b.s(60 + i * 20, "fortigate", "ips", "DoS tool signature", "T1498", False, attack="HTTP.Server.Slowloris.DoS", src_ip=atk[i], dst_ip=a["srv_ip"], dst_port=80)
    for i in range(4): b.s(70 + i * 20, "paloalto", "traffic_deny", "Flood traffic denied", "", False, src_ip=atk[i], dst_ip=a["srv_ip"], dst_port=80)
    for i in range(14):
        b.s(25 + i * 6, "fortigate", "traffic_timeout" if i % 3 else "traffic_client_rst", "Half-open sessions timing out under load", "", False,
            src_ip=atk[i % 4], dst_ip=a["srv_ip"], dst_port=80, user="")
    for i in range(5): b.s(40 + i * 12, "fortiweb", "traffic_http" if i % 2 else "traffic_https", "Flood of web requests reaching WAF", "", False, src_ip=atk[i % 4], dst_ip=a["srv_ip"])
    b.s(120, "fortigate", "sdwan_sla_down", "WAN link SLA failed under load", "T1498", False)
    b.s(125, "fortiweb", "system_resource", "FortiWeb memory pressure", "", False)
    b.s(90, "fortindr_app", "ml_detect", "FortiNDR ML: abnormal connection pattern", "T1498", False, src_ip=atk[1])
    b.s(100, "fortindr", "det_scan", "Abnormal connection volume", "T1498", True, src_ip=atk[0])

    return b.steps


@scenario("ips_ndr", "IPS and NDR network detections",
          "Recon scan, exploit attempt, brute force, beaconing, DNS tunneling and DGA with FortiGate IPS, PAN threat and FortiNDR Cloud.",
          ["IPS", "NDR", "Network"])
def ips_ndr(A, r):
    a = actor(A, r); b = B(a)
    b.s(0, "fortindr", "det_scan", "Internal port scan", "T1046", True, src_ip=a["src_ip"])
    for i in range(r.randint(4, 10)): b.s(1 + i, "fortideceptor", "decoy_scan", "Port scan of a decoy", "T1046", i == 0, src_ip=a["src_ip"])
    b.s(10, "fortigate", "ips", "Exploit attempt blocked", "T1190", True, attack="Apache.Log4j.Error.Log.Remote.Code.Execution", src_ip=a["attacker_ip"], dst_ip=a["srv_ip"], dst_port=8080)
    for i in range(r.randint(15, 40)): b.s(35 + i * 2, "fortideceptor", "decoy_ssh", "SSH connection burst to a decoy", "T1110", i == 0, src_ip=a["attacker_ip"])
    b.s(40, "fortideceptor", "decoy_http", "External attacker touched a decoy web server", "T1190", True, src_ip=a["attacker_ip"])
    b.s(45, "fortideceptor", "decoy_malware", "Exploit payload dropped on a decoy", "T1105", True, src_ip=a["attacker_ip"])
    b.s(50, "fortisandbox", "job_malicious", "FortiSandbox rated the dropped payload Malicious", "T1105", True, src_ip=a["attacker_ip"], dst_ip=a["c2_ip"], user=a["user"])
    for i, sig in enumerate(["Apache.Struts.2.REST.Plugin.Remote.Code.Execution", "Bash.Function.Definitions.Remote.Code.Execution",
                              "Web.Server.Password.Files.Access", "Novell.NetBasic.Scripting.Server.Directory.Traversal", "HTTP.URI.Script.XSS"]):
        b.s(16 + i * 7, "fortigate", "ips_web_exploit", "Web exploit blocked: %s" % sig, "T1190", i == 0, attack=sig, src_ip=a["attacker_ip"], dst_ip=a["srv_ip"], dst_port=80)
    b.s(12, "paloalto", "threat_vuln", "Vulnerability exploit blocked", "T1190", False, attack="Apache Log4j RCE", src_ip=a["attacker_ip"], dst_ip=a["srv_ip"], dst_port=8080)
    for i, ev in enumerate(["attack_sqli", "attack_xss", "attack_info_disclosure", "attack_bot"]):
        b.s(18 + i * 9, "fortiweb", ev, "FortiWeb WAF detection: %s" % ev.replace("attack_", ""), "T1190", i == 0, src_ip=a["attacker_ip"], dst_ip=a["srv_ip"])
    for i, ev in enumerate(["waf_sqli", "waf_xss", "waf_traversal", "waf_url_protect"]): b.s(20 + i * 8, "fortiadc", ev, "FortiADC WAF blocked %s" % ev[4:], "T1190", i == 0, src_ip=a["attacker_ip"])
    b.s(30, "fortiadc", "admin_login_fail", "FortiADC admin login failed", "T1110", False, user=a["user"], src_ip=a["attacker_ip"])
    b.s(705, "fortindr_app", "ml_botnet", "FortiNDR ML: suspected command and control", "T1071", True, src_ip=a["src_ip"], dst_ip=a["c2_ip"])
    b.s(710, "fortigate", "ssl_anomaly", "SSL certificate and SNI mismatch", "T1573", False, src_ip=a["src_ip"], dst_ip=a["c2_ip"], domain=a["c2_domain"])
    b.s(14, "fortindr", "obs_suricata", "ET EXPLOIT Apache Log4j RCE", "T1190", False, attack="ET EXPLOIT Apache log4j RCE Attempt", src_ip=a["attacker_ip"], dst_ip=a["srv_ip"])
    for i in range(r.randint(8, 15)): b.s(60 + i * 3, "ad", "logon_fail", "Brute force failed logon", "T1110", i == 5, src_ip=a["attacker_ip"], user=a["user"], dc=a["dc"])
    b.s(110, "ad", "lockout", "Account lockout", "T1110", True, user=a["user"], dc=a["dc"])
    b.s(112, "fortigate", "ips", "SSH brute force", "T1110", False, attack="SSH.Login.Brute.Force", src_ip=a["attacker_ip"], dst_ip=a["srv_ip"], dst_port=22)
    for i in range(8): b.s(200 + i * 60, "fortindr", "obs_ssl", "Beacon TLS", src_ip=a["src_ip"], dst_ip=a["c2_ip"], domain=a["c2_domain"])
    b.s(700, "fortindr", "det_c2_beacon", "C2 beaconing", "T1071.001", True, src_ip=a["src_ip"], dst_ip=a["c2_ip"], domain=a["c2_domain"])
    for i in range(10): b.s(750 + i * 3, "dns", "txt_tunnel", "DNS TXT query (tunnel)", "T1071.004", False, src_ip=a["src_ip"], domain=a["c2_domain"])
    b.s(800, "fortindr", "det_dns_tunnel", "DNS tunneling", "T1048.003", True, src_ip=a["src_ip"], domain=a["c2_domain"])
    for i in range(10): b.s(830 + i * 2, "dns", "nxdomain", "NXDOMAIN (DGA)", "T1568.002", False, src_ip=a["src_ip"], domain="%s.test" % "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(r.randint(12, 18))))
    b.s(860, "fortindr", "det_dga", "DGA activity", "T1568.002", True, src_ip=a["src_ip"])
    return b.steps


@scenario("impossible_travel", "Impossible travel",
          "Successful sign-in in one country, then another far away within minutes. Entra, Okta, CrowdStrike Identity and FortiSASE.",
          ["Identity"])
def impossible_travel(A, r):
    a = actor(A, r); b = B(a); ga, gb = a["geo_a"], a["geo_b"]
    base = dict(user=a["user"], email_to=a["email_to"])
    b.s(0, "entra", "signin_ok", "Sign-in from %s" % ga["city"], **geo_ctx(ga), **base)
    b.s(5, "okta", "login_ok", "Okta login from %s" % ga["city"], **geo_ctx(ga), **base)
    b.s(1500, "entra", "signin_risky", "Sign-in from %s (impossible travel)" % gb["city"], "T1078", True, **geo_ctx(gb), **base)
    b.s(1510, "okta", "login_ok", "Okta login from %s" % gb["city"], "T1078", False, **geo_ctx(gb), **base)
    b.s(1520, "crowdstrike", "idp_impossible_travel", "Falcon Identity: Impossible travel", "T1078", True, **geo_ctx(gb), **base)
    b.s(2, "fortigate", "vpn_login_ok", "SSL VPN login from %s" % ga["city"], "", False, **geo_ctx(ga), **base)
    for i in range(3): b.s(1490 + i * 3, "fortigate", "vpn_login_fail", "SSL VPN login failures from %s" % gb["city"], "T1110", i == 2, **geo_ctx(gb), **base)
    b.s(1515, "fortigate", "vpn_login_ok", "SSL VPN login from %s (impossible travel)" % gb["city"], "T1078", True, **geo_ctx(gb), **base)
    b.s(1512, "fortigate", "ipsec_error", "IPsec negotiation error from %s" % gb["city"], "T1133", False, **geo_ctx(gb), **base)
    b.s(1530, "fortigate", "ipsec_sa_deleted", "IPsec SA deleted after session", "", False, **geo_ctx(gb), **base)
    b.s(1540, "fortisase", "ztna_deny", "Private access denied from new location", "", False, user=a["user"], src_ip=gb["ip"])
    b.s(1600, "m365", "mail_accessed", "Mailbox accessed from new location", "T1114", False, **geo_ctx(gb), email_to=a["email_to"])
    return b.steps


@scenario("priv_esc", "Privilege escalation",
          "Kerberoasting, account creation, Domain Admin membership, DCSync, cloud admin policy, sudo and FortiGate admin profile change.",
          ["Privilege escalation", "Identity"])
def priv_esc(A, r):
    a = actor(A, r); b = B(a); k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], dc=a["dc"], email_to=a["email_to"])
    b.s(0, "ad", "kerberoast", "Kerberoasting: RC4 service ticket", "T1558.003", True, **k)
    b.s(300, "ad", "special_priv", "Special privileges assigned", "T1078.002", False, **k)
    b.s(150, "fortideceptor", "decoy_login_fail", "Failed privileged logins to a decoy", "T1110", False, src_ip=a["src_ip"])
    b.s(200, "fortideceptor", "lure_cred_used", "Planted admin credential used", "T1078.002", True, src_ip=a["src_ip"], user=a["user"])
    b.s(420, "ad", "account_created", "New account created", "T1136.001", True, **k)
    b.s(430, "ad", "group_add_da", "User added to Domain Admins", "T1098", True, sev="critical", **k)
    b.s(433, "crowdstrike", "idp_priv_esc", "Falcon Identity: privileged group change", "T1098", True, **k)
    b.s(500, "ad", "dcsync", "DCSync replication request", "T1003.006", True, sev="critical", **k)
    b.s(600, "entra", "role_assign", "Global Administrator assigned", "T1098.003", True, **k)
    b.s(620, "okta", "admin_grant", "Super administrator granted", "T1098", True, **k)
    b.s(660, "aws", "attach_admin", "AdministratorAccess attached", "T1098.003", True, **k)
    b.s(700, "auditd", "sudo_root", "sudo to root shell", "T1548.003", False, user=a["user"], host=a["srv"])
    b.s(710, "auditd", "useradd", "Local account created on Linux host", "T1136.001", False, user=a["user"], host=a["srv"])
    for i in range(4): b.s(700 + i * 8, "fortigate", "admin_login_fail", "FortiGate admin login failed", "T1110", i == 3, **k)
    b.s(740, "fortigate", "admin_login", "FortiGate admin login", "T1078", False, **k)
    b.s(765, "fortigate", "config_change", "Firewall policy changed from deny to accept", "T1562.004", True, **k)
    b.s(768, "fortigate", "rest_api_priv", "Admin account modified through REST API", "T1098", True, **k)
    b.s(770, "fortipam", "pwd_verify_fail", "FortiPAM secret verification failed", "T1555", True, **k)
    b.s(772, "fortipam", "pwd_change", "FortiPAM secret password changed", "T1098", False, **k)
    b.s(760, "fortigate", "admin_priv", "FortiGate admin profile changed to super_admin", "T1098", True, **k)
    b.s(800, "ad", "log_cleared", "Security log cleared", "T1070.001", True, **k)
    return b.steps


@scenario("insider", "Insider threat",
          "Departing user risk, off-hours ZTNA access, bulk downloads, USB and cloud copies, scp and Shadow AI use.",
          ["Insider", "DLP", "ZTNA"])
def insider(A, r):
    a = actor(A, r); b = B(a)
    k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], email_to=a["email_to"], dept=a["dept"], os=a["os"])
    b.s(0, "fortidlp", "departing_user", "Departing employee risk raised", "", True, **k)
    b.s(300, "forticlient", "ztna_allow", "Off-hours ZTNA access", "T1078", False, ztna_app="finance-erp", **k)
    b.s(310, "ad", "logon_ok", "Off-hours logon", "T1078", False, dc=a["dc"], **k)
    b.s(400, "fortidlp", "bulk_download", "Bulk file access", "T1530", True, **k)
    b.s(500, "fortidlp", "usb_copy", "Files copied to USB", "T1052.001", True, **k)
    b.s(560, "fortidlp", "cloud_upload", "Upload to personal cloud", "T1567.002", True, **k)
    b.s(580, "fortigate", "appctrl_upload", "Upload to personal cloud seen by application control", "T1567.002", False, bytes=r.randint(50000000, 300000000), **k)
    b.s(600, "auditd", "scp_exfil", "scp of data directory to external host", "T1048", False, user=a["user"], host=a["srv"])
    b.s(650, "fortidlp", "shadow_ai_paste", "Sensitive data pasted into AI", "T1567", True, ai_app=a["ai_app"], ai_domain=a["ai_domain"], **k)
    b.s(660, "fortipam", "pwd_verify_fail", "Privileged secret verification failed", "T1555", False, **k)
    b.s(700, "fortigate", "traffic", "Large upload to personal storage", "", False, bytes=r.randint(100000000, 500000000), **k)
    b.s(250, "fortideceptor", "decoy_ssh", "Insider browsed a decoy share", "T1135", True, src_ip=a["src_ip"], host=a["host"])
    b.s(702, "fortigate", "dlp_cc_block", "FortiGate DLP blocked sensitive data upload", "T1567", True, **k)
    b.s(720, "fortimail", "mail_out_big", "Large attachment sent to a personal mailbox", "T1048", False, **k)
    return b.steps


@scenario("ztna_violation", "ZTNA posture violation",
          "Unmanaged or non-compliant device attempts access to private apps (FortiClient EMS tags, FortiSASE, FortiGate).",
          ["ZTNA"])
def ztna_violation(A, r):
    a = actor(A, r); b = B(a); k = dict(user=a["user"], host=a["host"], src_ip=a["src_ip"], os=a["os"])
    b.s(0, "forticlient", "ztna_allow", "ZTNA access granted", **k)
    b.s(120, "forticlient", "ztna_tag_change", "Endpoint tag changed to Vulnerable", "", True, ztna_tag="Vulnerable-Software", **k)
    b.s(130, "forticlient", "ztna_deny", "Access denied: tag not allowed", "", True, ztna_tag="Vulnerable-Software", ztna_app="finance-erp", **k)
    b.s(300, "forticlient", "ztna_unmanaged", "Access from unmanaged device", "T1078", True, ztna_app="hr-portal", **k)
    b.s(250, "forticlient", "web_blocked", "FortiClient blocked a malicious website", "T1189", False, **k)
    b.s(310, "fortisase", "ztna_deny", "SASE private access denied", "", False, ztna_app="hr-portal", **k)
    b.s(320, "fortigate", "traffic_deny", "Direct access attempt denied", "", False, **k)
    b.s(60, "forticlient", "ems_console_login", "EMS console login", "", False, **k)
    return b.steps


@scenario("genai_governance", "AI: GenAI usage across the organization",
          "Many users using sanctioned and unsanctioned GenAI apps (productivity, enterprise search, conversational), with a few blocks and DLP violations. Feeds the FortiAnalyzer Gen AI dashboards.",
          ["AI", "DLP"])
def genai_governance(A, r):
    a = actor(A, r); b = B(a)
    users = r.sample(A["users"], min(len(A["users"]), r.randint(5, 9)))
    apps = A["ai_apps"]
    t = 0
    for u in users:
        for _ in range(r.randint(3, 7)):
            ap = r.choice(apps); t += r.randint(2, 40)
            k = dict(user=u["name"], ai_app=ap["name"], ai_domain=ap["domain"], dept=u["dept"])
            b.s(t, "fortigate", "appctrl_ai", "%s used %s" % (u["name"], ap["fg"]), "", False, **k)
            if r.random() < 0.3: b.s(t + 1, "fortidlp", "shadow_ai_use", "AI usage visibility: %s" % ap["name"], "", False, **k)
            if r.random() < 0.2: b.s(t + 2, "fortisase", "swg_ai_allow", "GenAI site allowed (monitor)", "", False, **k)
        ap = r.choice(apps); k = dict(user=u["name"], ai_app=ap["name"], ai_domain=ap["domain"], dept=u["dept"])
        if r.random() < 0.5: b.s(t + 5, "fortigate", "appctrl_ai_block", "FortiGate blocked %s" % ap["fg"], "", False, **k)
        if r.random() < 0.4: b.s(t + 8, "fortigate", r.choice(["dlp_ai_block", "dlp_ai_log"]), "FortiGate DLP violation toward %s" % ap["fg"], "T1567", True, **k)
        if r.random() < 0.3: b.s(t + 9, "fortidlp", "shadow_ai_paste", "Sensitive data pasted into %s" % ap["name"], "T1567", True, **k)
    return b.steps


@scenario("mail_hygiene", "Email flow and mail threat mix",
          "A realistic mix of inbound, outbound, newsletter, spam, adult-content, malicious-URL, attachment and impersonation mail. Feeds the FortiAnalyzer FortiMail dashboards.",
          ["Phishing", "Email"])
def mail_hygiene(A, r):
    a = actor(A, r); b = B(a)
    mix = ["mail_ok"] * 10 + ["mail_out"] * 5 + ["mail_newsletter"] * 4 + ["mail_spam"] * 5 + ["mail_adult", "mail_url_attack", "mail_attach_attack", "mail_impersonation", "smtp_auth_fail"]
    for i in range(r.randint(30, 50)):
        u = r.choice(A["users"])
        b.s(i * r.randint(5, 40), "fortimail", r.choice(mix), "", "", False, user=u["name"], email_to=u["email"])
    b.s(10, "fortimail", "mail_phish_blocked", "Impersonation blocked", "T1566", True, user=a["user"], email_to=a["email_to"])
    b.s(12, "fortimail_ws", "detect_phish", "Phishing detected after delivery", "T1566", True, user=a["user"], email_to=a["email_to"])
    return b.steps
