<p align="center"><img src="static/logo.png" alt="AIHACKYOU.COM" width="160"></p>

# SecGen

**A security event generator for testing SOC platforms.** SecGen creates realistic, correlated attack scenarios and everyday background traffic, then sends them to your lab by syslog or API, so you can test detections, dashboards, correlation rules and playbooks without a real attack.

It was built for **Fortinet SOC products** (FortiSIEM, FortiAnalyzer, FortiSOAR) and mixes in events from Fortinet and third-party sources, with a focus on **AI threats**: prompt injection, jailbreaks, shadow AI and data leaks to AI apps.

Developed by **Ricardo Riveira** ([aihackyou.com](https://aihackyou.com)).

![Run screen with the event plan](docs/screenshots/run-plan.png)

## Contents
[What you can do](#what-you-can-do) | [Quick start](#quick-start) | [First run](#first-run) | [Attack scenarios](#attack-scenarios) | [Supported sources](#supported-sources) | [Custom devices](#custom-devices) | [NDR pcap replay](#ndr-pcap-replay) | [Configuration](#configuration) | [Other ways to run it](#other-ways-to-run-it) | [Limitations](#limitations) | [Safety](#safety)

## What you can do
- **Simulate attacks end to end.** Each scenario is a chain of events across several products that share the same users, hosts and IP addresses, so correlation rules can fire.
- **See the plan before you send it.** The Run screen shows every event on a timeline, tells you how many events and alerts will be sent, and fills in as they go out.
- **Choose how it is delivered.** Syslog (UDP, TCP or TLS) or HTTP API, per device, to one or several receivers.
- **Open alerts in FortiSOAR** for the key steps of each attack.
- **Backfill history.** Spread timestamps over the last hours so dashboards have data.
- **Edit every log template,** or **add a new vendor** from one example log.
- **Generate and replay pcaps** for a FortiNDR Cloud sensor.

![Sending events](docs/screenshots/run-sending.png)

## Quick start
You need a Linux machine (Ubuntu or similar) with [Docker](https://docs.docker.com/engine/install/) installed.

```bash
docker run -d --name secgen --restart unless-stopped \
  -p 8088:8088 -v secgen-data:/app/data \
  ghcr.io/aihackyou/secgen:latest
```

Open **http://&lt;server-ip&gt;:8088** in a browser.

With Docker Compose instead: download [`compose.yml`](compose.yml) and run `docker compose up -d`.

Your settings (receivers, lab data, edited templates, custom devices, pcaps) are stored in the `secgen-data` volume and survive updates.

**Update**
```bash
docker pull ghcr.io/aihackyou/secgen:latest
docker rm -f secgen        # your data stays in the volume
# then run the docker run command above again
```

**Remove everything**
```bash
docker rm -f secgen && docker volume rm secgen-data
```

## First run
1. Open the **Receivers** tab. Enter the IP address and port of your FortiSIEM, FortiAnalyzer and FortiSOAR, and use the test buttons.
2. Open the **Run** tab. Click one or more attacks, pick a traffic preset (Light, Typical or Heavy), and choose your receivers.
3. Click **Send events** and watch the timeline fill in.

Tips:
- **Show sample logs** displays the exact messages that will be sent. **Download as file** saves them so you can replay them elsewhere.
- **Shuffle plan** picks different users, hosts and timing for the same attacks.
- Syslog is the most dependable path for FortiSIEM. API delivery needs the path and token that match your product version (set them on the Receivers tab).

## Attack scenarios
| Scenario | What it simulates |
|---|---|
| AI: prompt injection and jailbreak | Prompt injection, jailbreak, indirect injection through RAG documents, agent tool abuse and sensitive data in model responses |
| AI: shadow AI and data leakage | Users pasting or uploading sensitive data to unsanctioned AI apps |
| Ransomware | Phishing email, macro, C2, credential dumping, lateral movement, shadow-copy deletion, encryption |
| Phishing and credential theft | Email detections, link click, DNS and web filtering, risky sign-in, mailbox forwarding rule |
| Information leak | USB, cloud and email exfiltration, bulk downloads, large outbound transfers |
| DDoS | Volumetric and application-layer floods with mitigation events |
| IPS and NDR detections | Scans, exploit attempts, brute force, beaconing, DNS tunneling, DGA |
| Impossible travel | Sign-ins from distant locations within minutes |
| Privilege escalation | Kerberoasting, new admin accounts, DCSync, cloud admin roles, sudo |
| Insider threat | Departing-user risk, off-hours access, bulk copy and personal cloud uploads |
| ZTNA violation | Non-compliant or unmanaged devices denied access |

Attack steps that matter are tagged with MITRE ATT&CK techniques where applicable.

## Supported sources
**Fortinet:** FortiGate (traffic, IPS, DoS, AI application control, DNS and web filter, admin events), FortiClient ZTNA / EMS, FortiSASE, FortiMail, FortiMail Workspace Security, FortiEDR, FortiWeb, FortiPAM, FortiADC, FortiSandbox, FortiDeceptor, FortiDLP, FortiAIGate, FortiNDR (appliance, ML detections) and FortiNDR Cloud (detections and events through the API).

**Third party:** Active Directory (Windows Security events, Snare and JSON), DNS, CrowdStrike Falcon (JSON and CEF), Palo Alto Networks PAN-OS, Microsoft Entra ID, Okta, Microsoft 365, AWS CloudTrail, Cloudflare, Zscaler, Linux auditd.

Each source has several event types. Open the **Devices** tab to read or edit the log template for any of them.

**Realistic FortiGate and FortiClient traffic.** The FortiGate device has more than 50 event types, including traffic by outcome (accept, close, timeout, client-rst, server-rst, ip-conn, DNS, ping, SMB), application control (web browsing, social media, uploads), web filter (allowed, malicious, newly observed domain), IPS web-exploit signatures, antivirus and sandbox events, DNS botnet blocks, SSL VPN and IPsec events, SSL inspection anomalies, local traffic, REST API calls, SD-WAN SLA changes, routing and HA messages and admin changes. FortiWeb (WAF attacks and web traffic), FortiPAM (secret verification and password changes), FortiADC and the FortiNDR appliance (ML detections) follow the same approach. Background noise is weighted like a real FortiGate: mostly accepted and closed sessions with some timeouts and resets. The values were modelled on the mix seen in a FortiAnalyzer lab export. The attack scenarios (ransomware, phishing, data leak, DDoS, IPS and NDR, impossible travel, privilege escalation, insider, ZTNA) use these events at the matching steps.

**FortiAnalyzer 8.0 dashboards.** To fill the Gen AI dashboards, run the *GenAI usage across the organization* scenario: many users use sanctioned and unsanctioned AI apps (FortiGate application control with FortiGuard names such as `OpenAI.ChatGPT` and `Microsoft.Azure.AI`), with blocks and DLP violations. To fill the FortiMail dashboards, run *Email flow and mail threat mix*: inbound and outbound mail, newsletters, spam, adult content, malicious URLs, attachments and impersonation. Field values are modelled on what FortiAnalyzer shows; exact dashboard behaviour can vary by version.

Two sources are generated in **two formats** at once, because the products that read them expect different ones:
- **CrowdStrike Falcon:** JSON in the Falcon Streaming API form (what FortiSIEM pulls) and CEF over syslog (what FortiAnalyzer's built-in CrowdStrike parser reads).
- **Active Directory:** Snare-style text and NXLog-style JSON (the form FortiAnalyzer's built-in Windows parser reads).

On the **Run** page, open a device's panel to choose which receivers get which format. For example, send the JSON CrowdStrike device to FortiSIEM and the CEF device to FortiAnalyzer.

## Custom devices
Need a product that is not listed? On the **Custom device** tab:
1. Enter the vendor, model and how it is delivered (syslog or API).
2. Paste one real example log. SecGen detects key=value, JSON, CEF, CSV or plain text, and replaces times, IP addresses, users, hosts, hashes and ports with placeholders.
3. Review the template, name the event, and save. The device then appears on the Run tab like any other.

Template placeholders include `{{src_ip}}`, `{{dst_ip}}`, `{{user}}`, `{{host}}`, `{{domain}}`, `{{ts_iso}}`, `{{ts_syslog}}`, `{{int:1-100}}`, `{{choice:a|b|c}}`, `{{hex:8}}` and `{{uuid}}`. Unknown names are filled with realistic values.

![Custom device builder](docs/screenshots/custom-device.png)

## NDR pcap replay
The **NDR pcap** tab can generate synthetic captures (beaconing, DNS tunneling, DGA, port scan, SSH brute force, SMB lateral movement, large upload, and inert IDS test strings), or take your own `.pcap` / `.pcapng` files, and replay them onto a network interface. This is meant for a FortiNDR Cloud sensor that watches a mirror, SPAN or TAP port. Speed, repeat count, packet rate, IP address rewrite and MAC rewrite are adjustable.

Replay writes raw packets, so run the container in host-network mode with the raw-socket permission (Linux only):

```bash
docker run -d --name secgen --restart unless-stopped \
  --network host --cap-add NET_RAW \
  -v secgen-data:/app/data \
  ghcr.io/aihackyou/secgen:latest
```
or `docker compose -f compose.pcap.yml up -d`. The interface list and the web page are then on the host's network (port 8088).

For a virtual machine:
- Add a second network adapter on the same isolated network as the sensor's monitoring adapter.
- Enable promiscuous mode on that network in your hypervisor (or set the sensor adapter's MAC address in the replay form).
- Choose that adapter on the NDR pcap tab.

Generated captures contain traffic patterns only, never malware. Whether a capture raises a detection depends on the sensor's models and baselines.

## Configuration
| Setting | Default | Meaning |
|---|---|---|
| `SECGEN_HOST` | `0.0.0.0` in Docker, `127.0.0.1` otherwise | Address the web UI listens on |
| `SECGEN_PORT` | `8088` | Web UI port |
| `SECGEN_DATA` | `/app/data` in Docker | Folder for saved settings and pcaps |

Example: `docker run -e SECGEN_PORT=9000 -p 9000:9000 ...`

The **Lab data** tab holds the made-up users, hosts, servers, attacker IP addresses (from documentation ranges), domains, AI apps and locations that events are built from. Edit it to match your lab.

## Other ways to run it
**Without Docker** (Python 3.12 or newer is what it is tested with; no extra packages needed):
```bash
git clone https://github.com/aihackyou/secgen.git
cd secgen
python3 app.py --host 0.0.0.0 --port 8088      # use sudo for pcap replay
```

**Build the image yourself:**
```bash
git clone https://github.com/aihackyou/secgen.git
cd secgen
docker build -t secgen .
docker run -d --name secgen -p 8088:8088 -v secgen-data:/app/data secgen
```

## Limitations
- SecGen was tested against mock receivers. It has **not** been certified against every Fortinet product version.
- Log formats for the newer products (FortiAIGate, FortiDLP, FortiNDR Cloud, FortiMail Workspace Security, FortiSASE, FortiClient ZTNA) are modeled on public documentation and may differ from your version. Adjust the templates on the Devices tab, or use a real sample with the Custom device builder.
- Receiver API paths for FortiSIEM and FortiAnalyzer are editable defaults. Use the path and authentication that match your version, or use syslog.
- FortiAnalyzer normally receives FortiGate logs over its own protocol. Generic syslog input may need to be enabled, and syslog events may not appear in FortiGate-specific log views.
- The FortiSOAR alert body is a template you can edit. Some fields, such as severity, may need values that match your instance.
- The web UI has no login.

## Safety
- **Use SecGen only in a lab or test environment, and send events only to receivers you own.** The events are synthetic, but they can trigger real alerts, tickets, notifications and automated responses.
- The web UI has **no authentication**. Do not expose it to the internet. Keep it on a trusted network or behind a VPN or an authenticating reverse proxy.
- Attacker addresses use reserved documentation ranges and domains use the reserved `.test` name, so nothing points at real infrastructure.

## Contributing and feedback
Bug reports and ideas are welcome through GitHub issues. If a log format does not match your product version, include a sanitized sample log in the issue.

## Disclaimer
SecGen is an independent project and is not affiliated with, endorsed by or supported by Fortinet, Inc. Fortinet, FortiGate, FortiSIEM, FortiAnalyzer, FortiSOAR, FortiMail, FortiDLP, FortiAIGate, FortiNDR, FortiClient and FortiSASE are trademarks of Fortinet, Inc. All other product names, including those of the third-party sources, are trademarks of their respective owners and are used only to describe compatibility. The software is provided as is, without warranty.

## License

[MIT](LICENSE) © 2026 Ricardo Riveira.
