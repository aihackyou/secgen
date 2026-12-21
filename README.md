# SecGen - security event generator for FortiSIEM, FortiAnalyzer and FortiSOAR labs

Developed by **Ricardo Riveira** to help test Fortinet SOC products.
This is an independent tool and is not an official Fortinet product.

Generates correlated sample attacks and events (ransomware, phishing, AI threats, shadow AI, data leaks, DDoS, IPS/NDR,
impossible travel, privilege escalation, insider threat, ZTNA) from Fortinet and third-party sources, and sends them to
your lab receivers by syslog or API. Includes a custom-device builder and a FortiNDR Cloud pcap generator/replayer.

**Lab use only.** The web UI has no login. Run it on a trusted lab network and point it only at test receivers.

---------------------------------------------------------------------------------------------------

## Quick start (anyone who just wants to run it)

Needs: any Linux (Ubuntu etc.) with Docker installed.

```bash
docker run -d --name secgen --restart unless-stopped \
  -p 8088:8088 -v secgen-data:/app/data \
  ghcr.io/aihackyou/secgen:latest
```

Then open `http://<server-ip>:8088`.

Or with Docker Compose: download `compose.yml`, replace `aihackyou`, then run `docker compose up -d`.

### NDR pcap replay (FortiNDR Cloud sensor)
Replay needs to put packets on a real network interface, so use host networking and raw-socket permission (Linux only):

```bash
docker run -d --name secgen --restart unless-stopped \
  --network host --cap-add NET_RAW \
  -v secgen-data:/app/data \
  ghcr.io/aihackyou/secgen:latest
```
(or `docker compose -f compose.pcap.yml up -d`). Give the VM a second vNIC on the same isolated port group / vSwitch as the
sensor's monitoring vNIC, enable promiscuous mode on that port group (or use the MAC rewrite in the UI to address the sensor NIC),
and pick that interface in the **NDR PCAP** tab. Docker Desktop on Windows/Mac cannot replay onto a real interface.

### Update / remove
```bash
docker pull ghcr.io/aihackyou/secgen:latest && docker rm -f secgen   # then run the command above again
docker volume rm secgen-data                                                 # also deletes saved settings
```
Your settings (targets, assets, template edits, custom devices, pcaps) live in the `secgen-data` volume.

### Run without Docker
Python 3.9+ standard library only: `python3 app.py --host 0.0.0.0 --port 8088` (use `sudo` for pcap replay).

---------------------------------------------------------------------------------------------------

## Publishing it on GitHub (maintainer, one time, ~5 minutes)

1. On github.com create a new repository named **`secgen`** (public if you want to share it).
2. Unzip this package and upload **all files and folders** to the repo (Add file > Upload files, drag everything in).
   **Make sure the hidden `.github` folder is included** (on Windows/Mac turn on "show hidden files"). If it is missing,
   use Add file > Create new file, type the name `.github/workflows/docker.yml`, and paste the contents of that file from this package.
3. Open the **Actions** tab. The workflow "Build and publish Docker image" runs automatically after the upload
   (if Actions are disabled, click to enable them). Wait for the green check (a few minutes).
4. Make the image public so others can pull it without logging in: your profile > **Packages** > `secgen` >
   Package settings > Change visibility > Public.
5. The compose files and commands in this README already use `aihackyou`. If you fork or rename the repo, change `aihackyou` to your GitHub user or organisation name (lower case); the image name is `ghcr.io/<owner>/<repo>`.

Every later push to `main` rebuilds and republishes `:latest` (amd64 and arm64). Tag a release such as `v1.0.0` for a versioned image.
Choose and add a license file before sharing widely.

---------------------------------------------------------------------------------------------------

## What is in the UI
* **Run** - pick attacks (11 correlated scenarios), choose how much everyday traffic to mix in, choose receivers and delivery method. A live plan shows every event on a timeline, tells you in one sentence what will be sent, and fills in as events go out. Includes sample logs, file export, and optional FortiSOAR alerts.
* **Receivers** - IP/host, syslog protocol (udp/tcp/tls) and port, and API scheme/port/path/token for FortiSIEM, FortiAnalyzer and FortiSOAR (add more if needed), with test buttons.
* **Devices** - every built-in template is editable (stored as overrides in the data volume).
* **Custom device** - paste an example log (key=value, JSON, CEF, CSV, text); changing parts become placeholders; save as a new vendor/product/event with syslog or API delivery.
* **NDR pcap** - generate synthetic pcaps (beacon, DNS tunnel, DGA, port scan, SSH brute force, SMB lateral, exfil, inert IDS test strings), upload pcap/pcapng, replay with speed, repeat, packet limit, IP and MAC rewrite.
* **Lab data** - the made-up users, hosts, servers, attacker IPs (RFC 5737 ranges), domains, AI apps and locations that events are built from.

## Devices
Fortinet: FortiGate (traffic, IPS, DoS, AI app control, DNS/web filter, admin events), FortiClient ZTNA/EMS, FortiSASE, FortiMail, FortiMail Workspace Security, FortiDLP, FortiAIGate, FortiNDR Cloud.
Third party: Active Directory, DNS, CrowdStrike Falcon, Palo Alto PAN-OS, Microsoft Entra ID, Okta, Microsoft 365, AWS CloudTrail, Cloudflare, Zscaler, Linux auditd.

## Template placeholders
`{{src_ip}} {{dst_ip}} {{user}} {{host}} {{domain}} {{ts_iso}} {{ts_syslog}} {{ts_date}} {{ts_time}} {{ts_epoch}} {{int:1-100}} {{choice:a|b|c}} {{hex:8}} {{uuid}}` ...
Unknown names fall back to generated values (see `secgen/tpl.py`).

## Known limits - please read
* The generator was tested against local mock receivers only, not real Fortinet products. The Docker image and GitHub workflow were not built or run before packaging; the first GitHub Actions run is their first test.
* Log formats for newer products (FortiAIGate, FortiDLP, FortiNDR Cloud, FortiMail Workspace Security, FortiSASE, FortiClient ZTNA) are best-effort models. Adjust templates to match your instances, or use the Custom device builder with real samples.
* **API paths for FortiSIEM and FortiAnalyzer are placeholders** (`/api/events`). Set the path/auth for your version, or use syslog (the dependable path for FortiSIEM). FortiAnalyzer normally ingests FortiGate logs over its own protocol; generic syslog input may need enabling, and syslog events may not populate FortiGate-specific log views.
* The FortiSOAR alert body is a template (Targets tab). Picklist fields such as severity may need IRIs on your instance.
* A synthetic pcap does not guarantee a FortiNDR Cloud detection; that depends on the sensor's models and baselines.
