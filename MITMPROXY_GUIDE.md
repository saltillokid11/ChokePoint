# Transparent HTTPS Inspection Guide (`mitmproxy`)

By default, PCAP captures (`tcpdump` / `pcap_summary.py`) see all DNS queries, IP addresses, ports, packet sizes, and TLS/QUIC SNI hostnames — **without** modifying your test devices. To inspect decrypted **HTTPS request/response payloads** (headers, JSON bodies, URLs), you can optionally enable transparent `mitmproxy` interception.

> **Security Note:** Only install the `mitmproxy` CA certificate on dedicated **test devices** you own and control. Disable `mitmproxy` when you're finished inspecting payloads.

---

## How Transparent Mode Works

When you click **Enable mitmproxy** in the Web UI (or run `mitm-start` in the CLI):

1. `mitmweb` (or `mitmdump`) starts in `--mode transparent` listening on port **8081** (with the `mitmweb` browser UI on port **8082**).
2. An isolated `nftables` table (`ip netem_mitm`) redirects TCP ports **80** and **443** arriving on the Wi-Fi AP interface (`wlan0` / `wlp*`) directly into port **8081**.
3. Decrypted flows are viewable live at `http://<host-ip>:8082` and optionally saved to `sessions/mitm_YYYYMMDD_HHMMSS.mitm`.
4. Clicking **Disable mitmproxy** (or `mitm-stop`) terminates `mitmproxy` and deletes the `ip netem_mitm` table cleanly, leaving your normal AP & `tc` shaping untouched.

---

## Step 1: Install `mitmproxy` on the Linux Host

On Debian / Ubuntu / Raspberry Pi OS:

```bash
sudo apt-get update && sudo apt-get install -y mitmproxy
```

Or inside the project's virtual environment:

```bash
.venv/bin/pip install mitmproxy
```

Start it once via the Web UI (**Enable mitmproxy**) to generate the CA certificate at `~/.mitmproxy/mitmproxy-ca-cert.pem` (or `/root/.mitmproxy/mitmproxy-ca-cert.pem` when run under `sudo`).

---

## Step 2: Install the CA Certificate on Your Test Device

Connect your test device to the emulator's Wi-Fi AP, then either:
- Browse to **`http://mitm.it`** from the test device (while `mitmproxy` is enabled), **or**
- Click **CA Cert** in the Network Emulator Web UI to download `mitmproxy-ca-cert.pem`.

### Android (User Certificate — Browsers & Debug Apps)
1. Download `mitmproxy-ca-cert.pem` (or `.cer` from `http://mitm.it`).
2. Go to **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**.
3. Tap **Install anyway** and select the downloaded certificate.

> **Android 7+ App Caveat:** By default, Android apps targeting API 24+ only trust **System** CAs, not User CAs, unless:
> - **Option A (Recommended for your own apps):** Add a debug `res/xml/network_security_config.xml` that trusts `<certificates src="user" />` in debug builds.
> - **Option B (Rooted / Emulator test devices):** Install the hashed cert into the system CA store (`/system/etc/security/cacerts/` or via a Magisk module like `AlwaysTrustUserCerts`).

### iOS / iPadOS
1. Open Safari on the iOS device and navigate to **`http://mitm.it`**, then tap the Apple profile download.
2. Go to **Settings → General → VPN & Device Management** and install the `mitmproxy` profile.
3. Go to **Settings → General → About → Certificate Trust Settings** and toggle **Full Trust** ON for `mitmproxy`.

### macOS
```bash
sudo security add-trusted-cert -d -p ssl -p basic \
  -k /Library/Keychains/System.keychain mitmproxy-ca-cert.pem
```

### Linux (Debian / Ubuntu)
```bash
sudo cp mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
sudo update-ca-certificates
```

### Windows
Double-click `mitmproxy-ca-cert.cer` → **Install Certificate** → **Local Machine** → **Place all certificates in the following store** → **Trusted Root Certification Authorities**.

---

## Step 3: Inspect Decrypted Traffic

1. Toggle **Enable mitmproxy** in the Web UI.
2. Click **Open mitmweb UI** (`http://<host-ip>:8082`) to watch live HTTP/HTTPS requests, headers, and JSON payloads.
3. Review saved `.mitm` files later with:
   ```bash
   mitmweb -r sessions/mitm_20260428_212347.mitm
   # or dump to terminal:
   mitmdump -nr sessions/mitm_20260428_212347.mitm
   ```

---

## Troubleshooting

- **Apps fail with TLS errors even after installing the CA cert:**
  - The app likely uses **Certificate Pinning** (hardcoded public key/cert check) or **QUIC / HTTP3 (UDP 443)**.
  - To force HTTP/2 over TCP so `mitmproxy` can inspect QUIC-enabled clients, temporarily drop UDP 443 on the AP interface:
    ```bash
    sudo nft add rule ip netem_mitm prerouting iifname wlan0 udp dport 443 drop
    ```
  - Pinned apps require a debug build with pinning disabled to inspect payloads.
- **Traffic stops completely after a crash:**
  Run `mitm-stop` (or `sudo nft delete table ip netem_mitm`) to immediately remove transparent redirect rules.
