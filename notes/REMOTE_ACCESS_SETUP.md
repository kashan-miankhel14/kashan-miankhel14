# Remote Access & Device Maintenance Notes

Personal ops notes — **not resume material**. Documents how I set up remote control of my home Garuda Linux (KDE Plasma / Wayland) PC from my Android phone from anywhere, plus the ADB diagnostics and cleanup done on my Vgotel NEW 17 (Android 15).

> Secrets are intentionally **not** in this repo: VNC password (`~/.vnc/passwd`), ADB pairing codes, Tailscale auth URLs, and account inventories live only on the local machines.

---

## 1. Goal & final architecture

Control the home PC (and OpenCode running on it) from the phone when away from home (office / travel), without port-forwarding the router and without `sudo` on the PC.

```
Phone (AVNC + Tailscale)
   │  Tailscale encrypted tunnel (direct on LAN, relay over mobile data)
   ▼
Home PC: tailscaled (userspace) ──► tailscale serve --tcp 5901 ──► 127.0.0.1:5901
                                                                        │
                                                                        ▼
                                          w0vncserver (Wayland portal) → live Plasma desktop → OpenCode
```

Separately, **ADB over Wireless debugging** is used only when phone + PC share the same Wi‑Fi (device maintenance). ADB is *not* part of the remote VNC path.

---

## 2. PC side — Wayland VNC (no sudo needed)

### Why not the usual Xvnc script?
Garuda here runs **KDE Plasma on Wayland** (`XDG_SESSION_TYPE=wayland`, `WAYLAND_DISPLAY=wayland-1`). Classic `Xvnc :1` / `x11vnc` / RealVNC Server either start a **separate virtual X11 session** (won't show the logged-in desktop/OpenCode window) or cannot capture Wayland at all. The correct Wayland-native server is TigerVNC **1.16+ `w0vncserver`**, which uses `org.freedesktop.portal.RemoteDesktop` + PipeWire to share the *current* session.

### Clean install (with sudo)
```bash
sudo pacman -Syu tigervnc xdg-desktop-portal-kde tailscale
vncpasswd                       # writes ~/.vnc/passwd (or ~/.config/tigervnc/passwd)
w0vncserver -PasswordFile ~/.vnc/passwd -rfbport 5901 -RememberDisplayChoice=Always
```
`-RememberDisplayChoice=Always` avoids re-picking the screen on every start. Run from a terminal **inside the desktop session** so the portal is reachable. First connection pops a KDE "Share screen" approval dialog.

### Rootless install actually used here (sandbox had no sudo)
Downloaded the official Arch packages with `curl`, extracted with `bsdtar` under `~/.local/vnc`, and supplied missing shared libs via `LD_LIBRARY_PATH`:
- `tigervnc` (provides `w0vncserver`, `vncpasswd`)
- `pam` (`libpam.so.0`), `audit` (`libaudit.so.1`), `libcap-ng` (`libcap-ng.so.0`)
- `libjpeg.so.8` from an existing local runtime library directory

Port 5901 was opened on the home LAN:
```bash
sudo firewall-cmd --permanent --add-port=5901/tcp && sudo firewall-cmd --reload
```
Verified with a VNC banner probe: `RFB 003.008`.

### Tailscale (rootless userspace mode)
`tailscaled --tun=userspace-networking` needs **no root/TUN device**. State lives in `~/.local/share/tailscale/`, so login survives restarts.

```bash
tailscaled --tun=userspace-networking \
  --socket=/tmp/opencode/tailscaled.sock \
  --state=$HOME/.local/share/tailscale/tailscaled.state \
  --statedir=$HOME/.local/share/tailscale &

tailscale --socket=/tmp/opencode/tailscaled.sock up --hostname=garuda-home
tailscale --socket=/tmp/opencode/tailscaled.sock serve --bg --tcp 5901 tcp://127.0.0.1:5901
```
`serve --tcp` forwards a raw TCP port from the tailnet to localhost:5901 — no public internet port, no router port-forward, encrypted end-to-end.

### Persistence
`tools/start-remote-vnc.sh` (in this repo) is installed at `~/.local/bin/start-remote-vnc.sh` and launched at Plasma login via `~/.config/autostart/remote-vnc.desktop`. It starts `tailscaled` if needed, re-applies `tailscale serve`, and starts `w0vncserver` if port 5901 isn't listening.

**Power setting:** set KDE Power Management → "When idle / lid closed (plugged in)" to *Do nothing*, otherwise the PC sleeps and remote access stops.

---

## 3. Phone side

| Piece | Detail |
|---|---|
| VNC client | **AVNC** (`com.gaurav.avnc`, F-Droid/GitHub release APK) |
| Saved profile | Name `HomePC`, Host `<PC_TAILNET_IP>`, Port `5901`, password stored on device |
| Home-LAN profile/URI | `vnc://<PC_LAN_IP>:5901` (only on the same Wi‑Fi) |
| VPN | **Tailscale** official universal APK, signed into the **same tailnet account** as the PC, VPN permission granted |
| Low-bandwidth tuning | AVNC → Edit server → Advanced → image quality **Low** / **Tight encoding** |
| Away-from-home flow | Tailscale ON → AVNC → HomePC (`<PC_TAILNET_IP>:5901`) → password |

Because Tailscale addresses belong to the *device*, not the network, the same `<PC_TAILNET_IP>:5901` works after switching Wi‑Fi/ISP/location (e.g. Peshawar) as long as the PC stays powered on with any internet connection and both devices are on the same tailnet. Tailscale automatically falls back to a relay when direct peer-to-peer isn't possible.

---

## 4. Verification performed

1. **Home LAN:** `nc` from phone to `<PC_LAN_IP>:5901` → `RFB 003.008`; AVNC displayed the live Wayland desktop; typing from the phone reached OpenCode on the PC.
2. **Tailscale over home Wi‑Fi:** `tailscale status` showed both nodes under the same tailnet; AVNC profile `HomePC` connected via `<PC_TAILNET_IP>:5901`.
3. **Mobile data (Jazz), Wi‑Fi OFF:** `tailscale status` showed phone `active; relay "dbi"` (internet relay, not LAN); VNC accepted the connection through the Tailscale serve proxy; this exact message was typed from the phone into OpenCode on the home PC. ADB showed `offline` as expected because wireless debugging rides on Wi‑Fi.

---

## 5. ADB / Android maintenance (separate from VNC)

Device: **Vgotel NEW 17**, Android 15 (SDK 35), `SSH Telecom SMC (Pvt.) Ltd`.

### Wireless ADB pairing flow
```bash
adb pair <phone-ip>:<pairing-port> <6-digit-code>   # from Developer options → Pair device using Wi-Fi
adb connect <phone-ip>:<connect-port>               # "IP address & Port" on the Wireless debugging screen
adb devices -l
```
- The **pairing port/code** and the **connect port** are different; both change after a reboot.
- Wireless debugging turns **OFF** on reboot and must be re-enabled physically.
- ADB drops immediately if phone Wi‑Fi is turned off (expected).
- Authenticator apps mark windows `FLAG_SECURE`: `adb exec-out screencap -p` and `screenrecord` produce black frames, so QR export cannot be scraped over ADB — use cloud sync / in-app transfer instead.

### Storage cleanup (safe, no personal data removed)
- Phone Manager → Cleaner → One key clean: App caches (896 MB), System garbage (262 kB), Uninstall residual (181 kB); APK garbage was 0 B.
- `adb shell cmd package trim-caches 999999999999` — clears app caches without touching app data/logins.
- Result: ~2.5 GB freed (free space ~19.7 GB → ~22.6 GB of 64 GB). **No apps, photos, chats, downloads, or Trash were deleted.**
- Diagnostics: `dumpsys diskstats` (App Size / App Data / Cache / Photos / Videos / Audio / Other), `du -sm /sdcard/*`, `pm list packages -3`, `dumpsys account`.

### Internet diagnosis
- Phone Wi‑Fi: strong signal (~-50 dBm, 2.4 GHz ch 1, 65 Mbps link), 0% loss to router but high jitter.
- PC on the same Wi‑Fi: ~330 KB/s (~2.6 Mbps) download, 20% packet loss to 1.1.1.1 / 8.8.8.8; phone: 26–33% loss.
- `/proc/net/dev` on the PC showed 0.3–1.0 MB/s continuous inbound traffic — a **YouTube video playing in Chrome on the PC** was saturating the shared WAN link. No VPN, proxy, Private DNS, or Data Saver was active on the phone.
- Phone-side tweaks: Bluetooth OFF (2.4 GHz coexistence), `wifi_scan_always_enabled=0`, force-stopped heavy background apps. Jazz mobile data was deliberately left OFF (emergency bundle).

### Local backup (not in this repo)
Account inventory and a read-only copy of `/sdcard` folders were stored under `~/phone-backup/2027-01-02/` on the PC. Sensitive/personal data is excluded from Git.

---

## 6. Security & troubleshooting

- Never expose port 5901/3389 to the public internet. Keep firewall rules LAN-only and use Tailscale for remote access.
- VNC itself is unencrypted on the LAN; Tailscale encrypts traffic once off-LAN.
- `adb connect` must never be port-forwarded — it grants full device control.
- **"No route to host" from phone to PC:5901** → PC firewall blocking the port; allow 5901/tcp on LAN (see §2).
- **Black VNC screen / portal picker not accepted** → accept the KDE "Share screen" dialog on the PC; restart `w0vncserver` if needed.
- **Can't reach PC from office** → check PC is awake, `tailscaled` is running (`tailscale status`), and phone Tailscale is ON.
