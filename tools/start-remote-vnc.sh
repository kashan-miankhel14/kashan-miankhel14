#!/usr/bin/env bash
# Rootless Tailscale (userspace) + Wayland VNC autostart for Garuda / KDE Plasma.
# Install at ~/.local/bin/start-remote-vnc.sh and reference from
# ~/.config/autostart/remote-vnc.desktop (see notes/REMOTE_ACCESS_SETUP.md).
# No secrets in this script: VNC password is read from ~/.vnc/passwd.
set -u

HOME_DIR="${HOME}"
VNC_PREFIX="${HOME_DIR}/.local/vnc/usr"
# Arch runtime path for libjpeg.so.8 used on this host; adjust if your distro provides it system-wide.
JPEG_DIR="${HOME_DIR}/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/poppler/poppler/lib"
TS_BIN="${HOME_DIR}/.local/tailscale/usr/bin"
SOCK="/tmp/opencode/tailscaled.sock"
TS_STATE="${HOME_DIR}/.local/share/tailscale"

mkdir -p /tmp/opencode "$TS_STATE"
export LD_LIBRARY_PATH="${VNC_PREFIX}/lib:${JPEG_DIR}"

if ! pgrep -f 'tailscaled --tun=userspace-networking' >/dev/null 2>&1; then
  nohup "${TS_BIN}/tailscaled" --tun=userspace-networking --socket="${SOCK}" \
    --state="${TS_STATE}/tailscaled.state" --statedir="${TS_STATE}" \
    > "${TS_STATE}/tailscaled.log" 2>&1 &
  sleep 3
fi

"${TS_BIN}/tailscale" --socket="${SOCK}" serve --bg --tcp 5901 tcp://127.0.0.1:5901 >/dev/null 2>&1 || true

if ! (echo > /dev/tcp/127.0.0.1/5901) 2>/dev/null; then
  nohup "${VNC_PREFIX}/bin/w0vncserver" -PasswordFile "${HOME_DIR}/.vnc/passwd" \
    -rfbport 5901 -RememberDisplayChoice=Always \
    > "${HOME_DIR}/.vnc/w0vncserver.log" 2>&1 &
fi
