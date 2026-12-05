# Setup

The reference deployment is a Raspberry Pi running the services natively
(Python venv + systemd), with devices reaching it over Tailscale. Adapt freely.

> Do **[SECURITY.md](SECURITY.md)** first. You are about to trust a CA you
> generate. Understand what that means.
> New to the terminology? [**CONCEPTS.md**](CONCEPTS.md) explains every term.

> ### 💡 There's an installer that does all of this
>
> ```bash
> ./install.sh --check     # dry run: prints what it would do, changes nothing
> ./install.sh             # the real thing
> ```
>
> It's idempotent (safe to re-run), asks before anything that matters, and
> `./install.sh --uninstall` reverses it. **This page is the manual version** — read it if
> you'd rather do it yourself, or to understand what the installer is doing on your behalf.

## 0. Get the code onto the box

Everything below runs **on the box itself** (the Pi), not on your laptop — so SSH into it
first, then download this repository there:

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/Chauhan-Siddharth-git/cooldown.git
cd cooldown
```

Everything after this assumes you're in that `cooldown` directory. *(If you plan to change
the code, fork it on GitHub first and clone your fork instead.)*

## 1. The box

- A Raspberry Pi (or any always-on Linux box), Debian-based.
- **Needs Python 3.11 or newer** — both current Raspberry Pi OS releases qualify
  (Bookworm ships 3.11, Trixie ships 3.13). `requirements.txt` picks the matching
  mitmproxy automatically: 11.x on 3.11, 12.x on 3.12+. The full test suite passes on
  both. Check yours with `python3 --version`; the installer verifies it before changing
  anything.
- Install dependencies:
  ```bash
  sudo apt update
  sudo apt install -y redis-server python3-venv python3-pip iptables nftables inotify-tools
  ```
  `nftables` is for the `nft` command the redirect script runs. **Leave
  `nftables.service` disabled**: do not enable, start or stop it. Its
  `/etc/nftables.conf` begins with `flush ruleset`, which wipes Tailscale's rules and
  every rule the redirect script makes. The audit warns if it is enabled.
- Set up the venv (you cloned the repo in step 0):
  ```bash
  python3 -m venv venv
  venv/bin/pip install -r requirements.txt
  ```

## 2. Redis

Enable persistence so state survives reboots (`redis.conf` in this repo is a
reference). At minimum, make sure `redis-server` is running and reachable on
`localhost:6379`.

## 3. Generate and install the CA (the step everyone gets wrong)

- Run mitmproxy once so it generates its CA in `~/.mitmproxy/`:
  ```bash
  venv/bin/mitmdump   # Ctrl-C after it starts; the CA is now generated
  ```
- On a **routed device** (a phone or laptop you've pointed through the box — i.e. one you
  want Cooldown to apply to), browse to **http://mitm.it** and install the certificate for
  your platform.
- **iOS:** installing the profile is not enough — you must also enable full trust:
  **Settings → General → About → Certificate Trust Settings → toggle it on.**
  Without this, Safari silently fails all HTTPS.

Never commit or share the CA. See SECURITY.md.

## 4. Routing (Tailscale)

- Install Tailscale on the box and your phone/laptop.
- Make the box an **exit node** (`tailscale up --advertise-exit-node`, approve it
  in the admin console) and select it as the exit node on your devices. Now all
  device traffic flows through the box, on cellular too.
- **If the phone suddenly loses all internet** and the Tailscale app shows
  *MagicSock Function Not Running* (`ReceiveIPv4`), the phone's own Tailscale client has
  stopped receiving packets. The box is fine. The exit node owns the default route, so
  everything fails at once. Toggle Tailscale off and straight back on in the app. Don't
  leave it off to get online: that also takes you out from under the gate, and the box
  can't tell "Tailscale off" apart from no signal, so nothing alerts. If it recurs, send
  a bug report from the Tailscale app *before* toggling, and note when it happened and
  on which network.

## 5. Redirect + QUIC block

`deploy/cooldown-redirect.sh` transparently redirects `:80/:443` from the Tailscale
interface into mitmproxy and blocks QUIC (UDP/443) so clients fall back to
interceptable TCP. The block is an `nftables` reject in the script's own table,
`inet cooldown`, with a `mangle` drop behind it as a backstop. Tailscale manages neither,
so restarting it cannot reorder or remove them.

The same table refuses, at once, any destination the current network has no route to.
This matters on a network without IPv6: an exit node still offers it to your phone, and
without the refusal apps stall instead of falling back to IPv4. Traffic to the box itself
is exempt. Check with `sudo nft list table inet cooldown`.

## 6. systemd services

The units in `deploy/` run the three processes as the `pi` user from
`/home/pi/cooldown` (adjust paths/user for your box):

- `cooldown-app.service` — Flask (`app.py`)
- `cooldown-proxy.service` — mitmproxy (`addon.py`). Its `--allow-hosts` regex is the
  **TLS-decrypt allowlist**; every gated host must appear here.
  If you gate Instagram, set `Environment=INSTAGRAM_SELF=` to your handle so your own
  profile is free (see the README's Instagram section); empty budgets it.
- `cooldown-redirect.service` — runs the iptables script on boot.

```bash
sudo cp deploy/*.service /etc/systemd/system/
sudo cp deploy/cooldown-redirect.sh /usr/local/sbin/ && sudo chmod +x /usr/local/sbin/cooldown-redirect.sh
sudo systemctl daemon-reload
sudo systemctl enable --now cooldown-app cooldown-proxy cooldown-redirect
```

The app unit ships with `User=cooldownapp`, so create that account and let it reach the
code. Running the web app as a user *without* sudo is what stops a bug in it from becoming
a root compromise:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cooldownapp
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cooldownproxy
sudo chmod 711 /home/$USER      # traverse-only: it can reach the code, not list your home

# give the proxy its own CA directory (cp -a preserves the 600 key modes)
sudo mkdir -p /var/lib/cooldown
sudo cp -a ~/.mitmproxy /var/lib/cooldown/mitmproxy
sudo chown -R cooldownproxy:cooldownproxy /var/lib/cooldown
sudo chmod 700 /var/lib/cooldown /var/lib/cooldown/mitmproxy

# confirm the CA did NOT change — devices trust this exact certificate
sudo openssl x509 -in /var/lib/cooldown/mitmproxy/mitmproxy-ca-cert.pem -noout -fingerprint -sha256
```

The packet-feed background reads one firewall counter to tell encrypted traffic from
plaintext. Grant that account exactly that one read (and nothing more):

```bash
sudo install -m 440 -o root -g root deploy/sudoers.d-cooldown /etc/sudoers.d/cooldown
sudo visudo -c          # validate BEFORE you log out
```

Skip it and everything still works — the background just shows less red. See
[SECURITY.md](SECURITY.md#the-technical-details).

## 6b. Back up the history (recommended)

Your usage history lives on the box's SD card, and a dying SD card is the most common
way a Pi fails. A nightly job writes it to plain JSON, and a script pulls copies to
your laptop:

```bash
sudo cp deploy/cooldown-backup.{service,timer} /etc/systemd/system/
sudo mkdir -p /var/backups/cooldown && sudo chown $USER:$USER /var/backups/cooldown
sudo chmod 700 /var/backups/cooldown
sudo systemctl daemon-reload && sudo systemctl enable --now cooldown-backup.timer
sudo systemctl start cooldown-backup.service     # run one right now
```

Then, **from your laptop** (not the box):

```bash
COOLDOWN_HOST=pi@<your-box> ./pull-backup.sh
```

The files are gzipped JSON you can read without Redis (`zcat backups/<file> | python3 -m
json.tool`). To put one back: `venv/bin/python backup.py --restore <file>` — it refuses to
overwrite existing keys unless you add `--force`.

Only history is saved (what you did, per day). Live state — sessions, current spend, a
running cooldown — is skipped on purpose: it's meaningless an hour later.

## 7. Verify

- `systemctl is-active cooldown-app cooldown-proxy cooldown-redirect cooldown-cawatch redis-server`
  → all `active`. (`cooldown-cawatch` alerts if the CA private key is ever read; it needs
  `inotify-tools`, installed in step 1.)
- On a routed device (one you've pointed through the box), open a budgeted site → you
  should see the gate.
- `curl http://127.0.0.1:5000/remaining` on the box → JSON with per-site budgets.
- Visit `/budget/stats` for the usage dashboard.

## 7b. Optional: get told when something happens (off by default)

Two things are worth knowing about immediately rather than the next time you happen to
open the dashboard: an unexplained reboot, and a read of the CA private key. Both can be
pushed to your phone.

Pick any push endpoint that accepts a plain POST body — [ntfy.sh](https://ntfy.sh) is the
usual choice and needs no account. **The topic name is the credential**: anyone who knows
it can read your alerts, so generate a random one rather than picking a word.

```bash
# a topic nobody will guess
echo "cooldown-$(head -c9 /dev/urandom | base64 | tr -dc 'a-z0-9')"
```

Install it as a systemd drop-in rather than editing the unit, so a redeploy cannot
overwrite it:

```bash
sudo install -d -m755 /etc/systemd/system/cooldown-app.service.d
sudo tee /etc/systemd/system/cooldown-app.service.d/alert.conf >/dev/null <<'EOF'
[Service]
Environment=COOLDOWN_ALERT_URL=https://ntfy.sh/your-topic-here
EOF
sudo chmod 600 /etc/systemd/system/cooldown-app.service.d/alert.conf
sudo systemctl daemon-reload && sudo systemctl restart cooldown-app
```

Then check it actually works, without faking an alarm:

```bash
sudo /usr/local/sbin/cooldown-alert-test.sh
```

That script reads the URL from the **unit's** environment, not your shell — which is the
trap: the variable lives in the drop-in, so a shell that doesn't inherit it reports "not
configured" on a box where it is configured perfectly well.

Subscribe on your phone with the ntfy app, or in a browser at `https://ntfy.sh/your-topic`.

## 8. Make it yours

Edit the top of `app.py`: `SITES`, budgets, `COOLDOWN_SECONDS`, refill rate, the
night-curfew hours, `STUDY_PLAYLISTS`. Remember the **four places** a new site (the fourth, the CA's name constraints, needs
`./rotate-ca.sh` and a re-trust on every device — see CLAUDE.md)
lives (README → Configure). Run `python -m pytest tests/` after changing budget
logic.

## Time zone

The night curfew and daily reset use the box's local time. Set it:
`sudo timedatectl set-timezone <Area/City>`.
