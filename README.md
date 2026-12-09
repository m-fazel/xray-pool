# Xray Pool

A small personal Xray subscription collector. It fetches configured subscription sources, parses supported Xray links, deduplicates them, validates nodes through a temporary local Xray SOCKS inbound, detects the real exit IP/country, and publishes Base64 subscriptions compatible with clients such as v2rayNG.

## Low-resource mode for a shared VPS

Defaults are deliberately conservative for a VPS that also runs 3x-ui:

- One Xray validation process at a time.
- One node per scan cycle, at least 30 seconds apart.
- Source refresh once per hour; sources are fetched sequentially.
- Maximum 40 sources, 2 MB per source, 500 new candidates per source per refresh, and 2,000 active nodes. A separate bounded SQLite table tracks retries for failed configurations.
- Speed tests are disabled by default and require both ENABLE_SPEED_TEST=true and ALLOW_SPEED_TESTS=true.
- Only nodes successfully checked in the last 24 hours are published.
- The systemd unit caps this service cgroup, including child Xray processes, at 20% CPU and 256 MB RAM.

The systemd limits apply only to xray-pool.service; they do not change or restart 3x-ui. If the pool reaches its memory limit, systemd contains the impact to the pool service rather than letting it consume memory without bounds.

## Node lifecycle

- The worker matches configurations across sources by protocol, endpoint, credentials and connection settings. Display names, JSON key order, Base64 formatting and equivalent URL encodings are ignored. On first startup after an upgrade, SQLite merges existing duplicates and keeps a recently successful record when available.
- A new candidate enters the subscription only after an HTTPS check through Xray returns a public exit IP. Nodes that are still healthy stay in the pool when an upstream source drops them or fails to refresh. Healthy nodes become due for rechecking at 75% of the subscription freshness window by default (18 hours with the default 24-hour window).
- A failed check immediately takes a node out of the feed. Previously working nodes get another check after they have been offline for at least 15 minutes. If they fail again, they free their slot. New candidates that fail free their slot on the first failure. A failed configuration becomes eligible for rediscovery from an upstream source after a 24-hour cooldown.
- Refreshes advance through each source so already known or failed links at the top do not consume the new-candidate quota. The dashboard shows how many nodes are currently published, pending, or in cooldown.

## Requirements

- Linux with systemd.
- Python 3.10+.
- Xray-core installed at /usr/local/bin/xray (or set XRAY_BIN).
- git and python3-venv.

## Install

Create a dedicated service account and install the app:

```bash
sudo useradd --system --home-dir /opt/xray-pool --shell /usr/sbin/nologin xraypool
sudo install -d -o root -g xraypool -m 0750 /opt/xray-pool
sudo git clone https://github.com/m-fazel/xray-pool.git /opt/xray-pool
sudo chown -R root:xraypool /opt/xray-pool
sudo chmod -R g+rX /opt/xray-pool
sudo install -d -o xraypool -g xraypool -m 0750 /opt/xray-pool/data

sudo python3 -m venv /opt/xray-pool/.venv
sudo /opt/xray-pool/.venv/bin/pip install --no-cache-dir -r /opt/xray-pool/requirements.txt

sudo install -o root -g xraypool -m 0640 /opt/xray-pool/.env.example /opt/xray-pool/.env
sudo nano /opt/xray-pool/.env
```

Set different long random values for ADMIN_TOKEN and SUBSCRIPTION_TOKEN. Keep HOST=127.0.0.1. If an older .env exists, the code clamps aggressive scan intervals to conservative minimums. Speed tests remain disabled unless both opt-in flags are true. Copying .env.example does not overwrite an existing .env.

Install and start:

```bash
sudo install -o root -g root -m 0644 /opt/xray-pool/deploy/systemd/xray-pool.service /etc/systemd/system/xray-pool.service
sudo systemctl daemon-reload
sudo systemctl enable --now xray-pool
sudo systemctl status xray-pool
sudo journalctl -u xray-pool -f
```

## Subscription URLs

Use SUBSCRIPTION_TOKEN from .env:

- All countries: http://127.0.0.1:8787/sub/all?token=YOUR_SUBSCRIPTION_TOKEN
- Russia: http://127.0.0.1:8787/sub/ru?token=YOUR_SUBSCRIPTION_TOKEN
- Germany: http://127.0.0.1:8787/sub/de?token=YOUR_SUBSCRIPTION_TOKEN
- United States: http://127.0.0.1:8787/sub/us?token=YOUR_SUBSCRIPTION_TOKEN
- Türkiye: http://127.0.0.1:8787/sub/tr?token=YOUR_SUBSCRIPTION_TOKEN
- Japan: http://127.0.0.1:8787/sub/jp?token=YOUR_SUBSCRIPTION_TOKEN
- Regional feeds: use one of the following slugs after `/sub/`.
  - `europe`, `africa`, `north-america`, `south-america`, `latin-america`, `oceania`
  - `asia`, `central-asia`, `east-asia`, `south-asia`, `southeast-asia`, `west-asia`, `middle-east`
- Available locations and feed counts (JSON): http://127.0.0.1:8787/sub/locations?token=YOUR_SUBSCRIPTION_TOKEN

Feeds use the country of the measured exit IP. Regions can overlap. When a multi-country feed reaches its limit, each verified country gets a turn before the feed takes more entries from the same country. Nodes with an unknown country still appear in the global feed when space is available. Add country-specific upstream subscriptions to expand geographic coverage. Empty regional feeds fill as healthy nodes from those locations are discovered.

For v2rayNG outside the VPS, put the app behind an HTTPS reverse proxy and use its public HTTPS URL. Do not bind FastAPI to 0.0.0.0 or expose port 8787 directly.

## Rescan from scratch

Stop the pool service and run `python -m app.reset --backup /path/to/new-backup.sqlite3` with the installation's virtual environment and working directory. The command saves a private SQLite backup, clears discovered nodes and cooldowns, and resets fetch progress for registered sources. Pass `--source URL` for each additional subscription you want to register during the reset. Start the service to fetch sources immediately. Feeds refill as probes succeed.

## Resource tuning

The supplied systemd unit sets CPUQuota=20%, MemoryHigh=192M, MemoryMax=256M, low CPU/I/O weights and Nice=10. These are limits for the pool service only.

To reduce load further, increase SCAN_INTERVAL_SECONDS or NODE_RECHECK_SECONDS. Do not increase concurrency on a 1-vCPU server. Keep both speed-test flags disabled unless speed ranking is essential.

## Supported links

VLESS, VMess, Trojan, Shadowsocks, SOCKS, and SOCKS5. Clash YAML, Hysteria2, TUIC, and WireGuard are not parsed by the current parser.
