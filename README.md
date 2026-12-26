# pathwatch

A self-hosted network analysis tool that continuously monitors the path to the destinations you care about. It records per-hop latency and loss alongside real HTTP/HTTPS, TCP and DNS timing, so you can tell "a router is rate-limiting my pings" from "my connection is actually broken". Its feature set is comparable to commercial path-analysis and network-monitoring products, but it ships as a single static binary with an embedded web dashboard, plus a multi-arch Docker image for servers and NAS devices such as Synology.

## Goal

Give home labs, small networks and anyone troubleshooting flaky connectivity a free, always-on way to see where on the path a problem occurs, how long it has been happening, and whether it affects real traffic.

## Features

- **Whole-network verdict**: the Overview opens with one answer for the network, from this server outwards: your network (gateway), DNS (your own resolver, such as AdGuard Home or Pi-hole, through a DNS probe), your ISP, the internet and the destinations, for example "Your DNS resolver adguard (192.168.1.5:53) is not answering" or "Your internet connection is down: the router answers, nothing beyond it does".
- **Plain-language diagnosis**: each target says what is wrong and where, for example "Loss or delay starts at hop 3, which other targets share" (your ISP) versus "the web server answers with an error (HTTP 503)", and explains rate-limited hops instead of alarming about them.
- **Hop-by-hop path analysis**: sent/lost, loss %, min/avg/max/current/p95 and jitter for every hop, with inline latency bars and hostname/ASN enrichment.
- **Path timeline**: a per-hop heatmap over time with route changes and monitor gaps marked, updated live.
- **End-to-end probes**: HTTP/HTTPS (DNS, connect, TLS, TTFB, transfer), TCP connect and DNS, correlated on the same time axis as the hops.
- **Rate-limit-aware alerting**: end-to-end probes decide; loss on an intermediate router alone never pages you. Hysteresis, cooldowns, silences, maintenance windows, and queued retries. Webhook (Discord, Slack, ntfy, generic) and email channels, with a "Send test" button per channel (Settings) and `pathwatch notify-test`.
- **From alert to evidence in one click**: every alert opens the target page at the time it happened, alert markers on the timeline zoom to the incident, and a target or a single rule can be silenced from the target page.
- **MOS score** per target from latency, jitter and loss.
- **Public IP on the dashboard**: the Overview shows your public IPv4 and IPv6 address with its network (ASN), when it last changed and a history of changes, so ISP renumbering, a dropped PPPoE session or a silent failover to a backup line is visible at a glance. A `public_ip_change` rule notifies on each change. Opt-in (Settings → Public IP, or "Turn on" on the card) because it asks OpenDNS, or a URL you choose, for your address.
- **DNS answer checks**: a DNS probe can verify the answer, not just that one came back: expected addresses or CIDRs (`expect`), a made-up name that must stay NXDOMAIN to catch ISP rewriting (`expect_nxdomain`), or agreement with a second resolver (`compare_with`) to catch stale caches and broken blocklists.
- **Devices**: the [EndPlot](https://github.com/I-press-buttons/EndPlot) app on a Mac can report the problems it has, and the Overview shows them next to what pathwatch saw at the time: "Only MacBook saw this: probably its Wi-Fi" or "pathwatch saw trouble too: probably the router or your ISP". Press "Add device" there for the settings to paste into EndPlot.
- **Monitor health**: pathwatch watches itself (free disk space for the database, database size and failed or dropped writes, probe rounds that run late or cannot send, and optionally the clock offset against an NTP server) on an Overview card, in `/api/system` and `/metrics`, and through a `monitor_health` alert rule.
- **Daily or weekly digest**: a summary over your notification channels with availability, latency and alerts per target, public IP changes and monitor health, to catch slow drift that never crosses an alert threshold. Preview and Send now in Settings → Digest.
- **Data export and ISP report**: download the selected range as CSV or JSON (per-hop or per-probe rollups), or open a printable report with availability, latency, MOS, incidents, the first degraded hop of each incident, probe impact, monitoring gaps and path changes.
- **Long-term history** in SQLite with automatic rollups and retention.
- **Configurable from the UI or YAML**: manage targets (hostname, IPv4, IPv6; hop tracing works over both families), intervals, thresholds and alert rules in the browser, or keep everything in a version-controlled file.
- **Themes**: nine built-in, including Dark, Nord, Solarized and a green/yellow/red Classic scale.
- **Prometheus metrics** (opt-in): `GET /metrics` with per-target, per-hop and per-probe gauges, behind the same Basic auth as the API. See [Prometheus](#prometheus).
- **Pure Go, no CGO**: Linux (amd64, arm64, armv7) and Windows.

## Screenshots

Screenshots use demo data.

| Target page (Classic theme) | Overview (Dark theme) |
|---|---|
| ![Target page](docs/screenshots/target-classic.png) | ![Overview](docs/screenshots/overview-dark.png) |

## Quick start (Docker)

```sh
docker run -d --name pathwatch \
  --network host \
  --cap-drop ALL --cap-add NET_RAW \
  --security-opt no-new-privileges:true \
  --read-only --tmpfs /tmp \
  --restart unless-stopped \
  -e TZ=Europe/London \
  -e PATHWATCH_PASSWORD='choose-a-long-password' \
  -v pathwatch-data:/data \
  ghcr.io/i-press-buttons/pathwatch:latest
```

Open <http://localhost:8095> and log in as `admin`. `--network host` makes probes follow your real traffic path, and `--cap-add NET_RAW` allows raw ICMP for hop tracing. The container runs as root but drops every other capability, cannot gain privileges, and has a read-only root filesystem; only `/data` is writable (see [Container hardening](#container-hardening)). If `PATHWATCH_PASSWORD` is omitted, a random one is saved to `/data/.pathwatch-password` and logged.

To build from source (Go 1.26.10 or later, latest 1.27 patch recommended; no C toolchain): `go build ./cmd/pathwatch && ./pathwatch run --config pathwatch.yaml`. A one-shot trace is available with `pathwatch trace <host>`.

After setting up a webhook or email channel, check it end to end with Settings → Notification channels → Send test, or `docker exec pathwatch pathwatch notify-test`.

### Verifying downloads

Release archives and the Docker image carry build provenance attestations. Verify them with the `gh` CLI:

```sh
gh attestation verify pathwatch_X.Y.Z_linux_amd64.tar.gz --repo I-press-buttons/pathwatch
gh attestation verify oci://ghcr.io/i-press-buttons/pathwatch:X.Y.Z --repo I-press-buttons/pathwatch
```

### Container hardening

The image runs as root (raw ICMP sockets work most reliably that way on Synology kernels), so the examples confine that process: `--cap-drop ALL --cap-add NET_RAW` keeps the only capability pathwatch uses, `no-new-privileges` blocks privilege gain, and `--read-only` with a `/tmp` tmpfs leaves `/data` as the only writable path. The compose file and Portainer stack in `deploy/` use the same settings. To check: `docker exec pathwatch grep -E 'CapEff|NoNewPrivs' /proc/1/status` should show `0000000000002000` and `1`, and the log should contain `icmp_mode=raw`.

- **Data folder ownership.** Without `DAC_OVERRIDE`, root can only write to `/data` if the host folder is owned by root or is world-writable. A folder owned by another user (typical on Synology, where File Station creates folders owned by your DSM user) fails at startup with `write starter config: open /data/pathwatch.yaml: permission denied`. Fix it with `sudo chown root:root <data folder>`, or add `--cap-add DAC_OVERRIDE`. Existing installs whose files are already root-owned are not affected.
- **Log file location.** With `--read-only`, a `log.file` outside `/data` cannot be opened. pathwatch prints a warning and keeps logging to stderr (`docker logs`). A relative `log.file` resolves next to the config file, so it lands in `/data`.
- **Non-root (advanced, not the default).** You can run with `user: "<uid>:<gid>"`, but the image has no file capability on the binary, so a non-root process gets no effective `NET_RAW` and raw ICMP fails; it only works with unprivileged datagram ICMP where the host's `net.ipv4.ping_group_range` allows it (often not enabled on Synology). The data folder must be owned by that uid. If you build your own image with `setcap cap_net_raw+ep` on the binary, do not combine that with `no-new-privileges` unless you have verified it on your runtime: file capabilities can be ignored under `no_new_privs` depending on the Docker/runc version, and with `+ep` a container started without `NET_RAW` in its bounding set will refuse to execute the binary at all.
- `NET_RAW` on the host network also allows raw packet sockets on all host interfaces. That is inherent to raw ICMP mode.

## Prometheus

Set `metrics.enabled: true` in `pathwatch.yaml` (default `false`; the endpoint answers 404 otherwise) and scrape `/metrics`. It sits behind the same Basic auth, Host check, security headers and failed-login limiter as the API. Values cover the last 5 minutes and come from the 1-minute rollups, so scrapes are cheap; scraping more often than once a minute gains nothing.

```yaml
scrape_configs:
  - job_name: pathwatch
    scrape_interval: 1m
    metrics_path: /metrics
    scheme: http                 # https with built-in TLS or a reverse proxy
    basic_auth:
      username: admin
      password_file: /etc/prometheus/pathwatch.pass
    static_configs:
      - targets: ["nas.local:8095"]
```

Metrics (all prefixed `pathwatch_`, times in seconds, ratios 0..1; series without data are omitted): `target_up`, `target_paused`, `target_loss_ratio`, `target_rtt_{avg,min,max,p95}_seconds`, `target_jitter_seconds`, `target_mos`, `target_hops` (labels `target`, `host`); `hop_loss_ratio`, `hop_rtt_avg_seconds` (labels `target`, `ttl`); `probe_total_seconds`, `probe_{dns,connect,tls,ttfb,transfer}_seconds`, `probe_error_ratio`, `probe_http_status`, `probe_cert_expiry_timestamp_seconds` (labels `target`, `probe`, `type`); `alerts_active`, `outbox_pending`, `build_info{version}`; monitor health: `monitor_health` (0 ok, 1 warning, 2 critical), `monitor_issues`, `disk_free_bytes`, `disk_free_ratio`, `db_size_bytes`, `db_writes_dropped_total`, `db_write_errors_total`, `db_last_commit_seconds`, `icmp_rounds_total`, `icmp_rounds_late_total`, `icmp_rounds_discarded_total`, `icmp_send_errors_total`, `clock_offset_seconds`, `goroutines`, `heap_bytes`; and, while public IP monitoring is on, `public_ip_info{family,address}` and `public_ip_since_timestamp_seconds{family}`.

## Security

- The web UI uses HTTP Basic auth. Over plain HTTP (the Docker default, `0.0.0.0:8095`) the password is sent in clear text with every request. Use it that way only on a network you trust, and do not forward port 8095 from the internet.
- For remote access use a VPN, an HTTPS reverse proxy (Caddy, Traefik, Synology's built-in reverse proxy), or built-in TLS (`tls.cert_file` / `tls.key_file`). With built-in TLS the image's plain-HTTP healthcheck fails; override `healthcheck:` in your compose file (for example `wget -q --no-check-certificate -O- https://127.0.0.1:8095/healthz`) or terminate TLS in a reverse proxy instead.
- Set `PATHWATCH_PASSWORD` yourself, and make it at least 12 characters (a shorter one logs a startup warning). A generated password is printed to the container log, where anyone with log access can read it, and stored in `/data/.pathwatch-password` (mode 0600).
- On a loopback bind (for example `PATHWATCH_LISTEN=127.0.0.1:8095` behind a reverse proxy on the same machine) authentication is off unless `PATHWATCH_PASSWORD` is set, so set it. While auth is off, requests whose `Host` header is not `localhost`, a loopback IP or the `public_url` host are rejected with `421` (DNS-rebinding protection). A local reverse proxy in front of an auth-less instance must therefore have its public hostname in `public_url`; `X-Forwarded-Host` is not trusted for this check.
- Every response carries `Content-Security-Policy` (including `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`, so the UI cannot be framed by another site. `Strict-Transport-Security` is sent only with built-in TLS.
- Failed login attempts are rate-limited per client IP (`429` with `Retry-After`) and logged at warn level as `authentication failed`, which fail2ban or similar can watch for. Behind a reverse proxy all clients may appear as the proxy's address, so limit access at the proxy too.
- A device key (Overview → Devices) can only submit that device's problem reports; it opens nothing else, and removing the device revokes it. Over plain HTTP it is sent in clear text like the password.
- State-changing API calls (POST/PUT/PATCH/DELETE) are refused when cross-site, and endpoints with a body require `Content-Type: application/json`. Behind a reverse proxy, set `public_url` so the origin check matches the public address.
- Webhook `body_template`s are not escaped automatically; see the template rules in [docs/SPEC.md](docs/SPEC.md#channels).

## Documentation

- [docs/SYNOLOGY.md](docs/SYNOLOGY.md): Synology + Portainer deployment
- [docs/SPEC.md](docs/SPEC.md): design and full configuration reference
- [docs/API.md](docs/API.md): JSON API used by the UI

pathwatch has no telemetry and only contacts the targets and notification endpoints you configure, plus, only when you turn them on, the public IP source (OpenDNS by default) and the NTP server for the clock check.

## License

[MIT](LICENSE)


## Security updates (October 2026)

Build with Go 1.26.10 or later; go.mod enforces this minimum. Docker uses a patched, digest-pinned builder and refreshed Alpine runtime. Rebuild and replace existing binaries/images to adopt the crypto/x509 certificate distrust fix. Check the compiler embedded in a deployed binary with `go version -m /path/to/pathwatch`.
