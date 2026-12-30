# filter-check-rust

Check a host from many places at once — like check-host.net — plus Iran
filtering detection, in one colorful terminal table. Rust, zero external
crates, single binary, English menu.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/mhrdd47/filter-check-rust/main/install.sh | sudo bash
sudo filter-check
```

Requires `curl` at runtime (HTTPS transport to check-host.net and Globalping).
Prebuilt binary from GitHub Releases when available (checksum-verified),
otherwise builds from source with cargo. Checksum verification is
fail-closed: if a prebuilt binary was downloaded but cannot be verified
(missing/malformed `checksums.txt`, no entry for the asset, no sha256 tool,
or a mismatch), the installer aborts and installs nothing.

## What it does

Enter a host (IP or domain) and optional extra port — or just press Enter
and it auto-detects **this server's public IP** (shown before the check;
behind NAT that is the egress IP, and on IPv6-only setups it may be an
IPv6 address, so it can differ from your tunnel/listen IP). It runs **all
checks together** via the free check-host.net API (no key):

- **Ping** (RTT + packet loss), **DNS** (A record), **TCP** on 443/80/8443
  plus your port, **HTTP** status, **UDP**
- Nodes are discovered live from `check-host.net/nodes/hosts`; **Iran nodes
  are shown first and separated** from world nodes
- **Filtering verdict**: compares Iran vs world for ping/DNS/TCP/HTTP,
  detects DNS poisoning (Iran filter-page IPs `10.10.34.x`; a merely
  different Iran answer is shown as info only, since GeoDNS/CDN answers
  legitimately differ by region), and prints e.g.
  `FILTERED in Iran`, `PARTIALLY FILTERED`, `Reachable`, or `Down everywhere`

Plus **Globalping Iran-only** checks (on by default, menu toggle / `--no-globalping`):

- Up to 10 Iran probes: ~7 residential **eyeball** (home networks — what your
  users actually see) + ~3 datacenter for contrast, each row shows network,
  city and type. Probe count is whatever Globalping has online; not hardcoded
- **Ping, DNS, HTTPS** (Globalping has no raw TCP type; HTTPS covers TCP+TLS
  reachability to your port, default 443)
- Final verdict combines both sources: eyeball probes blocked while
  datacenter probes pass is reported as **FILTERED for Iran home users**

**Shaping check** (separate menu option 4 / `filter-check shaping [host]`,
not part of the default full check):

- **Packet loss + jitter**: from the check-host ping results (4 pings/node),
  Iran vs world. Warns `possible shaping/throttling (indication, not proof)`
  when Iran loss is over 25%, or Iran jitter is over 30ms and at least 3x
  world jitter, while world nodes are clean (loss <=10%, jitter <=15ms)
- **MTR from Iran**: one Globalping Iran eyeball probe (datacenter fallback),
  per-hop loss/RTT table, highlights the hop where loss starts and continues
  to the target; mid-path loss that recovers is noted as usual router ICMP
  rate-limiting, not shaping
- This is an indication only — it does **not** measure upload/download
  speed or prove throttling; that needs real traffic (e.g. iperf) from Iran

## Menu

```
1) Full check (ping+DNS+TCP+HTTP+UDP, all nodes)
2) Full check (Iran + world sample, gentler on rate limit)
3) Iran nodes only
4) Shaping check (loss/jitter + MTR from Iran)
5) Globalping Iran checks: ON/OFF (toggle)
6) Uninstall
0) Exit
```

Results print as ordered bordered tables (Node | Location | Ping | DNS |
TCP | HTTP) with separate Iran / world / Globalping sections, sized to
your terminal; long values wrap instead of being truncated.

## CLI

```bash
filter-check                                   # interactive menu
filter-check check                             # this server's public IP (auto)
filter-check check example.com                 # Iran + world sample (default)
filter-check check example.com 2053 --all      # all nodes, extra port 2053
filter-check check example.com --iran          # Iran nodes only (+ Globalping Iran)
filter-check check example.com --no-globalping # check-host only
filter-check globalping example.com            # Globalping Iran probes only
filter-check shaping example.com               # loss/jitter + MTR from Iran
filter-check shaping                           # shaping for this server's IP
filter-check nodes
filter-check uninstall
```

## Honest limits

- Depends on the check-host.net and Globalping APIs (both free, no key,
  both rate-limited for anonymous use; Globalping is 3 measurements per
  full check). On a Globalping 429 the section is marked failed and the
  check-host table/verdict still print. Iran probe availability varies —
  eyeball probes are volunteers on home connections and can be offline.
- Depends on the check-host.net API: if they rate-limit (`limit_exceeded`)
  or shut the API, remote checks stop working. On a rate limit the tool
  stops launching new checks and still prints the table/verdict from the
  checks that completed, marking the rest as not run. One full check is
  7 check jobs, but each job is 1 create request plus polling
  `check-result` every 2s until nodes finish, plus the node list — roughly
  25-40 HTTP requests in total. Sample/Iran-only scope uses fewer nodes
  per job but the same number of jobs. Do not loop it.
- Node locations are whatever check-host.net reports; an "Iran node" is
  their claim, and individual nodes can be down or unrepresentative (in
  testing, one Iran node passed while seven were filtered).
- ICMP ping is often blocked by hosts even when TCP/HTTP work — the verdict
  weights all signals, but trust TCP/HTTP more.
- UDP result format from the API is not documented; unknown replies are
  shown as `unknown`, not guessed.
- Auto-detected public IP comes from a public echo service
  (api.ipify.org, fallbacks icanhazip.com / ifconfig.me). Behind NAT it is
  the egress IP, not necessarily the IP your tunnel listens on; on
  IPv6-only setups it may be IPv6. Enter the IP/domain manually if unsure.

## License

MIT
