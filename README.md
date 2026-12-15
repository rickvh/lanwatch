# LanWatch

LanWatch scans your LAN (or one VLAN) and shows the devices it finds (MAC, IP) and
their open TCP ports in a web page, together with a summary of the network: subnet,
own IP/MAC, gateway, DHCP server, DNS servers and internet connectivity.

Devices seen in the last scan are **green**; devices no longer seen are **grey**.
* Ports open in the last scan are green; ports seen earlier but not in the last scan are grey.
* Each device shows its **vendor** (from the embedded IEEE registry, offline; locally administered/randomized MACs are labelled as such) and its **hostname** (reverse DNS, with mDNS as a fallback).
* Method (`mac`: ARP sweep of the selected interface; `ip`: also probe all subnets of all interfaces over TCP, always from the selected interface; `-m` flag), ports and interface are editable in the page. Scans are started manually with the **Scan now** button; nothing is scanned automatically. Interfaces and devices can get a description (e.g. `VLAN 10`).
* Settings, descriptions and device history are stored in a SQLite database (`-db`, default `lanwatch.db`) and survive restarts. Once settings have been saved from the page they take precedence over `-p`, `-I` and `-m`.

## Run (Docker, Linux host)

```sh
docker build -t lanwatch .
docker run -d --name lanwatch --restart unless-stopped \
  --network host --cap-drop ALL --cap-add NET_RAW \
  -v lanwatch:/data \
  lanwatch -p 22 -p 80,443 -p 8000-8100
```

Then open `http://<host>:8080`. Or use `docker compose up -d`.

* `--network host` is required: the ARP sweep must see the host's real interfaces.
  It does **not** reach your LAN from Docker Desktop (macOS/Windows), where containers run in a VM.
* `NET_RAW` is the only capability needed.
* **The web interface has no authentication.** Anyone who can reach the port can change the
  settings. Restrict access with `--listen 127.0.0.1:8080` or a firewall.

## Without Docker

```sh
go build -o lanwatch ./cmd/lanwatch
sudo ./lanwatch -p 22,80,443     # or: sudo setcap cap_net_raw+ep ./lanwatch
```

## Options

| Flag | Description |
|------|-------------|
| `-p`, `--ports` | ports or ranges, e.g. `22,80,8000-8100`; repeatable; replaces the default list |
| `-I`, `--interface` | interface to scan (default: the interface of the default route) |
| `-u`, `--udp-ports` | UDP ports to probe (default `53,123,161`; empty = none) |
| `--db` | SQLite database file (default `lanwatch.db`; the Docker image uses `/data/lanwatch.db`, the `lanwatch` volume) |
| `--listen` | web interface address (default `:8080`) |
| `--describe-interface name=text` | description of an interface, repeatable (`--describe-interface eth1="VLAN 10"`) |
| `--describe-device mac=text` | description of a device, repeatable |

## Policy checks (firewall / VLAN verification)

LanWatch can verify that firewalls and VLANs are configured as intended. Connect it to every VLAN with a separate
interface, select an interface in the header (the *source*), define rules for it and press **Scan now**.

* **Rules** are per source interface: `allow` or `deny`, a destination (`any`, an IP or a CIDR), a protocol
  (`any`, `tcp`, `udp`, `icmp`) and optional ports. The first matching rule decides, so put exceptions (allow) above
  broader deny rules. Empty ports means: check the configured scan ports.
* **Probes** per host: TCP connect, UDP datagram (DNS, NTP and SNMP get a real request) and ICMP echo. Each result is
  *open* (answered), *closed* (actively refused) or *filtered* (no answer: dropped by a firewall, or the host is down).
  Ports named in rules are added to the scan automatically (max. 1024 per rule).
* **Verdict** after each scan, re-evaluated immediately when rules change:
  *violation* (reachable although denied), *blocked* (not reachable although explicitly allowed),
  *unclassified* (reachable, no rule covers it). Each rule shows pass / fail / not tested.
* To test other VLANs from the selected interface use the **IP** method; the MAC method only sees the interface's own
  subnet (and only hosts that answer ARP).
* Limits: UDP silence is ambiguous (closed firewall or an ignored request), so it is never counted as *blocked*;
  ICMP needs `NET_RAW` (already required for ARP); a host that does not exist cannot be told apart from one that is
  dropped.

## Notes and limits

* One interface is scanned at a time; switch in the page or with `-I`. Each interface keeps its own history while LanWatch runs.
  Tagged VLAN sub-interfaces (`eth0.10`) appear as normal interfaces.
* Subnets larger than a /16 are refused.
* The DHCP server is found on a best-effort basis from lease files (systemd-networkd, NetworkManager, dhclient).
  Inside a container, mount them read-only, e.g. `-v /var/lib/dhcp:/var/lib/dhcp:ro`; otherwise it shows "unknown".
* The DNS servers come from `/etc/resolv.conf` (may be `127.0.0.53` with systemd-resolved).
* The internet check is a TCP connect to 1.1.1.1/8.8.8.8 port 443 via the host's default route.
* Hostnames come from two sources, queried in parallel for every device found: a reverse DNS (PTR) query to the
  DNS server(s) of the host (works when e.g. your router serves DHCP clients), and a unicast mDNS query sent
  to the device itself (works for Apple, Linux/avahi and many printers; gives names like `my-phone.local`).
  DNS wins if both answer. NetBIOS names are not looked up. A hostname that can't be resolved in a later scan
  keeps its last known value.
* The vendor registry is embedded in the binary (`internal/oui/oui.tsv.gz`, from the IEEE MA-L/MA-M/MA-S lists).
  Refresh it with `go generate ./internal/oui`.
* Only devices that answer ARP are found; port scans are TCP connect scans.


## Development

```sh
go test ./...                         # runs on macOS too; ARP sweeping itself needs Linux
GOOS=linux go vet ./...
```
