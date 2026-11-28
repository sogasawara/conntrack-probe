# Conntrack Probe (`conntrack-probe`)

Pure-Go, zero-CGO interface flow probe using Linux `AF_PACKET` (`TPACKET_V3` zero-copy mmap ring) enriched with Netfilter conntrack NAT correlation and exported as **IPFIX (NetFlow v10)** to [`conntrack-collector`](https://github.com/sogasawara/conntrack-collector).

Designed for hosts running bridges, VMs, LXC/Docker containers, VLANs, and PPPoE interfaces where `softflowd` (`libpcap` + NetFlow v5) misses IPv6 and SNAT/DNAT correlation, while pure `conntrack`-only exporters miss bridged L2 traffic and `ingress_ifindex`/`egress_ifindex`.

## Features

- **Zero-CGO `TPACKET_V3` ring capture**: Captures Ethernet (including 802.1Q/QinQ VLAN tags), bridge interfaces, and L3 PPP/TUN interfaces (`ppp0`, `wg0`) without `libpcap`, `clang`, or kernel BTF.
- **IPv4 + IPv6 + L4 inspection**: Walks IPv6 extension headers, captures TCP control flags, IP ToS/DSCP, and `ingress_ifindex` / `egress_ifindex`.
- **Conntrack NAT enrichment**: Correlates both pre-NAT and post-NAT wire tuples against the kernel conntrack table so flows captured on either side of SNAT/DNAT carry `postNATSourceIP*`, `postNATDestinationIP*`, `postNAPTSourceTransportPort`, and `postNAPTDestinationTransportPort`.
- **Live conntrack index over netlink**: Subscribes to conntrack NEW/DESTROY events (`CAP_NET_ADMIN`), so the cost follows the connection rate rather than the table size, and a connection's NAT tuple stays available until its last flow record is exported. Falls back to reading `/proc/net/nf_conntrack` on flushes that have records to enrich when netlink is not permitted.
- **Unsampled by default**: Exact packet and byte delta accounting (`-sample 1`), with optional `-sample N` support (packet and byte counts are both scaled by `N`). Byte counts are IP-layer octets (IP header + payload), so a flow counts the same on Ethernet and on PPP/TUN interfaces.
- **Survives interface churn**: Capture resumes by itself after a link flap, and re-attaches by name when an interface is deleted and recreated (PPPoE reconnects, container veths).

## Build & Run

```bash
make test
make build
sudo ./bin/conntrack-probe -ifaces br0,ppp0 -target 127.0.0.1:9995
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-ifaces` | `""` | Comma-separated interfaces to capture (required, e.g. `br0,ppp0`) |
| `-target` | `127.0.0.1:9995` | IPFIX UDP collector (`host:port`) |
| `-conntrack-source` | `auto` | Where NAT tuples come from: `netlink` (live conntrack events, needs `CAP_NET_ADMIN`), `proc` (read `-proc` on flushes that have records to enrich) or `auto` (netlink, falling back to proc) |
| `-proc` | `/proc/net/nf_conntrack` | Path to Netfilter conntrack table for `-conntrack-source proc` (must not be empty in that mode) |
| `-no-conntrack` | `false` | Disable conntrack NAT enrichment |
| `-active-timeout` | `15s` | Active flow delta export interval |
| `-inactive-timeout` | `15s` | Idle flow expiration timeout |
| `-flush-interval` | `2s` | Flow flush & conntrack refresh interval |
| `-sample` | `1` | 1-in-N packet sampling (`1` = unsampled) |
| `-max-flows` | `131072` | Maximum active flows held in memory |
| `-promisc` | `true` | Put captured interfaces in promiscuous mode. A bridge only passes traffic forwarded between its ports up to the bridge device when it is promiscuous |
| `-ring-block-mb` | `1` | `TPACKET_V3` ring block size in MiB per interface |
| `-ring-blocks` | `8` | Number of `TPACKET_V3` ring blocks per interface |
| `-domain-id` | `1` | IPFIX observation domain ID (0 is mapped to 1) |

## Packages (`.deb` / `.rpm`)

```bash
make package VERSION=0.1.0
# Outputs dist/conntrack-probe_*.deb and dist/conntrack-probe-*.rpm
```

Install on Debian/Ubuntu or RHEL/Alma/Fedora:

```bash
sudo apt install ./dist/conntrack-probe_0.1.0_amd64.deb
# or:
sudo dnf install ./dist/conntrack-probe-0.1.0-1.x86_64.rpm
```

Edit `/etc/conntrack-probe/probe.env` and enable the service:

```bash
sudo systemctl enable --now conntrack-probe
```

The unit runs as an unprivileged dynamic user with `CAP_NET_RAW` (packet capture) and `CAP_NET_ADMIN` (conntrack netlink). To run with `-conntrack-source proc` instead, swap `CAP_NET_ADMIN` for `CAP_DAC_READ_SEARCH` in the unit; `/proc/net/nf_conntrack` also needs a kernel built with `CONFIG_NF_CONNTRACK_PROCFS`. With `net.netfilter.nf_conntrack_events=0` no events are emitted and the probe dumps the table over netlink on every flush instead.

## License

Licensed under the [MIT License](LICENSE). Provided as-is without warranty.
