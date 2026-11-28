# Conntrack Probe (`conntrack-probe`)

Pure-Go, zero-CGO interface flow probe using Linux `AF_PACKET` (`TPACKET_V3` zero-copy mmap ring) enriched with Netfilter `/proc/net/nf_conntrack` NAT correlation and exported as **IPFIX (NetFlow v10)** to [`conntrack-collector`](https://github.com/sogasawara/conntrack-collector).

Designed for hosts running bridges, VMs, LXC/Docker containers, VLANs, and PPPoE interfaces where `softflowd` (`libpcap` + NetFlow v5) misses IPv6 and SNAT/DNAT correlation, while pure `conntrack`-only exporters miss bridged L2 traffic and `ingress_ifindex`/`egress_ifindex`.

## Features

- **Zero-CGO `TPACKET_V3` ring capture**: Captures Ethernet (including 802.1Q/QinQ VLAN tags), bridge interfaces, and L3 PPP/TUN interfaces (`ppp0`, `wg0`) without `libpcap`, `clang`, or kernel BTF.
- **IPv4 + IPv6 + L4 inspection**: Walks IPv6 extension headers, captures TCP control flags, IP ToS/DSCP, and `ingress_ifindex` / `egress_ifindex`.
- **Conntrack NAT enrichment**: Correlates both pre-NAT and post-NAT wire tuples against `/proc/net/nf_conntrack` so flows captured on either side of SNAT/DNAT carry `postNATSourceIP*`, `postNATDestinationIP*`, `postNAPTSourceTransportPort`, and `postNAPTDestinationTransportPort`.
- **Unsampled by default**: Exact packet and byte delta accounting (`-sample 1`), with optional `-sample N` support.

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
| `-proc` | `/proc/net/nf_conntrack` | Path to Netfilter conntrack table |
| `-no-conntrack` | `false` | Disable conntrack NAT enrichment |
| `-active-timeout` | `15s` | Active flow delta export interval |
| `-inactive-timeout` | `15s` | Idle flow expiration timeout |
| `-flush-interval` | `2s` | Flow flush & conntrack refresh interval |
| `-sample` | `1` | 1-in-N packet sampling (`1` = unsampled) |
| `-max-flows` | `131072` | Maximum active flows held in memory |

## Packages (`.deb` / `.rpm`)

```bash
make package VERSION=0.1.0
# Outputs dist/conntrack-probe_*.deb and dist/conntrack-probe-*.rpm
```

Edit `/etc/conntrack-probe/probe.env` and enable the service:

```bash
sudo systemctl enable --now conntrack-probe
```

## License

Licensed under the [MIT License](LICENSE). Provided as-is without warranty.
