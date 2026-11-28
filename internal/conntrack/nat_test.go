package conntrack

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestNATIndexCorrelatesBothSides(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "nf_conntrack")
	content := `ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.0.14 dst=8.8.8.8 sport=50000 dport=443 packets=10 bytes=1200 src=8.8.8.8 dst=203.0.113.10 sport=443 dport=61000 packets=12 bytes=8400 [ASSURED] mark=0 use=2
ipv6     10 udp     17 25 src=2001:db8:1::10 dst=2001:db8:2::20 sport=40000 dport=53 packets=1 bytes=64 src=2001:db8:2::20 dst=2001:db8:1::10 sport=53 dport=40000 packets=1 bytes=128 mark=0 use=1
`
	if err := os.WriteFile(proc, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	idx, err := LoadNATIndex(proc)
	if err != nil {
		t.Fatalf("LoadNATIndex: %v", err)
	}

	// Non-NAT IPv6 UDP flow must NOT be indexed
	if _, ok := idx.Lookup(Tuple{
		Proto:   17,
		SrcIP:   netip.MustParseAddr("2001:db8:1::10"),
		DstIP:   netip.MustParseAddr("2001:db8:2::20"),
		SrcPort: 40000,
		DstPort: 53,
	}); ok {
		t.Fatalf("expected non-NAT flow not to appear in NATIndex")
	}

	// 1. Pre-NAT LAN side lookup (br0)
	m1, ok := idx.Lookup(Tuple{
		Proto:   6,
		SrcIP:   netip.MustParseAddr("192.168.0.14"),
		DstIP:   netip.MustParseAddr("8.8.8.8"),
		SrcPort: 50000,
		DstPort: 443,
	})
	if !ok || m1.PostSrcIP.String() != "203.0.113.10" || m1.PostSrcPort != 61000 {
		t.Fatalf("LAN forward lookup failed: ok=%v mapping=%+v", ok, m1)
	}

	// 2. Post-NAT WAN side lookup (ppp0)
	m2, ok := idx.Lookup(Tuple{
		Proto:   6,
		SrcIP:   netip.MustParseAddr("203.0.113.10"),
		DstIP:   netip.MustParseAddr("8.8.8.8"),
		SrcPort: 61000,
		DstPort: 443,
	})
	if !ok || m2.PreSrcIP.String() != "192.168.0.14" || m2.PreSrcPort != 50000 {
		t.Fatalf("WAN forward lookup failed: ok=%v mapping=%+v", ok, m2)
	}

	// 3. WAN reply lookup (ppp0)
	m3, ok := idx.Lookup(Tuple{
		Proto:   6,
		SrcIP:   netip.MustParseAddr("8.8.8.8"),
		DstIP:   netip.MustParseAddr("203.0.113.10"),
		SrcPort: 443,
		DstPort: 61000,
	})
	if !ok || m3.PostDstIP.String() != "192.168.0.14" || m3.PostDstPort != 50000 {
		t.Fatalf("WAN reply lookup failed: ok=%v mapping=%+v", ok, m3)
	}
}

func TestNATIndexICMPUsesTypeCode(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "nf_conntrack")
	content := "ipv4     2 icmp     1 29 src=192.168.0.14 dst=8.8.8.8 type=8 code=0 id=4660 packets=1 bytes=84 src=8.8.8.8 dst=203.0.113.10 type=0 code=0 id=4660 packets=1 bytes=84 mark=0 use=1\n"
	if err := os.WriteFile(proc, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := LoadNATIndex(proc)
	if err != nil {
		t.Fatalf("LoadNATIndex: %v", err)
	}

	lan, wan, dst := netip.MustParseAddr("192.168.0.14"), netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("8.8.8.8")
	const echoRequest, echoReply = 8 << 8, 0

	// Captured ICMP flows carry type*256+code as destination port and no source port.
	cases := []struct {
		name      string
		key       Tuple
		pre, post [2]netip.Addr
		typeCode  uint16
	}{
		{"request on LAN", Tuple{Proto: 1, SrcIP: lan, DstIP: dst, DstPort: echoRequest}, [2]netip.Addr{lan, dst}, [2]netip.Addr{wan, dst}, echoRequest},
		{"request on WAN", Tuple{Proto: 1, SrcIP: wan, DstIP: dst, DstPort: echoRequest}, [2]netip.Addr{lan, dst}, [2]netip.Addr{wan, dst}, echoRequest},
		{"reply on WAN", Tuple{Proto: 1, SrcIP: dst, DstIP: wan, DstPort: echoReply}, [2]netip.Addr{dst, wan}, [2]netip.Addr{dst, lan}, echoReply},
		{"reply on LAN", Tuple{Proto: 1, SrcIP: dst, DstIP: lan, DstPort: echoReply}, [2]netip.Addr{dst, wan}, [2]netip.Addr{dst, lan}, echoReply},
	}
	for _, c := range cases {
		m, ok := idx.Lookup(c.key)
		if !ok {
			t.Errorf("%s: no NAT mapping found", c.name)
			continue
		}
		if m.PreSrcIP != c.pre[0] || m.PreDstIP != c.pre[1] || m.PostSrcIP != c.post[0] || m.PostDstIP != c.post[1] {
			t.Errorf("%s: unexpected addresses: %+v", c.name, m)
		}
		if m.PreSrcPort != 0 || m.PostSrcPort != 0 || m.PreDstPort != c.typeCode || m.PostDstPort != c.typeCode {
			t.Errorf("%s: type/code not preserved: %+v", c.name, m)
		}
	}
}

func TestNATIndexHandlesDNATAndPortOnlyTranslation(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "nf_conntrack")
	// 1: DNAT 198.51.100.10:80 -> 10.9.9.9:8080. 2: source port rewritten, IPs untouched.
	content := `ipv4     2 tcp      6 431999 ESTABLISHED src=5.5.5.5 dst=198.51.100.10 sport=40000 dport=80 packets=3 bytes=200 src=10.9.9.9 dst=5.5.5.5 sport=8080 dport=40000 packets=2 bytes=100 [ASSURED] mark=0 use=1
ipv4     2 udp     17 29 src=10.0.0.5 dst=8.8.8.8 sport=33333 dport=53 packets=1 bytes=60 src=8.8.8.8 dst=10.0.0.5 sport=53 dport=44444 packets=1 bytes=80 mark=0 use=1
`
	if err := os.WriteFile(proc, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := LoadNATIndex(proc)
	if err != nil {
		t.Fatalf("LoadNATIndex: %v", err)
	}

	lookup := func(proto uint8, src string, sport uint16, dst string, dport uint16) NATMapping {
		t.Helper()
		m, ok := idx.Lookup(Tuple{
			Proto:   proto,
			SrcIP:   netip.MustParseAddr(src),
			DstIP:   netip.MustParseAddr(dst),
			SrcPort: sport,
			DstPort: dport,
		})
		if !ok {
			t.Fatalf("no NAT mapping for %s:%d -> %s:%d", src, sport, dst, dport)
		}
		return m
	}

	// VIP side (pre-NAT) and backend side (post-NAT) of the forward direction.
	m := lookup(6, "5.5.5.5", 40000, "198.51.100.10", 80)
	if m.PreSrcIP.String() != "5.5.5.5" || m.PostDstIP.String() != "10.9.9.9" || m.PostDstPort != 8080 {
		t.Errorf("DNAT VIP-side lookup: %+v", m)
	}
	m = lookup(6, "5.5.5.5", 40000, "10.9.9.9", 8080)
	if m.PreDstIP.String() != "198.51.100.10" || m.PreDstPort != 80 || m.PostDstIP.String() != "10.9.9.9" {
		t.Errorf("DNAT backend-side lookup: %+v", m)
	}
	// The reply captured at the backend is pre-NAT; at the client it is post-NAT.
	m = lookup(6, "10.9.9.9", 8080, "5.5.5.5", 40000)
	if m.PostSrcIP.String() != "198.51.100.10" || m.PostSrcPort != 80 {
		t.Errorf("DNAT backend reply lookup: %+v", m)
	}
	m = lookup(6, "198.51.100.10", 80, "5.5.5.5", 40000)
	if m.PostDstIP.String() != "5.5.5.5" || m.PostDstPort != 40000 {
		t.Errorf("DNAT client reply lookup: %+v", m)
	}

	// A translation that only rewrites the source port is still a translation.
	m = lookup(17, "10.0.0.5", 33333, "8.8.8.8", 53)
	if m.PostSrcPort != 44444 || m.PostSrcIP.String() != "10.0.0.5" {
		t.Errorf("port-only pre-NAT lookup: %+v", m)
	}
	m = lookup(17, "10.0.0.5", 44444, "8.8.8.8", 53)
	if m.PreSrcPort != 33333 || m.PreSrcIP.String() != "10.0.0.5" {
		t.Errorf("port-only post-NAT lookup: %+v", m)
	}
}
