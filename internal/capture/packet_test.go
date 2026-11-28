package capture

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseEthernetVLANIPv4TCP(t *testing.T) {
	// 14B Ethernet + 4B 802.1Q VLAN (100) + 20B IPv4 + 20B TCP
	pkt := make([]byte, 14+4+20+20)
	binary.BigEndian.PutUint16(pkt[12:14], etherTypeVLAN)
	binary.BigEndian.PutUint16(pkt[14:16], 100) // VLAN ID
	binary.BigEndian.PutUint16(pkt[16:18], etherTypeIPv4)

	ip := pkt[18:]
	ip[0] = 0x45
	ip[1] = 0x28 // DSCP
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[9] = 6 // TCP
	copy(ip[12:16], []byte{192, 168, 1, 50})
	copy(ip[16:20], []byte{93, 184, 216, 34})

	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[13] = 0x18 // PSH+ACK

	now := time.Unix(1700000000, 0).UTC()
	got, ok := ParseFrame(pkt, 0, 0, unix.ARPHRD_ETHER, 0, 64, 12, false, now)
	if !ok {
		t.Fatalf("expected VLAN IPv4 TCP packet to parse")
	}
	if got.IPVersion != 4 || got.Proto != 6 || got.ToS != 0x28 {
		t.Errorf("unexpected L3 fields: %+v", got)
	}
	if got.SrcIP.String() != "192.168.1.50" || got.DstIP.String() != "93.184.216.34" {
		t.Errorf("unexpected IPs: %s -> %s", got.SrcIP, got.DstIP)
	}
	if got.SrcPort != 54321 || got.DstPort != 443 || got.TCPFlags != 0x18 {
		t.Errorf("unexpected TCP fields: %d -> %d flags=0x%x", got.SrcPort, got.DstPort, got.TCPFlags)
	}
	// 64B on the wire = 18B of Ethernet+VLAN, a 40B IP packet and 6B of frame padding.
	if got.IfIndex != 12 || got.Outgoing || got.Bytes != 40 || got.Packets != 1 {
		t.Errorf("unexpected metadata: %+v", got)
	}
}

func TestParsePPPRawIPv4UDP(t *testing.T) {
	pkt := make([]byte, 20+8)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{203, 0, 113, 10})
	copy(pkt[16:20], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(pkt[20:22], 41000)
	binary.BigEndian.PutUint16(pkt[22:24], 53)

	got, ok := ParseFrame(pkt, 0, 0, unix.ARPHRD_PPP, etherTypeIPv4, 28, 7, true, time.Now())
	if !ok {
		t.Fatalf("expected PPP IPv4 UDP packet to parse")
	}
	if !got.Outgoing || got.IfIndex != 7 || got.SrcPort != 41000 || got.DstPort != 53 {
		t.Errorf("unexpected PPP parse result: %+v", got)
	}
}

func TestParseIPv6WithExtensionHeader(t *testing.T) {
	// 40B IPv6 + 8B Hop-by-Hop + 8B UDP
	pkt := make([]byte, 40+8+8)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 16)
	pkt[6] = 0 // Hop-by-Hop next header
	src := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 10}
	dst := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 20}
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	// Hop-by-Hop: nextHdr=17 (UDP), len=0 (8 bytes total)
	pkt[40] = 17
	pkt[41] = 0

	// UDP
	binary.BigEndian.PutUint16(pkt[48:50], 55555)
	binary.BigEndian.PutUint16(pkt[50:52], 443)

	got, ok := ParseFrame(pkt, 0, 0, unix.ARPHRD_NONE, etherTypeIPv6, 56, 3, false, time.Now())
	if !ok {
		t.Fatalf("expected IPv6 + HopByHop UDP packet to parse")
	}
	if got.IPVersion != 6 || got.Proto != 17 || got.SrcPort != 55555 || got.DstPort != 443 {
		t.Errorf("unexpected IPv6 result: %+v", got)
	}
	if got.SrcIP.String() != "2001:db8:0:1::a" || got.DstIP.String() != "2001:db8:0:2::14" {
		t.Errorf("unexpected IPv6 addresses: %s -> %s", got.SrcIP, got.DstIP)
	}
}

// ipv4UDPPacket builds a 28-byte IPv4/UDP packet 10.0.0.1:12345 -> 10.0.0.2:53.
func ipv4UDPPacket() []byte {
	b := make([]byte, 28)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 28)
	b[9] = 17
	copy(b[12:16], []byte{10, 0, 0, 1})
	copy(b[16:20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(b[20:22], 12345)
	binary.BigEndian.PutUint16(b[22:24], 53)
	return b
}

func TestParseVLANTagLeftInPayload(t *testing.T) {
	// A tag the kernel did not strip (the inner tag of QinQ on receive, any tag on transmit
	// through a device without VLAN offload) shows up as sll_protocol=0x8100. tp_net points at
	// the tag on receive and past it on transmit; both must parse.
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], etherTypeVLAN)
	frame := append(eth, 0x00, 0x64, 0x08, 0x00) // VID 100, IPv4
	frame = append(frame, ipv4UDPPacket()...)

	for name, netOff := range map[string]int{"rx": 14, "tx": 18} {
		got, ok := ParseFrame(frame, 0, netOff, unix.ARPHRD_ETHER, etherTypeVLAN, uint64(len(frame)), 1, false, time.Now())
		if !ok {
			t.Fatalf("%s: expected tagged IPv4 UDP frame to parse", name)
		}
		if got.Proto != 17 || got.SrcPort != 12345 || got.DstPort != 53 || got.SrcIP.String() != "10.0.0.1" {
			t.Errorf("%s: unexpected result: %+v", name, got)
		}
		if got.Bytes != 28 {
			t.Errorf("%s: expected 28 IP bytes, got %d", name, got.Bytes)
		}
	}
}

func TestParseRejectsNonIPEtherTypes(t *testing.T) {
	// MPLS label 0x60000: the first payload nibble is 6 but this is not an IPv6 packet.
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x8847)
	payload := make([]byte, 60)
	payload[0] = 0x60
	frame := append(eth, payload...)
	if got, ok := ParseFrame(frame, 0, 14, unix.ARPHRD_ETHER, 0x8847, uint64(len(frame)), 1, false, time.Now()); ok {
		t.Fatalf("expected MPLS frame to be rejected, got %+v", got)
	}

	// Same on an L3 device when the kernel names a non-IP protocol.
	if got, ok := ParseFrame(payload, 0, 0, unix.ARPHRD_NONE, 0x8847, uint64(len(payload)), 1, false, time.Now()); ok {
		t.Fatalf("expected non-IP frame on L3 device to be rejected, got %+v", got)
	}
}

func TestParseBytesExcludeLinkLayer(t *testing.T) {
	ip := ipv4UDPPacket()
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], etherTypeIPv4)
	frame := append(eth, ip...)

	// Same packet seen on Ethernet and on an L3 tunnel device must count the same bytes.
	onEth, ok := ParseFrame(frame, 0, 14, unix.ARPHRD_ETHER, etherTypeIPv4, uint64(len(frame)), 1, false, time.Now())
	if !ok || onEth.Bytes != 28 {
		t.Fatalf("ethernet: ok=%v bytes=%d, want 28", ok, onEth.Bytes)
	}
	onTun, ok := ParseFrame(ip, 0, 0, unix.ARPHRD_TUNNEL, etherTypeIPv4, uint64(len(ip)), 1, false, time.Now())
	if !ok || onTun.Bytes != 28 || onTun.DstPort != 53 {
		t.Fatalf("tunnel: ok=%v result=%+v, want 28 bytes", ok, onTun)
	}

	// A GSO/GRO super-packet is longer on the wire than one IP header can say; a BIG TCP one
	// carries total length 0. Wire length minus the Ethernet header wins in both cases.
	binary.BigEndian.PutUint16(frame[14+2:14+4], 0)
	big, ok := ParseFrame(frame, 0, 14, unix.ARPHRD_ETHER, etherTypeIPv4, 70014, 1, false, time.Now())
	if !ok || big.Bytes != 70000 {
		t.Fatalf("super-packet: ok=%v bytes=%d, want 70000", ok, big.Bytes)
	}
}

func tcpFrame(flags byte, tcpBytes int) []byte {
	frame := make([]byte, 14+20+tcpBytes)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[9] = 6
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	tcp := ip[20:]
	if tcpBytes >= 4 {
		binary.BigEndian.PutUint16(tcp[0:2], 12345)
		binary.BigEndian.PutUint16(tcp[2:4], 443)
	}
	if tcpBytes >= 14 {
		tcp[13] = flags
	}
	return frame
}

func TestParseTCPKeepsAllControlBits(t *testing.T) {
	// CWR+ECE are valid TCP control bits and must reach tcpControlBits unscathed.
	frame := tcpFrame(0xc2, 20) // CWR+ECE+SYN
	got, ok := ParseFrame(frame, 0, 14, unix.ARPHRD_ETHER, etherTypeIPv4, uint64(len(frame)), 1, false, time.Now())
	if !ok || got.TCPFlags != 0xc2 {
		t.Fatalf("ok=%v flags=%#x, want 0xc2", ok, got.TCPFlags)
	}
}

func TestParseTruncatedTCPStillHasPorts(t *testing.T) {
	// A snapshot can end inside the TCP header; the ports are already there and must be kept.
	frame := tcpFrame(0, 8)
	got, ok := ParseFrame(frame, 0, 14, unix.ARPHRD_ETHER, etherTypeIPv4, uint64(len(frame)), 1, false, time.Now())
	if !ok || got.SrcPort != 12345 || got.DstPort != 443 || got.TCPFlags != 0 {
		t.Fatalf("ok=%v result=%+v, want ports 12345/443 and no flags", ok, got)
	}
}
