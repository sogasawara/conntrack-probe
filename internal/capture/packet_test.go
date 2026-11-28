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
	if got.IfIndex != 12 || got.Outgoing || got.Bytes != 64 {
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
