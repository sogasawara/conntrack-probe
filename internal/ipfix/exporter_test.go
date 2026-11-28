package ipfix

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"conntrack-probe/internal/flow"
)

func TestExporterEmitsTemplatesAndIPv4DataWithNATAndIfIndex(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	exp, err := NewExporter(pc.LocalAddr().String(), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()

	now := time.UnixMilli(1700000005123).UTC()
	recs := []flow.ExportRecord{
		{
			IPVersion:      4,
			Proto:          6,
			ToS:            0x10,
			TCPFlags:       0x18,
			IngressIfIndex: 3,
			EgressIfIndex:  0,
			SrcIP:          netip.MustParseAddr("192.168.1.50"),
			DstIP:          netip.MustParseAddr("1.1.1.1"),
			SrcPort:        51000,
			DstPort:        443,
			PostNATSrcIP:   netip.MustParseAddr("203.0.113.10"),
			PostNATDstIP:   netip.MustParseAddr("1.1.1.1"),
			PostNATSrcPort: 61500,
			PostNATDstPort: 443,
			DeltaPackets:   10,
			DeltaBytes:     4500,
			FlowStart:      now.Add(-2 * time.Second),
			FlowEnd:        now,
		},
	}

	if sent, err := exp.Send(recs); err != nil || sent != 1 {
		t.Fatalf("Send: sent=%d err=%v", sent, err)
	}

	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if setID := binary.BigEndian.Uint16(buf[16:18]); setID != 2 || n < 32 {
		t.Fatalf("expected template set ID 2, got %d (len=%d)", setID, n)
	}
	if domID := binary.BigEndian.Uint32(buf[12:16]); domID != 7 {
		t.Fatalf("expected domainID 7, got %d", domID)
	}

	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if setID := binary.BigEndian.Uint16(buf[16:18]); setID != 256 {
		t.Fatalf("expected IPv4 data set ID 256, got %d", setID)
	}

	rec := buf[20:n]
	// Record is 67 bytes + 1 byte padding = 68 bytes
	if len(rec) != 68 {
		t.Fatalf("expected 68-byte padded data payload, got %d", len(rec))
	}
	if !bytes.Equal(rec[0:4], []byte{192, 168, 1, 50}) {
		t.Errorf("unexpected srcIP: %v", rec[0:4])
	}
	if !bytes.Equal(rec[12:16], []byte{203, 0, 113, 10}) {
		t.Errorf("unexpected postNAT srcIP: %v", rec[12:16])
	}
	if rec[24] != 6 || rec[25] != 0x18 || rec[26] != 0x10 {
		t.Errorf("unexpected proto/flags/tos: %d 0x%x 0x%x", rec[24], rec[25], rec[26])
	}
	if inIf := binary.BigEndian.Uint32(rec[27:31]); inIf != 3 {
		t.Errorf("expected ingressIfIndex=3, got %d", inIf)
	}
	if pkts := binary.BigEndian.Uint64(rec[35:43]); pkts != 10 {
		t.Errorf("expected deltaPackets=10, got %d", pkts)
	}
	if bytesCnt := binary.BigEndian.Uint64(rec[43:51]); bytesCnt != 4500 {
		t.Errorf("expected deltaBytes=4500, got %d", bytesCnt)
	}

	// Non-NAT flow mirrors pre-NAT IP/port into postNAT fields
	nonNAT := flow.ExportRecord{
		IPVersion:    4,
		Proto:        17,
		SrcIP:        netip.MustParseAddr("192.168.1.50"),
		DstIP:        netip.MustParseAddr("8.8.8.8"),
		SrcPort:      40000,
		DstPort:      53,
		DeltaPackets: 1,
		DeltaBytes:   60,
		FlowStart:    now,
		FlowEnd:      now,
	}
	if _, err := exp.Send([]flow.ExportRecord{nonNAT}); err != nil {
		t.Fatal(err)
	}
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	rec2 := buf[20:n]
	if !bytes.Equal(rec2[12:16], []byte{192, 168, 1, 50}) || binary.BigEndian.Uint16(rec2[20:22]) != 40000 {
		t.Errorf("expected non-NAT flow to mirror src into postNAT fields, got %v:%d", rec2[12:16], binary.BigEndian.Uint16(rec2[20:22]))
	}
}

func TestExporterSurvivesCollectorRestart(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	exp, err := NewExporter(addr, 1)
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	defer exp.Close()

	now := time.Now().UTC()
	var recs []flow.ExportRecord
	for i := 0; i < 3*maxBatchIPv4; i++ {
		recs = append(recs, flow.ExportRecord{
			IPVersion:    4,
			Proto:        17,
			SrcIP:        netip.MustParseAddr("192.168.1.50"),
			DstIP:        netip.MustParseAddr("8.8.8.8"),
			SrcPort:      uint16(40000 + i),
			DstPort:      53,
			DeltaPackets: 1,
			DeltaBytes:   60,
			FlowStart:    now,
			FlowEnd:      now,
		})
	}

	// Collector goes away. Each datagram bounces with ICMP port-unreachable, which the socket
	// reports on the following write; that must not abandon the rest of the export.
	pc.Close()
	if sent, err := exp.Send(recs); err != nil || sent != len(recs) {
		t.Fatalf("Send with collector down: sent=%d of %d, err=%v", sent, len(recs), err)
	}

	// Collector comes back without its template cache. It must get templates again right
	// away rather than at the next once-a-minute resend.
	pc, err = net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("could not re-listen on %s: %v", addr, err)
	}
	defer pc.Close()

	buf := make([]byte, 2048)
	sawTemplate, dataRecords := false, 0
	for attempt := 0; attempt < 3 && !sawTemplate; attempt++ {
		if sent, err := exp.Send(recs); err != nil || sent != len(recs) {
			t.Fatalf("Send after restart: sent=%d of %d, err=%v", sent, len(recs), err)
		}
		for {
			_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			switch binary.BigEndian.Uint16(buf[16:18]) {
			case 2:
				sawTemplate = true
			case templateIPv4ID:
				dataRecords += (n - 20) / 67
			}
		}
	}
	if !sawTemplate {
		t.Fatalf("templates were not re-sent after the collector came back")
	}
	if dataRecords == 0 {
		t.Fatalf("no data records reached the restarted collector")
	}
}

func TestExporterEmitsIPv6DataSet(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	exp, err := NewExporter(pc.LocalAddr().String(), 9)
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()

	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")
	postSrc := netip.MustParseAddr("2001:db8::10")
	now := time.UnixMilli(1700000005000).UTC()
	rec := flow.ExportRecord{
		IPVersion:      6,
		Proto:          6,
		ToS:            0x20,
		TCPFlags:       0xc2,
		IngressIfIndex: 5,
		SrcIP:          src,
		DstIP:          dst,
		SrcPort:        12345,
		DstPort:        443,
		PostNATSrcIP:   postSrc,
		PostNATSrcPort: 55555,
		DeltaPackets:   7,
		DeltaBytes:     900,
		FlowStart:      now,
		FlowEnd:        now.Add(time.Second),
	}
	if sent, err := exp.Send([]flow.ExportRecord{rec}); err != nil || sent != 1 {
		t.Fatalf("Send: sent=%d err=%v", sent, err)
	}

	buf := make([]byte, 2048)
	if _, _, err := pc.ReadFrom(buf); err != nil { // template set
		t.Fatal(err)
	}
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if setID := binary.BigEndian.Uint16(buf[16:18]); setID != templateIPv6ID {
		t.Fatalf("expected IPv6 data set ID %d, got %d", templateIPv6ID, setID)
	}
	if msgLen := binary.BigEndian.Uint16(buf[2:4]); int(msgLen) != n {
		t.Fatalf("message length %d != datagram length %d", msgLen, n)
	}
	if domID := binary.BigEndian.Uint32(buf[12:16]); domID != 9 {
		t.Fatalf("expected domainID 9, got %d", domID)
	}
	// 4-byte set header + 115-byte record + 1 byte padding.
	if setLen := binary.BigEndian.Uint16(buf[18:20]); int(setLen) != 120 {
		t.Fatalf("expected 120-byte set, got %d", setLen)
	}

	got := buf[20:n]
	if len(got) != 116 {
		t.Fatalf("expected 116-byte padded payload, got %d", len(got))
	}
	s16, d16, p16 := src.As16(), dst.As16(), postSrc.As16()
	if !bytes.Equal(got[0:16], s16[:]) || !bytes.Equal(got[16:32], d16[:]) {
		t.Errorf("unexpected IPs: %x -> %x", got[0:16], got[16:32])
	}
	if !bytes.Equal(got[36:52], p16[:]) {
		t.Errorf("unexpected postNAT src: %x", got[36:52])
	}
	// No postNAT destination was set, so the exporter mirrors the pre-NAT destination.
	if !bytes.Equal(got[52:68], d16[:]) {
		t.Errorf("expected postNAT dst mirror, got %x", got[52:68])
	}
	if sp, dp := binary.BigEndian.Uint16(got[32:34]), binary.BigEndian.Uint16(got[34:36]); sp != 12345 || dp != 443 {
		t.Errorf("unexpected ports %d/%d", sp, dp)
	}
	if psp, pdp := binary.BigEndian.Uint16(got[68:70]), binary.BigEndian.Uint16(got[70:72]); psp != 55555 || pdp != 443 {
		t.Errorf("unexpected postNAT ports %d/%d", psp, pdp)
	}
	if got[72] != 6 || got[73] != 0xc2 || got[74] != 0x20 {
		t.Errorf("unexpected proto/flags/tos: %d %#x %#x", got[72], got[73], got[74])
	}
	if in, out := binary.BigEndian.Uint32(got[75:79]), binary.BigEndian.Uint32(got[79:83]); in != 5 || out != 0 {
		t.Errorf("unexpected ifindexes %d/%d", in, out)
	}
	if pkts := binary.BigEndian.Uint64(got[83:91]); pkts != 7 {
		t.Errorf("unexpected deltaPackets %d", pkts)
	}
	if octets := binary.BigEndian.Uint64(got[91:99]); octets != 900 {
		t.Errorf("unexpected deltaBytes %d", octets)
	}
	start, end := binary.BigEndian.Uint64(got[99:107]), binary.BigEndian.Uint64(got[107:115])
	if start != uint64(now.UnixMilli()) || end != uint64(now.Add(time.Second).UnixMilli()) {
		t.Errorf("unexpected flow times %d/%d", start, end)
	}
}
