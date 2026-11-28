package flow

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"conntrack-probe/internal/capture"
	"conntrack-probe/internal/conntrack"
)

func TestTableActiveInactiveDeltaAndNAT(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(proc, []byte(
		"ipv4 2 tcp 6 432000 ESTABLISHED src=192.168.1.50 dst=1.1.1.1 sport=51000 dport=443 packets=5 bytes=500 src=1.1.1.1 dst=203.0.113.10 sport=443 dport=61500 packets=5 bytes=1000 [ASSURED]\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	natIdx, err := conntrack.LoadNATIndex(proc)
	if err != nil {
		t.Fatal(err)
	}

	tbl := NewTable(100)
	t0 := time.Unix(1700000000, 0).UTC()

	tbl.Observe(capture.ParsedPacket{
		Timestamp: t0,
		IfIndex:   4,
		Outgoing:  true,
		IPVersion: 4,
		Proto:     6,
		TCPFlags:  0x02, // SYN
		SrcIP:     netip.MustParseAddr("203.0.113.10"),
		DstIP:     netip.MustParseAddr("1.1.1.1"),
		SrcPort:   61500,
		DstPort:   443,
		Bytes:     60,
	})
	tbl.Observe(capture.ParsedPacket{
		Timestamp: t0.Add(2 * time.Second),
		IfIndex:   4,
		Outgoing:  true,
		IPVersion: 4,
		Proto:     6,
		TCPFlags:  0x18, // PSH+ACK
		SrcIP:     netip.MustParseAddr("203.0.113.10"),
		DstIP:     netip.MustParseAddr("1.1.1.1"),
		SrcPort:   61500,
		DstPort:   443,
		Bytes:     440,
	})

	// Before activeTimeout (10s) and inactiveTimeout (15s), nothing exports
	if recs := tbl.Flush(t0.Add(5*time.Second), 10*time.Second, 15*time.Second, natIdx, false); len(recs) != 0 {
		t.Fatalf("expected 0 records before timeout, got %d", len(recs))
	}

	// At +11s, activeTimeout triggers delta export with NAT enriched
	recs := tbl.Flush(t0.Add(11*time.Second), 10*time.Second, 15*time.Second, natIdx, false)
	if len(recs) != 1 {
		t.Fatalf("expected 1 active record, got %d", len(recs))
	}
	r := recs[0]
	if r.DeltaPackets != 2 || r.DeltaBytes != 500 || r.EgressIfIndex != 4 || r.TCPFlags != 0x1a {
		t.Errorf("unexpected delta record: %+v", r)
	}
	if r.SrcIP.String() != "192.168.1.50" || r.PostNATSrcIP.String() != "203.0.113.10" || r.PostNATSrcPort != 61500 {
		t.Errorf("NAT enrichment failed: %+v", r)
	}

	// At +20s with no more packets, inactiveTimeout expires it cleanly without duplicating bytes
	recs2 := tbl.Flush(t0.Add(20*time.Second), 10*time.Second, 15*time.Second, natIdx, false)
	if len(recs2) != 0 {
		t.Fatalf("expected 0 duplicate bytes on expiry, got %d", len(recs2))
	}
	active, _ := tbl.Stats()
	if active != 0 {
		t.Fatalf("expected flow table empty after expiry, got %d", active)
	}
}
