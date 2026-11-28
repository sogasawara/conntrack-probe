package flow

import (
	"net/netip"
	"sync"
	"time"

	"conntrack-probe/internal/capture"
	"conntrack-probe/internal/conntrack"
)

// FlowKey uniquely identifies an active flow on one interface and direction.
type FlowKey struct {
	IfIndex   uint32
	Outgoing  bool
	IPVersion uint8
	Proto     uint8
	SrcIP     netip.Addr
	DstIP     netip.Addr
	SrcPort   uint16
	DstPort   uint16
}

type activeFlow struct {
	key             FlowKey
	tos             uint8
	tcpFlags        uint8
	packets         uint64
	bytes           uint64
	exportedPackets uint64
	exportedBytes   uint64
	firstSeen       time.Time
	lastSeen        time.Time
	lastExported    time.Time
}

// ExportRecord is a delta flow record ready for IPFIX encoding.
type ExportRecord struct {
	IPVersion      uint8
	Proto          uint8
	ToS            uint8
	TCPFlags       uint8
	IngressIfIndex uint32
	EgressIfIndex  uint32
	SrcIP          netip.Addr
	DstIP          netip.Addr
	SrcPort        uint16
	DstPort        uint16
	PostNATSrcIP   netip.Addr
	PostNATDstIP   netip.Addr
	PostNATSrcPort uint16
	PostNATDstPort uint16
	DeltaPackets   uint64
	DeltaBytes     uint64
	FlowStart      time.Time
	FlowEnd        time.Time
}

// Table aggregates captured packets into active flows and emits delta records on flush.
type Table struct {
	mu       sync.Mutex
	flows    map[FlowKey]*activeFlow
	maxFlows int
	evicted  uint64
}

// NewTable constructs a bounded active flow table.
func NewTable(maxFlows int) *Table {
	if maxFlows <= 0 {
		maxFlows = 131072
	}
	return &Table{
		flows:    make(map[FlowKey]*activeFlow),
		maxFlows: maxFlows,
	}
}

// Observe updates or inserts an active flow entry for a parsed packet.
func (t *Table) Observe(p capture.ParsedPacket) {
	k := FlowKey{
		IfIndex:   p.IfIndex,
		Outgoing:  p.Outgoing,
		IPVersion: p.IPVersion,
		Proto:     p.Proto,
		SrcIP:     p.SrcIP,
		DstIP:     p.DstIP,
		SrcPort:   p.SrcPort,
		DstPort:   p.DstPort,
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if f, ok := t.flows[k]; ok {
		f.packets++
		f.bytes += p.Bytes
		f.tcpFlags |= p.TCPFlags
		if p.ToS != 0 {
			f.tos = p.ToS
		}
		if p.Timestamp.After(f.lastSeen) {
			f.lastSeen = p.Timestamp
		}
		return
	}

	if len(t.flows) >= t.maxFlows {
		// Evict an arbitrary entry when full to keep memory strictly bounded.
		for victim := range t.flows {
			delete(t.flows, victim)
			t.evicted++
			break
		}
	}

	t.flows[k] = &activeFlow{
		key:          k,
		tos:          p.ToS,
		tcpFlags:     p.TCPFlags,
		packets:      1,
		bytes:        p.Bytes,
		firstSeen:    p.Timestamp,
		lastSeen:     p.Timestamp,
		lastExported: p.Timestamp,
	}
}

// Stats returns active flow count and total evicted entries.
func (t *Table) Stats() (active int, evicted uint64) {
	t.mu.Lock()
	active = len(t.flows)
	evicted = t.evicted
	t.mu.Unlock()
	return active, evicted
}

// Flush collects delta records for expired flows and active flows past activeTimeout,
// enriching each record with NAT tuples from natIndex when matched.
func (t *Table) Flush(now time.Time, activeTimeout, inactiveTimeout time.Duration, natIndex *conntrack.NATIndex, flushAll bool) []ExportRecord {
	t.mu.Lock()
	defer t.mu.Unlock()

	var out []ExportRecord
	for k, f := range t.flows {
		idle := now.Sub(f.lastSeen) >= inactiveTimeout
		activeDue := now.Sub(f.lastExported) >= activeTimeout
		// Export TCP FIN/RST flows quickly after a 2s grace window.
		tcpClosed := f.key.Proto == 6 && (f.tcpFlags&0x05 != 0) && now.Sub(f.lastSeen) >= 2*time.Second

		if !flushAll && !idle && !activeDue && !tcpClosed {
			continue
		}

		dPkts := f.packets - f.exportedPackets
		dBytes := f.bytes - f.exportedBytes
		if dPkts > 0 || dBytes > 0 {
			rec := buildExportRecord(f, dPkts, dBytes, natIndex)
			out = append(out, rec)
			f.exportedPackets = f.packets
			f.exportedBytes = f.bytes
			f.lastExported = now
			// Next active slice starts from now while keeping flow duration monotonic.
			f.firstSeen = f.lastSeen
			f.tcpFlags = 0
		}

		if flushAll || idle || tcpClosed {
			delete(t.flows, k)
		}
	}
	return out
}

func buildExportRecord(f *activeFlow, dPkts, dBytes uint64, natIndex *conntrack.NATIndex) ExportRecord {
	rec := ExportRecord{
		IPVersion:    f.key.IPVersion,
		Proto:        f.key.Proto,
		ToS:          f.tos,
		TCPFlags:     f.tcpFlags,
		SrcIP:        f.key.SrcIP,
		DstIP:        f.key.DstIP,
		SrcPort:      f.key.SrcPort,
		DstPort:      f.key.DstPort,
		DeltaPackets: dPkts,
		DeltaBytes:   dBytes,
		FlowStart:    f.firstSeen,
		FlowEnd:      f.lastSeen,
	}

	if f.key.Outgoing {
		rec.EgressIfIndex = f.key.IfIndex
	} else {
		rec.IngressIfIndex = f.key.IfIndex
	}

	if natIndex != nil {
		if m, ok := natIndex.Lookup(conntrack.Tuple{
			Proto:   f.key.Proto,
			SrcIP:   f.key.SrcIP,
			DstIP:   f.key.DstIP,
			SrcPort: f.key.SrcPort,
			DstPort: f.key.DstPort,
		}); ok {
			rec.SrcIP = m.PreSrcIP
			rec.DstIP = m.PreDstIP
			rec.SrcPort = m.PreSrcPort
			rec.DstPort = m.PreDstPort
			rec.PostNATSrcIP = m.PostSrcIP
			rec.PostNATDstIP = m.PostDstIP
			rec.PostNATSrcPort = m.PostSrcPort
			rec.PostNATDstPort = m.PostDstPort
		}
	}

	return rec
}
