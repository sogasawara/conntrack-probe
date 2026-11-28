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
	dropped  uint64
	// pending holds the final records of evicted flows until the next Flush.
	pending []ExportRecord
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

	pkts := p.Packets
	if pkts == 0 {
		pkts = 1
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if f, ok := t.flows[k]; ok {
		f.packets += pkts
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
		// Evict an arbitrary entry when full to keep memory strictly bounded. Its unexported
		// counters go out with the next Flush; pending is capped at maxFlows records as well.
		for victim, f := range t.flows {
			dPkts := f.packets - f.exportedPackets
			dBytes := f.bytes - f.exportedBytes
			if dPkts > 0 || dBytes > 0 {
				if len(t.pending) < t.maxFlows {
					t.pending = append(t.pending, buildExportRecord(f, dPkts, dBytes))
				} else {
					t.dropped++
				}
			}
			delete(t.flows, victim)
			t.evicted++
			break
		}
	}

	t.flows[k] = &activeFlow{
		key:          k,
		tos:          p.ToS,
		tcpFlags:     p.TCPFlags,
		packets:      pkts,
		bytes:        p.Bytes,
		firstSeen:    p.Timestamp,
		lastSeen:     p.Timestamp,
		lastExported: p.Timestamp,
	}
}

// Stats returns the active flow count, the total evicted entries, and how many of those
// evictions lost their unexported counters because the pending queue was full too.
func (t *Table) Stats() (active int, evicted, dropped uint64) {
	t.mu.Lock()
	active = len(t.flows)
	evicted = t.evicted
	dropped = t.dropped
	t.mu.Unlock()
	return active, evicted, dropped
}

// Flush collects delta records for expired flows, active flows past activeTimeout, and flows
// evicted since the previous Flush. Records carry the tuple as captured; see ApplyNAT.
func (t *Table) Flush(now time.Time, activeTimeout, inactiveTimeout time.Duration, flushAll bool) []ExportRecord {
	t.mu.Lock()
	defer t.mu.Unlock()

	out := t.pending
	t.pending = nil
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
			out = append(out, buildExportRecord(f, dPkts, dBytes))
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

func buildExportRecord(f *activeFlow, dPkts, dBytes uint64) ExportRecord {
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

	return rec
}

// NATLookup resolves a captured wire tuple to its NAT translation. Both the /proc snapshot
// (*conntrack.NATIndex) and the live netlink index (*conntrack.Tracker) provide it.
type NATLookup interface {
	Lookup(conntrack.Tuple) (conntrack.NATMapping, bool)
}

// ApplyNAT rewrites each record matched by nat to its pre-NAT tuple and fills in the
// post-NAT one. It runs outside the table lock so a slow conntrack read never stalls capture.
func ApplyNAT(recs []ExportRecord, nat NATLookup) {
	if nat == nil {
		return
	}
	for i := range recs {
		rec := &recs[i]
		m, ok := nat.Lookup(conntrack.Tuple{
			Proto:   rec.Proto,
			SrcIP:   rec.SrcIP,
			DstIP:   rec.DstIP,
			SrcPort: rec.SrcPort,
			DstPort: rec.DstPort,
		})
		if !ok {
			continue
		}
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
