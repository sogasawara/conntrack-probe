package conntrack

import (
	"bufio"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Tuple identifies one directional 5-tuple of a packet flow.
type Tuple struct {
	Proto   uint8
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
}

// NATMapping holds canonical pre-NAT and post-NAT endpoints for a matched flow.
type NATMapping struct {
	PreSrcIP    netip.Addr
	PreDstIP    netip.Addr
	PreSrcPort  uint16
	PreDstPort  uint16
	PostSrcIP   netip.Addr
	PostDstIP   netip.Addr
	PostSrcPort uint16
	PostDstPort uint16
}

// NATIndex maps both original and translated wire 5-tuples to their NAT translation.
type NATIndex struct {
	entries map[Tuple]NATMapping
}

// Lookup finds NAT translation details for a captured flow 5-tuple.
func (idx *NATIndex) Lookup(t Tuple) (NATMapping, bool) {
	if idx == nil || len(idx.entries) == 0 {
		return NATMapping{}, false
	}
	m, ok := idx.entries[t]
	return m, ok
}

// Len returns the number of indexed directional NAT keys.
func (idx *NATIndex) Len() int {
	if idx == nil {
		return 0
	}
	return len(idx.entries)
}

// LoadNATIndex parses /proc/net/nf_conntrack and indexes all NAT-translated entries.
func LoadNATIndex(procPath string) (*NATIndex, error) {
	if procPath == "" {
		procPath = "/proc/net/nf_conntrack"
	}
	f, err := os.Open(procPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries := make(map[Tuple]NATMapping)
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		parseNATLine(scanner.Text(), entries)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return &NATIndex{entries: entries}, nil
}

func parseNATLine(line string, out map[Tuple]NATMapping) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return
	}
	protoNum, err := strconv.Atoi(fields[3])
	if err != nil || protoNum < 0 || protoNum > 255 {
		return
	}
	proto := uint8(protoNum)

	var origSrc, origDst, replySrc, replyDst netip.Addr
	var origSport, origDport, replySport, replyDport uint16

	dir := 0
	seenOrigSrc := false
	for i := 4; i < len(fields); i++ {
		tok := fields[i]
		if strings.HasPrefix(tok, "[") {
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "src":
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return
			}
			ip = ip.Unmap()
			if !seenOrigSrc {
				seenOrigSrc = true
				origSrc = ip
			} else {
				dir = 1
				replySrc = ip
			}
		case "dst":
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return
			}
			ip = ip.Unmap()
			if dir == 0 {
				origDst = ip
			} else {
				replyDst = ip
			}
		case "sport":
			p, _ := strconv.Atoi(v)
			if dir == 0 {
				origSport = uint16(p)
			} else {
				replySport = uint16(p)
			}
		case "dport":
			p, _ := strconv.Atoi(v)
			if dir == 0 {
				origDport = uint16(p)
			} else {
				replyDport = uint16(p)
			}
		}
	}

	if !origSrc.IsValid() || !origDst.IsValid() || !replySrc.IsValid() || !replyDst.IsValid() {
		return
	}

	isNAT := origSrc != replyDst || origSport != replyDport || origDst != replySrc || origDport != replySport
	if !isNAT {
		return
	}

	// Forward direction (client -> server):
	//   Pre-NAT:  origSrc:origSport -> origDst:origDport
	//   Post-NAT: replyDst:replyDport -> replySrc:replySport
	fwd := NATMapping{
		PreSrcIP:    origSrc,
		PreDstIP:    origDst,
		PreSrcPort:  origSport,
		PreDstPort:  origDport,
		PostSrcIP:   replyDst,
		PostDstIP:   replySrc,
		PostSrcPort: replyDport,
		PostDstPort: replySport,
	}
	out[Tuple{Proto: proto, SrcIP: origSrc, DstIP: origDst, SrcPort: origSport, DstPort: origDport}] = fwd
	out[Tuple{Proto: proto, SrcIP: replyDst, DstIP: replySrc, SrcPort: replyDport, DstPort: replySport}] = fwd

	// Reply direction (server -> client):
	//   Pre-NAT (server's view): replySrc:replySport -> replyDst:replyDport
	//   Post-NAT (client's view): origDst:origDport -> origSrc:origSport
	rev := NATMapping{
		PreSrcIP:    replySrc,
		PreDstIP:    replyDst,
		PreSrcPort:  replySport,
		PreDstPort:  replyDport,
		PostSrcIP:   origDst,
		PostDstIP:   origSrc,
		PostSrcPort: origDport,
		PostDstPort: origSport,
	}
	out[Tuple{Proto: proto, SrcIP: replySrc, DstIP: replyDst, SrcPort: replySport, DstPort: replyDport}] = rev
	out[Tuple{Proto: proto, SrcIP: origDst, DstIP: origSrc, SrcPort: origDport, DstPort: origSport}] = rev
}
