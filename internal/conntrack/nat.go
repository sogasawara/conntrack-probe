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

// conn is one conntrack entry: the original-direction tuple and the reply-direction tuple the
// kernel expects back. The two differ by more than a swap of endpoints only when NAT is applied.
type conn struct {
	proto                                        uint8
	origSrc, origDst, replySrc, replyDst         netip.Addr
	origSport, origDport, replySport, replyDport uint16
	// ICMP entries carry type/code instead of ports.
	origType, origCode, replyType, replyCode uint8
}

// mappings returns the four wire tuples a capture can see for a NAT-translated connection
// (either direction, either side of the translation) and the NAT mapping each stands for.
// ok is false for incomplete entries and for connections that are not translated.
func (c *conn) mappings() (keys [4]Tuple, vals [4]NATMapping, ok bool) {
	if !c.origSrc.IsValid() || !c.origDst.IsValid() || !c.replySrc.IsValid() || !c.replyDst.IsValid() {
		return keys, vals, false
	}
	if c.origSrc == c.replyDst && c.origSport == c.replyDport && c.origDst == c.replySrc && c.origDport == c.replySport {
		return keys, vals, false
	}

	// "Ports" of each direction as the capture sees them on either side of the translation.
	fwdPreSport, fwdPreDport, fwdPostSport, fwdPostDport := c.origSport, c.origDport, c.replyDport, c.replySport
	revPreSport, revPreDport, revPostSport, revPostDport := c.replySport, c.replyDport, c.origDport, c.origSport
	if c.proto == 1 || c.proto == 58 {
		// Captured ICMP flows have no source port and type*256+code as destination port,
		// which NAT leaves untouched.
		origTC := uint16(c.origType)<<8 | uint16(c.origCode)
		replyTC := uint16(c.replyType)<<8 | uint16(c.replyCode)
		fwdPreSport, fwdPreDport, fwdPostSport, fwdPostDport = 0, origTC, 0, origTC
		revPreSport, revPreDport, revPostSport, revPostDport = 0, replyTC, 0, replyTC
	}

	// Forward direction (client -> server):
	//   Pre-NAT:  origSrc:origSport -> origDst:origDport
	//   Post-NAT: replyDst:replyDport -> replySrc:replySport
	fwd := NATMapping{
		PreSrcIP:    c.origSrc,
		PreDstIP:    c.origDst,
		PreSrcPort:  fwdPreSport,
		PreDstPort:  fwdPreDport,
		PostSrcIP:   c.replyDst,
		PostDstIP:   c.replySrc,
		PostSrcPort: fwdPostSport,
		PostDstPort: fwdPostDport,
	}
	// Reply direction (server -> client):
	//   Pre-NAT (server's view): replySrc:replySport -> replyDst:replyDport
	//   Post-NAT (client's view): origDst:origDport -> origSrc:origSport
	rev := NATMapping{
		PreSrcIP:    c.replySrc,
		PreDstIP:    c.replyDst,
		PreSrcPort:  revPreSport,
		PreDstPort:  revPreDport,
		PostSrcIP:   c.origDst,
		PostDstIP:   c.origSrc,
		PostSrcPort: revPostSport,
		PostDstPort: revPostDport,
	}

	keys = [4]Tuple{
		{Proto: c.proto, SrcIP: fwd.PreSrcIP, DstIP: fwd.PreDstIP, SrcPort: fwd.PreSrcPort, DstPort: fwd.PreDstPort},
		{Proto: c.proto, SrcIP: fwd.PostSrcIP, DstIP: fwd.PostDstIP, SrcPort: fwd.PostSrcPort, DstPort: fwd.PostDstPort},
		{Proto: c.proto, SrcIP: rev.PreSrcIP, DstIP: rev.PreDstIP, SrcPort: rev.PreSrcPort, DstPort: rev.PreDstPort},
		{Proto: c.proto, SrcIP: rev.PostSrcIP, DstIP: rev.PostDstIP, SrcPort: rev.PostSrcPort, DstPort: rev.PostDstPort},
	}
	vals = [4]NATMapping{fwd, fwd, rev, rev}
	return keys, vals, true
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
	c := conn{proto: uint8(protoNum)}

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
				c.origSrc = ip
			} else {
				dir = 1
				c.replySrc = ip
			}
		case "dst":
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return
			}
			ip = ip.Unmap()
			if dir == 0 {
				c.origDst = ip
			} else {
				c.replyDst = ip
			}
		case "sport":
			p, _ := strconv.Atoi(v)
			if dir == 0 {
				c.origSport = uint16(p)
			} else {
				c.replySport = uint16(p)
			}
		case "dport":
			p, _ := strconv.Atoi(v)
			if dir == 0 {
				c.origDport = uint16(p)
			} else {
				c.replyDport = uint16(p)
			}
		case "type":
			n, _ := strconv.Atoi(v)
			if dir == 0 {
				c.origType = uint8(n)
			} else {
				c.replyType = uint8(n)
			}
		case "code":
			n, _ := strconv.Atoi(v)
			if dir == 0 {
				c.origCode = uint8(n)
			} else {
				c.replyCode = uint8(n)
			}
		}
	}

	keys, vals, ok := c.mappings()
	if !ok {
		return
	}
	for i, k := range keys {
		out[k] = vals[i]
	}
}
