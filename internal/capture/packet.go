package capture

import (
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const (
	etherTypeIPv4   = 0x0800
	etherTypeIPv6   = 0x86dd
	etherTypeVLAN   = 0x8100
	etherTypeQinQ   = 0x88a8
	etherTypeVLAN91 = 0x9100
)

// ParsedPacket holds normalized L3/L4 metadata extracted from a captured frame.
type ParsedPacket struct {
	Timestamp time.Time
	IfIndex   uint32
	Outgoing  bool
	IPVersion uint8
	Proto     uint8
	ToS       uint8
	TCPFlags  uint8
	SrcIP     netip.Addr
	DstIP     netip.Addr
	SrcPort   uint16
	DstPort   uint16
	Bytes     uint64
}

// ParseFrame extracts IPv4/IPv6 + L4 flow keys from raw packet bytes captured via AF_PACKET.
// macOff and netOff are offsets relative to frame[0] (from tpacket3_hdr.tp_mac / tp_net).
// protoHint is sll_protocol in host byte order (e.g. 0x0800 or 0x86dd) when known.
func ParseFrame(frame []byte, macOff, netOff int, hatype uint16, protoHint uint16, wireLen uint64, ifIndex uint32, outgoing bool, ts time.Time) (ParsedPacket, bool) {
	p := ParsedPacket{
		Timestamp: ts,
		IfIndex:   ifIndex,
		Outgoing:  outgoing,
		Bytes:     wireLen,
	}

	var l3 []byte
	var ethType uint16

	// Fast path: kernel already located L3 header (netOff > macOff on Ethernet, or L3 devices like PPP/TUN).
	if netOff > macOff && netOff < len(frame) {
		l3 = frame[netOff:]
		ethType = protoHint
	} else if hatype == unix.ARPHRD_PPP || hatype == unix.ARPHRD_NONE {
		if macOff >= 0 && macOff < len(frame) {
			l3 = frame[macOff:]
			ethType = protoHint
			// Handle optional 2/4-byte PPP encapsulation headers if present.
			if len(l3) >= 2 && l3[0] == 0xff && l3[1] == 0x03 && len(l3) >= 4 {
				pppProto := binary.BigEndian.Uint16(l3[2:4])
				if pppProto == 0x0021 {
					ethType = etherTypeIPv4
					l3 = l3[4:]
				} else if pppProto == 0x0057 {
					ethType = etherTypeIPv6
					l3 = l3[4:]
				}
			} else if len(l3) >= 2 && (l3[0]>>4 != 4 && l3[0]>>4 != 6) {
				pppProto := binary.BigEndian.Uint16(l3[0:2])
				if pppProto == 0x0021 {
					ethType = etherTypeIPv4
					l3 = l3[2:]
				} else if pppProto == 0x0057 {
					ethType = etherTypeIPv6
					l3 = l3[2:]
				}
			}
		}
	} else {
		// Ethernet + optional 802.1Q/802.1ad VLAN tags
		off := macOff
		if off < 0 {
			off = 0
		}
		if off+14 > len(frame) {
			return p, false
		}
		ethType = binary.BigEndian.Uint16(frame[off+12 : off+14])
		off += 14
		for depth := 0; depth < 4 && (ethType == etherTypeVLAN || ethType == etherTypeQinQ || ethType == etherTypeVLAN91); depth++ {
			if off+4 > len(frame) {
				return p, false
			}
			ethType = binary.BigEndian.Uint16(frame[off+2 : off+4])
			off += 4
		}
		if off >= len(frame) {
			return p, false
		}
		l3 = frame[off:]
	}

	if len(l3) == 0 {
		return p, false
	}

	// Infer IP version from nibble when protoHint isn't specific (e.g. ETH_P_ALL)
	if ethType != etherTypeIPv4 && ethType != etherTypeIPv6 {
		switch l3[0] >> 4 {
		case 4:
			ethType = etherTypeIPv4
		case 6:
			ethType = etherTypeIPv6
		default:
			return p, false
		}
	}

	switch ethType {
	case etherTypeIPv4:
		return parseIPv4(p, l3)
	case etherTypeIPv6:
		return parseIPv6(p, l3)
	default:
		return p, false
	}
}

func parseIPv4(p ParsedPacket, l3 []byte) (ParsedPacket, bool) {
	if len(l3) < 20 || l3[0]>>4 != 4 {
		return p, false
	}
	ihl := int(l3[0]&0x0f) * 4
	if ihl < 20 || ihl > len(l3) {
		return p, false
	}

	totalLen := uint64(binary.BigEndian.Uint16(l3[2:4]))
	if p.Bytes == 0 && totalLen > 0 {
		p.Bytes = totalLen
	}

	p.IPVersion = 4
	p.ToS = l3[1]
	p.Proto = l3[9]
	p.SrcIP = netip.AddrFrom4([4]byte(l3[12:16]))
	p.DstIP = netip.AddrFrom4([4]byte(l3[16:20]))

	fragOff := binary.BigEndian.Uint16(l3[6:8]) & 0x1fff
	if fragOff == 0 {
		parseL4(&p, l3[ihl:])
	}
	return p, true
}

func parseIPv6(p ParsedPacket, l3 []byte) (ParsedPacket, bool) {
	if len(l3) < 40 || l3[0]>>4 != 6 {
		return p, false
	}
	payloadLen := uint64(binary.BigEndian.Uint16(l3[4:6]))
	if p.Bytes == 0 && payloadLen > 0 {
		p.Bytes = 40 + payloadLen
	}

	p.IPVersion = 6
	p.ToS = ((l3[0] & 0x0f) << 4) | (l3[1] >> 4)
	p.SrcIP = netip.AddrFrom16([16]byte(l3[8:24])).Unmap()
	p.DstIP = netip.AddrFrom16([16]byte(l3[24:40])).Unmap()

	nextHdr := l3[6]
	off := 40
	isNonFirstFrag := false

	// Walk IPv6 extension headers to reach L4 transport header.
	for step := 0; step < 8 && off < len(l3); step++ {
		switch nextHdr {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if off+2 > len(l3) {
				p.Proto = nextHdr
				return p, true
			}
			extLen := (int(l3[off+1]) + 1) * 8
			nextHdr = l3[off]
			if off+extLen > len(l3) {
				p.Proto = nextHdr
				return p, true
			}
			off += extLen
		case 44: // Fragment header (8 bytes)
			if off+8 > len(l3) {
				p.Proto = nextHdr
				return p, true
			}
			fragOff := binary.BigEndian.Uint16(l3[off+2:off+4]) >> 3
			if fragOff != 0 {
				isNonFirstFrag = true
			}
			nextHdr = l3[off]
			off += 8
		case 51: // AH
			if off+2 > len(l3) {
				p.Proto = nextHdr
				return p, true
			}
			extLen := (int(l3[off+1]) + 2) * 4
			nextHdr = l3[off]
			if off+extLen > len(l3) {
				p.Proto = nextHdr
				return p, true
			}
			off += extLen
		default:
			p.Proto = nextHdr
			if !isNonFirstFrag && off < len(l3) {
				parseL4(&p, l3[off:])
			}
			return p, true
		}
	}

	p.Proto = nextHdr
	return p, true
}

func parseL4(p *ParsedPacket, l4 []byte) {
	switch p.Proto {
	case 6: // TCP
		if len(l4) >= 14 {
			p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			p.DstPort = binary.BigEndian.Uint16(l4[2:4])
			p.TCPFlags = l4[13] & 0x3f
		}
	case 17, 132: // UDP, SCTP
		if len(l4) >= 4 {
			p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	case 1, 58: // ICMP / ICMPv6: NetFlow convention packs type*256 + code into dst_port
		if len(l4) >= 2 {
			p.DstPort = uint16(l4[0])<<8 | uint16(l4[1])
		}
	}
}
