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
	// Packets is how many wire packets this one stands for (the sampling rate; 0 is read as 1).
	Packets uint64
	// Bytes is the IP-layer length (IP header + payload), excluding any link-layer header.
	Bytes uint64
}

// ParseFrame extracts IPv4/IPv6 + L4 flow keys from raw packet bytes captured via AF_PACKET.
// macOff and netOff are offsets relative to frame[0] (from tpacket3_hdr.tp_mac / tp_net).
// protoHint is sll_protocol in host byte order (e.g. 0x0800 or 0x86dd).
// wireLen is the frame's length on the wire counted from macOff (tpacket3_hdr.tp_len).
func ParseFrame(frame []byte, macOff, netOff int, hatype uint16, protoHint uint16, wireLen uint64, ifIndex uint32, outgoing bool, ts time.Time) (ParsedPacket, bool) {
	p := ParsedPacket{
		Timestamp: ts,
		IfIndex:   ifIndex,
		Outgoing:  outgoing,
		Packets:   1,
	}
	if macOff < 0 {
		macOff = 0
	}

	var ethType uint16
	l3Off := macOff

	switch hatype {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
		// Ethernet + optional 802.1Q/802.1ad VLAN tags. The EtherType is read from the frame
		// rather than taken from tp_net / sll_protocol: for a tag left in the payload the kernel
		// reports the VLAN EtherType with tp_net at the tag on receive but past it on transmit.
		if l3Off+14 > len(frame) {
			return p, false
		}
		ethType = binary.BigEndian.Uint16(frame[l3Off+12 : l3Off+14])
		l3Off += 14
		for depth := 0; depth < 4 && isVLAN(ethType); depth++ {
			if l3Off+4 > len(frame) {
				return p, false
			}
			ethType = binary.BigEndian.Uint16(frame[l3Off+2 : l3Off+4])
			l3Off += 4
		}
	default:
		// L3 devices (PPP, TUN/WireGuard, IP tunnels) and other link types: the kernel has
		// already located the network header and sll_protocol says what it is.
		if netOff > l3Off {
			l3Off = netOff
		}
		ethType = protoHint
		if hatype == unix.ARPHRD_PPP || hatype == unix.ARPHRD_NONE {
			l3Off, ethType = skipPPPHeader(frame, l3Off, ethType)
		}
		// Frames injected through another packet socket can arrive with no protocol set.
		if l3Off < len(frame) && (ethType == 0 || ethType == unix.ETH_P_ALL) {
			switch frame[l3Off] >> 4 {
			case 4:
				ethType = etherTypeIPv4
			case 6:
				ethType = etherTypeIPv6
			}
		}
	}

	if l3Off >= len(frame) {
		return p, false
	}
	l3 := frame[l3Off:]
	if l2Len := uint64(l3Off - macOff); wireLen > l2Len {
		p.Bytes = wireLen - l2Len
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

func isVLAN(ethType uint16) bool {
	return ethType == etherTypeVLAN || ethType == etherTypeQinQ || ethType == etherTypeVLAN91
}

// skipPPPHeader steps over an optional 2/4-byte PPP encapsulation header in front of the IP packet.
func skipPPPHeader(frame []byte, off int, ethType uint16) (int, uint16) {
	if off >= len(frame) {
		return off, ethType
	}
	l3 := frame[off:]
	hdrLen := 0
	if len(l3) >= 4 && l3[0] == 0xff && l3[1] == 0x03 {
		hdrLen = 4
	} else if len(l3) >= 2 && l3[0]>>4 != 4 && l3[0]>>4 != 6 {
		hdrLen = 2
	}
	if hdrLen == 0 {
		return off, ethType
	}
	switch binary.BigEndian.Uint16(l3[hdrLen-2 : hdrLen]) {
	case 0x0021:
		return off + hdrLen, etherTypeIPv4
	case 0x0057:
		return off + hdrLen, etherTypeIPv6
	}
	return off, ethType
}

// ipOctets picks the IP-layer length of a packet from wire, the bytes the kernel saw after the
// link-layer header, and hdr, the length the IP header claims. The header's figure drops Ethernet
// minimum-frame padding; the wire figure covers GSO/GRO super-packets whose header length is 0.
func ipOctets(wire, hdr uint64) uint64 {
	if hdr > 0 && (wire == 0 || hdr < wire) {
		return hdr
	}
	return wire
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
	if totalLen < uint64(ihl) {
		totalLen = 0
	}
	p.Bytes = ipOctets(p.Bytes, totalLen)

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
	var hdrLen uint64
	if payloadLen := uint64(binary.BigEndian.Uint16(l3[4:6])); payloadLen > 0 {
		hdrLen = 40 + payloadLen
	}
	p.Bytes = ipOctets(p.Bytes, hdrLen)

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
		if len(l4) >= 4 {
			p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
		// A snapshot cut short can leave the ports but not the flags byte; keep the former.
		if len(l4) >= 14 {
			// All eight control bits, including CWR/ECE (IPFIX tcpControlBits is one octet).
			p.TCPFlags = l4[13]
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
