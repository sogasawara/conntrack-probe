package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	defaultBlockSize   = 1 << 20 // 1 MiB per ring block
	defaultBlockCount  = 8       // 8 MiB ring per interface
	defaultFrameSize   = 2048
	defaultRetireTovMs = 100
)

// RingStats tracks AF_PACKET capture statistics per interface.
type RingStats struct {
	Iface   string
	IfIndex uint32
	Packets atomic.Uint64
	Bytes   atomic.Uint64
	NonIP   atomic.Uint64
	Drops   atomic.Uint64
}

// RingCapturer reads packets from a single network interface using Linux TPACKET_V3 mmap ring buffer.
type RingCapturer struct {
	iface   *net.Interface
	fd      int
	ring    []byte
	req     unix.TpacketReq3
	sampleN uint64
	Stats   RingStats
}

// NewRingCapturer opens an AF_PACKET TPACKET_V3 socket bound to ifaceName.
func NewRingCapturer(ifaceName string, blockSize, blockCount int, sampleN uint64) (*RingCapturer, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}
	if blockSize <= 0 {
		blockSize = defaultBlockSize
	}
	if blockCount <= 0 {
		blockCount = defaultBlockCount
	}
	if sampleN == 0 {
		sampleN = 1
	}

	protoBE := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protoBE))
	if err != nil {
		return nil, fmt.Errorf("socket(AF_PACKET) for %s: %w", ifaceName, err)
	}

	cleanup := func() {
		_ = unix.Close(fd)
	}

	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		cleanup()
		return nil, fmt.Errorf("setsockopt(PACKET_VERSION=TPACKET_V3) for %s: %w", ifaceName, err)
	}

	// Only copy up to 256 bytes of headers; wire length is still recorded in tp_len.
	req := unix.TpacketReq3{
		Block_size:     uint32(blockSize),
		Block_nr:       uint32(blockCount),
		Frame_size:     defaultFrameSize,
		Frame_nr:       uint32((blockSize * blockCount) / defaultFrameSize),
		Retire_blk_tov: defaultRetireTovMs,
	}
	if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != nil {
		cleanup()
		return nil, fmt.Errorf("setsockopt(PACKET_RX_RING) for %s: %w", ifaceName, err)
	}

	ringSize := int(req.Block_size) * int(req.Block_nr)
	ring, err := unix.Mmap(fd, 0, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("mmap ring (%d bytes) for %s: %w", ringSize, ifaceName, err)
	}

	sll := &unix.SockaddrLinklayer{
		Protocol: protoBE,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, sll); err != nil {
		_ = unix.Munmap(ring)
		cleanup()
		return nil, fmt.Errorf("bind AF_PACKET to %s (ifindex=%d): %w", ifaceName, iface.Index, err)
	}

	c := &RingCapturer{
		iface:   iface,
		fd:      fd,
		ring:    ring,
		req:     req,
		sampleN: sampleN,
		Stats: RingStats{
			Iface:   ifaceName,
			IfIndex: uint32(iface.Index),
		},
	}
	return c, nil
}

// Close unmaps the ring buffer and closes the socket.
func (c *RingCapturer) Close() error {
	var firstErr error
	if c.ring != nil {
		if err := unix.Munmap(c.ring); err != nil {
			firstErr = err
		}
		c.ring = nil
	}
	if c.fd >= 0 {
		if err := unix.Close(c.fd); err != nil && firstErr == nil {
			firstErr = err
		}
		c.fd = -1
	}
	return firstErr
}

// Run polls the TPACKET_V3 ring and invokes onPacket for each parsed IP packet until ctx is cancelled.
func (c *RingCapturer) Run(ctx context.Context, onPacket func(ParsedPacket)) {
	blockIdx := uint32(0)
	blockSize := int(c.req.Block_size)
	blockNr := c.req.Block_nr

	var sampleCounter uint64
	pollFds := []unix.PollFd{{
		Fd:     int32(c.fd),
		Events: unix.POLLIN,
	}}

	hdrAlign := int((unsafe.Sizeof(unix.Tpacket3Hdr{}) + 15) &^ 15)
	sllSize := int(unsafe.Sizeof(unix.RawSockaddrLinklayer{}))

	for ctx.Err() == nil {
		blockOff := int(blockIdx) * blockSize
		hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&c.ring[blockOff+8])) // TpacketBlockDesc.Hdr starts at offset 8

		if (atomicLoadUint32(&hdr.Block_status) & unix.TP_STATUS_USER) == 0 {
			pollFds[0].Revents = 0
			_, err := unix.Poll(pollFds, 100)
			if err != nil && err != unix.EINTR {
				return
			}
			continue
		}

		numPkts := int(hdr.Num_pkts)
		pktOff := blockOff + int(hdr.Offset_to_first_pkt)

		for i := 0; i < numPkts; i++ {
			if pktOff+hdrAlign > blockOff+blockSize {
				break
			}
			pktHdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&c.ring[pktOff]))

			sampleCounter++
			if c.sampleN == 1 || (sampleCounter%c.sampleN) == 1 {
				sllOff := pktOff + hdrAlign
				var hatype uint16
				var protoHint uint16
				var outgoing bool
				if sllOff+sllSize <= blockOff+blockSize {
					sll := (*unix.RawSockaddrLinklayer)(unsafe.Pointer(&c.ring[sllOff]))
					hatype = sll.Hatype
					protoHint = ntohs(sll.Protocol)
					outgoing = sll.Pkttype == unix.PACKET_OUTGOING
				}

				snapEnd := pktOff + int(pktHdr.Mac) + int(pktHdr.Snaplen)
				if snapEnd > blockOff+blockSize {
					snapEnd = blockOff + blockSize
				}
				if snapEnd > pktOff && int(pktHdr.Mac) >= 0 {
					frame := c.ring[pktOff:snapEnd]
					ts := time.Unix(int64(pktHdr.Sec), int64(pktHdr.Nsec)).UTC()
					if ts.IsZero() {
						ts = time.Now().UTC()
					}
					wireLen := uint64(pktHdr.Len) * c.sampleN
					parsed, ok := ParseFrame(
						frame,
						int(pktHdr.Mac),
						int(pktHdr.Net),
						hatype,
						protoHint,
						wireLen,
						uint32(c.iface.Index),
						outgoing,
						ts,
					)
					if ok {
						c.Stats.Packets.Add(c.sampleN)
						c.Stats.Bytes.Add(wireLen)
						onPacket(parsed)
					} else {
						c.Stats.NonIP.Add(1)
					}
				}
			}

			if pktHdr.Next_offset == 0 {
				break
			}
			pktOff += int(pktHdr.Next_offset)
		}

		atomicStoreUint32(&hdr.Block_status, unix.TP_STATUS_KERNEL)
		blockIdx = (blockIdx + 1) % blockNr
	}
}

// RefreshKernelDrops reads and accumulates kernel socket drop counters.
func (c *RingCapturer) RefreshKernelDrops() {
	stats, err := unix.GetsockoptTpacketStatsV3(c.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err == nil && stats != nil {
		c.Stats.Drops.Add(uint64(stats.Drops))
	}
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return *(*uint16)(unsafe.Pointer(&b[0]))
}

func ntohs(v uint16) uint16 {
	return binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&v))[:])
}

func atomicLoadUint32(p *uint32) uint32 {
	return atomic.LoadUint32(p)
}

func atomicStoreUint32(p *uint32, v uint32) {
	atomic.StoreUint32(p, v)
}
