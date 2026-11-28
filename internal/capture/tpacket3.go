package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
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

	// snapLen is how many bytes of each frame the kernel copies into the ring. It covers
	// Ethernet + stacked VLAN tags, IPv4 options or a long IPv6 extension-header chain, and L4.
	snapLen = 512

	pollTimeoutMs     = 100
	bindCheckInterval = time.Second
)

// Kernel ABI constants for the TPACKET_V3 ring. The kernel (not the Go mirror) decides these:
// struct sockaddr_ll follows the padded tpacket3_hdr, and packets start after the block header.
const (
	tpacketAlign        = 16
	tpacket3HdrLen      = 48 // sizeof(struct tpacket3_hdr)
	tpacket3HdrAlign    = (tpacket3HdrLen + tpacketAlign - 1) &^ (tpacketAlign - 1)
	tpacketBlockDescLen = 48 // sizeof(struct tpacket_block_desc)
)

// Compile-time check that x/sys still mirrors struct tpacket3_hdr. A mismatch would make the Go
// side look for sockaddr_ll at the wrong offset instead of failing loudly.
var _ = [1]struct{}{}[unsafe.Sizeof(unix.Tpacket3Hdr{})-tpacket3HdrLen]

// RingStats tracks AF_PACKET capture statistics per interface.
type RingStats struct {
	Iface   string
	IfIndex atomic.Uint32
	Packets atomic.Uint64
	// Bytes is the wire length of the captured IP packets, including the link-layer header.
	// IPBytes is the IP-layer length of the same packets: what the flow records count.
	// Both are scaled by the sampling rate, like the flows themselves.
	Bytes   atomic.Uint64
	IPBytes atomic.Uint64
	NonIP   atomic.Uint64
	Drops   atomic.Uint64
}

// RingCapturer reads packets from a single network interface using Linux TPACKET_V3 mmap ring buffer.
type RingCapturer struct {
	name    string
	fd      int
	ring    []byte
	req     unix.TpacketReq3
	sampleN uint64
	promisc bool
	protoBE uint16
	Stats   RingStats

	// Owned by the Run goroutine once it has started.
	ifIndex       int
	detached      bool
	lastBindCheck time.Time
}

// NewRingCapturer opens an AF_PACKET TPACKET_V3 socket bound to ifaceName.
// With promisc set the interface is put in promiscuous mode for the lifetime of the socket,
// which a bridge device needs before it hands frames forwarded between its ports to the capture.
func NewRingCapturer(ifaceName string, blockSize, blockCount int, sampleN uint64, promisc bool) (*RingCapturer, error) {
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

	// Protocol 0 keeps the socket silent until bind() attaches it to the interface. Opening it
	// with ETH_P_ALL would deliver frames from every interface into the ring until then.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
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

	// Only copy snapLen bytes of headers into the ring; wire length is still recorded in tp_len.
	// A socket filter's return value is the only snap length TPACKET_V3 honours.
	snap := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: snapLen}
	prog := unix.SockFprog{Len: 1, Filter: &snap}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		cleanup()
		return nil, fmt.Errorf("setsockopt(SO_ATTACH_FILTER) for %s: %w", ifaceName, err)
	}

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

	c := &RingCapturer{
		name:    ifaceName,
		fd:      fd,
		ring:    ring,
		req:     req,
		sampleN: sampleN,
		promisc: promisc,
		protoBE: htons(unix.ETH_P_ALL),
		Stats: RingStats{
			Iface: ifaceName,
		},
	}
	if err := c.attach(iface.Index); err != nil {
		_ = unix.Munmap(ring)
		cleanup()
		return nil, fmt.Errorf("bind AF_PACKET to %s (ifindex=%d): %w", ifaceName, iface.Index, err)
	}
	return c, nil
}

// attach binds the socket to ifIndex and, when requested, enables promiscuous mode on it.
func (c *RingCapturer) attach(ifIndex int) error {
	sll := &unix.SockaddrLinklayer{
		Protocol: c.protoBE,
		Ifindex:  ifIndex,
	}
	if err := unix.Bind(c.fd, sll); err != nil {
		return err
	}
	if c.promisc {
		mreq := unix.PacketMreq{Ifindex: int32(ifIndex), Type: unix.PACKET_MR_PROMISC}
		if err := unix.SetsockoptPacketMreq(c.fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			log.Printf("[WARN] Could not enable promiscuous mode on %s (ifindex=%d): %v; frames not addressed to it will be missed", c.name, ifIndex, err)
		}
	}
	c.ifIndex = ifIndex
	c.Stats.IfIndex.Store(uint32(ifIndex))
	return nil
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
// It rides out the interface going down or being deleted and recreated, and returns a non-nil error
// only when the socket itself is no longer usable.
func (c *RingCapturer) Run(ctx context.Context, onPacket func(ParsedPacket)) error {
	blockIdx := uint32(0)
	blockSize := int(c.req.Block_size)
	blockNr := c.req.Block_nr

	var sampleCounter uint64
	pollFds := []unix.PollFd{{
		Fd:     int32(c.fd),
		Events: unix.POLLIN,
	}}

	// One sink for every block: sampling and the flow hand-off stay out of the ABI walk.
	drain := func(p blockPacket) {
		sampleCounter++
		if c.sampleN != 1 && sampleCounter%c.sampleN != 1 {
			return
		}
		if len(p.frame) == 0 {
			return
		}
		parsed, ok := ParseFrame(
			p.frame,
			int(p.hdr.Mac),
			int(p.hdr.Net),
			p.hatype,
			p.proto,
			uint64(p.hdr.Len),
			uint32(c.ifIndex),
			p.outgoing,
			frameTime(p.hdr.Sec, p.hdr.Nsec),
		)
		if !ok {
			c.Stats.NonIP.Add(1)
			return
		}
		// Each sampled packet stands in for sampleN packets on the wire.
		parsed.Packets *= c.sampleN
		parsed.Bytes *= c.sampleN
		c.Stats.IPBytes.Add(parsed.Bytes)
		c.Stats.Packets.Add(c.sampleN)
		c.Stats.Bytes.Add(uint64(p.hdr.Len) * c.sampleN)
		onPacket(parsed)
	}

	for ctx.Err() == nil {
		blockOff := int(blockIdx) * blockSize
		hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&c.ring[blockOff+8])) // TpacketBlockDesc.Hdr starts at offset 8

		if (atomicLoadUint32(&hdr.Block_status) & unix.TP_STATUS_USER) == 0 {
			if err := c.wait(pollFds); err != nil {
				return err
			}
			continue
		}

		walkUserBlock(c.ring, blockOff, blockSize, hdr, drain)

		atomicStoreUint32(&hdr.Block_status, unix.TP_STATUS_KERNEL)
		blockIdx = (blockIdx + 1) % blockNr
	}
	return nil
}

// blockPacket is one packet the kernel queued in a TP_STATUS_USER block. hdr and frame point into
// the ring and are only valid for the duration of the walk callback. Offsets inside frame
// (tp_mac / tp_net) are relative to frame[0], which is the tpacket3_hdr.
type blockPacket struct {
	hdr      *unix.Tpacket3Hdr
	frame    []byte
	hatype   uint16
	proto    uint16 // host byte order
	outgoing bool
}

// walkUserBlock calls fn for each packet of one TP_STATUS_USER block. Every offset in the block is
// kernel-supplied, so each is validated against the block before it is dereferenced; a malformed
// header ends the walk instead of reading outside the block. It does not touch block_status.
func walkUserBlock(ring []byte, blockOff, blockSize int, hdr *unix.TpacketHdrV1, fn func(blockPacket)) {
	blockEnd := min(blockOff+blockSize, len(ring))
	if blockEnd <= blockOff {
		return
	}
	sllSize := int(unsafe.Sizeof(unix.RawSockaddrLinklayer{}))
	pktOff := blockOff + int(hdr.Offset_to_first_pkt)

	for i := int(hdr.Num_pkts); i > 0; i-- {
		// The first packet follows the block descriptor; tp_next_offset keeps later ones inside.
		if pktOff < blockOff+tpacketBlockDescLen || pktOff+tpacket3HdrAlign > blockEnd {
			return
		}
		pktHdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&ring[pktOff]))

		p := blockPacket{hdr: pktHdr}
		if sllOff := pktOff + tpacket3HdrAlign; sllOff+sllSize <= blockEnd {
			sll := (*unix.RawSockaddrLinklayer)(unsafe.Pointer(&ring[sllOff]))
			p.hatype = sll.Hatype
			p.proto = ntohs(sll.Protocol)
			p.outgoing = sll.Pkttype == unix.PACKET_OUTGOING
		}
		if snapEnd := pktOff + int(pktHdr.Mac) + int(pktHdr.Snaplen); snapEnd > pktOff {
			p.frame = ring[pktOff:min(snapEnd, blockEnd)]
		}
		fn(p)

		if pktHdr.Next_offset == 0 {
			return
		}
		pktOff += int(pktHdr.Next_offset)
	}
}

// frameTime converts a TPACKET_V3 header timestamp to wall-clock time. Some virtual devices hand
// up a zero timestamp, which would otherwise look like 1970 and expire every flow immediately.
func frameTime(sec, nsec uint32) time.Time {
	if sec == 0 && nsec == 0 {
		return time.Now().UTC()
	}
	return time.Unix(int64(sec), int64(nsec)).UTC()
}

// wait blocks until the ring may have a block ready, handling link-down notifications on the way.
func (c *RingCapturer) wait(pollFds []unix.PollFd) error {
	pollFds[0].Revents = 0
	if _, err := unix.Poll(pollFds, pollTimeoutMs); err != nil {
		if err == unix.EINTR {
			return nil
		}
		return fmt.Errorf("poll: %w", err)
	}

	if revents := pollFds[0].Revents; revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
		// The kernel parks ENETDOWN on the socket when the interface goes down. Reading SO_ERROR
		// clears it; left pending, every later poll() would return immediately.
		soErr, err := unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return fmt.Errorf("getsockopt(SO_ERROR): %w", err)
		}
		if unix.Errno(soErr) != unix.ENETDOWN {
			if soErr == 0 {
				return fmt.Errorf("poll reported a socket error (revents=%#x) with nothing pending", revents)
			}
			return fmt.Errorf("socket error: %w", unix.Errno(soErr))
		}
		log.Printf("[WARN] %s is down; capture resumes when it is back up", c.name)
		c.ensureBound()
		return nil
	}

	// An interface that is deleted while already down raises no further socket error, so the
	// binding is also re-checked on a timer.
	if time.Since(c.lastBindCheck) >= bindCheckInterval {
		c.ensureBound()
	}
	return nil
}

// ensureBound re-attaches the socket when its interface was unregistered and has since been
// recreated under the same name (pppd reconnects, container veths). A plain down/up needs nothing:
// the kernel re-registers the packet hook itself.
func (c *RingCapturer) ensureBound() {
	c.lastBindCheck = time.Now()

	if sa, err := unix.Getsockname(c.fd); err == nil {
		if ll, ok := sa.(*unix.SockaddrLinklayer); ok && ll.Ifindex == c.ifIndex {
			return
		}
	}

	iface, err := net.InterfaceByName(c.name)
	if err == nil {
		err = c.attach(iface.Index)
	}
	if err != nil {
		if !c.detached {
			c.detached = true
			log.Printf("[WARN] %s is gone (%v); waiting for it to reappear", c.name, err)
		}
		return
	}
	c.detached = false
	log.Printf("Re-attached capture to %s (ifindex=%d)", c.name, iface.Index)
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
