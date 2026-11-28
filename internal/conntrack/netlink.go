package conntrack

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ctnetlink message types and attributes (linux/netfilter/nfnetlink_conntrack.h).
const (
	ipctnlMsgCtNew    = 0
	ipctnlMsgCtGet    = 1
	ipctnlMsgCtDelete = 2

	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaID         = 12

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum        = 1
	ctaProtoSrcPort    = 2
	ctaProtoDstPort    = 3
	ctaProtoICMPType   = 5
	ctaProtoICMPCode   = 6
	ctaProtoICMPv6Type = 8
	ctaProtoICMPv6Code = 9

	nlaTypeMask   = 0x3fff // strips NLA_F_NESTED | NLA_F_NET_BYTEORDER
	nlaHdrLen     = 4
	nfgenmsgLen   = 4
	eventRcvBuf   = 8 << 20
	trackerPollMs = 250
	// maxEventReads bounds one drain of the event socket so housekeeping still runs under load.
	maxEventReads = 512
	// minResyncGap rate-limits the full dumps triggered by event-socket overflows.
	minResyncGap = 10 * time.Second
	dumpTimeout  = 10 * time.Second
)

// DefaultResyncInterval is how often a Tracker re-dumps the conntrack table to shed entries whose
// DESTROY event it never got (connections older than the subscription, or dropped events).
const DefaultResyncInterval = 5 * time.Minute

// tracked is a NAT mapping plus the conntrack ID that owns it.
type tracked struct {
	NATMapping
	id uint32
}

// retired is a destroyed connection whose mappings are kept until deadline, so flows that are
// exported shortly after their connection ends still find their NAT tuple.
type retired struct {
	keys     [4]Tuple
	id       uint32
	deadline time.Time
}

// Tracker keeps a live NAT index fed by ctnetlink NEW/DESTROY events, so the cost of NAT
// correlation follows the connection rate instead of the size of the conntrack table.
// It needs CAP_NET_ADMIN.
type Tracker struct {
	mu      sync.RWMutex
	entries map[Tuple]tracked
	retired []retired

	evFD, dumpFD int
	retain       time.Duration
	resyncEvery  time.Duration

	overflows atomic.Uint64
	resyncs   atomic.Uint64
}

// NewTracker subscribes to conntrack events and loads the current table. retain is how long the
// mappings of a destroyed connection stay available; resyncEvery is the interval between full
// re-dumps (0 disables them).
func NewTracker(retain, resyncEvery time.Duration) (*Tracker, error) {
	evFD, err := openNetfilterSocket(1<<(unix.NFNLGRP_CONNTRACK_NEW-1) | 1<<(unix.NFNLGRP_CONNTRACK_DESTROY-1))
	if err != nil {
		return nil, fmt.Errorf("subscribe to conntrack events: %w", err)
	}
	// Events are not flow-controlled: a burst larger than the buffer is lost (ENOBUFS).
	if unix.SetsockoptInt(evFD, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, eventRcvBuf) != nil {
		_ = unix.SetsockoptInt(evFD, unix.SOL_SOCKET, unix.SO_RCVBUF, eventRcvBuf)
	}

	dumpFD, err := openNetfilterSocket(0)
	if err != nil {
		_ = unix.Close(evFD)
		return nil, fmt.Errorf("open conntrack dump socket: %w", err)
	}
	tv := unix.NsecToTimeval(dumpTimeout.Nanoseconds())
	_ = unix.SetsockoptTimeval(dumpFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	t := newTracker(retain, resyncEvery)
	t.evFD, t.dumpFD = evFD, dumpFD
	// The subscription is already live, so anything that changes during this first dump is
	// queued on the event socket and applied on top of it by Run.
	if err := t.resync(); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

func newTracker(retain, resyncEvery time.Duration) *Tracker {
	return &Tracker{
		entries:     make(map[Tuple]tracked),
		evFD:        -1,
		dumpFD:      -1,
		retain:      retain,
		resyncEvery: resyncEvery,
	}
}

func openNetfilterSocket(groups uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// EventsDisabled reports whether the kernel is configured never to emit conntrack events
// (net.netfilter.nf_conntrack_events=0), in which case a Tracker only learns from its resyncs.
func EventsDisabled() bool {
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_events")
	return err == nil && strings.TrimSpace(string(b)) == "0"
}

// Close releases the netlink sockets.
func (t *Tracker) Close() error {
	var firstErr error
	for _, fd := range []*int{&t.evFD, &t.dumpFD} {
		if *fd >= 0 {
			if err := unix.Close(*fd); err != nil && firstErr == nil {
				firstErr = err
			}
			*fd = -1
		}
	}
	return firstErr
}

// Lookup finds NAT translation details for a captured flow 5-tuple.
func (t *Tracker) Lookup(k Tuple) (NATMapping, bool) {
	if t == nil {
		return NATMapping{}, false
	}
	t.mu.RLock()
	e, ok := t.entries[k]
	t.mu.RUnlock()
	return e.NATMapping, ok
}

// Len returns the number of indexed directional NAT keys.
func (t *Tracker) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entries)
}

// Stats returns how many times the event socket overflowed and how many full dumps were taken.
func (t *Tracker) Stats() (overflows, resyncs uint64) {
	return t.overflows.Load(), t.resyncs.Load()
}

// Run applies conntrack events until ctx is cancelled. It returns a non-nil error only when the
// event socket is no longer usable.
func (t *Tracker) Run(ctx context.Context) error {
	buf := make([]byte, 128<<10)
	pollFds := []unix.PollFd{{Fd: int32(t.evFD), Events: unix.POLLIN}}
	lastSync := time.Now()
	needResync := false

	for ctx.Err() == nil {
		pollFds[0].Revents = 0
		if _, err := unix.Poll(pollFds, trackerPollMs); err != nil && err != unix.EINTR {
			return fmt.Errorf("poll conntrack events: %w", err)
		}
		now := time.Now()

		if pollFds[0].Revents != 0 {
		drain:
			for i := 0; i < maxEventReads; i++ {
				n, _, err := unix.Recvfrom(t.evFD, buf, unix.MSG_DONTWAIT)
				switch err {
				case nil:
					t.applyEvents(buf[:n], now)
				case unix.EAGAIN:
					break drain
				case unix.EINTR:
				case unix.ENOBUFS:
					// Events were dropped; only a fresh dump can tell what was missed.
					t.overflows.Add(1)
					needResync = true
				default:
					return fmt.Errorf("read conntrack events: %w", err)
				}
			}
		}

		t.sweep(now)

		since := now.Sub(lastSync)
		if (needResync && since >= minResyncGap) || (t.resyncEvery > 0 && since >= t.resyncEvery) {
			// A failed dump leaves the index as it was; the next interval tries again.
			_ = t.resync()
			lastSync = time.Now()
			needResync = false
		}
	}
	return nil
}

// applyEvents folds one datagram of ctnetlink events into the index.
func (t *Tracker) applyEvents(b []byte, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _, _ = walkMessages(b, func(msgType uint8, c *conn, id uint32) {
		keys, vals, ok := c.mappings()
		if !ok {
			return
		}
		switch msgType {
		case ipctnlMsgCtNew:
			for i, k := range keys {
				t.entries[k] = tracked{NATMapping: vals[i], id: id}
			}
		case ipctnlMsgCtDelete:
			// The event carries the tuples, so a connection the index never saw alive (it
			// began and ended inside one resync) is still remembered for the retain period.
			for i, k := range keys {
				if _, ok := t.entries[k]; !ok {
					t.entries[k] = tracked{NATMapping: vals[i], id: id}
				}
			}
			t.retired = append(t.retired, retired{keys: keys, id: id, deadline: now.Add(t.retain)})
		}
	})
}

// sweep drops the mappings of connections destroyed more than retain ago, unless a newer
// connection has since taken over the same tuple.
func (t *Tracker) sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for n < len(t.retired) && !t.retired[n].deadline.After(now) {
		r := &t.retired[n]
		for _, k := range r.keys {
			if e, ok := t.entries[k]; ok && e.id == r.id {
				delete(t.entries, k)
			}
		}
		n++
	}
	if n > 0 {
		t.retired = append(t.retired[:0], t.retired[n:]...)
	}
}

// resync replaces the index with a fresh dump of the kernel table. Events are not read while the
// dump runs, so everything that changed meanwhile is applied on top of it afterwards, in order.
func (t *Tracker) resync() error {
	fresh, err := dumpNAT(t.dumpFD)
	if err != nil {
		return fmt.Errorf("dump conntrack table: %w", err)
	}
	t.replace(fresh)
	t.resyncs.Add(1)
	return nil
}

func (t *Tracker) replace(fresh map[Tuple]tracked) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Connections destroyed moments ago are absent from the dump but still within retain.
	for i := range t.retired {
		r := &t.retired[i]
		for _, k := range r.keys {
			if e, ok := t.entries[k]; ok && e.id == r.id {
				if _, taken := fresh[k]; !taken {
					fresh[k] = e
				}
			}
		}
	}
	t.entries = fresh
}

// dumpNAT requests the whole conntrack table and returns the mappings of its NAT-translated entries.
// A dump that raced with table changes is flagged as interrupted by the kernel; it is retried once,
// and a second interrupted dump is accepted since queued events patch the difference anyway.
func dumpNAT(fd int) (map[Tuple]tracked, error) {
	for attempt := 0; ; attempt++ {
		out, intr, err := dumpNATOnce(fd)
		if err != nil {
			return nil, err
		}
		if !intr || attempt > 0 {
			return out, nil
		}
	}
}

func dumpNATOnce(fd int) (map[Tuple]tracked, bool, error) {
	req := make([]byte, unix.SizeofNlMsghdr+nfgenmsgLen)
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], unix.NFNL_SUBSYS_CTNETLINK<<8|ipctnlMsgCtGet)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	req[16] = unix.AF_UNSPEC // every address family
	req[17] = unix.NFNETLINK_V0
	buf := make([]byte, 128<<10)
	// Discard whatever an earlier dump that timed out left behind, or its tail would be
	// taken for this dump's reply.
	for {
		if _, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT); err != nil && err != unix.EINTR {
			break
		}
	}
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, false, err
	}

	out := make(map[Tuple]tracked)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		done, intr, err := walkMessages(buf[:n], func(msgType uint8, c *conn, id uint32) {
			if msgType != ipctnlMsgCtNew {
				return
			}
			if keys, vals, ok := c.mappings(); ok {
				for i, k := range keys {
					out[k] = tracked{NATMapping: vals[i], id: id}
				}
			}
		})
		if err != nil {
			return nil, false, err
		}
		if done {
			return out, intr, nil
		}
	}
}

// walkMessages calls fn for every conntrack entry in a netlink datagram. done reports that the
// end of a dump (or the acknowledgement of a request) was reached; intr reports that the kernel
// flagged the dump as interrupted by concurrent table changes; err is a kernel-reported error.
func walkMessages(b []byte, fn func(msgType uint8, c *conn, id uint32)) (done, intr bool, err error) {
	for len(b) >= unix.SizeofNlMsghdr {
		msgLen := int(binary.NativeEndian.Uint32(b[0:4]))
		msgType := binary.NativeEndian.Uint16(b[4:6])
		msgFlags := binary.NativeEndian.Uint16(b[6:8])
		if msgLen < unix.SizeofNlMsghdr || msgLen > len(b) {
			break
		}
		body := b[unix.SizeofNlMsghdr:msgLen]

		switch {
		case msgType == unix.NLMSG_DONE:
			return true, msgFlags&unix.NLM_F_DUMP_INTR != 0, nil
		case msgType == unix.NLMSG_ERROR:
			if len(body) >= 4 {
				if errno := int32(binary.NativeEndian.Uint32(body[0:4])); errno != 0 {
					return true, false, unix.Errno(-errno)
				}
			}
			return true, false, nil
		case msgType>>8 == unix.NFNL_SUBSYS_CTNETLINK && len(body) >= nfgenmsgLen:
			var c conn
			var id uint32
			if parseConn(body[nfgenmsgLen:], &c, &id) {
				fn(uint8(msgType), &c, id)
			}
		}

		next := (msgLen + 3) &^ 3
		if next >= len(b) {
			break
		}
		b = b[next:]
	}
	return false, false, nil
}

// walkAttrs calls fn with the type and payload of each netlink attribute in b.
func walkAttrs(b []byte, fn func(typ uint16, payload []byte)) {
	for len(b) >= nlaHdrLen {
		attrLen := int(binary.NativeEndian.Uint16(b[0:2]))
		if attrLen < nlaHdrLen || attrLen > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[2:4])&nlaTypeMask, b[nlaHdrLen:attrLen])
		next := (attrLen + 3) &^ 3
		if next >= len(b) {
			return
		}
		b = b[next:]
	}
}

// parseConn decodes the tuples and ID of one conntrack entry from its attributes.
func parseConn(attrs []byte, c *conn, id *uint32) bool {
	var haveOrig, haveReply bool
	walkAttrs(attrs, func(typ uint16, p []byte) {
		switch typ {
		case ctaTupleOrig:
			haveOrig = parseTuple(p, &c.proto, &c.origSrc, &c.origDst, &c.origSport, &c.origDport, &c.origType, &c.origCode)
		case ctaTupleReply:
			var proto uint8
			haveReply = parseTuple(p, &proto, &c.replySrc, &c.replyDst, &c.replySport, &c.replyDport, &c.replyType, &c.replyCode)
		case ctaID:
			if len(p) >= 4 {
				*id = binary.BigEndian.Uint32(p)
			}
		}
	})
	return haveOrig && haveReply
}

func parseTuple(b []byte, proto *uint8, src, dst *netip.Addr, sport, dport *uint16, icmpType, icmpCode *uint8) bool {
	walkAttrs(b, func(typ uint16, p []byte) {
		switch typ {
		case ctaTupleIP:
			walkAttrs(p, func(typ uint16, p []byte) {
				switch {
				case (typ == ctaIPv4Src || typ == ctaIPv6Src) && (len(p) == 4 || len(p) == 16):
					a, _ := netip.AddrFromSlice(p)
					*src = a.Unmap()
				case (typ == ctaIPv4Dst || typ == ctaIPv6Dst) && (len(p) == 4 || len(p) == 16):
					a, _ := netip.AddrFromSlice(p)
					*dst = a.Unmap()
				}
			})
		case ctaTupleProto:
			walkAttrs(p, func(typ uint16, p []byte) {
				switch {
				case typ == ctaProtoNum && len(p) >= 1:
					*proto = p[0]
				case typ == ctaProtoSrcPort && len(p) >= 2:
					*sport = binary.BigEndian.Uint16(p)
				case typ == ctaProtoDstPort && len(p) >= 2:
					*dport = binary.BigEndian.Uint16(p)
				case (typ == ctaProtoICMPType || typ == ctaProtoICMPv6Type) && len(p) >= 1:
					*icmpType = p[0]
				case (typ == ctaProtoICMPCode || typ == ctaProtoICMPv6Code) && len(p) >= 1:
					*icmpCode = p[0]
				}
			})
		}
	})
	return src.IsValid() && dst.IsValid()
}
