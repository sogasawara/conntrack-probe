package conntrack

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func nlAttr(typ uint16, payload ...[]byte) []byte {
	b := make([]byte, nlaHdrLen)
	for _, p := range payload {
		b = append(b, p...)
	}
	binary.NativeEndian.PutUint16(b[0:2], uint16(len(b)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

const nlaNested = 0x8000

// portTuple encodes a TCP/UDP CTA_TUPLE_* attribute.
func portTuple(typ uint16, proto uint8, src string, sport uint16, dst string, dport uint16) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	srcT, dstT := uint16(ctaIPv4Src), uint16(ctaIPv4Dst)
	if s.Is6() {
		srcT, dstT = ctaIPv6Src, ctaIPv6Dst
	}
	return nlAttr(typ|nlaNested,
		nlAttr(ctaTupleIP|nlaNested, nlAttr(srcT, s.AsSlice()), nlAttr(dstT, d.AsSlice())),
		nlAttr(ctaTupleProto|nlaNested, nlAttr(ctaProtoNum, []byte{proto}), nlAttr(ctaProtoSrcPort, be16(sport)), nlAttr(ctaProtoDstPort, be16(dport))),
	)
}

func icmpTuple(typ uint16, src, dst string, icmpType, icmpCode uint8) []byte {
	return nlAttr(typ|nlaNested,
		nlAttr(ctaTupleIP|nlaNested, nlAttr(ctaIPv4Src, netip.MustParseAddr(src).AsSlice()), nlAttr(ctaIPv4Dst, netip.MustParseAddr(dst).AsSlice())),
		nlAttr(ctaTupleProto|nlaNested, nlAttr(ctaProtoNum, []byte{1}), nlAttr(4, be16(0x1234)), nlAttr(ctaProtoICMPType, []byte{icmpType}), nlAttr(ctaProtoICMPCode, []byte{icmpCode})),
	)
}

// ctMsg wraps conntrack attributes in nlmsghdr + nfgenmsg the way the kernel sends them.
func ctMsg(msgType uint8, id uint32, orig, reply []byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr+nfgenmsgLen)
	b[16] = unix.AF_INET
	b = append(b, orig...)
	b = append(b, reply...)
	b = append(b, nlAttr(3, []byte{0, 0, 0, 0x1e})...) // CTA_STATUS, ignored
	b = append(b, nlAttr(ctaID, binary.BigEndian.AppendUint32(nil, id))...)
	binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:6], unix.NFNL_SUBSYS_CTNETLINK<<8|uint16(msgType))
	return b
}

// snat is 192.168.0.14:50000 -> 8.8.8.8:443 masqueraded to 203.0.113.10:<natPort>.
func snat(msgType uint8, id uint32, natPort uint16) []byte {
	return ctMsg(msgType, id,
		portTuple(ctaTupleOrig, 6, "192.168.0.14", 50000, "8.8.8.8", 443),
		portTuple(ctaTupleReply, 6, "8.8.8.8", 443, "203.0.113.10", natPort))
}

func tcp(src string, sport uint16, dst string, dport uint16) Tuple {
	return Tuple{Proto: 6, SrcIP: netip.MustParseAddr(src), DstIP: netip.MustParseAddr(dst), SrcPort: sport, DstPort: dport}
}

func TestTrackerIndexesNATFromEvents(t *testing.T) {
	tr := newTracker(time.Minute, 0)
	now := time.Unix(1700000000, 0)

	// One datagram: a NAT'd TCP connection, an untranslated IPv6 UDP one, a NAT'd ping.
	dgram := snat(ipctnlMsgCtNew, 1, 61000)
	dgram = append(dgram, ctMsg(ipctnlMsgCtNew, 2,
		portTuple(ctaTupleOrig, 17, "2001:db8:1::10", 40000, "2001:db8:2::20", 53),
		portTuple(ctaTupleReply, 17, "2001:db8:2::20", 53, "2001:db8:1::10", 40000))...)
	dgram = append(dgram, ctMsg(ipctnlMsgCtNew, 3,
		icmpTuple(ctaTupleOrig, "192.168.0.14", "8.8.8.8", 8, 0),
		icmpTuple(ctaTupleReply, "8.8.8.8", "203.0.113.10", 0, 0))...)
	tr.applyEvents(dgram, now)

	if n := tr.Len(); n != 8 {
		t.Fatalf("expected 8 NAT keys (2 translated connections), got %d", n)
	}

	// LAN side and WAN side of the forward direction, and the reply as it arrives on the WAN.
	if m, ok := tr.Lookup(tcp("192.168.0.14", 50000, "8.8.8.8", 443)); !ok || m.PostSrcIP.String() != "203.0.113.10" || m.PostSrcPort != 61000 {
		t.Errorf("LAN forward lookup: ok=%v %+v", ok, m)
	}
	if m, ok := tr.Lookup(tcp("203.0.113.10", 61000, "8.8.8.8", 443)); !ok || m.PreSrcIP.String() != "192.168.0.14" || m.PreSrcPort != 50000 {
		t.Errorf("WAN forward lookup: ok=%v %+v", ok, m)
	}
	if m, ok := tr.Lookup(tcp("8.8.8.8", 443, "203.0.113.10", 61000)); !ok || m.PostDstIP.String() != "192.168.0.14" || m.PostDstPort != 50000 {
		t.Errorf("WAN reply lookup: ok=%v %+v", ok, m)
	}

	// ICMP is keyed by type*256+code, as the capture reports it.
	echoReq := Tuple{Proto: 1, SrcIP: netip.MustParseAddr("203.0.113.10"), DstIP: netip.MustParseAddr("8.8.8.8"), DstPort: 8 << 8}
	if m, ok := tr.Lookup(echoReq); !ok || m.PreSrcIP.String() != "192.168.0.14" || m.PreDstPort != 8<<8 {
		t.Errorf("ICMP echo request lookup: ok=%v %+v", ok, m)
	}
}

func TestTrackerRetainsDestroyedConnections(t *testing.T) {
	tr := newTracker(30*time.Second, 0)
	t0 := time.Unix(1700000000, 0)
	lan := tcp("192.168.0.14", 50000, "8.8.8.8", 443)

	tr.applyEvents(snat(ipctnlMsgCtNew, 1, 61000), t0)
	tr.applyEvents(snat(ipctnlMsgCtDelete, 1, 61000), t0.Add(time.Second))

	// The flow table exports a flow some time after its connection closed.
	tr.sweep(t0.Add(20 * time.Second))
	if _, ok := tr.Lookup(lan); !ok {
		t.Fatalf("mapping dropped before the retain period was over")
	}

	// The same client port is reused by a new connection that gets another NAT port.
	tr.applyEvents(snat(ipctnlMsgCtNew, 2, 62000), t0.Add(25*time.Second))

	tr.sweep(t0.Add(40 * time.Second))
	m, ok := tr.Lookup(lan)
	if !ok || m.PostSrcPort != 62000 {
		t.Fatalf("expiring the old connection removed its successor: ok=%v %+v", ok, m)
	}
	if _, ok := tr.Lookup(tcp("203.0.113.10", 61000, "8.8.8.8", 443)); ok {
		t.Errorf("old WAN-side key survived its retain period")
	}

	tr.applyEvents(snat(ipctnlMsgCtDelete, 2, 62000), t0.Add(50*time.Second))
	tr.sweep(t0.Add(90 * time.Second))
	if n := tr.Len(); n != 0 || len(tr.retired) != 0 {
		t.Fatalf("expected an empty index, got %d keys / %d retired", n, len(tr.retired))
	}
}

func TestTrackerRemembersUnseenDestroy(t *testing.T) {
	// A connection that began and ended while a resync was running shows up only as DESTROY.
	tr := newTracker(30*time.Second, 0)
	t0 := time.Unix(1700000000, 0)
	tr.applyEvents(snat(ipctnlMsgCtDelete, 7, 61000), t0)
	if _, ok := tr.Lookup(tcp("203.0.113.10", 61000, "8.8.8.8", 443)); !ok {
		t.Fatalf("destroyed connection not kept for the retain period")
	}
	tr.sweep(t0.Add(31 * time.Second))
	if tr.Len() != 0 {
		t.Fatalf("destroyed connection never expired")
	}
}

func TestTrackerResyncKeepsRetiredDropsStale(t *testing.T) {
	tr := newTracker(30*time.Second, 0)
	t0 := time.Unix(1700000000, 0)

	// id 1: closed a moment ago (still retained). id 2: vanished without a DESTROY event.
	tr.applyEvents(snat(ipctnlMsgCtNew, 1, 61000), t0)
	tr.applyEvents(snat(ipctnlMsgCtDelete, 1, 61000), t0)
	tr.applyEvents(ctMsg(ipctnlMsgCtNew, 2,
		portTuple(ctaTupleOrig, 6, "192.168.0.15", 50001, "8.8.8.8", 443),
		portTuple(ctaTupleReply, 6, "8.8.8.8", 443, "203.0.113.10", 61001)), t0)

	// The dump holds only id 3.
	fresh := make(map[Tuple]tracked)
	_, _, _ = walkMessages(ctMsg(ipctnlMsgCtNew, 3,
		portTuple(ctaTupleOrig, 6, "192.168.0.16", 50002, "8.8.8.8", 443),
		portTuple(ctaTupleReply, 6, "8.8.8.8", 443, "203.0.113.10", 61002)), func(_ uint8, c *conn, id uint32) {
		keys, vals, _ := c.mappings()
		for i, k := range keys {
			fresh[k] = tracked{NATMapping: vals[i], id: id}
		}
	})
	tr.replace(fresh)

	if _, ok := tr.Lookup(tcp("192.168.0.14", 50000, "8.8.8.8", 443)); !ok {
		t.Errorf("resync dropped a connection still inside its retain period")
	}
	if _, ok := tr.Lookup(tcp("192.168.0.15", 50001, "8.8.8.8", 443)); ok {
		t.Errorf("resync kept a connection the kernel no longer has")
	}
	if _, ok := tr.Lookup(tcp("192.168.0.16", 50002, "8.8.8.8", 443)); !ok {
		t.Errorf("resync missed a connection from the dump")
	}
}

func TestWalkMessagesDumpTermination(t *testing.T) {
	count := 0
	fn := func(uint8, *conn, uint32) { count++ }

	done := make([]byte, unix.SizeofNlMsghdr+4)
	binary.NativeEndian.PutUint32(done[0:4], uint32(len(done)))
	binary.NativeEndian.PutUint16(done[4:6], unix.NLMSG_DONE)
	if fin, intr, err := walkMessages(append(snat(ipctnlMsgCtNew, 1, 61000), done...), fn); !fin || intr || err != nil || count != 1 {
		t.Fatalf("dump tail: done=%v err=%v entries=%d", fin, err, count)
	}

	// A dump the kernel marked interrupted must be reported as such, not silently accepted.
	interrupted := make([]byte, unix.SizeofNlMsghdr+4)
	binary.NativeEndian.PutUint32(interrupted[0:4], uint32(len(interrupted)))
	binary.NativeEndian.PutUint16(interrupted[4:6], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint16(interrupted[6:8], unix.NLM_F_DUMP_INTR)
	if fin, intr, err := walkMessages(interrupted, fn); !fin || !intr || err != nil {
		t.Fatalf("interrupted dump: done=%v intr=%v err=%v", fin, intr, err)
	}

	nack := make([]byte, unix.SizeofNlMsghdr+4+unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(nack[0:4], uint32(len(nack)))
	binary.NativeEndian.PutUint16(nack[4:6], unix.NLMSG_ERROR)
	eperm := int32(-int32(unix.EPERM))
	binary.NativeEndian.PutUint32(nack[16:20], uint32(eperm))
	if _, _, err := walkMessages(nack, fn); err != unix.EPERM {
		t.Fatalf("expected EPERM from NLMSG_ERROR, got %v", err)
	}

	// Truncated input must not panic or loop.
	whole := snat(ipctnlMsgCtNew, 1, 61000)
	for n := 0; n < len(whole); n++ {
		_, _, _ = walkMessages(whole[:n], fn)
	}
}
