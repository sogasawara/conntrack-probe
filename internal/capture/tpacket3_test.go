package capture

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestFrameTime(t *testing.T) {
	want := time.Unix(1700000000, 123).UTC()
	if got := frameTime(1700000000, 123); !got.Equal(want) {
		t.Fatalf("frameTime = %v, want %v", got, want)
	}

	// Some virtual devices hand up a zero timestamp; it must not turn into 1970 and expire
	// every flow on the next flush.
	before := time.Now().Add(-time.Second)
	got := frameTime(0, 0)
	after := time.Now().Add(time.Second)
	if got.Before(before) || got.After(after) {
		t.Fatalf("zero timestamp fallback = %v, want about now", got)
	}
}

const (
	testBlockSize = 4096
	testSLLSize   = 20
	testFrameOff  = tpacket3HdrAlign + testSLLSize
)

func TestTpacket3ABIConstants(t *testing.T) {
	if got := unsafe.Sizeof(unix.Tpacket3Hdr{}); got != tpacket3HdrLen {
		t.Fatalf("x/sys Tpacket3Hdr is %d bytes, kernel ABI is %d", got, tpacket3HdrLen)
	}
	if tpacket3HdrAlign != 48 {
		t.Fatalf("TPACKET_ALIGN(tpacket3_hdr) = %d, want 48", tpacket3HdrAlign)
	}
	if got := 8 + unsafe.Sizeof(unix.TpacketHdrV1{}); got != tpacketBlockDescLen {
		t.Fatalf("block descriptor is %d bytes, want %d", got, tpacketBlockDescLen)
	}
	if got := int(unsafe.Sizeof(unix.RawSockaddrLinklayer{})); got != testSLLSize {
		t.Fatalf("x/sys RawSockaddrLinklayer is %d bytes, kernel sockaddr_ll is %d", got, testSLLSize)
	}
}

// testBlockRing is a synthetic TPACKET_V3 ring block laid out the way the kernel lays it out:
// block descriptor, tpacket3_hdr, sockaddr_ll, then the frame at tp_mac.
type testBlockRing struct {
	ring   []byte
	hdr    *unix.TpacketHdrV1
	pktOff int
}

func newTestBlockRing(numPkts uint32) *testBlockRing {
	ring := make([]byte, testBlockSize)
	hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&ring[8]))
	hdr.Block_status = unix.TP_STATUS_USER
	hdr.Num_pkts = numPkts
	hdr.Offset_to_first_pkt = tpacket3HdrAlign
	return &testBlockRing{ring: ring, hdr: hdr, pktOff: tpacket3HdrAlign}
}

// add writes one packet at the current offset and returns its header. nextOff is stored in
// tp_next_offset and advances the write cursor when non-zero, like the kernel does.
func (b *testBlockRing) add(hatype, proto uint16, pkttype uint8, payload []byte, nextOff uint32) *unix.Tpacket3Hdr {
	hdrOff := b.pktOff
	pkt := (*unix.Tpacket3Hdr)(unsafe.Pointer(&b.ring[hdrOff]))
	pkt.Mac = testFrameOff
	pkt.Net = testFrameOff
	pkt.Snaplen = uint32(len(payload))
	pkt.Len = uint32(len(payload))
	pkt.Next_offset = nextOff
	pkt.Sec = 1700000000

	sll := (*unix.RawSockaddrLinklayer)(unsafe.Pointer(&b.ring[hdrOff+tpacket3HdrAlign]))
	*sll = unix.RawSockaddrLinklayer{
		Family:   unix.AF_PACKET,
		Protocol: htons(proto),
		Hatype:   hatype,
		Pkttype:  pkttype,
	}
	copy(b.ring[hdrOff+testFrameOff:], payload)
	if nextOff != 0 {
		b.pktOff += int(nextOff)
	}
	return pkt
}

func (b *testBlockRing) walk() []blockPacket {
	var got []blockPacket
	walkUserBlock(b.ring, 0, testBlockSize, b.hdr, func(p blockPacket) { got = append(got, p) })
	return got
}

func TestWalkUserBlockVisitsEveryPacket(t *testing.T) {
	b := newTestBlockRing(3)
	payload := bytes.Repeat([]byte{0x45}, 64)
	p0 := b.add(unix.ARPHRD_ETHER, unix.ETH_P_IP, unix.PACKET_HOST, payload, 144)
	p1 := b.add(unix.ARPHRD_ETHER, unix.ETH_P_IPV6, unix.PACKET_OUTGOING, payload, 144)
	p2 := b.add(unix.ARPHRD_LOOPBACK, unix.ETH_P_IP, unix.PACKET_HOST, payload, 0)

	got := b.walk()
	if len(got) != 3 {
		t.Fatalf("walked %d packets, want 3", len(got))
	}
	wantHdr := []*unix.Tpacket3Hdr{p0, p1, p2}
	wantHatype := []uint16{unix.ARPHRD_ETHER, unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK}
	wantProto := []uint16{unix.ETH_P_IP, unix.ETH_P_IPV6, unix.ETH_P_IP}
	wantOutgoing := []bool{false, true, false}
	for i, p := range got {
		if p.hdr != wantHdr[i] {
			t.Errorf("packet %d: header %p, want %p", i, p.hdr, wantHdr[i])
		}
		if p.hatype != wantHatype[i] || p.proto != wantProto[i] || p.outgoing != wantOutgoing[i] {
			t.Errorf("packet %d: hatype=%#x proto=%#x outgoing=%v", i, p.hatype, p.proto, p.outgoing)
		}
		if len(p.frame) != testFrameOff+len(payload) {
			t.Errorf("packet %d: frame length %d, want %d", i, len(p.frame), testFrameOff+len(payload))
		} else if !bytes.Equal(p.frame[testFrameOff:], payload) {
			t.Errorf("packet %d: payload is not at tp_mac", i)
		}
	}
}

func TestWalkUserBlockClampsTruncatedFrame(t *testing.T) {
	b := newTestBlockRing(1)
	payload := bytes.Repeat([]byte{0x60}, 64)
	pkt := b.add(unix.ARPHRD_ETHER, unix.ETH_P_IPV6, unix.PACKET_HOST, payload, 0)
	pkt.Snaplen = testBlockSize // claims more than the block could ever hold

	got := b.walk()
	if len(got) != 1 {
		t.Fatalf("walked %d packets, want 1", len(got))
	}
	if want := testBlockSize - tpacket3HdrAlign; len(got[0].frame) != want {
		t.Fatalf("frame length %d, want %d clamped to the block", len(got[0].frame), want)
	}
}

func TestWalkUserBlockWithoutLinkMetadata(t *testing.T) {
	// The header fits but sockaddr_ll does not. The packet must still surface, with zero link
	// metadata and a frame clamped to the block, rather than reading past it.
	blockEnd := tpacket3HdrAlign + tpacket3HdrLen + 1
	ring := make([]byte, blockEnd)
	hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&ring[8]))
	hdr.Num_pkts = 1
	hdr.Offset_to_first_pkt = tpacket3HdrAlign
	pkt := (*unix.Tpacket3Hdr)(unsafe.Pointer(&ring[tpacket3HdrAlign]))
	pkt.Mac = tpacket3HdrAlign + testSLLSize
	pkt.Snaplen = 100

	var got []blockPacket
	walkUserBlock(ring, 0, blockEnd, hdr, func(p blockPacket) { got = append(got, p) })
	if len(got) != 1 {
		t.Fatalf("walked %d packets, want 1", len(got))
	}
	if p := got[0]; p.hatype != 0 || p.proto != 0 || p.outgoing {
		t.Errorf("expected zero link metadata, got hatype=%#x proto=%#x outgoing=%v", p.hatype, p.proto, p.outgoing)
	}
	if want := blockEnd - tpacket3HdrAlign; len(got[0].frame) != want {
		t.Errorf("frame length %d, want %d", len(got[0].frame), want)
	}
}

func TestWalkUserBlockRejectsBogusOffsets(t *testing.T) {
	payload := bytes.Repeat([]byte{0x45}, 32)

	for name, set := range map[string]func(*testBlockRing){
		"first packet past the block":  func(b *testBlockRing) { b.hdr.Offset_to_first_pkt = uint32(testBlockSize) },
		"first packet in block header": func(b *testBlockRing) { b.hdr.Offset_to_first_pkt = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			b := newTestBlockRing(1)
			b.add(unix.ARPHRD_ETHER, unix.ETH_P_IP, unix.PACKET_HOST, payload, 0)
			set(b)
			if got := b.walk(); len(got) != 0 {
				t.Fatalf("walked %d packets, want 0", len(got))
			}
		})
	}

	t.Run("next offset past the block", func(t *testing.T) {
		b := newTestBlockRing(5)
		b.add(unix.ARPHRD_ETHER, unix.ETH_P_IP, unix.PACKET_HOST, payload, 1<<20)
		if got := b.walk(); len(got) != 1 {
			t.Fatalf("walked %d packets, want 1", len(got))
		}
	})

	t.Run("no packets", func(t *testing.T) {
		if got := newTestBlockRing(0).walk(); len(got) != 0 {
			t.Fatalf("walked %d packets, want 0", len(got))
		}
	})
}

// TestCaptureLoopback drives a real AF_PACKET TPACKET_V3 ring against the kernel. It needs
// CAP_NET_RAW, so it skips where the socket cannot be opened (CI runners, unprivileged shells).
func TestCaptureLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("capture integration test skipped in -short mode")
	}
	c, err := NewRingCapturer("lo", defaultBlockSize, defaultBlockCount, 1, false)
	if err != nil {
		t.Skipf("AF_PACKET on lo unavailable (needs CAP_NET_RAW): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	packets := make(chan ParsedPacket, 16)
	runErr := make(chan error, 1)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		runErr <- c.Run(ctx, func(p ParsedPacket) {
			select {
			case packets <- p:
			default:
			}
		})
	}()
	defer func() {
		cancel()
		<-runDone
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	// Let the capture goroutine start, then generate a packet on the loopback.
	time.Sleep(100 * time.Millisecond)
	conn, err := net.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("conntrack-probe")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()

	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-runDone:
			t.Fatalf("capture stopped: %v", <-runErr)
		case p := <-packets:
			if p.IPVersion != 4 || p.Proto != unix.IPPROTO_UDP {
				continue
			}
			if p.SrcIP.String() != "127.0.0.1" || p.DstIP.String() != "127.0.0.1" {
				continue
			}
			if p.Bytes == 0 {
				t.Fatalf("captured loopback packet with zero IP octets: %+v", p)
			}
			return
		case <-deadline:
			t.Fatalf("no loopback UDP packet captured")
		}
	}
}
