package ipfix

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"conntrack-probe/internal/flow"
)

const (
	templateIPv4ID uint16 = 256
	templateIPv6ID uint16 = 257
	templateResend        = 1 * time.Minute
	maxBatchIPv4          = 18 // 16 + 4 + 18*67 = 1226 bytes
	maxBatchIPv6          = 10 // 16 + 4 + 10*115 = 1170 bytes
	// writeTimeout bounds one whole Send. A collector that stops reading must not stall the
	// flush loop (and with it the capture ring) indefinitely.
	writeTimeout = 2 * time.Second
)

// Exporter encodes flow delta records into IPFIX (v10) UDP packets.
type Exporter struct {
	targetAddr string
	domainID   uint32
	conn       net.Conn

	mu             sync.Mutex
	sequenceNumber uint32
	lastTemplate   time.Time
	refused        bool
}

// NewExporter dials a UDP socket to targetAddr for streaming IPFIX packets.
func NewExporter(targetAddr string, domainID uint32) (*Exporter, error) {
	if targetAddr == "" {
		return nil, fmt.Errorf("target address is empty")
	}
	if domainID == 0 {
		domainID = 1
	}
	conn, err := net.Dial("udp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("dial UDP %s: %w", targetAddr, err)
	}
	if udpConn, ok := conn.(*net.UDPConn); ok {
		_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
	}
	return &Exporter{
		targetAddr: targetAddr,
		domainID:   domainID,
		conn:       conn,
	}, nil
}

// Close closes the underlying UDP socket.
func (e *Exporter) Close() error {
	if e.conn != nil {
		return e.conn.Close()
	}
	return nil
}

// Send emits templates (every minute) and batches of IPv4 / IPv6 IPFIX Data Sets.
// A failed datagram does not stop the rest from going out: Send returns how many records
// were handed to the socket along with the first error it met.
func (e *Exporter) Send(records []flow.ExportRecord) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	unixSecs := uint32(now.Unix())
	var firstErr error

	// A blocking UDP write returns only once sndbuf has room, so cap the whole export instead.
	_ = e.conn.SetWriteDeadline(now.Add(writeTimeout))
	defer e.conn.SetWriteDeadline(time.Time{})

	if now.Sub(e.lastTemplate) >= templateResend {
		if err := e.sendTemplateSet(unixSecs); err != nil {
			firstErr = err
		} else {
			e.lastTemplate = now
		}
	}

	var v4, v6 []flow.ExportRecord
	for _, r := range records {
		if r.IPVersion == 6 {
			v6 = append(v6, r)
		} else {
			v4 = append(v4, r)
		}
	}

	sent := 0
	if len(v4) > 0 {
		n, err := e.sendBatches(v4, templateIPv4ID, unixSecs, true, maxBatchIPv4)
		sent += n
		if firstErr == nil {
			firstErr = err
		}
	}
	if len(v6) > 0 {
		n, err := e.sendBatches(v6, templateIPv6ID, unixSecs, false, maxBatchIPv6)
		sent += n
		if firstErr == nil {
			firstErr = err
		}
	}

	if e.refused {
		// The collector was not listening a moment ago, so it has probably restarted and
		// lost its templates. Send them again with the next export instead of in a minute.
		e.refused = false
		e.lastTemplate = time.Time{}
	}
	return sent, firstErr
}

// write sends one datagram. On a connected UDP socket ECONNREFUSED reports the fate of an
// earlier datagram and means this one was not sent, so it is retried once.
func (e *Exporter) write(pkt []byte) error {
	_, err := e.conn.Write(pkt)
	if errors.Is(err, syscall.ECONNREFUSED) {
		e.refused = true
		_, err = e.conn.Write(pkt)
	}
	return err
}

func (e *Exporter) sendTemplateSet(unixSecs uint32) error {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, uint16(10))
	binary.Write(buf, binary.BigEndian, uint16(0)) // length placeholder
	binary.Write(buf, binary.BigEndian, unixSecs)
	binary.Write(buf, binary.BigEndian, atomic.LoadUint32(&e.sequenceNumber))
	binary.Write(buf, binary.BigEndian, e.domainID)

	setStart := buf.Len()
	binary.Write(buf, binary.BigEndian, uint16(2)) // Template Set
	binary.Write(buf, binary.BigEndian, uint16(0)) // set length placeholder

	// Template 256 (IPv4, 17 fields, 67 bytes/record)
	writeTemplateSpec(buf, templateIPv4ID, [][2]uint16{
		{8, 4},   // sourceIPv4Address
		{12, 4},  // destinationIPv4Address
		{7, 2},   // sourceTransportPort
		{11, 2},  // destinationTransportPort
		{225, 4}, // postNATSourceIPv4Address
		{226, 4}, // postNATDestinationIPv4Address
		{227, 2}, // postNAPTSourceTransportPort
		{228, 2}, // postNAPTDestinationTransportPort
		{4, 1},   // protocolIdentifier
		{6, 1},   // tcpControlBits
		{5, 1},   // ipClassOfService
		{10, 4},  // ingressInterface
		{14, 4},  // egressInterface
		{2, 8},   // packetDeltaCount
		{1, 8},   // octetDeltaCount
		{152, 8}, // flowStartMilliseconds
		{153, 8}, // flowEndMilliseconds
	})

	// Template 257 (IPv6, 17 fields, 115 bytes/record)
	writeTemplateSpec(buf, templateIPv6ID, [][2]uint16{
		{27, 16},  // sourceIPv6Address
		{28, 16},  // destinationIPv6Address
		{7, 2},    // sourceTransportPort
		{11, 2},   // destinationTransportPort
		{281, 16}, // postNATSourceIPv6Address
		{282, 16}, // postNATDestinationIPv6Address
		{227, 2},  // postNAPTSourceTransportPort
		{228, 2},  // postNAPTDestinationTransportPort
		{4, 1},    // protocolIdentifier
		{6, 1},    // tcpControlBits
		{5, 1},    // ipClassOfService
		{10, 4},   // ingressInterface
		{14, 4},   // egressInterface
		{2, 8},    // packetDeltaCount
		{1, 8},    // octetDeltaCount
		{152, 8},  // flowStartMilliseconds
		{153, 8},  // flowEndMilliseconds
	})

	pkt := buf.Bytes()
	totalLen := len(pkt)
	setLen := totalLen - setStart
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[setStart+2:setStart+4], uint16(setLen))

	return e.write(pkt)
}

func writeTemplateSpec(buf *bytes.Buffer, id uint16, fields [][2]uint16) {
	binary.Write(buf, binary.BigEndian, id)
	binary.Write(buf, binary.BigEndian, uint16(len(fields)))
	for _, f := range fields {
		binary.Write(buf, binary.BigEndian, f[0])
		binary.Write(buf, binary.BigEndian, f[1])
	}
}

func (e *Exporter) sendBatches(records []flow.ExportRecord, templateID uint16, unixSecs uint32, isIPv4 bool, maxBatch int) (int, error) {
	sent := 0
	var firstErr error
	for i := 0; i < len(records); i += maxBatch {
		end := min(i+maxBatch, len(records))
		batch := records[i:end]

		buf := new(bytes.Buffer)
		seq := atomic.AddUint32(&e.sequenceNumber, uint32(len(batch))) - uint32(len(batch))
		binary.Write(buf, binary.BigEndian, uint16(10))
		binary.Write(buf, binary.BigEndian, uint16(0)) // total len
		binary.Write(buf, binary.BigEndian, unixSecs)
		binary.Write(buf, binary.BigEndian, seq)
		binary.Write(buf, binary.BigEndian, e.domainID)

		setStart := buf.Len()
		binary.Write(buf, binary.BigEndian, templateID)
		binary.Write(buf, binary.BigEndian, uint16(0)) // set len

		for _, r := range batch {
			postSrc := r.PostNATSrcIP
			if !postSrc.IsValid() {
				postSrc = r.SrcIP
			}
			postDst := r.PostNATDstIP
			if !postDst.IsValid() {
				postDst = r.DstIP
			}
			postSrcPort := r.PostNATSrcPort
			if postSrcPort == 0 && !r.PostNATSrcIP.IsValid() {
				postSrcPort = r.SrcPort
			}
			postDstPort := r.PostNATDstPort
			if postDstPort == 0 && !r.PostNATDstIP.IsValid() {
				postDstPort = r.DstPort
			}

			if isIPv4 {
				s4 := addr4OrZero(r.SrcIP)
				d4 := addr4OrZero(r.DstIP)
				ps4 := addr4OrZero(postSrc)
				pd4 := addr4OrZero(postDst)
				buf.Write(s4[:])
				buf.Write(d4[:])
				binary.Write(buf, binary.BigEndian, r.SrcPort)
				binary.Write(buf, binary.BigEndian, r.DstPort)
				buf.Write(ps4[:])
				buf.Write(pd4[:])
				binary.Write(buf, binary.BigEndian, postSrcPort)
				binary.Write(buf, binary.BigEndian, postDstPort)
			} else {
				s6 := addr16OrZero(r.SrcIP)
				d6 := addr16OrZero(r.DstIP)
				ps6 := addr16OrZero(postSrc)
				pd6 := addr16OrZero(postDst)
				buf.Write(s6[:])
				buf.Write(d6[:])
				binary.Write(buf, binary.BigEndian, r.SrcPort)
				binary.Write(buf, binary.BigEndian, r.DstPort)
				buf.Write(ps6[:])
				buf.Write(pd6[:])
				binary.Write(buf, binary.BigEndian, postSrcPort)
				binary.Write(buf, binary.BigEndian, postDstPort)
			}

			buf.WriteByte(r.Proto)
			buf.WriteByte(r.TCPFlags)
			buf.WriteByte(r.ToS)
			binary.Write(buf, binary.BigEndian, r.IngressIfIndex)
			binary.Write(buf, binary.BigEndian, r.EgressIfIndex)
			binary.Write(buf, binary.BigEndian, r.DeltaPackets)
			binary.Write(buf, binary.BigEndian, r.DeltaBytes)
			binary.Write(buf, binary.BigEndian, uint64(r.FlowStart.UnixMilli()))
			binary.Write(buf, binary.BigEndian, uint64(r.FlowEnd.UnixMilli()))
		}

		pkt := buf.Bytes()
		setLen := len(pkt) - setStart
		if pad := (4 - (setLen % 4)) % 4; pad > 0 {
			pkt = append(pkt, make([]byte, pad)...)
			setLen += pad
		}
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[setStart+2:setStart+4], uint16(setLen))

		if err := e.write(pkt); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// The deadline is per Send, so every remaining write would fail the same way.
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			continue
		}
		sent += len(batch)
	}
	return sent, firstErr
}

func addr4OrZero(a netip.Addr) [4]byte {
	if a.Is4() {
		return a.As4()
	}
	if a.Is4In6() {
		return a.Unmap().As4()
	}
	return [4]byte{}
}

func addr16OrZero(a netip.Addr) [16]byte {
	if a.IsValid() {
		return a.As16()
	}
	return [16]byte{}
}
