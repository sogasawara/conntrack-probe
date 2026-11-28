package main

import (
	"context"
	"flag"
	"log"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"conntrack-probe/internal/capture"
	"conntrack-probe/internal/conntrack"
	"conntrack-probe/internal/flow"
	"conntrack-probe/internal/ipfix"
)

func main() {
	ifacesFlag := flag.String("ifaces", "", "Comma-separated network interfaces to capture (e.g. br0,ppp0)")
	targetFlag := flag.String("target", "127.0.0.1:9995", "IPFIX UDP collector host:port")
	procFlag := flag.String("proc", "/proc/net/nf_conntrack", "Path to Netfilter conntrack file for NAT correlation")
	noConntrackFlag := flag.Bool("no-conntrack", false, "Disable /proc/net/nf_conntrack NAT enrichment")
	activeTimeoutFlag := flag.Duration("active-timeout", 15*time.Second, "Export active long-lived flows every interval")
	inactiveTimeoutFlag := flag.Duration("inactive-timeout", 15*time.Second, "Expire idle flows after interval")
	flushIntervalFlag := flag.Duration("flush-interval", 2*time.Second, "Flow flush and conntrack lookup interval")
	sampleFlag := flag.Uint64("sample", 1, "1-in-N packet sampling rate (1 = unsampled)")
	maxFlowsFlag := flag.Int("max-flows", 131072, "Max active flows held in memory")
	ringBlockMBFlag := flag.Int("ring-block-mb", 1, "TPACKET_V3 ring block size in MiB per interface")
	ringBlocksFlag := flag.Int("ring-blocks", 8, "Number of TPACKET_V3 ring blocks per interface")
	domainIDFlag := flag.Uint("domain-id", 1, "IPFIX observation domain ID")
	flag.Parse()

	ifaces := splitCSV(*ifacesFlag)
	if len(ifaces) == 0 {
		log.Fatalf("-ifaces is required (e.g. -ifaces br0,ppp0)")
	}
	if *sampleFlag == 0 {
		log.Fatalf("-sample must be >= 1")
	}

	exp, err := ipfix.NewExporter(*targetFlag, uint32(*domainIDFlag))
	if err != nil {
		log.Fatalf("Failed to initialize IPFIX exporter: %v", err)
	}
	defer exp.Close()

	var capturers []*capture.RingCapturer
	for _, name := range ifaces {
		c, err := capture.NewRingCapturer(name, *ringBlockMBFlag*(1<<20), *ringBlocksFlag, *sampleFlag)
		if err != nil {
			for _, prev := range capturers {
				_ = prev.Close()
			}
			log.Fatalf("Failed to start capture on %s: %v", name, err)
		}
		capturers = append(capturers, c)
		log.Printf("Capturing AF_PACKET TPACKET_V3 on %s (ifindex=%d, sample=1/%d)", name, c.Stats.IfIndex, *sampleFlag)
	}
	defer func() {
		for _, c := range capturers {
			_ = c.Close()
		}
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	table := flow.NewTable(*maxFlowsFlag)

	var wg sync.WaitGroup
	for _, c := range capturers {
		capt := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			capt.Run(ctx, table.Observe)
		}()
	}

	var exportedTotal atomic.Uint64
	var natWarnOnce sync.Once

	loadNAT := func() *conntrack.NATIndex {
		if *noConntrackFlag || *procFlag == "" {
			return nil
		}
		idx, err := conntrack.LoadNATIndex(*procFlag)
		if err != nil {
			natWarnOnce.Do(func() {
				log.Printf("[WARN] Conntrack NAT enrichment unavailable (%s: %v); continuing without NAT tuples", *procFlag, err)
			})
			return nil
		}
		return idx
	}

	flushAndSend := func(flushAll bool) {
		natIdx := loadNAT()
		recs := table.Flush(time.Now().UTC(), *activeTimeoutFlag, *inactiveTimeoutFlag, natIdx, flushAll)
		if err := exp.Send(recs); err != nil {
			log.Printf("[WARN] IPFIX export to %s failed (%d flows): %v", *targetFlag, len(recs), err)
			return
		}
		exportedTotal.Add(uint64(len(recs)))
	}

	// Send initial IPFIX templates immediately on startup.
	flushAndSend(false)

	log.Printf("conntrack-probe streaming IPFIX -> %s (ifaces=%s, active=%s, inactive=%s)",
		*targetFlag, strings.Join(ifaces, ","), *activeTimeoutFlag, *inactiveTimeoutFlag)

	flushTicker := time.NewTicker(*flushIntervalFlag)
	defer flushTicker.Stop()
	statsTicker := time.NewTicker(60 * time.Second)
	defer statsTicker.Stop()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-flushTicker.C:
			flushAndSend(false)
		case <-statsTicker.C:
			active, evicted := table.Stats()
			var rxPkts, rxBytes, nonIP, drops uint64
			for _, c := range capturers {
				c.RefreshKernelDrops()
				rxPkts += c.Stats.Packets.Load()
				rxBytes += c.Stats.Bytes.Load()
				nonIP += c.Stats.NonIP.Load()
				drops += c.Stats.Drops.Load()
			}
			log.Printf("[STATS] rx_pkts=%d rx_bytes=%d non_ip=%d drops=%d active_flows=%d evicted=%d flows_exported=%d",
				rxPkts, rxBytes, nonIP, drops, active, evicted, exportedTotal.Load())
		}
	}

	log.Printf("Shutting down conntrack-probe, flushing remaining flows...")
	wg.Wait()
	flushAndSend(true)
	log.Printf("Final flows_exported=%d", exportedTotal.Load())
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
