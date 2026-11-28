package main

import (
	"context"
	"flag"
	"log"
	"math"
	"os"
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
	os.Exit(run())
}

func run() int {
	ifacesFlag := flag.String("ifaces", "", "Comma-separated network interfaces to capture (e.g. br0,ppp0)")
	targetFlag := flag.String("target", "127.0.0.1:9995", "IPFIX UDP collector host:port")
	procFlag := flag.String("proc", "/proc/net/nf_conntrack", "Path to Netfilter conntrack file for NAT correlation (-conntrack-source proc)")
	noConntrackFlag := flag.Bool("no-conntrack", false, "Disable conntrack NAT enrichment")
	conntrackSourceFlag := flag.String("conntrack-source", "auto", "Where NAT tuples come from: netlink (live conntrack events, needs CAP_NET_ADMIN), proc (re-read -proc on every flush) or auto (netlink, falling back to proc)")
	activeTimeoutFlag := flag.Duration("active-timeout", 15*time.Second, "Export active long-lived flows every interval")
	inactiveTimeoutFlag := flag.Duration("inactive-timeout", 15*time.Second, "Expire idle flows after interval")
	flushIntervalFlag := flag.Duration("flush-interval", 2*time.Second, "Flow flush and conntrack lookup interval")
	sampleFlag := flag.Uint64("sample", 1, "1-in-N packet sampling rate (1 = unsampled)")
	maxFlowsFlag := flag.Int("max-flows", 131072, "Max active flows held in memory")
	ringBlockMBFlag := flag.Int("ring-block-mb", 1, "TPACKET_V3 ring block size in MiB per interface")
	ringBlocksFlag := flag.Int("ring-blocks", 8, "Number of TPACKET_V3 ring blocks per interface")
	domainIDFlag := flag.Uint("domain-id", 1, "IPFIX observation domain ID (0 is mapped to 1)")
	promiscFlag := flag.Bool("promisc", true, "Put captured interfaces in promiscuous mode (a bridge needs it to see traffic forwarded between its ports)")
	flag.Parse()

	ifaces := splitCSV(*ifacesFlag)
	if len(ifaces) == 0 {
		log.Fatalf("-ifaces is required (e.g. -ifaces br0,ppp0)")
	}
	if *sampleFlag == 0 {
		log.Fatalf("-sample must be >= 1")
	}
	if *flushIntervalFlag <= 0 {
		log.Fatalf("-flush-interval must be > 0")
	}
	if *activeTimeoutFlag <= 0 {
		log.Fatalf("-active-timeout must be > 0")
	}
	if *inactiveTimeoutFlag <= 0 {
		log.Fatalf("-inactive-timeout must be > 0")
	}
	if *domainIDFlag > math.MaxUint32 {
		log.Fatalf("-domain-id must fit in 32 bits")
	}
	switch *conntrackSourceFlag {
	case "auto", "netlink", "proc":
	default:
		log.Fatalf("-conntrack-source must be auto, netlink or proc")
	}
	if *conntrackSourceFlag == "proc" && *procFlag == "" {
		log.Fatalf("-proc must not be empty with -conntrack-source proc")
	}

	exp, err := ipfix.NewExporter(*targetFlag, uint32(*domainIDFlag))
	if err != nil {
		log.Fatalf("Failed to initialize IPFIX exporter: %v", err)
	}
	defer exp.Close()

	var capturers []*capture.RingCapturer
	for _, name := range ifaces {
		c, err := capture.NewRingCapturer(name, *ringBlockMBFlag*(1<<20), *ringBlocksFlag, *sampleFlag, *promiscFlag)
		if err != nil {
			for _, prev := range capturers {
				_ = prev.Close()
			}
			log.Fatalf("Failed to start capture on %s: %v", name, err)
		}
		capturers = append(capturers, c)
		log.Printf("Capturing AF_PACKET TPACKET_V3 on %s (ifindex=%d, sample=1/%d, promisc=%t)", name, c.Stats.IfIndex.Load(), *sampleFlag, *promiscFlag)
	}
	defer func() {
		for _, c := range capturers {
			_ = c.Close()
		}
	}()

	// Prefer a live NAT index fed by conntrack events over re-reading the whole table per flush.
	var tracker *conntrack.Tracker
	if !*noConntrackFlag && *conntrackSourceFlag != "proc" {
		// A flow is exported at most one inactive timeout (plus flush granularity) after its
		// last packet, so mappings must outlive their connection by that much.
		retain := *inactiveTimeoutFlag + 2**flushIntervalFlag
		resync := conntrack.DefaultResyncInterval
		if conntrack.EventsDisabled() {
			resync = *flushIntervalFlag
			log.Printf("[WARN] net.netfilter.nf_conntrack_events=0: no conntrack events will arrive; dumping the table over netlink every %s instead", resync)
		}
		t, err := conntrack.NewTracker(retain, resync)
		switch {
		case err == nil:
			tracker = t
			defer tracker.Close()
			log.Printf("Conntrack NAT correlation via netlink events (%d NAT keys loaded)", tracker.Len())
		case *conntrackSourceFlag == "netlink":
			log.Fatalf("Failed to start conntrack netlink tracker (needs CAP_NET_ADMIN): %v", err)
		default:
			log.Printf("[WARN] Conntrack netlink unavailable (%v; needs CAP_NET_ADMIN); falling back to re-reading %s on every flush", err, *procFlag)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	table := flow.NewTable(*maxFlowsFlag)

	var wg sync.WaitGroup
	var captureFailed atomic.Bool
	if tracker != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tracker.Run(ctx); err != nil {
				log.Printf("[ERROR] Conntrack netlink tracker failed: %v", err)
				captureFailed.Store(true)
				cancel()
			}
		}()
	}
	for _, c := range capturers {
		capt := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := capt.Run(ctx, table.Observe); err != nil {
				// Stop everything and exit non-zero so the service manager restarts the probe
				// rather than leaving it running blind on this interface.
				log.Printf("[ERROR] Capture on %s failed: %v", capt.Stats.Iface, err)
				captureFailed.Store(true)
				cancel()
			}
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
		recs := table.Flush(time.Now().UTC(), *activeTimeoutFlag, *inactiveTimeoutFlag, flushAll)
		if tracker != nil {
			flow.ApplyNAT(recs, tracker)
		} else if len(recs) > 0 {
			// The conntrack file is only read when there is something to enrich.
			if idx := loadNAT(); idx != nil {
				flow.ApplyNAT(recs, idx)
			}
		}
		sent, err := exp.Send(recs)
		exportedTotal.Add(uint64(sent))
		if err != nil {
			log.Printf("[WARN] IPFIX export to %s failed (%d of %d flows sent): %v", *targetFlag, sent, len(recs), err)
		}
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
			active, evicted, evictDropped := table.Stats()
			var rxPkts, rxBytes, rxIPBytes, nonIP, drops uint64
			for _, c := range capturers {
				c.RefreshKernelDrops()
				rxPkts += c.Stats.Packets.Load()
				rxBytes += c.Stats.Bytes.Load()
				rxIPBytes += c.Stats.IPBytes.Load()
				nonIP += c.Stats.NonIP.Load()
				drops += c.Stats.Drops.Load()
			}
			var natKeys int
			var ctOverflows, ctResyncs uint64
			if tracker != nil {
				natKeys = tracker.Len()
				ctOverflows, ctResyncs = tracker.Stats()
			}
			log.Printf("[STATS] rx_pkts=%d rx_bytes=%d rx_ip_bytes=%d non_ip=%d drops=%d active_flows=%d evicted=%d evict_dropped=%d flows_exported=%d nat_keys=%d ct_overflows=%d ct_resyncs=%d",
				rxPkts, rxBytes, rxIPBytes, nonIP, drops, active, evicted, evictDropped, exportedTotal.Load(), natKeys, ctOverflows, ctResyncs)
		}
	}

	log.Printf("Shutting down conntrack-probe, flushing remaining flows...")
	wg.Wait()
	flushAndSend(true)
	log.Printf("Final flows_exported=%d", exportedTotal.Load())
	if captureFailed.Load() {
		return 1
	}
	return 0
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
