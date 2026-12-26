package protocol

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestLearnMimicFromPcapFile(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "sample.pcap")
	SharedMimicRegistry().SetPath(filepath.Join(dir, "mimics.json"))

	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := pcapgo.NewWriter(f)
	if err := pw.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}

	writeTLSAppPkt := func(ts time.Time, recLen int) {
		payload := make([]byte, 5+recLen)
		payload[0] = 0x17
		payload[1] = 0x03
		payload[2] = 0x03
		binary.BigEndian.PutUint16(payload[3:5], uint16(recLen))

		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
			DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version:  4,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IPv4(10, 0, 0, 2),
			DstIP:    net.IPv4(1, 1, 1, 1),
		}
		tcp := &layers.TCP{
			SrcPort: 54321,
			DstPort: 443,
			PSH:     true,
			ACK:     true,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		if err := pw.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}, raw); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	// Emit realistic alternating small SSE-like chunks (~180B, 4ms apart) and large bursts (~1200B, 2ms apart).
	for cycle := 0; cycle < 5; cycle++ {
		for i := 0; i < 6; i++ {
			writeTLSAppPkt(now, 150+i*15)
			now = now.Add(4 * time.Millisecond)
		}
		for i := 0; i < 2; i++ {
			writeTLSAppPkt(now, 1100+i*120)
			now = now.Add(2 * time.Millisecond)
		}
	}
	f.Close()

	spec, rep, err := LearnMimicFromPcap(pcapPath, "measured_sse", "")
	if err != nil {
		t.Fatalf("LearnMimicFromPcap: %v", err)
	}
	if rep.UsedPackets != 40 || rep.TLSFlows != 1 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}
	if spec.Phase0Min < 120 || spec.Phase0Max > 300 {
		t.Fatalf("expected small phase around 150..225B, got %d..%d", spec.Phase0Min, spec.Phase0Max)
	}
	if spec.Phase1Min < 900 || spec.Phase1Max > 1400 {
		t.Fatalf("expected large phase around 1100..1220B, got %d..%d", spec.Phase1Min, spec.Phase1Max)
	}
	if spec.Phase0PaceMaxMs < 2 || spec.Phase0PaceMaxMs > 10 {
		t.Fatalf("expected small-phase pace near 4ms, got %d..%dms", spec.Phase0PaceMinMs, spec.Phase0PaceMaxMs)
	}
	if _, ok := SharedMimicRegistry().Get("measured_sse"); !ok {
		t.Fatal("measured_sse profile was not registered in SharedMimicRegistry")
	}
}
