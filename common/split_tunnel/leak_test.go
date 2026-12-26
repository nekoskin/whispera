package split_tunnel

import (
	"net"
	"testing"
)

func TestGeoIPDoesNotLeakForeignDomainWithRussianIP(t *testing.T) {
	stm := NewSplitTunnelManager()
	stm.SetEnabled(true)
	geo := geoWith(t, "95.167.0.0/16", "176.114.122.0/24")
	stm.SetGeoIP(geo)
	stm.SetGeoSite(geoSiteWith(t, "+.vk.com", "+.yandex.com", "taxi.yandex.ru"))

	// Worst case: DNS resolves every domain to a Russian ISP cache IP (e.g. GGC).
	setResolvers(stm, func(host string) []net.IP {
		return []net.IP{net.ParseIP("95.167.10.5")}
	})

	for _, host := range []string{
		"rr3---sn-n8v7kn76.googlevideo.com",
		"www.youtube.com",
		"discord.com",
		"dual.test",
	} {
		if stm.ShouldBypassByHostname(host) {
			t.Fatalf("%s must stay in the tunnel even when its IP sits in geoip-ru", host)
		}
	}

	for _, host := range []string{"vk.com", "m.vk.com", "yandex.com", "taxi.yandex.ru"} {
		if !stm.ShouldBypassByHostname(host) {
			t.Fatalf("%s must bypass via geosite", host)
		}
	}
	if stm.ShouldBypassByHostname("sub.taxi.yandex.ru") {
		t.Fatal("exact geosite entry must not match subdomains")
	}

	if !stm.ShouldBypassByIP("95.167.10.5") {
		t.Fatal("raw IP inside geoip-ru must still bypass")
	}
	if stm.ShouldBypassByIP("203.0.113.9") {
		t.Fatal("raw IP outside geoip-ru must stay in the tunnel")
	}
}
