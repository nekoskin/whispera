package goclient

import (
	"github.com/nekoskin/whispera/app/client"
	"github.com/nekoskin/whispera/core/tunnel"
)

// Start runs the Whispera go-client in-process (Android/iOS via gomobile) so it
// is not a forked child that Android's phantom-process killer reaps. Non-blocking.
func Start(key, socks, logFile, fingerprint, dns, rules string, hwid bool) {
	client.Start(key, socks, logFile, fingerprint, dns, rules, hwid)
}

// Stop tears the in-process client down (cancels the lifecycle, closing the
// SOCKS listener and all modules).
func Stop() {
	client.Stop()
}

func SetServerIPv6(mode string) {
	client.SetServerIPv6(mode)
}

func SetConns(prewarm, idle int) {
	client.SetConns(prewarm, idle)
}

func SetHelloBypass(frag, tcpSplit, evolve bool) {
	client.SetHelloBypass(frag, tcpSplit, evolve)
}

func SetNetwork(descriptor string) {
	tunnel.SetNetwork(descriptor)
}
