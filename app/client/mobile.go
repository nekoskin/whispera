package client

import (
	stdlog "log"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/nekoskin/whispera/common/runtime/lifecycle"
)

func fatalf(format string, a ...any) {
	if mobileMode {
		stdlog.Printf(format, a...)
		runtime.Goexit()
	}
	stdlog.Fatalf(format, a...)
}

var (
	mobileMode    bool
	mobileRunning bool
	mobileGen     uint64
	mobileDone    chan struct{}
	mobileMu      sync.Mutex
	mobileOpMu    sync.Mutex
	pkgLC         *lifecycle.Manager
)

func SetServerIPv6(mode string) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	*ipv6Only = mode == "only"
	*ipv6Fallback = mode != "off"
}

func SetConns(prewarm, idle int) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	*prewarmConns = prewarm
	*idleConns = idle
}

func SetHelloBypass(frag, tcpSplit, evolve bool) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	*helloFrag = frag || tcpSplit
	*helloTCPSplit = tcpSplit
	*autoEvolve = evolve
}

func stopLockedAndWait(timeout time.Duration) bool {
	mobileMu.Lock()
	lc := pkgLC
	pkgLC = nil
	done := mobileDone
	wasRunning := mobileRunning
	mobileMu.Unlock()

	if lc != nil {
		_ = lc.Stop()
	}
	if !wasRunning || done == nil {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func Start(key, socks, logFile, fingerprint, dns, rules string, hwid bool) {
	mobileOpMu.Lock()
	defer mobileOpMu.Unlock()

	if !stopLockedAndWait(3 * time.Second) {
		stdlog.Printf("go-client Start: previous instance did not stop within 3s, aborting overlapping start")
		return
	}

	mobileMu.Lock()
	mobileMode = true
	mobileRunning = true
	mobileGen++
	myGen := mobileGen
	done := make(chan struct{})
	mobileDone = done
	pkgLC = lifecycle.NewManager(lifecycle.Config{
		ShutdownTimeout: 1 * time.Second,
	})
	*connKey = key
	*socksAddr = socks
	*logFilePath = logFile
	*forceFingerprint = fingerprint
	*dnsUpstream = dns
	*splitRulesJSON = rules
	*hwidFlag = hwid
	*noInternalTun = true
	mobileMu.Unlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				stdlog.Printf("[Error] app/mobile: PANIC: %v\n%s", r, debug.Stack())
			}
			mobileMu.Lock()
			if mobileGen == myGen {
				mobileRunning = false
				if mobileDone == done {
					mobileDone = nil
				}
			}
			mobileMu.Unlock()
			close(done)
		}()
		RunMain()
	}()
}

func Stop() {
	mobileOpMu.Lock()
	defer mobileOpMu.Unlock()
	stopLockedAndWait(2 * time.Second)
}
