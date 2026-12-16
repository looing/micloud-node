package tun

import (
	"sync"
	"testing"
)

// Exercise the actual callback without changing the machine's routing table.
func TestSimultaneousNetworkNotifications(t *testing.T) {
	m := new(defaultInterfaceMonitor)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			m.delayCheckUpdate()
		}()
	}
	close(start)
	wg.Wait()
	if m.checkUpdateTimer == nil || !m.checkUpdateTimer.Stop() {
		t.Fatal("expected a single pending interface check")
	}
}
