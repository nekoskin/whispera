package protocol

import (
	"path/filepath"
	"testing"
	"time"
)

func TestBypassConfigStoreTTLExpiresAndEvictClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass-configs.json")
	store := NewBypassConfigStore(path)

	fresh := SynthesizedClientConfig{
		Context:   "sni|net1|joint",
		Generated: time.Now().Add(-24 * time.Hour).Unix(),
	}
	expired := SynthesizedClientConfig{
		Context:   "sni|net2|joint",
		Generated: time.Now().Add(-8 * 24 * time.Hour).Unix(),
	}
	store.Promote(fresh)
	store.Promote(expired)

	if _, ok := store.Active("sni|net1|joint"); !ok {
		t.Fatal("fresh 1-day config should be active")
	}
	if _, ok := store.Active("sni|net2|joint"); ok {
		t.Fatal("8-day config should expire after 7-day TTL")
	}

	store.Evict("sni|net1|joint")
	if _, ok := store.Active("sni|net1|joint"); ok {
		t.Fatal("evicted config should no longer be active")
	}
}

func TestOnlinePolicyLongevityBonusAndDecay(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "longevity-test|net|joint"
	id := o.NoteDial(ctx, 4, DialNote{Alive: true})

	// Short/small stream must not grant longevity bonus.
	o.NoteLiveSurvival(ctx, id, 100<<10, 10*time.Second)
	if got := o.longevity[ctx][4]; got != 0 {
		t.Fatalf("tiny stream granted longevity bonus %v, want 0", got)
	}

	// 5m + 10 MB clean survival grants full +0.12 longevity bonus.
	o.NoteLiveSurvival(ctx, id, 10<<20, 5*time.Minute)
	got := o.longevity[ctx][4]
	if got < 0.119 || got > 0.121 {
		t.Fatalf("full survival longevity bonus = %v, want ~0.12", got)
	}

	// A subsequent live death decays the longevity bonus by half.
	o.NoteLiveDeath(ctx, id, 16<<10, 5*time.Second, nil)
	after := o.longevity[ctx][4]
	if after >= got*0.6 || after <= 0 {
		t.Fatalf("longevity bonus after live death = %v, want ~%v", after, got*0.5)
	}
}
