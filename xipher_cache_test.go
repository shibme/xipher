package xipher

import (
	"bytes"
	"testing"
)

func TestKdfSpecCacheIsBoundedAndZeroizesEvictedKeys(t *testing.T) {
	sk, err := NewSecretKeyForPasswordAndSpec([]byte("cache-policy-password"), 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	firstSpec, err := newSpec(1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	firstKey := sk.getKeyForPwdSpec(*firstSpec)
	if len(firstKey) != secretKeyBaseLength {
		t.Fatalf("unexpected derived key length %d", len(firstKey))
	}
	sk.specKeyMu.Lock()
	cached := sk.specKeyMap[string(firstSpec.bytes())]
	sk.specKeyMu.Unlock()
	if len(cached) != secretKeyBaseLength {
		t.Fatalf("expected cached key, got %d bytes", len(cached))
	}
	for i := 0; i < maxKdfSpecCacheEntries+1; i++ {
		spec, err := newSpec(1, uint8((i%16)+1), 1)
		if err != nil {
			t.Fatal(err)
		}
		key := sk.getKeyForPwdSpec(*spec)
		if len(key) != secretKeyBaseLength {
			t.Fatalf("unexpected derived key length %d", len(key))
		}
	}
	sk.specKeyMu.Lock()
	defer sk.specKeyMu.Unlock()
	if len(sk.specKeyMap) > maxKdfSpecCacheEntries {
		t.Fatalf("cache grew to %d entries, max %d", len(sk.specKeyMap), maxKdfSpecCacheEntries)
	}
	if len(sk.specKeyOrder) != len(sk.specKeyMap) {
		t.Fatalf("cache order/map size mismatch: %d vs %d", len(sk.specKeyOrder), len(sk.specKeyMap))
	}
	if _, ok := sk.specKeyMap[string(firstSpec.bytes())]; ok {
		t.Fatal("oldest cache entry was not evicted")
	}
	if !bytes.Equal(cached, make([]byte, len(cached))) {
		t.Fatal("evicted cache key material was not zeroized")
	}
	if bytes.Equal(firstKey, make([]byte, len(firstKey))) {
		t.Fatal("caller-owned key copy was zeroized by cache eviction")
	}
}
