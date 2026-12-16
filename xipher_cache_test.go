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
	initialKey := append([]byte(nil), sk.key...)
	var evicted []byte
	for i := 0; i < maxKdfSpecCacheEntries+2; i++ {
		spec, err := newSpec(1, uint8(i+1), 1)
		if err != nil {
			t.Fatal(err)
		}
		key := sk.getKeyForPwdSpec(*spec)
		if len(key) != secretKeyBaseLength {
			t.Fatalf("unexpected derived key length %d", len(key))
		}
		if i == 0 {
			evicted = key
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
	if !bytes.Equal(sk.key, initialKey) {
		t.Fatal("primary secret key material was mutated by cache eviction")
	}
	if evicted != nil && !bytes.Equal(evicted, make([]byte, len(evicted))) {
		t.Fatal("evicted cache key material was not zeroized")
	}
}
