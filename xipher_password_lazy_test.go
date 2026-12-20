package xipher

import (
	"bytes"
	"sync"
	"testing"
)

func fastPasswordKey(t *testing.T, password []byte) *SecretKey {
	t.Helper()
	sk, err := NewSecretKeyForPasswordAndSpec(password, 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func deriveCount(sk *SecretKey) int {
	sk.specKeyMu.Lock()
	defer sk.specKeyMu.Unlock()
	return sk.kdfDerivationCount
}

func cachedSpecCount(sk *SecretKey) int {
	sk.specKeyMu.Lock()
	defer sk.specKeyMu.Unlock()
	return len(sk.specKeyMap)
}

func hasEncryptionSpec(sk *SecretKey) bool {
	sk.specKeyMu.Lock()
	defer sk.specKeyMu.Unlock()
	return sk.spec != nil
}

func TestPasswordDecryptDerivesOnceAndDoesNotCreateSalt(t *testing.T) {
	password := []byte("single-derivation-password")
	msg := []byte("password encrypted payload")
	writer := fastPasswordKey(t, password)
	ct, err := writer.Encrypt(msg, false, false)
	if err != nil {
		t.Fatal(err)
	}

	reader, err := NewSecretKeyForPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if got := deriveCount(reader); got != 0 {
		t.Fatalf("lazy constructor performed %d derivations", got)
	}
	if hasEncryptionSpec(reader) || cachedSpecCount(reader) != 0 {
		t.Fatal("lazy constructor created KDF state eagerly")
	}
	pt, err := reader.Decrypt(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatal("plaintext mismatch")
	}
	if got := deriveCount(reader); got != 1 {
		t.Fatalf("password decrypt performed %d derivations, want 1", got)
	}
	if hasEncryptionSpec(reader) {
		t.Fatal("decryption generated an encryption spec/salt")
	}
	if got := cachedSpecCount(reader); got != 1 {
		t.Fatalf("cached specs = %d, want 1", got)
	}
}

func TestPasswordDecryptReusesCachedSpec(t *testing.T) {
	password := []byte("cache-reuse-password")
	msg := []byte("repeated decrypt payload")
	writer := fastPasswordKey(t, password)
	ct, err := writer.Encrypt(msg, false, false)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewSecretKeyForPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		pt, err := reader.Decrypt(ct)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatal("plaintext mismatch")
		}
	}
	if got := deriveCount(reader); got != 1 {
		t.Fatalf("repeated decrypts performed %d derivations, want 1", got)
	}
}

func TestPasswordEncryptThenDecryptUsesOneDerivation(t *testing.T) {
	password := []byte("encrypt-decrypt-password")
	msg := []byte("same key roundtrip")
	sk := fastPasswordKey(t, password)
	if hasEncryptionSpec(sk) {
		t.Fatal("constructor created encryption spec eagerly")
	}
	ct, err := sk.Encrypt(msg, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := deriveCount(sk); got != 1 {
		t.Fatalf("encrypt performed %d derivations, want 1", got)
	}
	if !hasEncryptionSpec(sk) {
		t.Fatal("encrypt did not initialize encryption spec")
	}
	pt, err := sk.Decrypt(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatal("plaintext mismatch")
	}
	if got := deriveCount(sk); got != 1 {
		t.Fatalf("encrypt+decrypt performed %d derivations, want 1", got)
	}
}

func TestPasswordDecryptCachesDistinctSpecsAndWorkingSet(t *testing.T) {
	password := []byte("vault-working-set-password")
	reader, err := NewSecretKeyForPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	ciphertexts := make([][]byte, maxKdfSpecCacheEntries)
	messages := make([][]byte, maxKdfSpecCacheEntries)
	for i := range ciphertexts {
		messages[i] = []byte("vault payload")
		writer := fastPasswordKey(t, password)
		ct, err := writer.Encrypt(messages[i], false, false)
		if err != nil {
			t.Fatal(err)
		}
		ciphertexts[i] = ct
	}
	for i, ct := range ciphertexts {
		pt, err := reader.Decrypt(ct)
		if err != nil {
			t.Fatalf("decrypt vault %d: %v", i, err)
		}
		if !bytes.Equal(pt, messages[i]) {
			t.Fatalf("vault %d plaintext mismatch", i)
		}
		if got := deriveCount(reader); got > i+1 {
			t.Fatalf("unexpected extra derivation after vault %d: %d", i, got)
		}
	}
	want := maxKdfSpecCacheEntries
	if got := deriveCount(reader); got != want {
		t.Fatalf("distinct specs derived %d times, want %d", got, want)
	}
	if got := cachedSpecCount(reader); got != want {
		t.Fatalf("cached specs = %d, want %d", got, want)
	}
	// Reopening the first vault in the working set must hit the cache.
	if _, err := reader.Decrypt(ciphertexts[0]); err != nil {
		t.Fatal(err)
	}
	if got := deriveCount(reader); got != want {
		t.Fatalf("reopening cached vault changed derivation count to %d", got)
	}
}

func TestPasswordDecryptWrongPasswordFailsCleanly(t *testing.T) {
	password := []byte("right-password")
	writer := fastPasswordKey(t, password)
	ct, err := writer.Encrypt([]byte("secret"), false, false)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := NewSecretKeyForPassword([]byte("wrong-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Decrypt(ct); err == nil {
		t.Fatal("wrong password decrypted ciphertext")
	}
	if got := deriveCount(wrong); got != 1 {
		t.Fatalf("wrong-password decrypt performed %d derivations, want 1", got)
	}
	if hasEncryptionSpec(wrong) {
		t.Fatal("wrong-password decrypt generated an encryption spec/salt")
	}
}

func TestPasswordConcurrentDecryptDerivesOnce(t *testing.T) {
	password := []byte("concurrent-password")
	msg := []byte("concurrent decrypt")
	writer := fastPasswordKey(t, password)
	ct, err := writer.Encrypt(msg, false, false)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewSecretKeyForPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	const goroutines = 8
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pt, err := reader.Decrypt(ct)
			if err == nil && !bytes.Equal(pt, msg) {
				err = errInvalidCiphertext
			}
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent decrypt failed: %v", err)
	}
	if got := deriveCount(reader); got != 1 {
		t.Fatalf("concurrent first decrypt performed %d derivations, want 1", got)
	}
}
