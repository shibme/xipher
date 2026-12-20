package xipher

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

type compatEncVec struct {
	Compress   bool   `json:"compress"`
	Encode     bool   `json:"encode"`
	Ciphertext string `json:"ciphertext"`
}

type compatLegacyVec struct {
	Kind       string `json:"kind"`
	Ciphertext string `json:"ciphertext"`
	Plaintext  string `json:"plaintext"`
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExpectCompatVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/compat/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seed          string                     `json:"seed"`
		SecretKey     string                     `json:"secretKey"`
		PublicKeyEcc  string                     `json:"publicKeyEcc"`
		PublicKeyHyb  string                     `json:"publicKeyHybrid"`
		Message       string                     `json:"message"`
		Symmetric     []compatEncVec             `json:"symmetric"`
		AsymEcc       []compatEncVec             `json:"asymmetricEcc"`
		AsymHybrid    []compatEncVec             `json:"asymmetricHybrid"`
		BigMessage    string                     `json:"bigMessage"`
		BigCiphertext string                     `json:"bigCiphertext"`
		Password      map[string]json.RawMessage `json:"password"`
		Kyber         struct {
			PublicKey  string `json:"publicKey"`
			Ciphertext string `json:"ciphertext"`
		} `json:"kyber"`
		Legacy []compatLegacyVec `json:"legacy"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed := mustB64(t, v.Seed)
	var seedArr [64]byte
	copy(seedArr[:], seed)
	sk, err := SecretKeyFromSeed(seedArr)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := sk.String(); s != v.SecretKey {
		t.Fatalf("secret key mismatch")
	}
	pkEcc, _ := sk.PublicKey(false)
	if s, _ := pkEcc.String(); s != v.PublicKeyEcc {
		t.Fatalf("ecc public key mismatch")
	}
	pkHyb, _ := sk.PublicKey(true)
	if s, _ := pkHyb.String(); s != v.PublicKeyHyb {
		t.Fatalf("hybrid public key mismatch")
	}
	msg := mustB64(t, v.Message)
	decryptAll := func(vecs []compatEncVec) {
		for _, vec := range vecs {
			ct := mustB64(t, vec.Ciphertext)
			pt, err := sk.Decrypt(ct)
			if err != nil {
				t.Fatalf("decrypt compress=%v encode=%v: %v", vec.Compress, vec.Encode, err)
			}
			if !bytes.Equal(pt, msg) {
				t.Fatalf("plaintext mismatch")
			}
		}
	}
	decryptAll(v.Symmetric)
	decryptAll(v.AsymEcc)
	decryptAll(v.AsymHybrid)
	if pt, err := sk.Decrypt(mustB64(t, v.BigCiphertext)); err != nil || !bytes.Equal(pt, mustB64(t, v.BigMessage)) {
		t.Fatalf("big ciphertext failed: %v", err)
	}
	if pt, err := sk.Decrypt(mustB64(t, v.Kyber.Ciphertext)); err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("kyber ciphertext failed: %v", err)
	}
	for _, lv := range v.Legacy {
		pt, err := sk.Decrypt(mustB64(t, lv.Ciphertext))
		if err != nil {
			t.Fatalf("legacy %s failed: %v", lv.Kind, err)
		}
		if !bytes.Equal(pt, mustB64(t, lv.Plaintext)) {
			t.Fatalf("legacy %s plaintext mismatch", lv.Kind)
		}
	}
	// Password vectors: decrypt using the password and the spec stored in each ciphertext.
	var pwd struct {
		Value string `json:"value"`
	}
	praw := v.Password
	if err := json.Unmarshal(praw["value"], &pwd.Value); err != nil {
		t.Fatal(err)
	}
	password := mustB64(t, pwd.Value)
	for _, field := range []string{"symmetric", "asymmetricEcc", "asymmetricHybrid"} {
		var vecs []compatEncVec
		if err := json.Unmarshal(praw[field], &vecs); err != nil {
			t.Fatal(err)
		}
		key, err := NewSecretKeyForPassword(password)
		if err != nil {
			t.Fatal(err)
		}
		for _, vec := range vecs {
			pt, err := key.Decrypt(mustB64(t, vec.Ciphertext))
			if err != nil {
				t.Fatalf("password %s decrypt: %v", field, err)
			}
			if !bytes.Equal(pt, msg) {
				t.Fatalf("password %s plaintext mismatch", field)
			}
		}
	}
}

func TestRustPasswordFixtureDecrypts(t *testing.T) {
	raw, err := os.ReadFile("testdata/compat/rust_password.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Password         string         `json:"password"`
		Message          string         `json:"message"`
		Symmetric        []compatEncVec `json:"symmetric"`
		AsymmetricHybrid []compatEncVec `json:"asymmetricHybrid"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	password := mustB64(t, v.Password)
	message := mustB64(t, v.Message)
	key, err := NewSecretKeyForPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	for _, vecs := range [][]compatEncVec{v.Symmetric, v.AsymmetricHybrid} {
		for _, vec := range vecs {
			pt, err := key.Decrypt(mustB64(t, vec.Ciphertext))
			if err != nil {
				t.Fatalf("decrypt Rust password ciphertext compress=%v encode=%v: %v", vec.Compress, vec.Encode, err)
			}
			if !bytes.Equal(pt, message) {
				t.Fatal("Rust password fixture plaintext mismatch")
			}
		}
	}
	if got := deriveCount(key); got != 1 {
		t.Fatalf("decrypting Rust password fixture performed %d derivations, want 1", got)
	}
	wrong, err := NewSecretKeyForPassword([]byte("not-the-rust-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Decrypt(mustB64(t, v.Symmetric[0].Ciphertext)); err == nil {
		t.Fatal("wrong password decrypted Rust password fixture")
	}
}
