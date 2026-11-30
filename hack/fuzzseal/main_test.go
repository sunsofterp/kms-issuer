package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

// privateKey stands in for the KMS key: RSA 4096, generated once per run.
func privateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, keyBits)
		if err != nil {
			t.Fatal(err)
		}
		testKey = k
	})
	return testKey
}

// localUnwrap decrypts the way KMS does for RSAES_OAEP_SHA_256.
func localUnwrap(k *rsa.PrivateKey) unwrapFunc {
	return func(wrapped []byte) ([]byte, error) {
		return rsa.DecryptOAEP(sha256.New(), nil, k, wrapped, nil)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := privateKey(t)
	for _, data := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("fuzz output\n"), 100000)} {
		sealed, err := seal(rand.Reader, &k.PublicKey, data)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 16 && bytes.Contains(sealed, data[:16]) {
			t.Fatal("the sealed file holds the plaintext")
		}
		got, err := open(sealed, localUnwrap(k))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("round trip of %d bytes gave %d different bytes", len(data), len(got))
		}
	}
}

func TestOpenRefusesTampering(t *testing.T) {
	k := privateKey(t)
	sealed, err := seal(rand.Reader, &k.PublicKey, []byte("a failing input"))
	if err != nil {
		t.Fatal(err)
	}
	// Every byte after the magic line: the length, the wrapped key, the nonce,
	// the ciphertext and the tag.
	for i := len(magic); i < len(sealed); i++ {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if got, err := open(bad, localUnwrap(k)); err == nil {
			t.Fatalf("flipping byte %d still opened, to %q", i, got)
		}
	}
	for _, n := range []int{0, len(magic), len(magic) + 1, len(magic) + 2, len(magic) + 2 + 512, len(sealed) - 1} {
		if _, err := open(sealed[:n], localUnwrap(k)); err == nil {
			t.Fatalf("a file cut to %d bytes opened", n)
		}
	}
}

func TestOpenRefusesWrongKeyLength(t *testing.T) {
	k := privateKey(t)
	sealed, err := seal(rand.Reader, &k.PublicKey, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	short := func([]byte) ([]byte, error) { return make([]byte, 16), nil }
	if _, err := open(sealed, short); err == nil || !strings.Contains(err.Error(), "wrong length") {
		t.Fatalf("a 16-byte key: %v", err)
	}
	failing := func([]byte) ([]byte, error) { return nil, errors.New("denied") }
	if _, err := open(sealed, failing); err == nil || err.Error() != "denied" {
		t.Fatalf("a failed unwrap: %v", err)
	}
}

func pemOf(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestParsePublicKey(t *testing.T) {
	k := privateKey(t)
	good := pemOf(t, &k.PublicKey)
	if _, err := parsePublicKey(good); err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string][]byte{
		"RSA 2048":       pemOf(t, &small.PublicKey),
		"two blocks":     append(bytes.Clone(good), good...),
		"not PEM":        []byte("hello"),
		"private header": bytes.Replace(good, []byte("PUBLIC KEY"), []byte("RSA PRIVATE KEY"), 2),
	} {
		if _, err := parsePublicKey(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The committed key is the one the nightly seals to: it must parse.
func TestCommittedPublicKey(t *testing.T) {
	p, err := os.ReadFile(filepath.Join("..", "..", ".github", "fuzz-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicKey(p); err != nil {
		t.Fatal(err)
	}
}

type fakeKMS struct {
	in  *kms.DecryptInput
	key *rsa.PrivateKey
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.in = in
	pt, err := rsa.DecryptOAEP(sha256.New(), nil, f.key, in.CiphertextBlob, nil)
	if err != nil {
		return nil, err
	}
	return &kms.DecryptOutput{Plaintext: pt}, nil
}

func TestKMSUnwrapAsksForTheKeyAndAlgorithm(t *testing.T) {
	k := privateKey(t)
	sealed, err := seal(rand.Reader, &k.PublicKey, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeKMS{key: k}
	got, err := open(sealed, kmsUnwrap(context.Background(), f, defaultKey))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "data" {
		t.Fatalf("got %q", got)
	}
	if *f.in.KeyId != defaultKey || f.in.EncryptionAlgorithm != kmstypes.EncryptionAlgorithmSpecRsaesOaepSha256 {
		t.Fatalf("asked KMS for key %s with %s", *f.in.KeyId, f.in.EncryptionAlgorithm)
	}
}

func TestRunArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"seal"},
		{"seal", "-in", "x"},
		{"seal", "-in", "x", "-out", "y", "extra"},
		{"burn", "-in", "x", "-out", "y"},
	} {
		if err := run(args); err == nil {
			t.Errorf("%q: accepted", args)
		}
	}
}

func TestRunSeal(t *testing.T) {
	k := privateKey(t)
	dir := t.TempDir()
	pub := filepath.Join(dir, "key.pem")
	in := filepath.Join(dir, "in")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(pub, pemOf(t, &k.PublicKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, []byte("fuzz log"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"seal", "-public-key", pub, "-in", in, "-out", out}); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got, err := open(sealed, localUnwrap(k))
	if err != nil || string(got) != "fuzz log" {
		t.Fatalf("%q, %v", got, err)
	}
}
