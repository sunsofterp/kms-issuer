package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	for n := range len(sealed) {
		if _, err := open(sealed[:n], localUnwrap(k)); err == nil {
			t.Fatalf("a file cut to %d bytes opened", n)
		}
	}
}

// The header is GCM's additional data: the same one-time key wrapped again (a
// different, valid wrapping) must not open the ciphertext sealed under the first.
func TestOpenBindsTheHeader(t *testing.T) {
	k := privateKey(t)
	dataKey := bytes.Repeat([]byte{7}, dataKeyLen)
	rnd := io.MultiReader(bytes.NewReader(dataKey), rand.Reader)
	sealed, err := seal(rnd, &k.PublicKey, []byte("a failing input"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(sealed, localUnwrap(k)); err != nil || string(got) != "a failing input" {
		t.Fatalf("the original: %q, %v", got, err)
	}
	rewrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, dataKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrappedEnd := len(magic) + 2 + len(rewrapped)
	swapped := slices.Concat(sealed[:len(magic)+2], rewrapped, sealed[wrappedEnd:])
	if got, err := localUnwrap(k)(swapped[len(magic)+2 : wrappedEnd]); err != nil || !bytes.Equal(got, dataKey) {
		t.Fatalf("the new wrapping should hold the same key: %v", err)
	}
	if got, err := open(swapped, localUnwrap(k)); err == nil {
		t.Fatalf("opened under another header, to %q", got)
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

// fingerprint is the SHA-256 of a public key's DER, as publicKeySHA256 is.
func fingerprint(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func TestParsePublicKey(t *testing.T) {
	k := privateKey(t)
	good := pemOf(t, &k.PublicKey)
	if _, err := parsePublicKey(good, fingerprint(t, &k.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicKey(good, publicKeySHA256); err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("an RSA 4096 key other than the pinned one: %v", err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicKey(pemOf(t, &small.PublicKey), fingerprint(t, &small.PublicKey)); err == nil {
		t.Error("RSA 2048, even pinned: accepted")
	}
	for name, p := range map[string][]byte{
		"two blocks":     append(bytes.Clone(good), good...),
		"not PEM":        []byte("hello"),
		"private header": bytes.Replace(good, []byte("PUBLIC KEY"), []byte("RSA PRIVATE KEY"), 2),
	} {
		if _, err := parsePublicKey(p, fingerprint(t, &k.PublicKey)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The committed key is the pinned one, the KMS key's (README: its SHA-256 was
// compared with what KMS GetPublicKey returns).
func TestCommittedPublicKey(t *testing.T) {
	p, err := os.ReadFile(filepath.Join("..", "..", ".github", "fuzz-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicKey(p, publicKeySHA256); err != nil {
		t.Fatal(err)
	}
}

func TestKeyRegion(t *testing.T) {
	if r, err := keyRegion(defaultKey); err != nil || r != "us-east-1" {
		t.Fatalf("%q, %v", r, err)
	}
	if r, err := keyRegion("arn:aws:kms:eu-west-2:111122223333:key/x"); err != nil || r != "eu-west-2" {
		t.Fatalf("%q, %v", r, err)
	}
	for _, k := range []string{"alias/kms-issuer-fuzz", "be621f52-cc46-4501-848c-94af6bd5a152", "arn:aws:s3:::bucket", "arn:aws:kms::111122223333:key/x"} {
		if _, err := keyRegion(k); err == nil {
			t.Errorf("%q: accepted", k)
		}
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

// seal through run: to the committed key it writes a sealed file; to any other
// RSA 4096 key it refuses.
func TestRunSeal(t *testing.T) {
	k := privateKey(t)
	dir := t.TempDir()
	other := filepath.Join(dir, "other.pem")
	in := filepath.Join(dir, "in")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(other, pemOf(t, &k.PublicKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, []byte("fuzz log"), 0o600); err != nil {
		t.Fatal(err)
	}
	committed := filepath.Join("..", "..", ".github", "fuzz-key.pem")
	if err := run([]string{"seal", "-public-key", committed, "-in", in, "-out", out}); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte(magic)) || bytes.Contains(sealed, []byte("fuzz log")) {
		t.Fatal("not a sealed file, or it holds the plaintext")
	}
	err = run([]string{"seal", "-public-key", other, "-in", in, "-out", filepath.Join(dir, "out2")})
	if err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("sealing to another key: %v", err)
	}
}
