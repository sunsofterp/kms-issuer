// Command fuzzseal encrypts the nightly fuzz run's output for the KMS key whose
// public key is .github/fuzz-key.pem, and decrypts it again with that key.
//
// The repository is public, and so are the nightly's logs and artifacts. A fuzz
// failure is a recipe for getting something past the signing policy, so the
// nightly seals its output (and the failing input Go wrote) instead of printing
// it, and only the holder of kms:Decrypt on the key can read it.
//
//	go run ./hack/fuzzseal seal -in fuzz.tar.gz -out fuzz.sealed   # the nightly; no AWS access
//	go run ./hack/fuzzseal open -in fuzz.sealed -out fuzz.tar.gz   # you; calls kms:Decrypt
//
// RSA can encrypt only a few hundred bytes, so seal makes a one-time AES-256 key,
// encrypts the file with it (GCM), and encrypts only that key to the RSA public
// key (OAEP with SHA-256, which KMS calls RSAES_OAEP_SHA_256). open asks KMS to
// decrypt the one-time key, then decrypts the file locally.
//
// A sealed file is: the magic line, the wrapped key's length (two bytes, big
// endian), the wrapped key, the GCM nonce, and the ciphertext. Everything before
// the nonce is authenticated as GCM's additional data, so the ciphertext opens
// only under the header it was sealed with.
//
// Sealing is encryption, not a signature: anyone can seal a file to the public
// key. That a sealed file came from the nightly rests on where it was downloaded
// from (that run's artifact).
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const (
	magic = "kms-issuer fuzz sealed v1\n"
	// defaultKey is the KMS key whose public key is .github/fuzz-key.pem.
	defaultKey = "arn:aws:kms:us-east-1:169494030102:key/be621f52-cc46-4501-848c-94af6bd5a152"
	// publicKeySHA256 is the SHA-256 of that public key's DER (what KMS
	// GetPublicKey returns). seal refuses any other key, so a changed
	// .github/fuzz-key.pem can't quietly redirect the nightly's reports.
	publicKeySHA256 = "6935fbfcc6da687773cb633be9af7df9a9682642e6e8f699169d3996c8db3b13"
	keyBits         = 4096
	dataKeyLen      = 32
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fuzzseal:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fuzzseal seal|open -in FILE -out FILE")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	in := fs.String("in", "", "file to read")
	out := fs.String("out", "", "file to write")
	pub := fs.String("public-key", ".github/fuzz-key.pem", "seal: the KMS key's public key (PEM)")
	key := fs.String("key", defaultKey, "open: the KMS key to decrypt with")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *in == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("-in and -out are required, and nothing else")
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	var result []byte
	switch args[0] {
	case "seal":
		pemBytes, err := os.ReadFile(*pub)
		if err != nil {
			return err
		}
		pk, err := parsePublicKey(pemBytes, publicKeySHA256)
		if err != nil {
			return err
		}
		result, err = seal(rand.Reader, pk, data)
		if err != nil {
			return err
		}
	case "open":
		ctx := context.Background()
		region, err := keyRegion(*key)
		if err != nil {
			return err
		}
		// The key's own region, whatever the caller's default is.
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
		if err != nil {
			return err
		}
		result, err = open(data, kmsUnwrap(ctx, kms.NewFromConfig(cfg), *key))
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown command %q: want seal or open", args[0])
	}
	return os.WriteFile(*out, result, 0o600)
}

// keyRegion is the region in a KMS key ARN.
func keyRegion(key string) (string, error) {
	a, err := arn.Parse(key)
	if err != nil || a.Service != "kms" || a.Region == "" {
		return "", fmt.Errorf("-key must be a KMS key ARN, not %q", key)
	}
	return a.Region, nil
}

// parsePublicKey returns the RSA 4096 public key in pemBytes, if the SHA-256 of
// its DER is wantSHA256.
func parsePublicKey(pemBytes []byte, wantSHA256 string) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the public key file must hold exactly one PUBLIC KEY PEM block")
	}
	if sum := sha256.Sum256(block.Bytes); hex.EncodeToString(sum[:]) != wantSHA256 {
		return nil, errors.New("the public key is not the pinned one (publicKeySHA256)")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pk, ok := parsed.(*rsa.PublicKey)
	if !ok || pk.N.BitLen() != keyBits {
		return nil, fmt.Errorf("the public key must be RSA %d", keyBits)
	}
	return pk, nil
}

// seal encrypts data for pk. rnd supplies the one-time key, the nonce and the
// OAEP randomness.
func seal(rnd io.Reader, pk *rsa.PublicKey, data []byte) ([]byte, error) {
	dataKey := make([]byte, dataKeyLen)
	if _, err := io.ReadFull(rnd, dataKey); err != nil {
		return nil, err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rnd, pk, dataKey, nil)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return nil, err
	}
	header := make([]byte, 0, len(magic)+2+len(wrapped))
	header = append(header, magic...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(wrapped))) //nolint:gosec // 512 bytes for RSA 4096
	header = append(header, wrapped...)
	sealed := append(header, nonce...) //nolint:gocritic // header is not used again
	return gcm.Seal(sealed, nonce, data, header), nil
}

// unwrapFunc decrypts the one-time key.
type unwrapFunc func(wrapped []byte) ([]byte, error)

func open(sealed []byte, unwrap unwrapFunc) ([]byte, error) {
	rest, ok := bytes.CutPrefix(sealed, []byte(magic))
	if !ok || len(rest) < 2 {
		return nil, errors.New("not a sealed fuzz file")
	}
	n := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < n {
		return nil, errors.New("sealed file is truncated")
	}
	header := sealed[:len(magic)+2+n]
	dataKey, err := unwrap(rest[:n])
	if err != nil {
		return nil, err
	}
	if len(dataKey) != dataKeyLen {
		return nil, errors.New("the decrypted key has the wrong length")
	}
	gcm, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	rest = rest[n:]
	if len(rest) < gcm.NonceSize() {
		return nil, errors.New("sealed file is truncated")
	}
	return gcm.Open(nil, rest[:gcm.NonceSize()], rest[gcm.NonceSize():], header)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// kmsDecrypter is the one KMS call open needs.
type kmsDecrypter interface {
	Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

func kmsUnwrap(ctx context.Context, client kmsDecrypter, keyID string) unwrapFunc {
	return func(wrapped []byte) ([]byte, error) {
		out, err := client.Decrypt(ctx, &kms.DecryptInput{
			KeyId:               &keyID,
			CiphertextBlob:      wrapped,
			EncryptionAlgorithm: kmstypes.EncryptionAlgorithmSpecRsaesOaepSha256,
		})
		if err != nil {
			return nil, fmt.Errorf("KMS Decrypt: %w", err)
		}
		return out.Plaintext, nil
	}
}
