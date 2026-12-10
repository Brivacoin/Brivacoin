// Package launchbeacon verifies League of Entropy quicknet signatures.
// A valid beacon can also be downloaded later. The launch protocol must
// independently verify that a response was timestamped within its deadline.
package launchbeacon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	bls "github.com/kilic/bls12-381"
)

// These parameters identify the quicknet mainnet, not quicknet-t.
// https://docs.drand.love/blog/2023/10/16/quicknet-is-live/
const (
	genesis       int64 = 1692803367
	period        int64 = 3
	chainHash           = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
	publicKey           = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
	domain              = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
	SignatureSize       = 48
)

// Round returns the last scheduled round or zero before quicknet's genesis.
func Round(t time.Time) uint64 {
	if t.Unix() < genesis {
		return 0
	}
	return 1 + uint64((t.Unix()-genesis)/period)
}

var errInvalid = errors.New("invalid quicknet round or signature")

// Verify checks bls-unchained-g1-rfc9380 against the pinned mainnet public key.
// Hash the verified signature with SHA-256 for the drand randomness value.
func Verify(round uint64, sig []byte) error {
	if round == 0 || len(sig) != SignatureSize {
		return errInvalid
	}
	engine := bls.NewEngine()
	// FromCompressed also checks curve and subgroup membership.
	s, err := engine.G1.FromCompressed(sig)
	if err != nil || engine.G1.IsZero(s) {
		return errInvalid
	}
	raw, err := hex.DecodeString(publicKey)
	if err != nil {
		return errInvalid
	}
	pub, err := engine.G2.FromCompressed(raw)
	if err != nil || engine.G2.IsZero(pub) {
		return errInvalid
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], round)
	msg := sha256.Sum256(b[:])
	h, err := engine.G1.HashToCurve(msg[:], []byte(domain))
	if err != nil || !engine.AddPair(s, engine.G2.One()).AddPairInv(h, pub).Check() {
		return errInvalid
	}
	return nil
}

// Fetch uses only the caller's transport, without redirects or shared cookies.
// The requested round must be derived from the protocol clock, not the relay.
func Fetch(ctx context.Context, c *http.Client, round uint64) ([]byte, error) {
	if c == nil || c.Transport == nil || round == 0 {
		return nil, errors.New("quicknet requires an explicit transport and a positive round")
	}
	client := &http.Client{Transport: c.Transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var err error
	for _, host := range []string{"api.drand.sh", "api2.drand.sh", "api3.drand.sh"} {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		var sig []byte
		sig, err = fetchRelay(ctx, client, host, round)
		if err == nil {
			return sig, nil
		}
	}
	return nil, fmt.Errorf("quicknet request failed: %w", err)
}

func fetchRelay(ctx context.Context, c *http.Client, host string, round uint64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	url := "https://" + host + "/v2/chains/" + chainHash + "/rounds/" + strconv.FormatUint(round, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("quicknet HTTP %d", res.StatusCode)
	}
	const limit = 2048
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	var reply struct {
		Round     uint64 `json:"round"`
		Signature string `json:"signature"`
	}
	if len(data) > limit || json.Unmarshal(data, &reply) != nil || reply.Round != round || len(reply.Signature) != hex.EncodedLen(SignatureSize) {
		return nil, errInvalid
	}
	sig, err := hex.DecodeString(reply.Signature)
	if err != nil {
		return nil, errInvalid
	}
	if err := Verify(round, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
