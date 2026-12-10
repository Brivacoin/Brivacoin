package filecrypto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"

	"brivacoin.local/ibr/pkg/policy"
)

// Systematic Cauchy Reed-Solomon over GF(256), primitive polynomial 0x11d.
// Each parity row has coefficients 1/(x_i + y_j), with disjoint x,y sets.
// Every square Cauchy submatrix is invertible. Only ciphertext is coded.
// Hashes of data and parity are authenticated by the encrypted manifest.
var field = func() [256][256]byte {
	var table [256][256]byte
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			x, y := a, b
			for y != 0 {
				if y&1 != 0 {
					table[a][b] ^= byte(x)
				}
				x <<= 1
				if x&256 != 0 {
					x ^= 0x11d
				}
				y >>= 1
			}
		}
	}
	return table
}()

func inverse(x byte) byte {
	for i := 1; i < 256; i++ {
		if field[x][i] == 1 {
			return byte(i)
		}
	}
	return 0
}

func accumulate(out, src []byte, c byte) {
	mul := &field[c]
	for i, v := range src {
		out[i] ^= mul[v]
	}
}

func generator(row, col, k int) byte {
	if row < k {
		if row == col {
			return 1
		}
		return 0
	}
	return inverse(byte(row ^ col))
}

// Decode only missing systematic rows. Matrix dimensions are at most 7x7.
func recoverData(parts [][]byte, expected []Shard, k int) error {
	var rows []int
	for i, b := range parts {
		if len(b) == expected[i].Size {
			rows = append(rows, i)
		}
		if len(rows) == k {
			break
		}
	}
	if len(rows) < k {
		return fmt.Errorf("recovery needs %d of %d valid pieces, received %d", k, len(parts), len(rows))
	}
	if rows[k-1] == k-1 {
		return nil
	}
	var mat [10][20]byte
	for i, row := range rows {
		for j := 0; j < k; j++ {
			mat[i][j] = generator(row, j, k)
		}
		mat[i][k+i] = 1
	}
	for col := 0; col < k; col++ {
		pivot := col
		for pivot < k && mat[pivot][col] == 0 {
			pivot++
		}
		if pivot == k {
			return errors.New("invalid recovery matrix")
		}
		mat[col], mat[pivot] = mat[pivot], mat[col]
		f := inverse(mat[col][col])
		for j := 0; j < 2*k; j++ {
			mat[col][j] = field[f][mat[col][j]]
		}
		for r := 0; r < k; r++ {
			if r != col {
				accumulate(mat[r][:2*k], mat[col][:2*k], mat[r][col])
			}
		}
	}
	for i := 0; i < k; i++ {
		if parts[i] != nil {
			continue
		}
		dst := make([]byte, expected[0].Size)
		for j, row := range rows {
			accumulate(dst, parts[row], mat[i][k+j])
		}
		parts[i] = dst[:expected[i].Size]
	}
	return nil
}

func EncryptRecovery(seed []byte, name string, src io.Reader, size int64, hosts int, emit func(string, []byte) error) (*Manifest, error) {
	stripes, k := policy.RecoveryLayout(size, hosts, PlainChunkSize)
	if stripes == 0 || emit == nil {
		return nil, errors.New("invalid recovery layout")
	}
	shards := make([]Shard, 0, stripes*hosts)
	parity := make([][]byte, hosts-k)
	col := 0
	m, err := EncryptPuzzle(seed, name, src, size, stripes*k, func(hash string, data []byte) error {
		if err := emit(hash, data); err != nil {
			return err
		}
		shards = append(shards, Shard{Hash: hash, Size: len(data)})
		for i := range parity {
			if col == 0 {
				parity[i] = make([]byte, len(data))
			}
			accumulate(parity[i], data, generator(k+i, col, k))
		}
		col++
		if col == k {
			for _, p := range parity {
				h := sha256.Sum256(p)
				hash := hex.EncodeToString(h[:])
				if err := emit(hash, p); err != nil {
					return err
				}
				shards = append(shards, Shard{Hash: hash, Size: len(p)})
			}
			col = 0
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.RecoveryHosts = uint8(hosts)
	m.Shards = shards
	if err = authenticate(seed, m); err != nil {
		return nil, err
	}
	return m, nil
}

type RecoveryFetch func(context.Context, Shard) ([]byte, error)

// DecryptRecovery races only the holders of a single stripe. The first k
// hash-verified pieces suffice. Canceled requests finish before the next stripe.
func DecryptRecovery(ctx context.Context, seed []byte, m *Manifest, fetch RecoveryFetch, dst io.Writer) error {
	if err := Validate(seed, m); err != nil {
		return err
	}
	if fetch == nil || dst == nil || m.RecoveryHosts == 0 {
		return errors.New("invalid recovery request")
	}
	return decryptRecovery(ctx, seed, m, fetch, dst, true)
}

func decryptRecovery(ctx context.Context, seed []byte, m *Manifest, fetch RecoveryFetch, dst io.Writer, parallel bool) error {
	n := int(m.RecoveryHosts)
	k := policy.RecoveryData(n)
	data := *m
	data.RecoveryHosts = 0
	data.Shards = make([]Shard, 0, len(m.Shards)/n*k)
	for start := 0; start < len(m.Shards); start += n {
		data.Shards = append(data.Shards, m.Shards[start:start+k]...)
	}
	if err := authenticate(seed, &data); err != nil {
		return err
	}
	var available [][]byte
	start := 0
	return Decrypt(seed, &data, func(hash string) ([]byte, error) {
		if len(available) == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			stripe := m.Shards[start : start+n]
			parts := make([][]byte, n)
			if parallel {
				fetchStripe(ctx, stripe, parts, k, fetch)
			} else {
				for i, sh := range stripe {
					b, e := fetch(ctx, sh)
					if e == nil && matchesShard(sh, b) {
						parts[i] = b
					}
				}
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := recoverData(parts, stripe, k); err != nil {
				return nil, fmt.Errorf("stripe %d: %w", start/n+1, err)
			}
			available = parts[:k]
			start += n
		}
		b := available[0]
		available = available[1:]
		return b, nil
	}, dst)
}

func matchesShard(sh Shard, b []byte) bool {
	if len(b) != sh.Size {
		return false
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]) == sh.Hash
}

func fetchStripe(ctx context.Context, stripe []Shard, parts [][]byte, k int, fetch RecoveryFetch) {
	c, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	type answer struct {
		i int
		b []byte
	}
	out := make(chan answer, len(stripe))
	for i, sh := range stripe {
		wg.Go(func() {
			b, err := fetch(c, sh)
			if err != nil || !matchesShard(sh, b) {
				b = nil
			}
			out <- answer{i, b}
		})
	}
	for range stripe {
		select {
		case <-c.Done():
			return
		case a := <-out:
			if a.b != nil {
				parts[a.i] = a.b
				k--
				if k == 0 {
					return
				}
			}
		}
	}
}
