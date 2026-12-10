package launchbeacon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Public, historical fixtures from https://api.drand.sh/v2/beacons/quicknet/rounds/<round>.
const fixture = "83be3e24f1dd9c975bc23623929a314f658dc4483dbc5979bcd2d125cfe67e697281bb31d1dbf6995c8ee0ee0be26669"
const fixture2 = "a4e30c35e5d06460b56e8ae144ac393fdbfa8b87d2b164ce7e91081eae3b894b3f652f8353193bfbc3c01e8aeab915e2"

func TestQuicknet(t *testing.T) {
	for _, v := range []struct {
		round uint64
		sig   string
	}{{123456, fixture}, {34510201, fixture2}} {
		sig, err := hex.DecodeString(v.sig)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(v.round, sig); err != nil {
			t.Fatalf("valid round %d: %v", v.round, err)
		}
		if Verify(v.round+1, sig) == nil || Verify(0, sig) == nil || Verify(v.round, sig[:47]) == nil || Verify(v.round, append(sig, 0)) == nil {
			t.Fatal("wrong round or length accepted")
		}
		sig[0] ^= 0x20
		if Verify(v.round, sig) == nil {
			t.Fatal("negated signature accepted")
		}
	}
	infinity := make([]byte, 48)
	infinity[0] = 0xc0
	if Verify(123456, infinity) == nil {
		t.Fatal("infinity accepted")
	}
}

func TestRound(t *testing.T) {
	for _, v := range []struct {
		sec   int64
		round uint64
	}{{1692803366, 0}, {1692803367, 1}, {1692803369, 1}, {1692803370, 2}, {1692803367 + 3*123455, 123456}} {
		if got := Round(time.Unix(v.sec, 999999999)); got != v.round {
			t.Fatalf("round for %d = %d", v.sec, got)
		}
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetch(t *testing.T) {
	const valid = `{"round":123456,"signature":"` + fixture + `"}`
	for _, bad := range []string{strings.Replace(valid, "123456", "123457", 1), strings.Replace(valid, fixture, fixture2, 1), strings.Replace(valid, fixture, "gg"+fixture[2:], 1), valid + "{}", valid + strings.Repeat(" ", 2048), "`", ""} {
		c := &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Path != "/v2/chains/"+chainHash+"/rounds/123456" {
				t.Fatal("wrong endpoint", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(bad))}, nil
		})}
		if _, err := Fetch(context.Background(), c, 123456); err == nil {
			t.Fatal("bad response accepted")
		}
	}
	attempts := 0
	c := &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("unreachable")
		}
		if attempts == 2 {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://example.org/"}}, Body: http.NoBody}, nil
		}
		if r.URL.Host != "api3.drand.sh" {
			return nil, fmt.Errorf("unexpected redirect to %s", r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(valid))}, nil
	})}
	expected, _ := hex.DecodeString(fixture)
	sig, err := Fetch(context.Background(), c, 123456)
	if err != nil || !bytes.Equal(expected, sig) || attempts != 3 {
		t.Fatal("fallback", err, attempts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Fetch(ctx, c, 123456); !errors.Is(err, context.Canceled) || attempts != 3 {
		t.Fatal("cancellation ignored")
	}
	if _, err = Fetch(context.Background(), nil, 123456); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err = Fetch(context.Background(), &http.Client{}, 123456); err == nil {
		t.Fatal("implicit transport accepted")
	}
	if _, err = Fetch(context.Background(), c, 0); err == nil {
		t.Fatal("zero round accepted")
	}
}
