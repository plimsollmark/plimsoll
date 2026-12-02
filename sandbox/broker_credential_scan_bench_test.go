package sandbox

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

// BenchmarkScanAtTheRenewalBound measures what maxCredentialRenewals bounds: the scan
// of one answer of the largest size for every value a run's token has had. The answer
// is token-like text with no copy in it, the slow case, since the scan then reads all
// of it for each value; the values are signed tokens as the jwt minter makes them (one
// header, about 300 bytes). 1 value is a run that never renewed, 257 a run at the bound,
// 514 the same under the basic placement, which looks for each value in two forms.
//
//	go test ./sandbox -run '^$' -bench ScanAtTheRenewalBound -benchtime 5x
//
// On 2026-12-02 (one core of a 2025 laptop, go1.26.11, linux/amd64): 0.9 ms, 0.23 s and
// 0.46 s an answer, three runs within 4 percent of each other.
func BenchmarkScanAtTheRenewalBound(b *testing.B) {
	raw := make([]byte, maxHostResponseBytes)
	if _, err := rand.Read(raw); err != nil {
		b.Fatal(err)
	}
	answer := []byte(base64.RawURLEncoding.EncodeToString(raw))[:maxHostResponseBytes]
	for _, n := range []int{1, maxCredentialRenewals + 1, 2 * (maxCredentialRenewals + 1)} {
		copies := make([][]byte, n)
		for i := range copies {
			body := make([]byte, 200)
			if _, err := rand.Read(body); err != nil {
				b.Fatal(err)
			}
			copies[i] = []byte("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + base64.RawURLEncoding.EncodeToString(body))
		}
		b.Run(fmt.Sprintf("%d values", n), func(b *testing.B) {
			b.SetBytes(int64(len(answer)))
			for b.Loop() {
				if holdsCopy(answer, copies) {
					b.Fatal("the answer held a copy")
				}
			}
		})
	}
}
