package benchvsgo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	pj "github.com/1F47E/powjabbar"
)

var benchKey = []byte("super-secret-32-byte-benchmark-key!!")

func solveGo(data, criteria string) (string, string) {
	for i := 0; ; i++ {
		toSign := fmt.Sprintf("%s%d", data, i)
		hash := sha256.Sum256([]byte(toSign))
		h := hex.EncodeToString(hash[:])
		if h[:len(criteria)] == criteria {
			return fmt.Sprintf("%d", i), h
		}
	}
}

func BenchmarkGoGenerateChallenge(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := pow.GenerateChallenge(4)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGoVerifySolutionValid(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	c, err := pow.GenerateChallenge(4)
	if err != nil {
		b.Fatal(err)
	}
	val, hash := solveGo(c.Data, c.Criteria)
	ttl := 60 * time.Second

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ok, err := pow.VerifySolution(c.Data, val, hash, ttl)
		if err != nil || !ok {
			b.Fatalf("expected valid: ok=%v err=%v", ok, err)
		}
	}
}

func BenchmarkGoVerifySolutionRejectGarbage(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	ttl := 60 * time.Second

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = pow.VerifySolution("garbage-input", "1", "0000", ttl)
	}
}

func BenchmarkGoVerifySolutionRejectExpired(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	c, err := pow.GenerateChallenge(4)
	if err != nil {
		b.Fatal(err)
	}
	val, hash := solveGo(c.Data, c.Criteria)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = pow.VerifySolution(c.Data, val, hash, 0)
	}
}

func BenchmarkGoVerifySolutionRejectTamperedMAC(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	c, err := pow.GenerateChallenge(4)
	if err != nil {
		b.Fatal(err)
	}
	// Tamper signature byte (last non-padding char)
	raw := []byte(c.Data)
	if raw[40] == 'A' {
		raw[40] = 'B'
	} else {
		raw[40] = 'A'
	}
	tampered := string(raw)
	val, hash := solveGo(tampered, c.Criteria)
	ttl := 60 * time.Second

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = pow.VerifySolution(tampered, val, hash, ttl)
	}
}

func BenchmarkGoSolve16Bit(b *testing.B) {
	pow := pj.NewPowJabbar(benchKey)
	c, err := pow.GenerateChallenge(4)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = solveGo(c.Data, c.Criteria)
	}
}
