// pow-rs attack / load harness.
//
// Simulates several realistic DDoS / bot behaviours against a running pow-server:
//
//	blind      GET /api/protected with no PoW at all (bots that ignore the challenge)
//	challenge  flood GET /challenge (challenge-generation capacity)
//	ratelimit  hammer GET /challenge from a single IP (burst + refill behaviour)
//	solve      full attack loop: challenge -> SHA-256 solve -> protected request
//	session    solve ONE session PoW, then flood /api/web with the cookie
//	replay     solve once, reuse the same solution N times (anti-replay check)
//	cross      solve for IP A / scope X, use from IP B / scope Y (binding check)
//
// IPs are spoofed through X-Real-IP, so the server must run with
// POW_TRUST_PROXY_HEADERS=true.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type challenge struct {
	Data         string `json:"data"`
	Difficulty   uint8  `json:"difficulty_bits"`
	MinRequired  uint8  `json:"min_required_bits"`
	Scope        string `json:"scope"`
	TimelimitMS  uint64 `json:"timelimit_ms"`
	MacAlgorithm string `json:"mac_algorithm"`
}

type solution struct {
	Data  string `json:"data"`
	Value string `json:"value"`
	Hash  string `json:"hash"`
	Scope string `json:"scope"`
}

type sample struct {
	latency time.Duration
	verify  time.Duration
}

type stats struct {
	mu       sync.Mutex
	lat      []time.Duration
	verify   []time.Duration
	solve    []time.Duration
	statuses map[int]int
	other    map[string]int
}

func newStats() *stats {
	return &stats{statuses: map[int]int{}, other: map[string]int{}}
}

func (s *stats) addSample(lat, verify time.Duration) {
	s.mu.Lock()
	s.lat = append(s.lat, lat)
	if verify > 0 {
		s.verify = append(s.verify, verify)
	}
	s.mu.Unlock()
}

func (s *stats) addSolve(d time.Duration) {
	s.mu.Lock()
	if len(s.solve) < 200_000 {
		s.solve = append(s.solve, d)
	}
	s.mu.Unlock()
}

func (s *stats) addStatus(code int) {
	s.mu.Lock()
	s.statuses[code]++
	s.mu.Unlock()
}

func (s *stats) note(key string) {
	s.mu.Lock()
	s.other[key]++
	s.mu.Unlock()
}

func (s *stats) merge(o *stats) {
	s.mu.Lock()
	s.lat = append(s.lat, o.lat...)
	s.verify = append(s.verify, o.verify...)
	s.solve = append(s.solve, o.solve...)
	for k, v := range o.statuses {
		s.statuses[k] += v
	}
	for k, v := range o.other {
		s.other[k] += v
	}
	s.mu.Unlock()
}

func pct(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), d...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	return cp[idx]
}

func avg(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	var sum time.Duration
	for _, v := range d {
		sum += v
	}
	return sum / time.Duration(len(d))
}

var (
	baseURL   = flag.String("url", "http://127.0.0.1:8080", "server base URL")
	mode      = flag.String("mode", "solve", "blind|challenge|ratelimit|solve|session|replay|cross")
	workers   = flag.Int("workers", 64, "concurrent workers")
	duration  = flag.Duration("duration", 10*time.Second, "attack duration (flood modes)")
	requests  = flag.Int("n", 50, "request count for replay mode")
	poolSize  = flag.Int("pool", 4096, "spoofed IPv4 pool size")
	fixedBits = flag.Int("bits", 0, "request an explicit difficulty (0 = server default)")
	scope     = flag.String("scope", "/api/protected", "scope for the protected request")
)

func ipAt(i int) string {
	i %= 65534
	return fmt.Sprintf("198.18.%d.%d", (i/254)%256, i%254+1)
}

func newClient() *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		MaxIdleConns:        0,
		MaxIdleConnsPerHost: *workers * 2,
		MaxConnsPerHost:     0,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

func getChallenge(ctx context.Context, c *http.Client, ip, sc string) (*challenge, int, error) {
	url := fmt.Sprintf("%s/challenge?scope=%s", *baseURL, sc)
	if *fixedBits > 0 {
		url += "&bits=" + strconv.Itoa(*fixedBits)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Real-IP", ip)
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("challenge http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var ch challenge
	if err := json.Unmarshal(body, &ch); err != nil {
		return nil, resp.StatusCode, err
	}
	return &ch, resp.StatusCode, nil
}

// solve finds the smallest decimal counter v such that sha256(data||v) has `bits` leading zero bits.
func solve(data string, bits uint8) (value, hash string, d time.Duration, iters uint64) {
	start := time.Now()
	full := int(bits / 8)
	rem := bits % 8
	mask := byte(0xff << (8 - rem))
	buf := make([]byte, 0, len(data)+20)
	buf = append(buf, data...)
	buf = append(buf, '0')
	base := len(data)
	for i := uint64(0); ; i++ {
		// write decimal i into buf[base:]
		buf = strconv.AppendUint(buf[:base], i, 10)
		sum := sha256.Sum256(buf)
		ok := true
		for j := 0; j < full; j++ {
			if sum[j] != 0 {
				ok = false
				break
			}
		}
		if ok && rem != 0 {
			ok = sum[full]&mask == 0
		}
		if ok {
			return strconv.FormatUint(i, 10), hex.EncodeToString(sum[:]), time.Since(start), i + 1
		}
	}
}

func verifyNS(resp *http.Response) time.Duration {
	v := resp.Header.Get("x-pow-verify-ns")
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Nanosecond
}

// doProtected performs one GET to `path`. When withPoW is false it sends no PoW headers.
func doProtected(ctx context.Context, c *http.Client, ip, path string, sol *solution, session string, st *stats) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *baseURL+path, nil)
	if err != nil {
		st.note("request_build_error")
		return
	}
	req.Header.Set("X-Real-IP", ip)
	if sol != nil {
		req.Header.Set("X-Pow-Data", sol.Data)
		req.Header.Set("X-Pow-Value", sol.Value)
		req.Header.Set("X-Pow-Hash", sol.Hash)
	}
	if session != "" {
		req.Header.Set("X-Pow-Session", session)
	}
	start := time.Now()
	resp, err := c.Do(req)
	lat := time.Since(start)
	if err != nil {
		st.note("transport_error")
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	st.addStatus(resp.StatusCode)
	st.addSample(lat, verifyNS(resp))
	st.note("auth=" + resp.Header.Get("x-pow-auth"))
}

func runFlood(name string, fn func(ctx context.Context, w int, c *http.Client, st *stats)) *stats {
	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	total := newStats()
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			st := newStats()
			c := newClient()
			defer c.CloseIdleConnections()
			fn(ctx, w, c, st)
			total.merge(st)
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	printReport(name, total, elapsed)
	return total
}

func printReport(name string, st *stats, elapsed time.Duration) {
	st.mu.Lock()
	defer st.mu.Unlock()
	total := 0
	for _, v := range st.statuses {
		total += v
	}
	fmt.Printf("\n=== %s ===\n", name)
	if elapsed > 0 {
		fmt.Printf("wall        : %s\n", elapsed.Round(time.Millisecond))
		fmt.Printf("requests    : %d (%.0f req/s)\n", total, float64(total)/elapsed.Seconds())
	} else {
		fmt.Printf("requests    : %d\n", total)
	}
	codes := make([]int, 0, len(st.statuses))
	for k := range st.statuses {
		codes = append(codes, k)
	}
	sort.Ints(codes)
	parts := make([]string, 0, len(codes))
	for _, k := range codes {
		parts = append(parts, fmt.Sprintf("%d=%d", k, st.statuses[k]))
	}
	fmt.Printf("status      : %s\n", strings.Join(parts, " "))
	if len(st.lat) > 0 {
		fmt.Printf("latency     : avg=%s p50=%s p95=%s p99=%s max=%s\n",
			avg(st.lat).Round(time.Microsecond), pct(st.lat, 0.50).Round(time.Microsecond),
			pct(st.lat, 0.95).Round(time.Microsecond), pct(st.lat, 0.99).Round(time.Microsecond),
			pct(st.lat, 1.0).Round(time.Microsecond))
	}
	if len(st.verify) > 0 {
		fmt.Printf("verify ns   : avg=%s p50=%s p99=%s (server-reported)\n",
			avg(st.verify), pct(st.verify, 0.50), pct(st.verify, 0.99))
	}
	if len(st.solve) > 0 {
		fmt.Printf("solve       : avg=%s p50=%s p99=%s\n",
			avg(st.solve).Round(time.Millisecond), pct(st.solve, 0.50).Round(time.Millisecond),
			pct(st.solve, 0.99).Round(time.Millisecond))
	}
	if len(st.other) > 0 {
		keys := make([]string, 0, len(st.other))
		for k := range st.other {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %-24s %d\n", k, st.other[k])
		}
	}
}

func main() {
	flag.Parse()
	switch *mode {
	case "blind":
		runFlood("blind flood: GET /api/protected, no PoW", func(ctx context.Context, w int, c *http.Client, st *stats) {
			i := w * 7919
			for ctx.Err() == nil {
				doProtected(ctx, c, ipAt(i), "/api/protected", nil, "", st)
				i++
			}
		})

	case "challenge":
		runFlood("challenge flood: GET /challenge (rotating IPs)", func(ctx context.Context, w int, c *http.Client, st *stats) {
			i := w * 7919
			for ctx.Err() == nil {
				ip := ipAt(i)
				_, code, err := getChallenge(ctx, c, ip, *scope)
				if err != nil {
					st.addStatus(code)
				} else {
					st.addStatus(code)
				}
				i++
			}
		})

	case "ratelimit":
		runFlood("single-IP /challenge flood (rate limiter)", func(ctx context.Context, w int, c *http.Client, st *stats) {
			for ctx.Err() == nil {
				_, code, _ := getChallenge(ctx, c, "203.0.113.7", *scope)
				st.addStatus(code)
			}
		})

	case "solve":
		runFlood("full PoW attack: challenge -> solve -> /api/protected", func(ctx context.Context, w int, c *http.Client, st *stats) {
			i := w * 7919
			for ctx.Err() == nil {
				ip := ipAt(i)
				i++
				ch, code, err := getChallenge(ctx, c, ip, *scope)
				if err != nil {
					st.addStatus(code)
					st.note("challenge_error")
					continue
				}
				st.addStatus(code)
				val, hash, d, _ := solve(ch.Data, ch.Difficulty)
				st.addSolve(d)
				sol := &solution{Data: ch.Data, Value: val, Hash: hash, Scope: ch.Scope}
				doProtected(ctx, c, ip, *scope, sol, "", st)
			}
		})

	case "prepared":
		// Precompute N valid (challenge, solution) pairs, then fire them all at once.
		// This isolates *server-side* verification capacity from client solving speed.
		n := *requests
		type item struct {
			ip  string
			sol solution
			ok  bool
		}
		items := make([]item, n)
		var next int64
		prep := newStats()
		prepStart := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < *workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				c := newClient()
				defer c.CloseIdleConnections()
				for {
					i := int(atomic.AddInt64(&next, 1)) - 1
					if i >= n {
						return
					}
					ip := ipAt(i + w*100003)
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					ch, code, err := getChallenge(ctx, c, ip, *scope)
					cancel()
					if err != nil {
						prep.addStatus(code)
						prep.note("challenge_error")
						continue
					}
					val, hash, d, _ := solve(ch.Data, ch.Difficulty)
					prep.addSolve(d)
					items[i] = item{ip: ip, sol: solution{Data: ch.Data, Value: val, Hash: hash}, ok: true}
				}
			}(w)
		}
		wg.Wait()
		prepDur := time.Since(prepStart)
		solved := 0
		for _, it := range items {
			if it.ok {
				solved++
			}
		}
		fmt.Printf("\nprepared %d/%d valid solutions in %s (client CPU)\n", solved, n, prepDur.Round(time.Millisecond))
		prep.mu.Lock()
		if len(prep.solve) > 0 {
			fmt.Printf("prep solve  : avg=%s p50=%s p99=%s\n",
				avg(prep.solve).Round(time.Millisecond), pct(prep.solve, 0.50).Round(time.Millisecond),
				pct(prep.solve, 0.99).Round(time.Millisecond))
		}
		prep.mu.Unlock()

		st := newStats()
		var once sync.Once
		fireStart := time.Now()
		jobs := make(chan int)
		var fwg sync.WaitGroup
		for w := 0; w < *workers; w++ {
			fwg.Add(1)
			go func() {
				defer fwg.Done()
				c := newClient()
				defer c.CloseIdleConnections()
				for i := range jobs {
					if !items[i].ok {
						continue
					}
					once.Do(func() { fireStart = time.Now() })
					doProtected(context.Background(), c, items[i].ip, *scope, &items[i].sol, "", st)
				}
			}()
		}
		for i := 0; i < n; i++ {
			jobs <- i
		}
		close(jobs)
		fwg.Wait()
		printReport("prepared wave: N distinct valid PoW requests fired at once", st, time.Since(fireStart))

	case "session":
		// Solve one session PoW, then hammer /api/web with it.
		c := newClient()
		ip := "203.0.113.7"
		ctx := context.Background()
		ch, _, err := getChallenge(ctx, c, ip, "/session")
		if err != nil {
			fmt.Println("session challenge failed:", err)
			os.Exit(1)
		}
		val, hash, d, _ := solve(ch.Data, ch.Difficulty)
		fmt.Printf("session PoW solved in %s (bits=%d)\n", d.Round(time.Millisecond), ch.Difficulty)
		body, _ := json.Marshal(solution{Data: ch.Data, Value: val, Hash: hash})
		req, _ := http.NewRequest(http.MethodPost, *baseURL+"/session", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", ip)
		resp, err := c.Do(req)
		if err != nil {
			fmt.Println("session POST failed:", err)
			os.Exit(1)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			fmt.Printf("session POST HTTP %d: %s\n", resp.StatusCode, raw)
			os.Exit(1)
		}
		var sr struct {
			Token string `json:"token"`
		}
		json.Unmarshal(raw, &sr)
		fmt.Printf("session token acquired (len=%d), now flooding /api/web with it\n", len(sr.Token))
		st := newStats()
		doProtected(ctx, c, "203.0.113.8", "/api/web", nil, sr.Token, st)
		printReport("session stolen to another IP (expect 403)", st, 0)
		runFlood("session cookie flood: GET /api/web (one solved PoW)", func(ctx context.Context, w int, c *http.Client, st *stats) {
			for ctx.Err() == nil {
				doProtected(ctx, c, ip, "/api/web", nil, sr.Token, st)
			}
		})

	case "replay":
		c := newClient()
		ip := "203.0.113.9"
		ctx := context.Background()
		ch, _, err := getChallenge(ctx, c, ip, *scope)
		if err != nil {
			fmt.Println("challenge failed:", err)
			os.Exit(1)
		}
		val, hash, d, _ := solve(ch.Data, ch.Difficulty)
		sol := &solution{Data: ch.Data, Value: val, Hash: hash}
		fmt.Printf("solved in %s (bits=%d), replaying same solution %d times\n", d.Round(time.Millisecond), ch.Difficulty, *requests)
		st := newStats()
		for i := 0; i < *requests; i++ {
			doProtected(ctx, c, ip, *scope, sol, "", st)
		}
		printReport("replay: one solution reused", st, 0)

	case "cross":
		c := newClient()
		ctx := context.Background()
		ipA, ipB := "203.0.113.11", "203.0.113.12"
		ch, _, err := getChallenge(ctx, c, ipA, *scope)
		if err != nil {
			fmt.Println("challenge failed:", err)
			os.Exit(1)
		}
		val, hash, d, _ := solve(ch.Data, ch.Difficulty)
		sol := &solution{Data: ch.Data, Value: val, Hash: hash}
		fmt.Printf("solved for %s scope %s in %s (bits=%d)\n", ipA, *scope, d.Round(time.Millisecond), ch.Difficulty)

		st := newStats()
		doProtected(ctx, c, ipA, *scope, sol, "", st)
		printReport("cross-check: same IP + same scope (expect 200)", st, 0)

		st = newStats()
		doProtected(ctx, c, ipB, *scope, sol, "", st)
		printReport("cross-IP: solution stolen to "+ipB+" (expect 403)", st, 0)

		st = newStats()
		doProtected(ctx, c, ipA, "/api/web", sol, "", st)
		printReport("cross-route: same IP, /api/protected PoW used on /api/web (expect 403)", st, 0)

		st = newStats()
		doProtected(ctx, c, ipA, *scope, nil, "", st)
		printReport("no PoW: /api/protected without headers (expect 403)", st, 0)
	}
}
