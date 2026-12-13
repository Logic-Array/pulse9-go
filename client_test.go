// SPDX-License-Identifier: MIT

package pulse9

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testKey = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"

type sent struct {
	Method, URI string
	Header      http.Header
	Body        []byte
}

// fake is an in-process HTTP server answering from a queue of handlers; it records every request.
type fake struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	answers []http.HandlerFunc
	sent    []sent
}

func newFake(t *testing.T, answers ...http.HandlerFunc) *fake {
	f := &fake{t: t, answers: answers}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.sent = append(f.sent, sent{r.Method, r.RequestURI, r.Header.Clone(), b})
		var h http.HandlerFunc
		if len(f.answers) > 0 {
			h, f.answers = f.answers[0], f.answers[1:]
		}
		f.mu.Unlock()
		if h == nil {
			h = jsonAnswer(200, map[string]any{})
		}
		h(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) requests() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.sent...)
}

func jsonAnswer(status int, body any, hdr ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Add(hdr[i], hdr[i+1])
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
}

func problem(status int, code, detail string, hdr ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Add(hdr[i], hdr[i+1])
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"type":"about:blank","status":%d,"code":%q,"detail":%q}`, status, code, detail)
	}
}

func raw(status int, body string, hdr ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Set(hdr[i], hdr[i+1])
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

// hangUp closes the connection without an answer (a network error).
func hangUp(w http.ResponseWriter, r *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
}

func newClient(t *testing.T, f *fake, mod func(*Config)) (*Client, *[]time.Duration) {
	var waits []time.Duration
	cfg := Config{BaseURL: f.srv.URL + "/v1/", APIKey: testKey,
		Sleep: func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return nil }}
	if mod != nil {
		mod(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, &waits
}

var ctx = context.Background()

func TestOriginate(t *testing.T) {
	f := newFake(t, jsonAnswer(202, map[string]any{"id": "c1", "state": "ringing"}))
	c, _ := newClient(t, f, nil)
	r, err := c.Calls.Originate(ctx, map[string]any{"domain": "pbx.example.com", "from": "101", "to": "102"})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	b, _ := json.Marshal(r)
	_ = json.Unmarshal(b, &got)
	if got["id"] != "c1" {
		t.Fatalf("answer %v", got)
	}
	s := f.requests()[0]
	if s.Method != "POST" || s.URI != "/v1/calls" {
		t.Fatalf("%s %s", s.Method, s.URI)
	}
	if s.Header.Get("Authorization") != "Bearer "+testKey || s.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", s.Header)
	}
	if string(s.Body) != `{"domain":"pbx.example.com","from":"101","to":"102"}` {
		t.Fatalf("body %s", s.Body)
	}
}

func TestTypedModel(t *testing.T) {
	f := newFake(t, jsonAnswer(200, map[string]any{"id": "c1", "state": "answered", "duration_s": 12,
		"trunk": nil, "media": true, "future_field": 1}))
	c, _ := newClient(t, f, nil)
	call, err := c.Calls.Get(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if *call.ID != "c1" || *call.State != "answered" || *call.DurationS != 12 || call.Trunk != nil || !*call.Media {
		t.Fatalf("call %+v", call)
	}
}

func TestEncoding(t *testing.T) {
	f := newFake(t)
	c, _ := newClient(t, f, nil)
	_, _ = c.Calls.List(ctx, Query{"domain": "a b+c", "extension": nil, "state": false})
	_, _ = c.Calls.Get(ctx, "id/1?x")
	s := f.requests()
	if s[0].URI != "/v1/calls?domain=a%20b%2Bc&state=false" {
		t.Fatal(s[0].URI)
	}
	if s[1].URI != "/v1/calls/id%2F1%3Fx" {
		t.Fatal(s[1].URI)
	}
	if _, err := c.Calls.Get(ctx, ""); err == nil || !strings.Contains(err.Error(), "missing path parameter") {
		t.Fatal(err)
	}
}

func TestRootRoutesAndVersion(t *testing.T) {
	f := newFake(t, raw(200, "pulse9_up 1\n", "Content-Type", "text/plain"))
	c, _ := newClient(t, f, func(cfg *Config) { cfg.APIVersion = "v0" })
	m, err := c.Node.Metrics(ctx)
	if err != nil || m != "pulse9_up 1\n" {
		t.Fatal(m, err)
	}
	_, _ = c.Calls.List(ctx, nil)
	s := f.requests()
	if s[0].URI != "/metrics" || s[1].URI != "/v0/calls" {
		t.Fatal(s[0].URI, s[1].URI)
	}
}

func TestNoKeyForFileTokensAnd204(t *testing.T) {
	f := newFake(t, raw(200, "abc"), raw(204, ""))
	c, _ := newClient(t, f, nil)
	d, err := c.Files.Download(ctx, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := d.Bytes(); string(b) != "abc" {
		t.Fatal(string(b))
	}
	if f.requests()[0].Header.Get("Authorization") != "" {
		t.Fatal("a key was sent to a token route")
	}
	r, err := c.Extensions.Delete(ctx, "pbx.example.com", "101")
	if err != nil || r != nil {
		t.Fatal(r, err)
	}
}

func TestUploads(t *testing.T) {
	f := newFake(t)
	c, _ := newClient(t, f, nil)
	if _, err := c.Campaigns.PutNumbers(ctx, "spring", strings.NewReader("01711000000\n"),
		Query{"domain": "pbx.example.com", "mode": "append"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sounds.Upload(ctx, "hello", strings.NewReader("RIFF"), WithContentType("audio/x-wav")); err != nil {
		t.Fatal(err)
	}
	s := f.requests()
	if s[0].Header.Get("Content-Type") != "text/csv" || string(s[0].Body) != "01711000000\n" {
		t.Fatal(s[0].Header, string(s[0].Body))
	}
	if s[1].Method != "PUT" || s[1].Header.Get("Content-Type") != "audio/x-wav" || string(s[1].Body) != "RIFF" {
		t.Fatal(s[1].Method, s[1].Header)
	}
}

func TestDo(t *testing.T) {
	f := newFake(t, jsonAnswer(200, map[string]any{"calls": []any{}}))
	c, _ := newClient(t, f, nil)
	r, err := c.Do(ctx, "get_calls", nil, nil, Query{"domain": "d"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(map[string]any)["calls"]; !ok || f.requests()[0].URI != "/v1/calls?domain=d" {
		t.Fatal(r)
	}
	if _, err := c.Do(ctx, "no_such_op", nil, nil, nil); err == nil {
		t.Fatal("unknown operation accepted")
	}
}

func TestProblem(t *testing.T) {
	f := newFake(t, problem(404, "call_not_found", "no such call"), raw(500, "<html>oops</html>"))
	c, _ := newClient(t, f, nil)
	_, err := c.Calls.Get(ctx, "nope")
	var e *APIError
	if !errors.As(err, &e) || e.Status != 404 || e.Code != CodeCallNotFound || e.Detail != "no such call" {
		t.Fatal(err)
	}
	if !e.HasCode("x", "call_not_found") || ErrorCode(err) != "call_not_found" {
		t.Fatal("HasCode")
	}
	_, err = c.Node.Health(ctx)
	if ErrorCode(err) != "http_500" {
		t.Fatal(err)
	}
}

func TestRetries(t *testing.T) {
	t.Run("get retried", func(t *testing.T) {
		f := newFake(t, problem(502, "x", ""), hangUp, jsonAnswer(200, map[string]any{"calls": []any{}}))
		// No kept-alive connections: net/http would itself resend a GET whose reused connection dropped.
		c, waits := newClient(t, f, func(cfg *Config) {
			cfg.HTTPClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		})
		if _, err := c.Calls.List(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if len(f.requests()) != 3 || len(*waits) != 2 {
			t.Fatal(len(f.requests()), *waits)
		}
	})
	t.Run("post never retried", func(t *testing.T) {
		f := newFake(t, problem(502, "x", ""), hangUp)
		c, _ := newClient(t, f, nil)
		if _, err := c.Calls.Originate(ctx, map[string]any{"to": "2"}); ErrorCode(err) != "x" {
			t.Fatal(err)
		}
		_, err := c.Calls.Hangup(ctx, "c1", nil)
		var ne *NetworkError
		if !errors.As(err, &ne) {
			t.Fatal(err)
		}
		if len(f.requests()) != 2 {
			t.Fatal(len(f.requests()))
		}
	})
	t.Run("503 only with Retry-After", func(t *testing.T) {
		f := newFake(t, problem(503, "unavailable", ""))
		c, _ := newClient(t, f, nil)
		if _, err := c.Node.Health(ctx); ErrorCode(err) != "unavailable" || len(f.requests()) != 1 {
			t.Fatal(err)
		}
		busy := problem(503, "unavailable", "", "Retry-After", "2")
		f2 := newFake(t, busy, busy, busy)
		c2, waits := newClient(t, f2, nil)
		if _, err := c2.Calls.List(ctx, nil); ErrorCode(err) != "unavailable" {
			t.Fatal(err)
		}
		if len(f2.requests()) != 3 || len(*waits) != 2 || (*waits)[0] != 2*time.Second || (*waits)[1] != 2*time.Second {
			t.Fatal(len(f2.requests()), *waits)
		}
	})
	t.Run("429 and retry options", func(t *testing.T) {
		f := newFake(t, problem(429, "rate_limited", ""), problem(429, "rate_limited", ""), problem(429, "rate_limited", ""))
		c, _ := newClient(t, f, func(cfg *Config) { cfg.MaxRetries = -1 })
		if _, err := c.Calls.List(ctx, nil); ErrorCode(err) != "rate_limited" || len(f.requests()) != 1 {
			t.Fatal(err)
		}
		if _, err := c.Calls.List(ctx, nil, WithRetries(1)); err == nil || len(f.requests()) != 3 {
			t.Fatal(len(f.requests()))
		}
	})
}

func TestTimeout(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	slow := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}
	f := newFake(t, slow)
	c, _ := newClient(t, f, func(cfg *Config) { cfg.MaxRetries = -1 })
	_, err := c.Node.Health(ctx, WithTimeout(50*time.Millisecond))
	var ne *NetworkError
	if !errors.As(err, &ne) || !ne.Timeout {
		t.Fatal(err)
	}
}

func TestDownloads(t *testing.T) {
	f := newFake(t,
		raw(206, "RIFF", "Content-Type", "audio/wav", "ETag", `"abc"`, "Content-Range", "bytes 0-3/100",
			"Content-Disposition", `attachment; filename="rec-1.wav"`),
		func(w http.ResponseWriter, r *http.Request) { w.Header().Set("ETag", `"abc"`); w.WriteHeader(304) },
		raw(200, "WAVDATA"),
		// Several ranges: the server ignores them and sends the whole file.
		raw(200, "WHOLE"))
	c, _ := newClient(t, f, nil)
	d, err := c.Recordings.Audio(ctx, "rec-1", WithRange("bytes=0-3"), WithIfRange(`"abc"`), WithIfNoneMatch(`"old"`))
	if err != nil {
		t.Fatal(err)
	}
	h := f.requests()[0].Header
	if h.Get("Range") != "bytes=0-3" || h.Get("If-Range") != `"abc"` || h.Get("If-None-Match") != `"old"` {
		t.Fatal(h)
	}
	b, _ := d.Bytes()
	if !d.Partial() || d.ETag != `"abc"` || d.ContentRange != "bytes 0-3/100" || d.ContentLength != 4 ||
		d.Filename != "rec-1.wav" || string(b) != "RIFF" {
		t.Fatalf("%+v %q", d, b)
	}
	d, err = c.Recordings.File(ctx, "rec-1", WithIfNoneMatch(`"abc"`))
	if err != nil || !d.NotModified() || d.ETag != `"abc"` {
		t.Fatal(d, err)
	}
	path := filepath.Join(t.TempDir(), "keep.wav")
	os.WriteFile(path, []byte("OLD"), 0o600)
	if err := d.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "OLD" {
		t.Fatal("a 304 overwrote the file")
	}
	d, err = c.Recordings.File(ctx, "rec-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "WAVDATA" {
		t.Fatal(string(b))
	}
	d, err = c.Recordings.Audio(ctx, "rec-1", WithRange("bytes=0-1,5-6"))
	if err != nil || d.Status != 200 || d.Partial() {
		t.Fatal(d, err)
	}
	var sb strings.Builder
	if _, err := d.WriteTo(&sb); err != nil || sb.String() != "WHOLE" {
		t.Fatal(sb.String(), err)
	}
}

func TestDownloadStreams(t *testing.T) {
	// The body is read as it arrives: the first chunk is there before the server finishes.
	next := make(chan struct{})
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "audio/wav")
		io.WriteString(w, "part1\n")
		w.(http.Flusher).Flush()
		<-next
		io.WriteString(w, "part2\n")
	})
	c, _ := newClient(t, f, nil)
	d, err := c.Recordings.Audio(ctx, "r", WithTimeout(5*time.Second))
	if err != nil {
		close(next)
		t.Fatal(err)
	}
	defer d.Close()
	br := bufio.NewReader(d.Body)
	line, _ := br.ReadString('\n')
	close(next)
	rest, _ := io.ReadAll(br)
	if line != "part1\n" || string(rest) != "part2\n" {
		t.Fatal(line, string(rest))
	}
}

type vectorFile struct {
	Webhook []struct {
		Secret string `json:"secret"`
		T      int64  `json:"t"`
		Body   string `json:"body"`
		Header string `json:"header"`
	} `json:"webhook"`
	AppHandshake struct {
		Secret  string `json:"secret"`
		T       int64  `json:"t"`
		Session string `json:"session"`
		Header  string `json:"header"`
	} `json:"app_handshake"`
	Digest map[string]string `json:"digest"`
}

func vectors(t *testing.T) vectorFile {
	b, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDigestVectors(t *testing.T) {
	v := vectors(t).Digest
	for alg, want := range map[string]string{"MD5": v["md5"], "SHA-256": v["sha256"]} {
		got := DigestResponse(alg, v["username"], v["password"], v["realm"], v["method"], v["uri"], v["nonce"],
			v["nc"], v["cnonce"], v["qop"])
		if got != want {
			t.Fatalf("%s: %s != %s", alg, got, want)
		}
	}
}

func digestChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("WWW-Authenticate", `Digest realm="pbx.example.com", nonce="abc123", algorithm=SHA-256, qop="auth"`)
	w.Header().Add("WWW-Authenticate", `Digest realm="pbx.example.com", nonce="abc123", algorithm=MD5, qop="auth"`)
	problem(401, "unauthorized", "")(w, r)
}

func sha(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }

func TestDigestLogin(t *testing.T) {
	f := newFake(t, digestChallenge, jsonAnswer(200, map[string]any{"dnd": false}), jsonAnswer(200, map[string]any{}))
	c, _ := newClient(t, f, func(cfg *Config) { cfg.APIKey = ""; cfg.Digest = &DigestAuth{"101", "secret-pass"} })
	if _, err := c.Me.Features(ctx, "pbx.example.com"); err != nil {
		t.Fatal(err)
	}
	s := f.requests()
	if s[0].Header.Get("Authorization") != "" {
		t.Fatal("first try carried credentials")
	}
	p := parseChallenges(s[1].Header.Get("Authorization"))[0].params
	if p["algorithm"] != "SHA-256" || p["uri"] != "/v1/me/pbx.example.com/features" || p["nc"] != "00000001" {
		t.Fatal(p)
	}
	want := sha(sha("101:pbx.example.com:secret-pass") + ":abc123:" + p["nc"] + ":" + p["cnonce"] + ":auth:" + sha("GET:"+p["uri"]))
	if p["response"] != want {
		t.Fatal("digest response")
	}
	if _, err := c.Me.Calls(ctx, "pbx.example.com", Query{"limit": 5}); err != nil {
		t.Fatal(err)
	}
	p2 := parseChallenges(f.requests()[2].Header.Get("Authorization"))[0].params
	if p2["uri"] != "/v1/me/pbx.example.com/calls?limit=5" || p2["nc"] != "00000002" {
		t.Fatal(p2)
	}
}

func TestDigestWrongPassword(t *testing.T) {
	f := newFake(t, digestChallenge, digestChallenge)
	c, _ := newClient(t, f, func(cfg *Config) { cfg.APIKey = ""; cfg.Digest = &DigestAuth{"101", "wrong"} })
	_, err := c.Me.Features(ctx, "d")
	var e *APIError
	if !errors.As(err, &e) || e.Status != 401 || len(f.requests()) != 2 {
		t.Fatal(err, len(f.requests()))
	}
}

// Every row of operations.tsv has a method that sends the operation's method and path.
func TestEveryOperation(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "operations.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	f := newFake(t)
	c, _ := newClient(t, f, nil)
	param := regexp.MustCompile(`\{[^}]+\}`)
	rows := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		rows++
		op := Operations[cols[0]]
		if op == nil {
			t.Fatalf("%s: not in Operations", cols[0])
		}
		n := len(f.requests())
		svc := reflect.ValueOf(c.Resources).FieldByNameFunc(func(name string) bool { return strings.EqualFold(name, cols[1]) })
		if !svc.IsValid() {
			t.Fatalf("%s: no group %s", op.ID, cols[1])
		}
		var m reflect.Value
		for i := 0; i < svc.NumMethod(); i++ {
			if strings.EqualFold(svc.Type().Method(i).Name, cols[2]) {
				m = svc.Method(i)
			}
		}
		if !m.IsValid() {
			t.Fatalf("%s: no method %s.%s", op.ID, cols[1], cols[2])
		}
		args := []reflect.Value{reflect.ValueOf(ctx)}
		for i := range param.FindAllString(op.Path, -1) {
			args = append(args, reflect.ValueOf(fmt.Sprintf("p%d", i)))
		}
		for len(args) < m.Type().NumIn()-1 { // body and query
			switch m.Type().In(len(args)) {
			case reflect.TypeOf(Query{}):
				args = append(args, reflect.ValueOf(Query{}))
			case reflect.TypeOf((*io.Reader)(nil)).Elem():
				args = append(args, reflect.ValueOf(strings.NewReader("x")))
			default:
				args = append(args, reflect.ValueOf(map[string]any{"a": 1}))
			}
		}
		out := m.Call(args)
		if err, _ := out[1].Interface().(error); err != nil && op.Response == "json" {
			t.Fatalf("%s: %v", op.ID, err)
		}
		if d, ok := out[0].Interface().(*Download); ok && d != nil {
			d.Close()
		}
		s := f.requests()[n]
		want := param.ReplaceAllString(op.Path, "pX")
		if !op.Root {
			want = "/v1" + want
		}
		got := regexp.MustCompile(`\bp\d+\b`).ReplaceAllString(strings.SplitN(s.URI, "?", 2)[0], "pX")
		if s.Method != op.Method || got != want {
			t.Fatalf("%s: %s %s, want %s %s", op.ID, s.Method, got, op.Method, want)
		}
	}
	if rows != len(Operations) {
		t.Fatalf("%d rows, %d operations", rows, len(Operations))
	}
}
