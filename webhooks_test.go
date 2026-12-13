// SPDX-License-Identifier: MIT

package pulse9

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"
)

func at(t int64) VerifyOption { return WithNow(time.Unix(t, 0)) }

func TestWebhookServerVectors(t *testing.T) {
	for _, v := range vectors(t).Webhook {
		if got := SignWebhook(v.Secret, v.T, []byte(v.Body)); got != v.Header {
			t.Fatalf("sign: %s != %s", got, v.Header)
		}
		if !VerifyWebhookSignature(v.Secret, v.Header, []byte(v.Body), at(v.T+10)) {
			t.Fatal("vector refused")
		}
		if !VerifyWebhookSignature("  "+v.Secret+"\n", v.Header, []byte(v.Body), at(v.T)) {
			t.Fatal("surrounding whitespace of the secret counted")
		}
	}
}

func TestWebhookRefusals(t *testing.T) {
	v := vectors(t).Webhook[1]
	body := []byte(v.Body)
	cases := []struct {
		name   string
		secret string
		header string
		body   []byte
		opts   []VerifyOption
		want   bool
	}{
		{"changed body", v.Secret, v.Header, append(append([]byte(nil), body...), ' '), []VerifyOption{at(v.T)}, false},
		{"other secret", "other-secret-0123456789abcdef", v.Header, body, []VerifyOption{at(v.T)}, false},
		{"too old", v.Secret, v.Header, body, []VerifyOption{at(v.T + 301)}, false},
		{"future", v.Secret, v.Header, body, []VerifyOption{at(v.T - 301)}, false},
		{"wider tolerance", v.Secret, v.Header, body, []VerifyOption{at(v.T + 1000), WithTolerance(2000 * time.Second)}, true},
		{"garbage", v.Secret, "garbage", body, nil, false},
		{"missing", v.Secret, "", body, nil, false},
		// Review 8.240: an empty secret never verifies, even a body signed with it; a non-ASCII digit
		// in t is refused.
		{"empty secret", "", SignWebhook("", v.T, body), body, []VerifyOption{at(v.T)}, false},
		{"blank secret", "  \n", SignWebhook("", v.T, body), body, []VerifyOption{at(v.T)}, false},
		{"non-ascii t", v.Secret, "t=²,v1=00", body, nil, false},
	}
	for _, c := range cases {
		if got := VerifyWebhookSignature(c.secret, c.header, c.body, c.opts...); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestConstructEvents(t *testing.T) {
	body, _ := json.Marshal(map[string]any{"events": []any{
		map[string]any{"event_id": "e1", "type": "recording.ready", "call_id": "c1", "ts": 1700000000123,
			"data": map[string]any{"id": "r1", "sha256": "ab"}},
		map[string]any{"event_id": "e2", "type": "something.new", "ts": 1, "data": nil}}})
	secret := "example-webhook-secret-0123456789"
	events, err := ConstructEvents(secret, SignWebhook(secret, 1700000000, body), body, at(1700000000))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Type != EventRecordingReady || events[1].Type != "something.new" {
		t.Fatal(events)
	}
	e := events[0]
	if e.Data["sha256"] != "ab" || e.CallID != "c1" || e.TS != 1700000000123 || !e.Known() {
		t.Fatalf("%+v", e)
	}
	typed, err := e.TypedData()
	if err != nil {
		t.Fatal(err)
	}
	rd, ok := typed.(*RecordingReadyData)
	if !ok || rd.Sha256 == nil || *rd.Sha256 != "ab" {
		t.Fatalf("%T %+v", typed, typed)
	}
	if len(events[1].Data) != 0 || events[1].Known() {
		t.Fatal(events[1])
	}
	if d, _ := events[1].TypedData(); !reflect.DeepEqual(d, map[string]any{}) {
		t.Fatal(d)
	}
	bad := append(append([]byte(nil), body...), ' ')
	if _, err := ConstructEvents(secret, SignWebhook(secret, 1700000000, body), bad, at(1700000000)); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	if _, err := ParseEvents([]byte(`{"nope":1}`)); err == nil {
		t.Fatal("a body without events parsed")
	}
	found := false
	for _, x := range EventTypes {
		found = found || x == "call.cdr"
	}
	if !found || len(ErrorCodes) == 0 {
		t.Fatal("catalogue")
	}
}

func TestDeduper(t *testing.T) {
	d := NewEventDeduper(2)
	var got []bool
	for _, id := range []string{"a", "a", "b", "c", "a"} {
		got = append(got, d.Seen(id))
	}
	if !reflect.DeepEqual(got, []bool{false, true, false, false, false}) {
		t.Fatal(got)
	}
}

func TestAppHandshake(t *testing.T) {
	v := vectors(t).AppHandshake
	h := http.Header{}
	h.Set("X-Pulse9-Session", v.Session)
	h.Set("X-Pulse9-Signature", v.Header)
	if s, ok := VerifyAppHandshake(v.Secret, h, at(v.T+5)); !ok || s != v.Session {
		t.Fatal(s, ok)
	}
	other := h.Clone()
	other.Set("X-Pulse9-Session", "s-43")
	if _, ok := VerifyAppHandshake(v.Secret, other, at(v.T)); ok {
		t.Fatal("another session accepted")
	}
	// Review 8.240: an empty secret refuses even a handshake signed with the empty key.
	m := hmac.New(sha256.New, nil)
	fmt.Fprintf(m, "%d.s", v.T)
	forged := http.Header{}
	forged.Set("X-Pulse9-Session", "s")
	forged.Set("X-Pulse9-Signature", fmt.Sprintf("t=%d,v1=%s", v.T, hex.EncodeToString(m.Sum(nil))))
	if _, ok := VerifyAppHandshake("", forged, at(v.T)); ok {
		t.Fatal("empty secret accepted")
	}
	if _, ok := VerifyAppHandshake(v.Secret, h, at(v.T+400)); ok {
		t.Fatal("old handshake accepted")
	}
	unsigned := http.Header{}
	unsigned.Set("X-Pulse9-Session", v.Session)
	if _, ok := VerifyAppHandshake(v.Secret, unsigned, at(v.T)); ok {
		t.Fatal("unsigned handshake accepted")
	}
	if s, ok := AppHandshakeSession(unsigned); !ok || s != v.Session {
		t.Fatal(s)
	}
}

// fakeConn is an AppConn: the test pushes Pulse9's messages and reads what the session sent.
type fakeConn struct {
	inbox chan []byte
	mu    sync.Mutex
	out   []map[string]any
	sent  chan map[string]any
}

func newFakeConn() *fakeConn {
	return &fakeConn{inbox: make(chan []byte, 16), sent: make(chan map[string]any, 16)}
}

func (f *fakeConn) Read(ctx context.Context) ([]byte, error) {
	select {
	case m, ok := <-f.inbox:
		if !ok {
			return nil, errors.New("closed")
		}
		return m, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeConn) Write(ctx context.Context, msg []byte) error {
	var m map[string]any
	if err := json.Unmarshal(msg, &m); err != nil {
		return err
	}
	f.mu.Lock()
	f.out = append(f.out, m)
	f.mu.Unlock()
	f.sent <- m
	return nil
}

func (f *fakeConn) push(m map[string]any) {
	b, _ := json.Marshal(m)
	f.inbox <- b
}

// replyTo answers the next command the session sends.
func (f *fakeConn) replyTo(reply func(cmd map[string]any) []map[string]any) {
	go func() {
		cmd := <-f.sent
		for _, r := range reply(cmd) {
			f.push(r)
		}
	}()
}

func TestAppSession(t *testing.T) {
	c := newFakeConn()
	s := NewAppSession(c)
	s.CommandTimeout = 2 * time.Second
	defer s.Close()
	c.push(map[string]any{"event": "start", "session_id": "s-1", "call_id": "sip-1", "from": "101", "to": "500",
		"domain": "pbx.example.com", "answered": true})
	start, err := s.Started(ctx)
	if err != nil || start.String("domain") != "pbx.example.com" || !start.Bool("answered") {
		t.Fatal(start, err)
	}
	var mu sync.Mutex
	var keys []string
	s.On("dtmf", func(e AppEvent) { mu.Lock(); keys = append(keys, e.String("digit")); mu.Unlock() })

	c.replyTo(func(cmd map[string]any) []map[string]any {
		return []map[string]any{{"event": "ack", "id": cmd["id"], "command": cmd["command"]}}
	})
	ack, err := s.Play(ctx, "welcome")
	if err != nil || ack.Event() != "ack" {
		t.Fatal(ack, err)
	}
	if !reflect.DeepEqual(c.out[0], map[string]any{"command": "play", "id": "c1", "sound": "welcome"}) {
		t.Fatal(c.out[0])
	}

	c.replyTo(func(cmd map[string]any) []map[string]any {
		return []map[string]any{{"event": "error", "id": cmd["id"], "command": "dial", "reason": "busy"}}
	})
	_, err = s.Dial(ctx, "102", DialOptions{Timeout: 30})
	var ce *AppCommandError
	if !errors.As(err, &ce) || ce.Reason != "busy" {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.out[1], map[string]any{"command": "dial", "id": "c2", "to": "102", "timeout": float64(30)}) {
		t.Fatal(c.out[1])
	}

	c.replyTo(func(cmd map[string]any) []map[string]any {
		return []map[string]any{{"event": "ack", "id": cmd["id"], "command": "collect"}, {"event": "dtmf", "digit": "4"},
			{"event": "collect.done", "id": cmd["id"], "digits": "42", "reason": "terminator"}}
	})
	got, err := s.CollectDigits(ctx, CollectOptions{Max: 4, Terminators: "#"})
	if err != nil || got != (Digits{"42", "terminator"}) {
		t.Fatal(got, err)
	}
	if !reflect.DeepEqual(c.out[2], map[string]any{"command": "collect", "id": "c3", "max": float64(4), "terminators": "#"}) {
		t.Fatal(c.out[2])
	}
	mu.Lock()
	if !reflect.DeepEqual(keys, []string{"4"}) {
		t.Fatal(keys)
	}
	mu.Unlock()

	c.push(map[string]any{"event": "end", "session_id": "s-1", "reason": "hangup"})
	end, err := s.Ended(ctx)
	if err != nil || end.String("reason") != "hangup" {
		t.Fatal(end, err)
	}
	if _, err := s.Play(ctx, "x"); !errors.Is(err, ErrAppSessionEnded) {
		t.Fatal(err)
	}
}

func TestAppSessionClosedWithoutStart(t *testing.T) {
	c := newFakeConn()
	s := NewAppSession(c)
	close(c.inbox)
	end, err := s.Ended(ctx)
	if err != nil || end.String("reason") != "closed" {
		t.Fatal(end, err)
	}
	if _, err := s.Started(ctx); !errors.Is(err, ErrAppSessionEnded) {
		t.Fatal(err)
	}
}

func TestAppSessionCommandTimeout(t *testing.T) {
	c := newFakeConn()
	s := NewAppSession(c)
	s.CommandTimeout = 30 * time.Millisecond
	defer s.Close()
	if _, err := s.Ping(ctx); err == nil {
		t.Fatal("no timeout")
	}
}
