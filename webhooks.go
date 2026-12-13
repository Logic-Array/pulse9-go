// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

// Webhook receiver helpers. Pulse9 POSTs {"events":[...]} (up to 100, in order) with
//
//	X-Pulse9-Events: <count>
//	X-Pulse9-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
//
// (server/api/webhooks.cpp). Verify over the RAW body bytes, before parsing. Delivery is
// at-least-once: drop duplicates by EventID (EventDeduper).

import (
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// VerifyOption changes a signature check.
type VerifyOption func(*verifyOptions)

type verifyOptions struct {
	tolerance time.Duration
	now       time.Time
}

// WithTolerance sets how old (or how far in the future) t may be; default 5 minutes.
func WithTolerance(d time.Duration) VerifyOption { return func(o *verifyOptions) { o.tolerance = d } }

// WithNow sets the clock for the age check (tests).
func WithNow(t time.Time) VerifyOption { return func(o *verifyOptions) { o.now = t } }

func verifyOpts(opts []VerifyOption) verifyOptions {
	o := verifyOptions{tolerance: 300 * time.Second}
	for _, f := range opts {
		f(&o)
	}
	if o.now.IsZero() {
		o.now = time.Now()
	}
	return o
}

func hmacHex(secret string, parts ...[]byte) string {
	m := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	for _, p := range parts {
		m.Write(p)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// SignWebhook signs a body the way Pulse9 does (to test your receiver).
func SignWebhook(secret string, t int64, body []byte) string {
	ts := strconv.FormatInt(t, 10)
	return "t=" + ts + ",v1=" + hmacHex(secret, []byte(ts), []byte("."), body)
}

// parseSignature splits "t=<unix s>,v1=<hex>[,v1=...]"; ok is false without a valid t or any v1.
func parseSignature(h string) (t int64, v1 []string, ok bool) {
	haveT := false
	for _, part := range strings.Split(h, ",") {
		k, v, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "t":
			if v == "" || strings.Trim(v, "0123456789") != "" {
				continue
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			t, haveT = n, true
		case "v1":
			v1 = append(v1, strings.ToLower(v))
		}
	}
	return t, v1, haveT && len(v1) > 0
}

func freshAndSigned(secret, header string, payload func(ts string) [][]byte, o verifyOptions) bool {
	if header == "" || strings.TrimSpace(secret) == "" {
		return false // (an empty secret would let anyone sign: refused, never "verified")
	}
	t, v1, ok := parseSignature(header)
	if !ok {
		return false
	}
	age := math.Abs(float64(o.now.Unix() - t))
	if age > o.tolerance.Seconds() {
		return false // too old (a replay) or from the future
	}
	want := []byte(hmacHex(secret, payload(strconv.FormatInt(t, 10))...))
	for _, v := range v1 {
		if subtle.ConstantTimeCompare(want, []byte(v)) == 1 {
			return true
		}
	}
	return false
}

// VerifyWebhookSignature checks X-Pulse9-Signature over the raw body and the age of t. secret is
// the text of --webhook-secret-file (surrounding whitespace ignored, as the server does).
func VerifyWebhookSignature(secret, header string, rawBody []byte, opts ...VerifyOption) bool {
	return freshAndSigned(secret, header, func(ts string) [][]byte {
		return [][]byte{[]byte(ts), []byte("."), rawBody}
	}, verifyOpts(opts))
}

// Event is one webhook event. Data holds the type's fields (see the <Type>Data structs and
// TypedData); new types and fields may appear.
type Event struct {
	EventID  string
	Type     string
	TS       int64 // unix milliseconds
	CallID   string
	TenantID string
	Data     map[string]any
	// Raw is the event as sent.
	Raw json.RawMessage
}

// Known reports whether this SDK version knows the type (new types may appear: ignore or log them).
func (e *Event) Known() bool { return newEventData(e.Type) != nil }

// DecodeData decodes the event's data into v (a pointer to a struct or map).
func (e *Event) DecodeData(v any) error {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(e.Raw, &env); err != nil {
		return err
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	return json.Unmarshal(env.Data, v)
}

// TypedData returns the data as a pointer to the struct of a known type (*CallCdrData,
// *RecordingReadyData ...), or the Data map for a type this SDK does not know.
func (e *Event) TypedData() (any, error) {
	v := newEventData(e.Type)
	if v == nil {
		return e.Data, nil
	}
	if err := e.DecodeData(v); err != nil {
		return nil, fmt.Errorf("pulse9: event %s (%s): %w", e.EventID, e.Type, err)
	}
	return v, nil
}

// ParseEvents parses a webhook body (no signature check).
func ParseEvents(rawBody []byte) ([]Event, error) {
	var doc struct {
		Events *[]json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(rawBody, &doc); err != nil {
		return nil, fmt.Errorf("pulse9: not a Pulse9 event batch: %w", err)
	}
	if doc.Events == nil {
		return nil, errors.New(`pulse9: not a Pulse9 event batch: no "events" array`)
	}
	out := make([]Event, 0, len(*doc.Events))
	for _, raw := range *doc.Events {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil || m == nil {
			return nil, errors.New("pulse9: not a Pulse9 event: not an object")
		}
		e := Event{Raw: append(json.RawMessage(nil), raw...)}
		var ok1, ok2 bool
		e.EventID, ok1 = m["event_id"].(string)
		e.Type, ok2 = m["type"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("pulse9: not a Pulse9 event: no type / event_id")
		}
		if f, ok := m["ts"].(float64); ok {
			e.TS = int64(f)
		}
		e.CallID, _ = m["call_id"].(string)
		e.TenantID, _ = m["tenant_id"].(string)
		if d, ok := m["data"].(map[string]any); ok {
			e.Data = d
		} else {
			e.Data = map[string]any{}
		}
		out = append(out, e)
	}
	return out, nil
}

// ConstructEvents verifies, then parses; the error is ErrSignature when the signature is missing,
// wrong or too old.
func ConstructEvents(secret, header string, rawBody []byte, opts ...VerifyOption) ([]Event, error) {
	if !VerifyWebhookSignature(secret, header, rawBody, opts...) {
		return nil, ErrSignature
	}
	return ParseEvents(rawBody)
}

// EventDeduper remembers the last Size event ids: if dedup.Seen(e.EventID) { continue }. It is safe
// for concurrent use.
type EventDeduper struct {
	size  int
	mu    sync.Mutex
	order *list.List
	ids   map[string]*list.Element
}

// NewEventDeduper remembers up to size ids (default 10000 when size <= 0).
func NewEventDeduper(size int) *EventDeduper {
	if size <= 0 {
		size = 10000
	}
	return &EventDeduper{size: size, order: list.New(), ids: map[string]*list.Element{}}
}

// Seen reports whether id was seen before, and remembers it.
func (d *EventDeduper) Seen(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.ids[id]; ok {
		return true
	}
	d.ids[id] = d.order.PushBack(id)
	if d.order.Len() > d.size {
		first := d.order.Front()
		d.order.Remove(first)
		delete(d.ids, first.Value.(string))
	}
	return false
}
