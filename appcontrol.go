// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

// App control (Control API spec, "App control over a WebSocket"). Pulse9 dials OUT to your
// application's ws:// / wss:// URL (IVR action `app <url>`, or POST /v1/calls with "to":"app:<url>")
// and the application drives the call with JSON commands. The opening handshake carries
//
//	X-Pulse9-Session: <session id>
//	X-Pulse9-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<session id>")>
//
// (the signature only with --app-secret-file). VerifyAppHandshake checks it; AppSession wraps one
// accepted socket of any WebSocket library through the small AppConn interface.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// VerifyAppHandshake checks the opening handshake of an app-control WebSocket. It returns the
// session id and true when the signature is good; otherwise refuse the upgrade (401). An empty
// secret refuses every handshake (use AppHandshakeSession when Pulse9 runs without
// --app-secret-file).
func VerifyAppHandshake(secret string, h http.Header, opts ...VerifyOption) (string, bool) {
	session := h.Get("X-Pulse9-Session")
	if session == "" {
		return "", false
	}
	ok := freshAndSigned(secret, h.Get("X-Pulse9-Signature"), func(ts string) [][]byte {
		return [][]byte{[]byte(ts + "." + session)}
	}, verifyOpts(opts))
	if !ok {
		return "", false
	}
	return session, true
}

// AppHandshakeSession returns the session id of an unsigned handshake (Pulse9 without
// --app-secret-file): anyone who can reach your application can open a session, so prefer a secret.
func AppHandshakeSession(h http.Header) (string, bool) {
	s := h.Get("X-Pulse9-Session")
	return s, s != ""
}

// AppConn is one accepted WebSocket: Read returns the next text message, Write sends one. Wrap the
// connection of your WebSocket library (github.com/coder/websocket, gorilla/websocket ...) in it;
// see the README. Read must return an error once the socket is closed.
type AppConn interface {
	Read(ctx context.Context) ([]byte, error)
	Write(ctx context.Context, msg []byte) error
}

// AppEvent is a message from Pulse9: {"event": "...", ...}.
type AppEvent map[string]any

// Event is the message's "event" (start, ack, error, dtmf, collect.done, end ...).
func (e AppEvent) Event() string { return e.String("event") }

// ID is the command id the message answers, or "".
func (e AppEvent) ID() string { return e.String("id") }

// String returns a field as a string ("" when absent; numbers and booleans formatted).
func (e AppEvent) String(key string) string {
	switch v := e[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// Bool returns a boolean field (false when absent).
func (e AppEvent) Bool(key string) bool { b, _ := e[key].(bool); return b }

// AppCommandError: Pulse9 refused a command ({"event":"error","reason"}: busy, not_dialing,
// rate_limited ...).
type AppCommandError struct {
	Command string
	Reason  string
	Reply   AppEvent
}

func (e *AppCommandError) Error() string {
	return fmt.Sprintf("pulse9: app command %s refused: %s", e.Command, e.Reason)
}

// ErrAppSessionEnded: the session is over (end message or closed socket).
var ErrAppSessionEnded = errors.New("pulse9: the app session ended")

type appWaiter struct {
	event string
	id    string
	ch    chan AppEvent
}

// AppSession is one call under app control:
//
//	s := pulse9.NewAppSession(conn)
//	start, err := s.Started(ctx)           // {"event":"start","session_id","call_id","from","to","domain","answered"}
//	_, err = s.Play(ctx, "welcome")
//	got, err := s.CollectDigits(ctx, pulse9.CollectOptions{Max: 4})
//	_, err = s.Transfer(ctx, "queue:sales")
//	end, err := s.Ended(ctx)               // {"event":"end","reason": ...}
//
// Methods are safe for concurrent use; listeners (On) run on the reader goroutine.
type AppSession struct {
	// CommandTimeout bounds the wait for an ack (default 10 s); set it before the first command.
	CommandTimeout time.Duration

	conn      AppConn
	once      sync.Once
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	seq       int
	pending   map[string]chan AppEvent
	waiters   []*appWaiter
	listeners map[string][]*func(AppEvent)
	start     AppEvent
	end       AppEvent
	startedCh chan struct{}
	endedCh   chan struct{}
}

// NewAppSession wraps an accepted app-control socket. The reader starts with the first call.
func NewAppSession(conn AppConn) *AppSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &AppSession{
		CommandTimeout: 10 * time.Second,
		conn:           conn,
		ctx:            ctx,
		cancel:         cancel,
		pending:        map[string]chan AppEvent{},
		listeners:      map[string][]*func(AppEvent){},
		startedCh:      make(chan struct{}),
		endedCh:        make(chan struct{}),
	}
}

func (s *AppSession) ensure() {
	s.once.Do(func() {
		go func() {
			for {
				msg, err := s.conn.Read(s.ctx)
				if err != nil {
					s.finish(AppEvent{"event": "end", "reason": "closed"})
					return
				}
				s.Feed(msg)
				s.mu.Lock()
				over := s.end != nil
				s.mu.Unlock()
				if over {
					return
				}
			}
		}()
	})
}

// Close stops the reader (it does not close the socket).
func (s *AppSession) Close() { s.cancel() }

// Feed hands one message to the session (the reader does this; call it yourself for other wiring).
func (s *AppSession) Feed(raw []byte) {
	var msg AppEvent
	if json.Unmarshal(raw, &msg) != nil || msg == nil {
		return
	}
	ev, ok := msg["event"].(string)
	if !ok {
		return
	}
	s.mu.Lock()
	if ev == "start" && s.start == nil {
		s.start = msg
		close(s.startedCh)
	}
	if id, ok := msg["id"].(string); ok && (ev == "ack" || ev == "error" || ev == "pong") {
		if ch, ok := s.pending[id]; ok {
			delete(s.pending, id)
			ch <- msg
		}
	}
	kept := s.waiters[:0]
	for _, w := range s.waiters {
		if w.event == ev && (w.id == "" || w.id == msg.ID()) {
			w.ch <- msg
		} else {
			kept = append(kept, w)
		}
	}
	s.waiters = kept
	var fns []func(AppEvent)
	for _, key := range []string{ev, "*"} {
		for _, f := range s.listeners[key] {
			fns = append(fns, *f)
		}
	}
	s.mu.Unlock()
	for _, f := range fns {
		f(msg)
	}
	if ev == "end" {
		s.finish(msg)
	}
}

func (s *AppSession) finish(msg AppEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end != nil {
		return
	}
	s.end = msg
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	for _, w := range s.waiters {
		close(w.ch)
	}
	s.waiters = nil
	close(s.endedCh)
}

func (s *AppSession) endedErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end == nil {
		return ErrAppSessionEnded
	}
	return fmt.Errorf("%w (%s)", ErrAppSessionEnded, s.end.String("reason"))
}

// Started waits for the start message.
func (s *AppSession) Started(ctx context.Context) (AppEvent, error) {
	s.ensure()
	select {
	case <-s.startedCh:
		return s.start, nil
	case <-s.endedCh:
		select {
		case <-s.startedCh:
			return s.start, nil
		default:
		}
		return nil, s.endedErr()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Ended waits for the end of the session: the end message, or {"event":"end","reason":"closed"}.
func (s *AppSession) Ended(ctx context.Context) (AppEvent, error) {
	s.ensure()
	select {
	case <-s.endedCh:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.end, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// On calls fn for each message of the event ("dtmf", "play.finished" ...; "*": all). It returns
// a function that removes the listener.
func (s *AppSession) On(event string, fn func(AppEvent)) func() {
	p := &fn
	s.mu.Lock()
	s.listeners[event] = append(s.listeners[event], p)
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		l := s.listeners[event]
		for i, x := range l {
			if x == p {
				s.listeners[event] = append(l[:i:i], l[i+1:]...)
				return
			}
		}
	}
}

func (s *AppSession) addWaiter(event, id string) (*appWaiter, error) {
	s.ensure()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end != nil {
		return nil, ErrAppSessionEnded
	}
	w := &appWaiter{event: event, id: id, ch: make(chan AppEvent, 1)}
	s.waiters = append(s.waiters, w)
	return w, nil
}

func (s *AppSession) dropWaiter(w *appWaiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.waiters {
		if x == w {
			s.waiters = append(s.waiters[:i:i], s.waiters[i+1:]...)
			return
		}
	}
}

func (s *AppSession) await(ctx context.Context, w *appWaiter) (AppEvent, error) {
	select {
	case m, ok := <-w.ch:
		if !ok {
			return nil, s.endedErr()
		}
		return m, nil
	case <-ctx.Done():
		s.dropWaiter(w)
		return nil, ctx.Err()
	}
}

// Next waits for the next message of the event (with id != "": the one of that command).
func (s *AppSession) Next(ctx context.Context, event, id string) (AppEvent, error) {
	w, err := s.addWaiter(event, id)
	if err != nil {
		return nil, err
	}
	return s.await(ctx, w)
}

func (s *AppSession) nextID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	return "c" + strconv.Itoa(s.seq)
}

// Command sends {"command": name, "id": <generated>, fields...} and returns the ack (or pong). The
// error is an *AppCommandError when Pulse9 refuses it, ErrAppSessionEnded when the call is gone.
func (s *AppSession) Command(ctx context.Context, name string, fields map[string]any) (AppEvent, error) {
	return s.command(ctx, s.nextID(), name, fields)
}

func (s *AppSession) command(ctx context.Context, id, name string, fields map[string]any) (AppEvent, error) {
	s.ensure()
	msg := map[string]any{}
	for k, v := range fields {
		if v != nil {
			msg[k] = v
		}
	}
	msg["command"] = name
	msg["id"] = id
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	ch := make(chan AppEvent, 1)
	s.mu.Lock()
	if s.end != nil {
		s.mu.Unlock()
		return nil, s.endedErr()
	}
	s.pending[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}()
	cctx, cancel := context.WithTimeout(ctx, s.CommandTimeout)
	defer cancel()
	if err := s.conn.Write(cctx, data); err != nil {
		return nil, fmt.Errorf("pulse9: app command %s: %w", name, err)
	}
	select {
	case m, ok := <-ch:
		if !ok {
			return nil, s.endedErr()
		}
		if m.Event() == "error" {
			cmd := m.String("command")
			if cmd == "" {
				cmd = name
			}
			reason := m.String("reason")
			if reason == "" {
				reason = "error"
			}
			return nil, &AppCommandError{Command: cmd, Reason: reason, Reply: m}
		}
		return m, nil
	case <-cctx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("pulse9: no answer to %s within %s", name, s.CommandTimeout)
	}
}

func put(m map[string]any, k string, v any) {
	switch x := v.(type) {
	case string:
		if x == "" {
			return
		}
	case int:
		if x == 0 {
			return
		}
	}
	m[k] = v
}

// Answer answers the call.
func (s *AppSession) Answer(ctx context.Context) (AppEvent, error) {
	return s.Command(ctx, "answer", nil)
}

// DialOptions: Timeout in seconds; CID "caller" or "domain".
type DialOptions struct {
	Timeout int
	CID     string
}

// Dial calls a target and bridges it (dial.answered / dial.failed follow).
func (s *AppSession) Dial(ctx context.Context, to string, o DialOptions) (AppEvent, error) {
	f := map[string]any{"to": to}
	put(f, "timeout", o.Timeout)
	put(f, "cid", o.CID)
	return s.Command(ctx, "dial", f)
}

// DialCancel cancels a dial in progress.
func (s *AppSession) DialCancel(ctx context.Context) (AppEvent, error) {
	return s.Command(ctx, "dial_cancel", nil)
}

// Play plays a sound.
func (s *AppSession) Play(ctx context.Context, sound string) (AppEvent, error) {
	return s.Command(ctx, "play", map[string]any{"sound": sound})
}

// StopPlay stops the sound being played.
func (s *AppSession) StopPlay(ctx context.Context) (AppEvent, error) {
	return s.Command(ctx, "stop_play", nil)
}

// SayOptions of a text-to-speech prompt.
type SayOptions struct {
	Voice   string
	Lang    string
	Service string
}

// Say speaks text (text-to-speech).
func (s *AppSession) Say(ctx context.Context, text string, o SayOptions) (AppEvent, error) {
	f := map[string]any{"text": text}
	put(f, "voice", o.Voice)
	put(f, "lang", o.Lang)
	put(f, "service", o.Service)
	return s.Command(ctx, "say", f)
}

// CollectOptions of a digit collection: Timeout in seconds.
type CollectOptions struct {
	Max         int
	Timeout     int
	Terminators string
	Sound       string
}

func (o CollectOptions) fields() map[string]any {
	f := map[string]any{}
	put(f, "max", o.Max)
	put(f, "timeout", o.Timeout)
	put(f, "terminators", o.Terminators)
	put(f, "sound", o.Sound)
	return f
}

// Collect starts collecting digits; collect.done follows (see CollectDigits).
func (s *AppSession) Collect(ctx context.Context, o CollectOptions) (AppEvent, error) {
	return s.Command(ctx, "collect", o.fields())
}

// Digits: the result of CollectDigits; Reason is max, terminator or timeout.
type Digits struct {
	Digits string
	Reason string
}

// CollectDigits sends collect and waits for its collect.done.
func (s *AppSession) CollectDigits(ctx context.Context, o CollectOptions) (Digits, error) {
	id := s.nextID()
	w, err := s.addWaiter("collect.done", id)
	if err != nil {
		return Digits{}, err
	}
	if _, err := s.command(ctx, id, "collect", o.fields()); err != nil {
		s.dropWaiter(w)
		return Digits{}, err
	}
	e, err := s.await(ctx, w)
	if err != nil {
		return Digits{}, err
	}
	return Digits{Digits: e.String("digits"), Reason: e.String("reason")}, nil
}

// RecordOptions: Max seconds, Terminators, Beep sound.
type RecordOptions struct {
	Max         int
	Terminators string
	Beep        string
}

// Record records the caller.
func (s *AppSession) Record(ctx context.Context, o RecordOptions) (AppEvent, error) {
	f := map[string]any{}
	put(f, "max", o.Max)
	put(f, "terminators", o.Terminators)
	put(f, "beep", o.Beep)
	return s.Command(ctx, "record", f)
}

// StopRecord stops a recording.
func (s *AppSession) StopRecord(ctx context.Context) (AppEvent, error) {
	return s.Command(ctx, "stop_record", nil)
}

// Transfer sends the call on (ext:, queue:, menu: ...); the session ends.
func (s *AppSession) Transfer(ctx context.Context, to string) (AppEvent, error) {
	return s.Command(ctx, "transfer", map[string]any{"to": to})
}

// Hangup hangs up (code: a SIP status, 0 for the default).
func (s *AppSession) Hangup(ctx context.Context, code int) (AppEvent, error) {
	f := map[string]any{}
	put(f, "code", code)
	return s.Command(ctx, "hangup", f)
}

// Set sets a call variable.
func (s *AppSession) Set(ctx context.Context, name, value string) (AppEvent, error) {
	return s.Command(ctx, "set", map[string]any{"name": name, "value": value})
}

// Stop lets go of the call: Pulse9 runs the fallback.
func (s *AppSession) Stop(ctx context.Context) (AppEvent, error) { return s.Command(ctx, "stop", nil) }

// Ping asks for a pong.
func (s *AppSession) Ping(ctx context.Context) (AppEvent, error) { return s.Command(ctx, "ping", nil) }
