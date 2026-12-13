// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Operation describes how one Control API operation is called (see Operations).
type Operation struct {
	ID     string
	Method string // GET, POST, PUT, DELETE ...
	Path   string // with {parameters}, under /v1 unless Root
	// Root: not under /v1 (served from the node root: /prov, /metrics, the admin page).
	Root bool
	// Auth: key, digest (the /v1/me and /prov Digest login), none or optional.
	Auth string
	// Body: the request body content type, "" when the operation takes none.
	Body string
	// Response: json, text or download.
	Response   string
	Query      []string
	Idempotent bool
}

// Operations is the table of every Control API operation, by OpenAPI operationId (read-only).
var Operations = func() map[string]*Operation {
	m := make(map[string]*Operation, len(operationList))
	for _, o := range operationList {
		m[o.ID] = o
	}
	return m
}()

// Query holds query parameters: string, bool, integer, float or fmt.Stringer values; nil values
// are left out. Keys are sent in sorted order.
type Query map[string]any

// DigestAuth is the extension's SIP user and password, for the /v1/me and /prov Digest login.
type DigestAuth struct {
	Username string
	Password string
}

// Config configures a Client. Only BaseURL is required.
type Config struct {
	// BaseURL is the node's API address, e.g. "https://pbx.example.com" (a trailing /v1 is fine).
	BaseURL string
	// APIKey: the main API key, a named key, or a /v1/me token (Me.Login).
	APIKey string
	// Digest: the extension's credentials for /v1/me (and /prov): RFC 7616, SHA-256 first, MD5.
	Digest *DigestAuth
	// APIVersion: the path prefix, "v1" (default) or the deprecated alias "v0".
	APIVersion string
	// Timeout per request (default 30 s): until the answer's headers for downloads, the whole
	// answer otherwise.
	Timeout time.Duration
	// MaxRetries of idempotent requests (GET, PUT, DELETE) after a network error, 429, 502, 504 or a
	// 503 with Retry-After. 0 means the default (2); a negative value turns retries off.
	MaxRetries int
	// RetryDelay is the first backoff (default 300 ms); it doubles each time, with jitter.
	RetryDelay time.Duration
	// Headers are sent with every request.
	Headers http.Header
	// HTTPClient sends the requests (default: a new http.Client without a timeout of its own).
	HTTPClient *http.Client
	// Sleep waits between retries (for tests); it returns early with the context's error.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Client is a Pulse9 Control API client; it is safe for concurrent use. Every operation is a method
// of a resource group: client.Calls.Originate(ctx, body), client.Recordings.Audio(ctx, id, ...).
type Client struct {
	Resources
	baseURL string
	cfg     Config
	http    *http.Client

	mu        sync.Mutex
	challenge map[string]string // the Digest challenge being answered
	nc        uint32
}

// New returns a client for the node at cfg.BaseURL.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("pulse9: BaseURL is required")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("pulse9: BaseURL %q is not an absolute URL", cfg.BaseURL)
	}
	if cfg.APIVersion == "" {
		cfg.APIVersion = "v1"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 2
	} else if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = 300 * time.Millisecond
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepCtx
	}
	c := &Client{cfg: cfg, http: cfg.HTTPClient}
	if c.http == nil {
		c.http = &http.Client{}
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	c.baseURL = versionSuffix.ReplaceAllString(base, "")
	c.attachResources()
	return c, nil
}

var versionSuffix = regexp.MustCompile(`/v[01]$`)

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// BaseURL is the node address the client talks to (without the version prefix).
func (c *Client) BaseURL() string { return c.baseURL }

// RequestOption changes one request.
type RequestOption func(*requestOptions)

type requestOptions struct {
	timeout     time.Duration
	headers     http.Header
	query       Query
	retries     *int
	rng         string
	ifNoneMatch string
	ifRange     string
	contentType string
}

// WithTimeout overrides the client's timeout for this request.
func WithTimeout(d time.Duration) RequestOption { return func(o *requestOptions) { o.timeout = d } }

// WithHeader adds a header to this request.
func WithHeader(name, value string) RequestOption {
	return func(o *requestOptions) {
		if o.headers == nil {
			o.headers = http.Header{}
		}
		o.headers.Add(name, value)
	}
}

// WithQuery adds query parameters (for parameters the method does not take itself).
func WithQuery(q Query) RequestOption {
	return func(o *requestOptions) {
		if o.query == nil {
			o.query = Query{}
		}
		for k, v := range q {
			o.query[k] = v
		}
	}
}

// WithRetries overrides the number of retries (idempotent requests only).
func WithRetries(n int) RequestOption { return func(o *requestOptions) { o.retries = &n } }

// WithRange asks a download for a byte range ("bytes=0-1023"); the answer is 206. A request for
// several ranges is answered with the whole file (200).
func WithRange(r string) RequestOption { return func(o *requestOptions) { o.rng = r } }

// WithIfNoneMatch makes a download conditional: 304 (Download.NotModified) while the ETag matches.
func WithIfNoneMatch(etag string) RequestOption {
	return func(o *requestOptions) { o.ifNoneMatch = etag }
}

// WithIfRange sends the range only while the file still has this ETag (else the whole file, 200).
func WithIfRange(etag string) RequestOption { return func(o *requestOptions) { o.ifRange = etag } }

// WithContentType overrides the content type of an upload.
func WithContentType(ct string) RequestOption { return func(o *requestOptions) { o.contentType = ct } }

// URL returns the address an operation is sent to.
func (c *Client) URL(op *Operation, path []string, query Query) (string, error) {
	i := 0
	var missing bool
	p := pathParam.ReplaceAllStringFunc(op.Path, func(string) string {
		if i >= len(path) || path[i] == "" {
			missing = true
			return ""
		}
		v := path[i]
		i++
		return escape(v)
	})
	if missing {
		return "", fmt.Errorf("pulse9: %s: missing path parameter", op.ID)
	}
	prefix := ""
	if !op.Root {
		prefix = "/" + c.cfg.APIVersion
	}
	return c.baseURL + prefix + p + encodeQuery(query), nil
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// escape percent-encodes per RFC 3986 (unreserved characters stay; a space is %20, '+' is %2B).
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func encodeQuery(q Query) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := q[k]
		if v == nil {
			continue
		}
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case *string:
			if x == nil {
				continue
			}
			s = *x
		case bool:
			s = strconv.FormatBool(x)
		case fmt.Stringer:
			s = x.String()
		default:
			s = fmt.Sprint(x)
		}
		parts = append(parts, escape(k)+"="+escape(s))
	}
	if len(parts) == 0 {
		return ""
	}
	return "?" + strings.Join(parts, "&")
}

// Do calls any operation by its OpenAPI operationId (path parameters in path order). It returns the
// decoded JSON (map[string]any, []any ...), a string for text answers, or a *Download.
func (c *Client) Do(ctx context.Context, operationID string, path []string, body any, query Query,
	opts ...RequestOption) (any, error) {
	op := Operations[operationID]
	if op == nil {
		return nil, fmt.Errorf("pulse9: unknown operation %s", operationID)
	}
	var b any = body
	if op.Body != "" && !strings.Contains(op.Body, "json") && body != nil {
		switch x := body.(type) {
		case io.Reader:
			b = x
		case string:
			b = strings.NewReader(x)
		case []byte:
			b = bytes.NewReader(x)
		default:
			return nil, fmt.Errorf("pulse9: %s: the body must be an io.Reader, a string or []byte", op.ID)
		}
	}
	switch op.Response {
	case "download":
		return c.callDownload(ctx, op, path, b, query, opts)
	case "text":
		return c.callText(ctx, op, path, b, query, opts)
	}
	return c.callAny(ctx, op, path, b, query, opts)
}

// answer is a completed exchange; body is nil for a streamed download.
type answer struct {
	res     *http.Response
	body    []byte
	release func()
}

func callJSON[T any](ctx context.Context, c *Client, op *Operation, path []string, body any, query Query,
	opts []RequestOption) (*T, error) {
	a, err := c.send(ctx, op, path, body, query, opts)
	if err != nil {
		return nil, err
	}
	if a.res.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(a.body)) == 0 {
		return nil, nil
	}
	var out T
	if err := json.Unmarshal(a.body, &out); err != nil {
		return nil, &NetworkError{OperationID: op.ID, Err: fmt.Errorf("the answer is not the expected JSON: %w", err)}
	}
	return &out, nil
}

func (c *Client) callAny(ctx context.Context, op *Operation, path []string, body any, query Query,
	opts []RequestOption) (any, error) {
	a, err := c.send(ctx, op, path, body, query, opts)
	if err != nil {
		return nil, err
	}
	if a.res.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(a.body)) == 0 {
		return nil, nil
	}
	if !strings.Contains(a.res.Header.Get("Content-Type"), "json") {
		return string(a.body), nil
	}
	var out any
	if err := json.Unmarshal(a.body, &out); err != nil {
		return nil, &NetworkError{OperationID: op.ID, Err: fmt.Errorf("the answer is not valid JSON: %w", err)}
	}
	return out, nil
}

func (c *Client) callText(ctx context.Context, op *Operation, path []string, body any, query Query,
	opts []RequestOption) (string, error) {
	a, err := c.send(ctx, op, path, body, query, opts)
	if err != nil {
		return "", err
	}
	return string(a.body), nil
}

func (c *Client) callDownload(ctx context.Context, op *Operation, path []string, body any, query Query,
	opts []RequestOption) (*Download, error) {
	a, err := c.send(ctx, op, path, body, query, opts)
	if err != nil {
		return nil, err
	}
	return newDownload(a), nil
}

// send runs one operation with retries and the Digest login. For a 2xx download the body is left
// open (answer.body nil); anything else is read whole.
func (c *Client) send(ctx context.Context, op *Operation, path []string, body any, query Query,
	options []RequestOption) (*answer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var o requestOptions
	for _, f := range options {
		f(&o)
	}
	q := Query{}
	for k, v := range o.query {
		q[k] = v
	}
	for k, v := range query {
		q[k] = v
	}
	u, err := c.URL(op, path, q)
	if err != nil {
		return nil, err
	}
	headers := http.Header{}
	for k, v := range c.cfg.Headers {
		headers[k] = append([]string(nil), v...)
	}
	if op.Response == "json" {
		headers.Set("Accept", "application/json, application/problem+json")
	} else {
		headers.Set("Accept", "*/*")
	}
	var payload []byte
	var stream io.Reader
	replayable := true
	if body != nil && op.Body != "" {
		if strings.Contains(op.Body, "json") {
			if payload, err = json.Marshal(body); err != nil {
				return nil, fmt.Errorf("pulse9: %s: the body cannot be encoded as JSON: %w", op.ID, err)
			}
			headers.Set("Content-Type", "application/json")
		} else {
			r, ok := body.(io.Reader)
			if !ok {
				return nil, fmt.Errorf("pulse9: %s: the body must be an io.Reader", op.ID)
			}
			if isNilReader(r) {
				r = nil
			}
			if r != nil {
				switch x := r.(type) {
				case *bytes.Reader, *strings.Reader, *bytes.Buffer:
					if payload, err = io.ReadAll(x); err != nil {
						return nil, err
					}
				default:
					stream = r
					replayable = false
				}
				ct := o.contentType
				if ct == "" {
					ct = op.Body
				}
				headers.Set("Content-Type", ct)
			}
		}
	}
	if o.rng != "" {
		headers.Set("Range", o.rng)
	}
	if o.ifNoneMatch != "" {
		headers.Set("If-None-Match", o.ifNoneMatch)
	}
	if o.ifRange != "" {
		headers.Set("If-Range", o.ifRange)
	}
	for k, v := range o.headers {
		headers[k] = append([]string(nil), v...)
	}
	useDigest := op.Auth == "digest" && c.cfg.Digest != nil
	if op.Auth != "none" && !useDigest && c.cfg.APIKey != "" {
		headers.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	target := u[len(c.baseURL):]
	timeout := o.timeout
	if timeout <= 0 {
		timeout = c.cfg.Timeout
	}
	retries := 0
	if op.Idempotent && replayable {
		retries = c.cfg.MaxRetries
		if o.retries != nil {
			retries = *o.retries
		}
	}

	attempt, digestTries := 0, 0
	for {
		h := headers.Clone()
		if useDigest {
			if auth := c.digestHeader(op.Method, target); auth != "" {
				h.Set("Authorization", auth)
			}
		}
		var rd io.Reader
		if stream != nil {
			rd = stream
		} else if payload != nil {
			rd = bytes.NewReader(payload)
		}
		actx, cancel := context.WithCancel(ctx)
		var timedOut atomic.Bool
		timer := time.AfterFunc(timeout, func() { timedOut.Store(true); cancel() })
		release := func() { timer.Stop(); cancel() }
		req, err := http.NewRequestWithContext(actx, op.Method, u, rd)
		if err != nil {
			release()
			return nil, fmt.Errorf("pulse9: %s: %w", op.ID, err)
		}
		req.Header = h
		if payload != nil {
			req.ContentLength = int64(len(payload))
		}
		res, err := c.http.Do(req)
		if err != nil {
			release()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			nerr := &NetworkError{OperationID: op.ID, Timeout: timedOut.Load(), Err: err}
			if attempt < retries {
				if err := c.backoff(ctx, attempt, -1); err != nil {
					return nil, err
				}
				attempt++
				continue
			}
			return nil, nerr
		}

		if res.StatusCode == http.StatusUnauthorized && useDigest && digestTries < 2 {
			ch := pickDigest(parseChallenges(strings.Join(res.Header.Values("WWW-Authenticate"), ", ")))
			// A first challenge, or a stale nonce: answer it (once more at most).
			if ch != nil && (digestTries == 0 || strings.EqualFold(ch["stale"], "true")) {
				drain(res)
				release()
				if !replayable {
					return nil, fmt.Errorf("pulse9: %s: Digest login needs a body that can be sent twice", op.ID)
				}
				c.mu.Lock()
				c.challenge, c.nc = ch, 0
				c.mu.Unlock()
				digestTries++
				continue
			}
		}
		if attempt < retries {
			ra := retryAfter(res.Header.Get("Retry-After"))
			if res.StatusCode == 429 || res.StatusCode == 502 || res.StatusCode == 504 ||
				(res.StatusCode == 503 && ra >= 0) {
				drain(res)
				release()
				if err := c.backoff(ctx, attempt, ra); err != nil {
					return nil, err
				}
				attempt++
				continue
			}
		}
		ok := res.StatusCode >= 200 && res.StatusCode < 300
		if op.Response == "download" && (ok || res.StatusCode == http.StatusNotModified) {
			timer.Stop() // the timeout covers the headers; the body streams at the caller's pace
			return &answer{res: res, release: cancel}, nil
		}
		data, rerr := io.ReadAll(res.Body)
		res.Body.Close()
		release()
		if !ok {
			return nil, newAPIError(op.ID, res, data)
		}
		if rerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &NetworkError{OperationID: op.ID, Timeout: timedOut.Load(), Err: rerr}
		}
		return &answer{res: res, body: data}, nil
	}
}

func isNilReader(r io.Reader) bool {
	switch x := r.(type) {
	case *bytes.Reader:
		return x == nil
	case *strings.Reader:
		return x == nil
	case *bytes.Buffer:
		return x == nil
	}
	return false
}

func drain(res *http.Response) {
	_, _ = io.CopyN(io.Discard, res.Body, 64<<10)
	res.Body.Close()
}

// retryAfter returns the wait a Retry-After header asks for, or -1 when there is none.
func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return -1
	}
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d
	}
	return -1
}

func (c *Client) backoff(ctx context.Context, attempt int, ra time.Duration) error {
	var d time.Duration
	if ra >= 0 {
		d = ra
		if d > 30*time.Second {
			d = 30 * time.Second
		}
	} else {
		d = time.Duration(float64(c.cfg.RetryDelay) * float64(int64(1)<<attempt) * (0.5 + rand.Float64()/2))
	}
	return c.cfg.Sleep(ctx, d)
}

func (c *Client) digestHeader(method, target string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.challenge == nil {
		return ""
	}
	c.nc++
	return digestAuthorization(c.cfg.Digest.Username, c.cfg.Digest.Password, method, target, c.challenge, c.nc, "")
}

// Ptr returns a pointer to v (for the optional fields of the models).
func Ptr[T any](v T) *T { return &v }
