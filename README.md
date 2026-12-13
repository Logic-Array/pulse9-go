# Pulse9 SDK for Go

Client for the Pulse9 Control API, webhooks and app control. Go 1.21+, standard library only
(no dependencies), safe for concurrent use. Typed models (structs generated from the OpenAPI).
MIT licence.

```sh
go get github.com/Logic-Array/pulse9-go
```

```go
import pulse9 "github.com/Logic-Array/pulse9-go"
```

## Calls and everything else

```go
p9, err := pulse9.New(pulse9.Config{BaseURL: "https://pbx.example.com", APIKey: key})
if err != nil { ... }
ctx := context.Background()

call, err := p9.Calls.Originate(ctx, map[string]any{"domain": "pbx.example.com", "from": "101", "to": "102"})
_, err = p9.Calls.Transfer(ctx, callID, map[string]any{"to": "103"})
list, err := p9.Calls.List(ctx, pulse9.Query{"domain": "pbx.example.com"})
for _, c := range list.Calls { fmt.Println(*c.ID, *c.State) }

if _, err := p9.Calls.Hangup(ctx, "no-such-call", nil); err != nil {
    if pulse9.ErrorCode(err) != pulse9.CodeCallNotFound {
        return err
    }
}
```

Every operation is `client.<Group>.<Method>(ctx, path params..., body?, query?, options...)`; groups and
methods as in the Control API operation list, exported (`p9.Registrations.ExportRecords(...)`,
`p9.Me.RecordingAudio(...)`). JSON bodies are any value `encoding/json` can encode (a map or the
generated structs); uploads are an `io.Reader`. Operations with a documented answer return the
generated struct (optional fields are pointers: `pulse9.Ptr(x)` makes one), the others the decoded JSON
(`map[string]any`), text answers a `string`, downloads a `*pulse9.Download`.
`p9.Do(ctx, "get_calls", nil, nil, pulse9.Query{...})` calls any operation by its operationId.

Request options: `WithTimeout`, `WithHeader`, `WithQuery`, `WithRetries`; downloads: `WithRange`,
`WithIfNoneMatch`, `WithIfRange`; uploads: `WithContentType`. `Config`: `Timeout` (30 s),
`MaxRetries` (2, GET/PUT/DELETE only; negative = none), `RetryDelay`, `APIVersion`, `Headers`, `Digest`,
`HTTPClient` (your own `*http.Client`). The `ctx` cancels a request at any time.

Errors: `*pulse9.APIError` (`Status`, `Code`, `Detail`, `Problem`; branch on `Code`, constants
`pulse9.Code...`), `*pulse9.NetworkError` (no answer; `Timeout` set for a timeout).

### Recordings: Range and ETag

```go
d, err := p9.Recordings.Audio(ctx, "rec-1", pulse9.WithIfNoneMatch(savedETag))
if err != nil { ... }
if !d.NotModified() {
    err = d.SaveTo("rec-1.wav")     // streams; or io.Copy(w, d.Body) and d.Close()
}
fmt.Println(d.Status, d.ETag)
part, err := p9.Recordings.Audio(ctx, "rec-1", pulse9.WithRange("bytes=0-1023"))
b, err := part.Bytes()             // 206, part.ContentRange "bytes 0-1023/<size>"
```

A request for several ranges is answered with the whole file (200).

### Extension self-service (/v1/me)

```go
me, _ := pulse9.New(pulse9.Config{BaseURL: "https://pbx.example.com",
    Digest: &pulse9.DigestAuth{Username: "101", Password: sipPassword}})
login, err := me.Me.Login(ctx, "pbx.example.com")      // Digest (SHA-256) once ...
token := login.(map[string]any)["token"].(string)
app, _ := pulse9.New(pulse9.Config{BaseURL: "https://pbx.example.com", APIKey: token}) // ... then a bearer token for 12 h
history, err := app.Me.Calls(ctx, "pbx.example.com", pulse9.Query{"limit": 20})
```

## Webhooks

```go
dedup := pulse9.NewEventDeduper(0)

http.HandleFunc("/pulse9/events", func(w http.ResponseWriter, r *http.Request) {
    body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
    events, err := pulse9.ConstructEvents(secret, r.Header.Get("X-Pulse9-Signature"), body)
    if err != nil {
        http.Error(w, "bad signature", http.StatusUnauthorized)
        return
    }
    for _, e := range events {
        if dedup.Seen(e.EventID) {
            continue // at-least-once delivery
        }
        if e.Type == pulse9.EventRecordingReady {
            var d pulse9.RecordingReadyData
            _ = e.DecodeData(&d) // or e.TypedData(), or e.Data["id"]
            fmt.Println(*d.ID, *d.Sha256)
        }
    }
    w.WriteHeader(http.StatusNoContent)
})
```

## App control

Pulse9 opens a WebSocket to your application (IVR action `app wss://app.example.com/ivr`). The SDK
works with any WebSocket library through the two-method `AppConn` interface; with
[github.com/coder/websocket](https://github.com/coder/websocket) (ISC):

```go
type wsConn struct{ c *websocket.Conn }

func (w wsConn) Read(ctx context.Context) ([]byte, error) { _, b, err := w.c.Read(ctx); return b, err }
func (w wsConn) Write(ctx context.Context, b []byte) error { return w.c.Write(ctx, websocket.MessageText, b) }

http.HandleFunc("/ivr", func(w http.ResponseWriter, r *http.Request) {
    if _, ok := pulse9.VerifyAppHandshake(appSecret, r.Header); !ok {
        http.Error(w, "bad signature", http.StatusUnauthorized)
        return
    }
    c, err := websocket.Accept(w, r, nil)
    if err != nil {
        return
    }
    defer c.CloseNow()
    ctx := r.Context()
    call := pulse9.NewAppSession(wsConn{c})
    defer call.Close()
    start, err := call.Started(ctx)
    if err != nil {
        return
    }
    call.Say(ctx, "Hello "+start.String("from"), pulse9.SayOptions{})
    got, _ := call.CollectDigits(ctx, pulse9.CollectOptions{Max: 1, Timeout: 5})
    if got.Digits == "1" {
        call.Transfer(ctx, "queue:sales")
    } else {
        call.Transfer(ctx, "menu:main")
    }
    call.Ended(ctx)
})
```

Commands return Pulse9's ack; a refusal is a `*pulse9.AppCommandError` (`Reason`: busy, not_dialing ...),
a call that is gone `pulse9.ErrAppSessionEnded`.

## Development

`go test ./...` (offline: an in-process `httptest` server and the shared vectors of
the shared test vectors). `operations_gen.go`, `resources_gen.go`, `models_gen.go` and
`catalogue_gen.go` come from `sdk/tools/sdkgen.py`; do not edit them.
