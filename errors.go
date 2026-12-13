// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// APIError: the server answered with an error status. Code is the stable RFC 9457 problem code;
// branch on it (e.g. CodeCallNotFound), never on Detail (the wording may change).
type APIError struct {
	OperationID string
	Status      int
	Code        string
	Title       string
	Detail      string
	Problem     map[string]any // the whole problem document
	Header      http.Header
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("pulse9: %s: %d %s", e.OperationID, e.Status, e.Code)
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// HasCode reports whether the problem code is one of codes.
func (e *APIError) HasCode(codes ...string) bool {
	for _, c := range codes {
		if e.Code == c {
			return true
		}
	}
	return false
}

// ErrorCode returns the problem code of an *APIError in err's chain, or "".
func ErrorCode(err error) string {
	var e *APIError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// NetworkError: no answer (connection refused or reset, DNS, TLS, timeout ...).
type NetworkError struct {
	OperationID string
	// Timeout: no answer within the timeout.
	Timeout bool
	Err     error
}

func (e *NetworkError) Error() string {
	if e.Timeout {
		return fmt.Sprintf("pulse9: %s: no answer within the timeout", e.OperationID)
	}
	return fmt.Sprintf("pulse9: %s: %v", e.OperationID, e.Err)
}

func (e *NetworkError) Unwrap() error { return e.Err }

// ErrSignature: a webhook or app-control handshake signature is missing, wrong or too old.
var ErrSignature = errors.New("pulse9: X-Pulse9-Signature is missing, wrong or too old")

func newAPIError(opID string, res *http.Response, body []byte) *APIError {
	e := &APIError{OperationID: opID, Status: res.StatusCode, Header: res.Header}
	var p map[string]any
	if json.Unmarshal(body, &p) == nil {
		if code, ok := p["code"].(string); ok {
			e.Problem = p
			e.Code = code
			if s, ok := p["status"].(float64); ok && s == float64(int(s)) && s > 0 {
				e.Status = int(s)
			} else {
				p["status"] = float64(res.StatusCode)
			}
			e.Title, _ = p["title"].(string)
			e.Detail, _ = p["detail"].(string)
			return e
		}
	}
	// Not a problem document: code http_<status>.
	detail := string(body)
	if len(detail) > 300 {
		detail = detail[:300]
	}
	detail = strings.ToValidUTF8(detail, "�")
	e.Code = fmt.Sprintf("http_%d", res.StatusCode)
	e.Detail = detail
	e.Problem = map[string]any{"status": float64(res.StatusCode), "code": e.Code, "detail": detail}
	return e
}
