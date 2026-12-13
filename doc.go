// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

// Package pulse9 is the Go client of the Pulse9 Control API, its webhook events and app control.
//
//	p9, err := pulse9.New(pulse9.Config{BaseURL: "https://pbx.example.com", APIKey: key})
//	call, err := p9.Calls.Originate(ctx, map[string]any{"domain": "pbx.example.com", "from": "101", "to": "102"})
//	_, err = p9.Calls.Hangup(ctx, "c-1", nil)
//	if pulse9.ErrorCode(err) == pulse9.CodeCallNotFound { ... }
//
// Every operation of the API is a method of a resource group (names in sdk/operations.tsv): path
// parameters in path order, then the body (a struct or map for JSON, an io.Reader for uploads), then
// the query (when the operation has one), then RequestOptions. Client.Do calls any operation by its
// OpenAPI operationId. The *_gen.go files come from sdk/tools/sdkgen.py.
//
// Only GET, PUT and DELETE are retried (network error, 429, 502, 504, 503 with Retry-After); POST
// never is: a lost answer does not mean the call was not placed.
package pulse9
