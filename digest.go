// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

// RFC 7616 HTTP Digest for /v1/me (the extension's SIP user and password) and /prov. Pulse9 offers
// SHA-256 first and MD5 for older clients, qop=auth; the digest uri is the request target (path and
// query) exactly as sent.

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

type challenge struct {
	scheme string
	params map[string]string
}

// parseChallenges parses one or more WWW-Authenticate challenges (possibly folded into one header).
func parseChallenges(h string) []challenge {
	var out []challenge
	i, n := 0, len(h)
	var cur map[string]string
	token := func() string {
		start := i
		for i < n && !strings.ContainsRune(" \t,=\"", rune(h[i])) {
			i++
		}
		return h[start:i]
	}
	for i < n {
		for i < n && strings.ContainsRune(" \t,", rune(h[i])) {
			i++
		}
		if i >= n {
			break
		}
		t := token()
		if t == "" {
			i++
			continue
		}
		j := i
		for j < n && (h[j] == ' ' || h[j] == '\t') {
			j++
		}
		if j < n && h[j] == '=' && cur != nil {
			i = j + 1
			for i < n && (h[i] == ' ' || h[i] == '\t') {
				i++
			}
			if i < n && h[i] == '"' {
				i++
				var b strings.Builder
				for i < n && h[i] != '"' {
					if h[i] == '\\' && i+1 < n {
						i++
					}
					b.WriteByte(h[i])
					i++
				}
				i++
				cur[strings.ToLower(t)] = b.String()
			} else {
				cur[strings.ToLower(t)] = token()
			}
		} else {
			cur = map[string]string{}
			out = append(out, challenge{strings.ToLower(t), cur})
		}
	}
	return out
}

// pickDigest returns the Digest challenge to answer: SHA-256 when offered, else MD5.
func pickDigest(cs []challenge) map[string]string {
	for _, want := range []string{"SHA-256", "MD5"} {
		for _, c := range cs {
			if c.scheme != "digest" {
				continue
			}
			if _, ok := c.params["nonce"]; !ok {
				continue
			}
			alg := c.params["algorithm"]
			if alg == "" {
				alg = "MD5"
			}
			if strings.EqualFold(alg, want) {
				return c.params
			}
		}
	}
	return nil
}

func digestHash(algorithm, text string) string {
	if algorithm == "SHA-256" {
		s := sha256.Sum256([]byte(text))
		return hex.EncodeToString(s[:])
	}
	s := md5.Sum([]byte(text))
	return hex.EncodeToString(s[:])
}

// DigestResponse computes the RFC 7616 "response" value (algorithm "SHA-256" or "MD5"; qop "auth" or "").
func DigestResponse(algorithm, username, password, realm, method, uri, nonce, nc, cnonce, qop string) string {
	ha1 := digestHash(algorithm, username+":"+realm+":"+password)
	ha2 := digestHash(algorithm, method+":"+uri)
	if qop != "" {
		return digestHash(algorithm, ha1+":"+nonce+":"+nc+":"+cnonce+":"+qop+":"+ha2)
	}
	return digestHash(algorithm, ha1+":"+nonce+":"+ha2)
}

func quote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

// digestAuthorization returns the Authorization header value answering ch.
func digestAuthorization(username, password, method, uri string, ch map[string]string, nc uint32, cnonce string) string {
	algorithm := "MD5"
	if strings.EqualFold(ch["algorithm"], "SHA-256") {
		algorithm = "SHA-256"
	}
	qop := ""
	for _, q := range strings.Split(ch["qop"], ",") {
		if strings.TrimSpace(q) == "auth" {
			qop = "auth"
		}
	}
	ncs := fmt.Sprintf("%08x", nc)
	if cnonce == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		cnonce = hex.EncodeToString(b[:])
	}
	resp := DigestResponse(algorithm, username, password, ch["realm"], method, uri, ch["nonce"], ncs, cnonce, qop)
	parts := []string{"username=" + quote(username), "realm=" + quote(ch["realm"]), "nonce=" + quote(ch["nonce"]),
		"uri=" + quote(uri), "algorithm=" + algorithm, "response=" + quote(resp)}
	if qop != "" {
		parts = append(parts, "qop="+qop, "nc="+ncs, "cnonce="+quote(cnonce))
	}
	if op, ok := ch["opaque"]; ok {
		parts = append(parts, "opaque="+quote(op))
	}
	return "Digest " + strings.Join(parts, ", ")
}
