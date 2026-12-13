// SPDX-License-Identifier: MIT
// Copyright (c) 2026 LogicArray.

package pulse9

import (
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
)

// Download is the answer of a download operation (recordings, voicemail, sounds, chat files,
// backup). Status: 200 the whole file (also for a request of several ranges), 206 one range
// (WithRange), 304 not modified (WithIfNoneMatch; Body empty). Read Body, or call Bytes, WriteTo or
// SaveTo; always Close it (those three close it themselves).
type Download struct {
	Status        int
	Header        http.Header
	ETag          string
	ContentType   string
	ContentRange  string
	Filename      string // from Content-Disposition, "" when absent
	ContentLength int64  // -1 when unknown
	Body          io.ReadCloser

	release func()
}

var filenameRE = []*regexp.Regexp{regexp.MustCompile(`(?i)filename="([^"]*)"`), regexp.MustCompile(`(?i)filename=([^;\s]+)`)}

func newDownload(a *answer) *Download {
	res := a.res
	d := &Download{
		Status:        res.StatusCode,
		Header:        res.Header,
		ETag:          res.Header.Get("ETag"),
		ContentType:   res.Header.Get("Content-Type"),
		ContentRange:  res.Header.Get("Content-Range"),
		ContentLength: -1,
		Body:          res.Body,
		release:       a.release,
	}
	if n, err := strconv.ParseInt(res.Header.Get("Content-Length"), 10, 64); err == nil && n >= 0 {
		d.ContentLength = n
	}
	cd := res.Header.Get("Content-Disposition")
	for _, re := range filenameRE {
		if m := re.FindStringSubmatch(cd); m != nil {
			d.Filename = m[1]
			break
		}
	}
	if d.Status == http.StatusNotModified {
		res.Body.Close()
		d.Body = http.NoBody
		if d.release != nil {
			d.release()
			d.release = nil
		}
	}
	return d
}

// NotModified: 304, the If-None-Match ETag still matches.
func (d *Download) NotModified() bool { return d.Status == http.StatusNotModified }

// Partial: 206, the body is the requested range (see ContentRange).
func (d *Download) Partial() bool { return d.Status == http.StatusPartialContent }

// Close releases the connection.
func (d *Download) Close() error {
	err := d.Body.Close()
	if d.release != nil {
		d.release()
	}
	return err
}

// Bytes reads the whole body and closes it.
func (d *Download) Bytes() ([]byte, error) {
	defer d.Close()
	return io.ReadAll(d.Body)
}

// WriteTo streams the body into w and closes it.
func (d *Download) WriteTo(w io.Writer) (int64, error) {
	defer d.Close()
	return io.Copy(w, d.Body)
}

// SaveTo streams the body into the file at path (created or truncated) and closes it. A 304 writes
// nothing and leaves the file alone.
func (d *Download) SaveTo(path string) error {
	if d.NotModified() {
		return d.Close()
	}
	f, err := os.Create(path)
	if err != nil {
		d.Close()
		return err
	}
	if _, err := d.WriteTo(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
