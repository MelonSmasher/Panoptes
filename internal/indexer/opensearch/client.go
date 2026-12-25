// Package opensearch is a small client for the search index. The indexer writes with it and
// the api searches with it.
//
// It sends JSON and reads JSON. It retries nothing by itself, except that it goes on to the
// next address when it can't connect to one, because no caller could have been halfway
// through anything then.
package opensearch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/melonsmasher/panoptes/internal/roles"
)

const (
	dialTimeout = 5 * time.Second
	// maxWait is how long any request may take. Most callers allow less.
	maxWait = 2 * time.Minute
	// maxResponse is the most that's read of one response.
	maxResponse = 256 << 20
)

// Config is how to reach OpenSearch.
type Config struct {
	// URLs are the addresses of its nodes. Any of them will do for any request.
	URLs []string
	// Username and Password are for HTTP basic authentication, if the server wants it.
	Username, Password string
	// CA is the PEM certificate of the authority that signed the servers'. Empty means the
	// system's authorities.
	CA string
}

// Client talks to one OpenSearch cluster. It's safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
	next atomic.Uint32 // the address to start with
}

// New returns a client. It doesn't connect yet.
func New(cfg Config) (*Client, error) {
	if len(cfg.URLs) == 0 {
		return nil, errors.New("opensearch: no address")
	}
	urls := make([]string, len(cfg.URLs))
	for i, raw := range cfg.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			// The address isn't quoted, because it could have a password in it.
			return nil, fmt.Errorf("opensearch: address %d must look like https://host:9200, without a user name", i+1)
		}
		urls[i] = strings.TrimSuffix(raw, "/")
	}
	cfg.URLs = urls
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
	t.MaxIdleConnsPerHost = 16
	if cfg.CA != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(cfg.CA)) {
			return nil, errors.New("opensearch: there's no PEM certificate in the CA")
		}
		t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &Client{cfg: cfg, http: &http.Client{Transport: t}}, nil
}

// FromSettings returns the client that the settings describe, or nil if there's no
// OPENSEARCH_URL: an installation can do without search.
//
// It reads OPENSEARCH_URL (several addresses are separated by commas), OPENSEARCH_USERNAME,
// OPENSEARCH_PASSWORD and OPENSEARCH_CA.
func FromSettings(s *roles.Settings) (*Client, error) {
	cfg := Config{
		URLs:     s.List("OPENSEARCH_URL"),
		Username: s.String("OPENSEARCH_USERNAME", ""),
		Password: s.String("OPENSEARCH_PASSWORD", ""),
		CA:       s.String("OPENSEARCH_CA", ""),
	}
	if len(cfg.URLs) == 0 {
		return nil, nil
	}
	return New(cfg)
}

// Error is an answer that says a request failed.
type Error struct {
	Method, Path string
	Status       int
	// Type is OpenSearch's name for the problem, such as "index_not_found_exception".
	Type, Reason string
	// Item is set if the request as a whole worked, and this is about one write in it.
	Item bool
}

func (e *Error) Error() string {
	s := fmt.Sprintf("opensearch: %s %s: %d", e.Method, e.Path, e.Status)
	if e.Type != "" {
		s += " " + e.Type
	}
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// NotFound reports whether err says that something isn't there.
func NotFound(err error) bool { return status(err) == http.StatusNotFound }

// Refused reports whether err says that something is wrong with a document in a bulk
// request, so that sending it again can't help.
func Refused(err error) bool {
	var e *Error
	// A closed index refuses everything with a 400 too, but that's not the document's fault.
	return errors.As(err, &e) && e.Item && e.Status == http.StatusBadRequest && !strings.HasPrefix(e.Type, "index_")
}

func status(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// Do sends a request and decodes the answer into out, unless that's nil. A []byte body is
// sent as it is, and anything else as JSON. path starts with a slash and may have a query.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	raw, ok := body.([]byte)
	if !ok && body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return fmt.Errorf("opensearch: %s %s: %w", method, path, err)
		}
	}
	resp, err := c.send(ctx, method, path, raw)
	if err != nil {
		return fmt.Errorf("opensearch: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case err != nil:
		return fmt.Errorf("opensearch: %s %s: reading the answer: %w", method, path, err)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return failure(method, path, resp.StatusCode, reply)
	case len(reply) > maxResponse:
		return fmt.Errorf("opensearch: %s %s: the answer is over %d bytes", method, path, maxResponse)
	case out == nil:
		return nil
	}
	if err := json.Unmarshal(reply, out); err != nil {
		return fmt.Errorf("opensearch: %s %s: reading the answer: %w", method, path, err)
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	first := int(c.next.Add(1) - 1)
	var problems []error
	for i := range c.cfg.URLs {
		req, err := http.NewRequestWithContext(ctx, method, c.cfg.URLs[(first+i)%len(c.cfg.URLs)]+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			// It takes this for bulk requests too.
			req.Header.Set("Content-Type", "application/json")
		}
		if c.cfg.Username != "" {
			req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
		}
		resp, err := c.http.Do(req)
		if err == nil {
			return resp, nil
		}
		problems = append(problems, err)
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != "dial" {
			break // it may have arrived
		}
	}
	return nil, errors.Join(problems...)
}

func failure(method, path string, status int, reply []byte) error {
	e := &Error{Method: method, Path: path, Status: status}
	var body struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(reply, &body) != nil || len(body.Error) == 0 {
		return e
	}
	var detail struct {
		Type, Reason string
		RootCause    []struct{ Type, Reason string } `json:"root_cause"`
	}
	if json.Unmarshal(body.Error, &detail) != nil {
		_ = json.Unmarshal(body.Error, &e.Reason) // sometimes it's only a sentence
		return e
	}
	e.Type, e.Reason = detail.Type, detail.Reason
	// "all shards failed" says nothing. The cause does.
	if len(detail.RootCause) > 0 && detail.Type == "search_phase_execution_exception" {
		e.Type, e.Reason = detail.RootCause[0].Type, detail.RootCause[0].Reason
	}
	return e
}

// Ping reports whether OpenSearch answers and has everything it needs to serve searches.
func (c *Client) Ping(ctx context.Context) error {
	var health struct {
		Status string `json:"status"`
	}
	if err := c.Do(ctx, http.MethodGet, "/_cluster/health", nil, &health); err != nil {
		return err
	}
	if health.Status == "red" {
		return errors.New("opensearch: some of its data isn't available")
	}
	return nil
}
