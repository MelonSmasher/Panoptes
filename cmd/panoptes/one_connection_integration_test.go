//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Roles that kept one of the pool's connections for a lock, and waited for a second one to work with, once
// blocked the whole server for good on machines with four processors. With a single connection, whoever does
// that blocks it right away. This starts everything that the central service runs, with an index to be built.
func TestIntegrationEveryRoleOnOneConnection(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT,
		JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	search := ownSearch(t)

	ctx, stop := context.WithCancel(context.Background())
	stderr, exit := &syncBuffer{}, make(chan int, 1)
	go func() {
		exit <- run(ctx, nil, lookupIn(map[string]string{
			"PANOPTES_ROLES": "api,disk,indexer,ingest,notifier,relay,results,trends", "PANOPTES_DB_MAX_CONNS": "1",
			"PANOPTES_DB_URL": d.AppURL, "PANOPTES_NATS_URL": "nats://" + srv.Addr().String(), "PANOPTES_OPENSEARCH_URL": search,
			"PANOPTES_HEALTH_ADDR": "127.0.0.1:0", "PANOPTES_API_ADDR": "127.0.0.1:0", "PANOPTES_SECRETS_KEY": strings.Repeat("0123456789abcdef", 4),
			"PANOPTES_UPLOAD_DIR": t.TempDir(), "PANOPTES_BLOB_DIR": t.TempDir(), "PANOPTES_PUBLIC_URL": "https://panoptes.example.com",
		}), strings.NewReader(""), stderr, stderr)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-exit:
		case <-time.After(30 * time.Second):
			t.Error("it didn't stop")
		}
		if t.Failed() {
			t.Log(stderr.String())
		}
	})
	eventually(t, "the search index is built", func() bool {
		if len(exit) > 0 {
			t.Fatal("it has ended")
		}
		return strings.Contains(stderr.String(), `"msg":"built a search index"`)
	})
	// Every role with a lock has had its turn, and there's still a connection for others.
	eventually(t, "the trends are counted", func() bool {
		var n int
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM trend_days`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	})
}

// ownSearch returns the address of the test's OpenSearch, in which this test's index has a name of its own. The
// role always calls it hosts.
func ownSearch(t *testing.T) string {
	t.Helper()
	target, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil || target.Host == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	prefix := os.Getenv("PANOPTES_TEST_PREFIX")
	if prefix == "" {
		prefix = "panoptes_test"
	}
	prefix = strings.ToLower(prefix + "_one_" + rand.Text() + "_")
	rename := func(body io.ReadCloser, from, to string) (io.ReadCloser, int64) {
		all, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		all = bytes.ReplaceAll(all, []byte(from), []byte(to))
		return io.NopCloser(bytes.NewReader(all)), int64(len(all))
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.URL.Path = strings.ReplaceAll(r.Out.URL.Path, "hosts", prefix+"hosts")
			if r.In.Body != nil {
				r.Out.Body, r.Out.ContentLength = rename(r.In.Body, `"hosts`, `"`+prefix+`hosts`)
			}
			r.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(res *http.Response) error {
			res.Body, res.ContentLength = rename(res.Body, prefix, "")
			res.Header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
			return nil
		},
	}
	s := httptest.NewServer(proxy)
	t.Cleanup(func() {
		s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		target.Path = "/" + prefix + "*"
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target.String(), nil)
		if err != nil {
			t.Error(err)
			return
		}
		if res, err := http.DefaultClient.Do(req); err != nil {
			t.Error(err)
		} else {
			_ = res.Body.Close()
		}
	})
	return s.URL
}
