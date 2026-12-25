package outbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxAnswer is how much of an answer is read, so that the connection can be used again.
const maxAnswer = 64 << 10

// Post sends JSON to a URL. It returns the status of the answer, and what it says. Unless that
// status is a success, the error is a Failure.
//
// A URL can be a secret, so it's in none of the errors.
func Post(ctx context.Context, client *http.Client, to string, body []byte, header map[string]string) (code int, answer []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return 0, nil, &Failure{Reason: "that isn't a URL", Permanent: true}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Panoptes")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		var inside *url.Error
		if errors.As(err, &inside) {
			err = inside.Err
		}
		return 0, nil, Failed(err)
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ = io.ReadAll(io.LimitReader(resp.Body, maxAnswer)) // the status is what counts
	return resp.StatusCode, answer, answered(resp, time.Now())
}

func answered(resp *http.Response, now time.Time) error {
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return nil
	case code >= 300 && code < 400:
		f := Answered(code, true)
		f.Reason += ", a redirect, and those aren't followed"
		return f
	}
	// These may pass. Of the others below 500, the same request will always get the same.
	again := code >= 500 || code == http.StatusRequestTimeout || code == http.StatusConflict ||
		code == http.StatusTooEarly || code == http.StatusTooManyRequests
	f := Answered(code, !again)
	f.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), now)
	return f
}

// retryAfter reads the header, which has seconds or a date. 0 means there's nothing to go by.
func retryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if n, err := strconv.ParseUint(value, 10, 31); err == nil {
		return time.Duration(n) * time.Second //nolint:gosec // it's below 2^31
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(at.Sub(now), 0)
	}
	return 0
}
