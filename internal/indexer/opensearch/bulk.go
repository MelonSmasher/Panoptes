package opensearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// maxBulk is about how many bytes go into one bulk request. OpenSearch refuses requests over
// 100 MB, and works best with far less.
const maxBulk = 8 << 20

// A Write puts one document into an index, or takes it out. The version decides which of two
// writes to a document is newer, whatever order they arrive in.
type Write struct {
	Index, ID string
	Version   int64
	// Doc is the document as JSON. Nil deletes it.
	Doc []byte
}

// Bulk sends writes, and returns what became of each, in the same order: nil if the document
// is now at the write's version or a newer one. Otherwise the error is an *Error for a write
// that OpenSearch turned down, or whatever kept the request from working.
func (c *Client) Bulk(ctx context.Context, writes []Write) []error {
	errs := make([]error, len(writes))
	for start := 0; start < len(writes); {
		var body bytes.Buffer
		end := start
		for end < len(writes) && (end == start || body.Len()+len(writes[end].Doc) < maxBulk) {
			writes[end].encode(&body)
			end++
		}
		c.bulk(ctx, writes[start:end], body.Bytes(), errs[start:end])
		start = end
	}
	return errs
}

func (w Write) encode(b *bytes.Buffer) {
	type action struct {
		Index       string `json:"_index"`
		ID          string `json:"_id"`
		Version     int64  `json:"version"`
		VersionType string `json:"version_type"`
	}
	op := "index"
	if w.Doc == nil {
		op = "delete"
	}
	// Strings and numbers always encode.
	line, _ := json.Marshal(map[string]action{op: {w.Index, w.ID, w.Version, "external"}})
	b.Write(line)
	b.WriteByte('\n')
	if w.Doc != nil {
		b.Write(w.Doc)
		b.WriteByte('\n')
	}
}

func (c *Client) bulk(ctx context.Context, writes []Write, body []byte, errs []error) {
	fail := func(err error) {
		for i := range errs {
			errs[i] = err
		}
	}
	type result struct {
		Status int `json:"status"`
		Error  *struct {
			Type, Reason string
			CausedBy     *struct{ Reason string } `json:"caused_by"`
		} `json:"error"`
	}
	var reply struct {
		Items []map[string]result `json:"items"`
	}
	if err := c.Do(ctx, http.MethodPost, "/_bulk", body, &reply); err != nil {
		fail(err)
		return
	}
	if len(reply.Items) != len(writes) {
		fail(fmt.Errorf("opensearch: %d answers to %d writes", len(reply.Items), len(writes)))
		return
	}
	for i, item := range reply.Items {
		w := writes[i]            //nolint:gosec // they're equally many
		for op, r := range item { // there's only one
			// A conflict means that the index has this version already, or a newer one. A delete
			// that finds nothing has a 404 but no error, and still leaves its mark.
			if r.Error == nil || r.Status == http.StatusConflict {
				continue
			}
			e := &Error{Method: op, Path: w.Index + "/" + w.ID, Status: r.Status, Type: r.Error.Type, Reason: r.Error.Reason, Item: true}
			if r.Error.CausedBy != nil && r.Error.CausedBy.Reason != "" {
				e.Reason += ": " + r.Error.CausedBy.Reason
			}
			errs[i] = e
		}
	}
}
