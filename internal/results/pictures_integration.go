//go:build integration

package results

import (
	"context"

	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// IssueForTest lets the API concurrency test run a real scheduling transaction without a bus.
func (r *Results) IssueForTest(ctx context.Context) error { return r.issue(ctx) }

// ApplyForTest delivers a synthetic worker result through the usual transaction.
func (r *Results) ApplyForTest(ctx context.Context, result *contract.Result) error {
	return r.apply(ctx, result, r.cfg.Now())
}
