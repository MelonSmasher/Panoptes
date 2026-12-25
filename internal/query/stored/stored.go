// Package stored keeps the queries in the database meaning what they did when somebody saved them.
//
// Some of them are compared with each other: the saved searches, what each tracked search was from which day on, and what
// an alert rule's search was when it last ran. If only one of them was written in new words, a trend would start over, or a
// rule would take everything that it finds for old news.
package stored

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/query"
)

// beginner is a connection, or a pool of them.
type beginner interface {
	db.Querier
	Begin(ctx context.Context) (pgx.Tx, error)
}

// A place is a column with queries, and the one with what they mean.
type place struct{ table, key, text, meaning string }

// Each row has one query in it. What somebody typed has two: that, and as it's written out. Whoever adds a table with
// queries adds it here, with a column for what they mean that says query.Meaning. A test finds the ones that aren't here.
var places = []place{
	{"saved_searches", "search_id", "query", "meaning"},
	{"saved_searches", "search_id", "normalized", "meaning"},
	{"trend_search_queries", "search_id || ' ' || day", "normalized", "meaning"},
	{"alert_rules", "rule_id", "checked_query", "checked_meaning"},
	{"tag_rules", "rule_id", "query", "meaning"},
	{"tag_rules", "rule_id", "normalized", "meaning"},
}

// Update writes all queries from before the current meaning in today's words, each organization's in one transaction. It
// returns how many there were. It has to be done before anything that knows the current meaning reads them, which the
// migrations see to. An older version that's still running can go on reading them, and what it stores meanwhile has the
// older meaning, which a later Update sees.
func Update(ctx context.Context, q beginner) (int, error) {
	rows, _ := q.Query(ctx, `SELECT org_id FROM organizations ORDER BY org_id`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("updating stored queries: %w", err)
	}
	total := 0
	for _, org := range orgs {
		n := 0
		if err := pgx.BeginFunc(ctx, q, func(tx pgx.Tx) (err error) {
			n, err = updateOrg(ctx, tx, org)
			return err
		}); err != nil {
			return total, fmt.Errorf("updating the stored queries of %s: %w", org, err)
		}
		total += n
	}
	return total, nil
}

func updateOrg(ctx context.Context, tx pgx.Tx, org string) (total int, err error) {
	type row struct {
		Key, Text string
		Meaning   int
	}
	for _, p := range places {
		rows, _ := tx.Query(ctx, fmt.Sprintf(`SELECT %s, %s, %s FROM %s WHERE org_id = $1 AND %[3]s < $2 AND %[2]s IS NOT NULL ORDER BY 1 FOR UPDATE`, p.key, p.text, p.meaning, p.table), org, query.Meaning)
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
		if err != nil {
			return 0, err
		}
		var keys, texts []string
		for _, r := range list {
			if text := query.Update(r.Text, r.Meaning); text != r.Text {
				keys, texts = append(keys, r.Key), append(texts, text)
			}
		}
		total += len(list)
		if len(keys) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s t SET %s = n.text FROM unnest($2::text[], $3::text[]) n (key, text) WHERE t.org_id = $1 AND %s = n.key`, p.table, p.text, p.key), org, keys, texts); err != nil {
			return 0, err
		}
	}
	// The rows with two queries say it once, so this comes after all of them.
	for _, p := range places {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $2 WHERE org_id = $1 AND %[2]s < $2`, p.table, p.meaning), org, query.Meaning); err != nil {
			return 0, err
		}
	}
	return total, nil
}
