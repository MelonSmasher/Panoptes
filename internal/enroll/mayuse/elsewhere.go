package mayuse

import (
	"context"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Elsewhere is an SQL condition: an eye says that others are around it than in its own networks, and that it's in none of those. Then it gets no
// login for anybody new. The gear that it reads stays in its config, since it holds those logins back by itself and goes on once it's back.
func Elsewhere(org, eye string) string {
	return `(EXISTS (SELECT 1 FROM eye_network_reports nr WHERE nr.org_id = ` + org + ` AND nr.eye_id = ` + eye + ` AND nr.state = 'another')
		AND NOT EXISTS (SELECT 1 FROM eye_network_reports nr WHERE nr.org_id = ` + org + ` AND nr.eye_id = ` + eye + ` AND nr.state = 'own'))`
}

// IsElsewhere is Elsewhere for one eye.
func IsElsewhere(ctx context.Context, q db.Querier, org, eye string) (is bool, err error) {
	err = q.QueryRow(ctx, `SELECT `+Elsewhere("$1", "$2"), org, eye).Scan(&is)
	return is, err
}
