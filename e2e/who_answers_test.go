//go:build e2e

package e2e

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Somebody names the network that the switches are managed in. The eye asks there who answers over SNMPv3, but not at an
// address that's excluded. Nobody becomes a device by answering.
func TestWhoAnswersWhereGearIsManaged(t *testing.T) {
	i := installed(t)
	db := connectToDatabase(t)
	answered := func() (ips []string) {
		rows, _ := db.Query(t.Context(), `SELECT host(ip) FROM engine_answers ORDER BY ip`)
		ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return ips
	}
	const excluded = "192.0.2.4/32" // access-1
	x := call(t, i.settings.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: excluded}).GetExclusion().GetExclusionId()
	defer sure(t, i, i.settings.DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x})
	login := call(t, i.infrastructure.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Management", Access: snmpAccess(snmpAuth)}).GetLogin().GetLoginId()
	defer call(t, i.infrastructure.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: login})
	named := sure(t, i, i.infrastructure.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "192.0.2.0/24", LoginIds: []string{login}, EyeIds: []string{i.eye},
	}}).GetNetwork().GetManagementNetworkId()
	defer call(t, i.infrastructure.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: named})

	eventually(t, "the eye has asked everybody", 90*time.Second, func() error {
		var ok bool
		if err := db.QueryRow(t.Context(), `SELECT coalesce(bool_or(last_ok), false) FROM collection_coverage WHERE method = 'engine_discovery' AND target = $1`, named).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no run has come to its end, and %v have answered", answered())
		}
		return nil
	})
	if got := answered(); !slices.Equal(got, []string{"192.0.2.1", "192.0.2.3"}) {
		t.Errorf("%v have answered, want the router and core-1, and not access-1, which is excluded", got)
	}
}
