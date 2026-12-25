package devices

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// guests returns the hypervisors that give their guests addresses like this device's. If one of its addresses belongs to
// hardware, there are none: the computer that virtual machines run on has addresses like theirs as well.
func guests(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID) ([]string, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT mac::text FROM device_macs WHERE org_id = $1 AND device_id = $2 ORDER BY 1 LIMIT 1000`, org, id)
	macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	return guestsOf(macs)
}

func guestsOf(macs []string) ([]string, error) {
	var of []string
	for _, text := range macs {
		mac, err := identity.ParseMAC(text)
		if err != nil {
			return nil, err
		}
		switch on := identity.GuestOf(mac); {
		case on != "" && !slices.Contains(of, on):
			of = append(of, on)
		case on == "" && builtIn.Classify(mac) == identity.MACUniversal:
			return nil, nil
		}
	}
	return of, nil
}

// telling fits the names of interfaces that a virtual machine has. A switch has thousands of others. The trigger
// classify_interface_told has the same.
const telling = `vmxnet|vmware|virtio|red hat|hyper-v|xen|citrix pv|xcp-ng`

// tellingInterfaces returns what a polled device calls its interfaces, if that says something about what it runs on.
func tellingInterfaces(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID) ([]string, error) {
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT v.said FROM infrastructure_devices i JOIN infrastructure_interfaces x USING (org_id, infrastructure_device_id)
		CROSS JOIN LATERAL (VALUES (x.name), (x.description)) AS v (said)
		WHERE i.org_id = $1 AND i.device_id = $2 AND v.said ~* $3 ORDER BY 1 LIMIT 50`, org, id, telling)
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
