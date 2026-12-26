package api

import "github.com/melonsmasher/panoptes/internal/enroll/mayuse"

// silentLooks are the looks (l) at the address of a device (d, with its state st and its login s) that nobody has answered
// since it was last read. An eye that asks a single address and gets no answer has looked there as much as the one that
// reads the device. $1 is the organization.
//
// Ingest has settled for each whether it counts at all: see noteLook there. While anybody answers any eye, somebody else
// claims the address, or an exclusion keeps everybody away from the device, silence says nothing. Neither does it for a
// device that's read over SNMPv2c, which may never answer this question.
var silentLooks = `address_looks l WHERE l.org_id = $1 AND l.address_space_id = d.address_space_id AND l.ip = d.address AND NOT l.answered
	AND l.looked_at > coalesce(st.answered_at, 'epoch') AND (` + mayuse.VersionInUse("s") + `) = 'v3' AND coalesce(s.withheld, '') NOT IN ('excluded', 'other_address_excluded')
	AND NOT EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = l.address_space_id AND a.ip = l.ip AND a.answered_at > coalesce(st.answered_at, 'epoch'))
	AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = l.address_space_id AND b.ip = l.ip AND b.closed_at IS NULL AND b.contested)
	AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = l.address_space_id AND n.ip = l.ip AND n.contest_until = 'infinity')`
