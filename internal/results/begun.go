package results

// hadLook is an SQL condition for the service s, for the jobs of one kind, screen or camera: that it had its look since $4, or may
// have had it. $1 to $3 are the organization, the device and the address space.
//
// A VNC screen or a camera is looked at once a day at most, because a look can have a price: some servers end when a viewer leaves.
// So a job uses up the day of what it allows. It gives it back only if its worker says at the end that it hasn't begun, as when somebody
// has cancelled the scan before that. Any doubt counts as a look, and a job that nobody hears of again keeps the day.
func hadLook(kind string) string {
	ports := "j." + kind + "_ports"
	// Only the first worker that gets a job may look, so only that one can say it. All that it had to say has to be there. If the bus had
	// the job twice, there are two of them. 0 is a worker that doesn't know which one it is: it can take the day, but not give it back.
	unused := `coalesce((SELECT bool_and(coalesce(u.delivery = 1 AND NOT u.spoiled AND cardinality(u.parts) >= u.expected AND s.port <> ALL (u.begun_` + kind + `s), false))
				FROM enrichment_runs u WHERE u.org_id = j.org_id AND u.job_id = j.job_id AND u.delivery <= 1 AND NOT u.is_block), false)`
	return `(EXISTS (SELECT FROM enrichment_jobs j WHERE j.org_id = $1 AND ` + isDevice("j.device_id", "$2") + `
				AND j.address_space_id = $3 AND j.issued_at > $4 AND s.port = ANY(` + ports + `) AND NOT ` + unused + `)
			-- The job can be another device's by now, if somebody has split this one off from it.
			OR EXISTS (SELECT FROM active_services o WHERE o.org_id = $1 AND ` + isDevice("o.device_id", "$2") + `
				AND o.address_space_id = $3 AND o.port = s.port AND o.protocol = s.protocol AND o.picture_issued_at > $4
				AND NOT coalesce((SELECT bool_and(` + unused + `) FROM enrichment_jobs j
					WHERE j.org_id = $1 AND j.address_space_id = $3 AND j.issued_at = o.picture_issued_at AND s.port = ANY(` + ports + `)), false)))`
}
