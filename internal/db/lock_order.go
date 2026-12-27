package db

// Lock order for a transaction (including its helpers, triggers and FK checks).
// Skip what you don't need. Take the strongest mode you'll need the first time.
//
//  1. Pictures (exclusive for the installation default, shared for inventory).
//  2. Users, including the caller, in user_id order. Then sessions. Take the
//     people lock after users when admitting or linking an identity.
//  3. Organization settings, catalog, support, deleting, switches, job issuer
//     (advisory), then organizations. Take the relevant gate before reading
//     the state it protects.
//     Then visitor_networks by visitor_network_id, and lease_servers by server_id.
//     A deletion by age holds deletion_state after pictures and before deleting.
//  4. engine_looks by (management_network_id, eye_id, ip) (taken after
//     settings in enroll and after switches before inventory in ingest.apply),
//     existing enrichment_jobs by job_id, addresses by (address_space_id, ip),
//     devices by device_id. Use COLLATE "C" for inventory text keys.
//  5. Device MACs by (mac, address_space_id), bindings by binding_id,
//     infrastructure_devices, gear_tries by try_id, then the other
//     infrastructure tables, web_sites by (address_space_id, ip, name),
//     enrichment_schedule by
//     (device_id, address_space_id), web_pages by (address_space_id, ip, port).
//     Then dhcp_leases, lease_names and lease_parts, as a deletion does.
//     Then eye_networks by range_id: ingest learns there from sweeps, and a deletion takes devices out of it.
//     Then dhcp_scopes, dhcp_scope_days and dhcp_scopes_full, each by network.
//     For silence, lock infrastructure_devices by ID, then infrastructure_contact by ID,
//     then infrastructure_silent_days by ID and day. The timer also takes the switches lock.
//     infrastructure_unanswered_days belongs to SNMPv2c alone. The timer never touches it.
//  6. single_approvals by device_id, then eyes by eye_id. A trigger marks the eye
//     when an approval changes or goes, and writing an eye's config takes all of
//     its approvals. So lock those of every eye involved before the first change
//     (single.LockEyes), or leave the config to the Finisher. A change of the
//     inventory can do both by triggers, so ingest takes in readings of single
//     devices in a transaction of their own.
//  7. clock_state, a single row for the whole installation. Whoever looks at the clock (observe_clock) does it in
//     a statement of its own and holds nothing. After it, there's only what's logged or queued.
//  8. classify_queue by device_id, with classify_again: a statement brings all of its devices at once, and never one
//     row after the other. A transaction with several such statements can still meet the hourly run of package whose,
//     which brings all devices of its computers. That one gives way (whose.givingWay).
//
// Whoever writes gear_tries holds switches (3): ingest notes what a first look
// has found, and the api starts and ends tries. So nobody waits for its rows
// while holding others. A deletion that ends tries takes switches for that,
// right after deleting.
//
// Order the whole set, not each loop iteration. Lock with SELECT ... ORDER BY
// before a bulk write (ANY doesn't impose order). If discovery needs a later
// row, read without locking, lock in order and recheck, or abort and restart.
// SKIP LOCKED and NOWAIT don't wait but successful locks still count. An insert
// of a fresh ID doesn't wait on that ID, but an upsert may. FK KEY SHARE blocks
// deletion and FOR UPDATE, even when compatible with NO KEY UPDATE.
//
// Existing exceptions include absence decisions (bindings first), polled
// inventory and late version bumps in inventory.Tx.finish. Keep retries at
// the outer transaction boundary until those paths can prelock their sets.
// Another one is a batch of bindings or addresses that ends several
// single_approvals: triggers take them in the order of the batch, and the eye
// after the first. Taking them beforehand would cost every batch of every
// installation a query for what hardly ever happens. So ingest and every change
// of settings (Server.change) try again instead. The import of switches doesn't:
// somebody confirms it in between, and can run it again.
// See dbtest's lock tracer for the subset checked during integration tests.
