package db

// Lock order for a transaction (including its helpers, triggers and FK checks).
// Skip what you don't need. Take the strongest mode you'll need the first time.
//
//  1. Pictures (exclusive for the installation default, shared for inventory).
//  2. Users, including the caller, in user_id order. Then sessions. Take the
//     people lock after users when admitting or linking an identity.
//  3. Organization settings, catalog, support, deleting, switches, job issuer
//     (advisory). Take the relevant gate before reading the state it protects.
//     Then visitor_networks by visitor_network_id, and lease_servers by server_id.
//  4. engine_looks by (management_network_id, eye_id, ip) (taken after
//     settings in enroll and after switches before inventory in ingest.apply),
//     existing enrichment_jobs by job_id, addresses by (address_space_id, ip),
//     devices by device_id. Use COLLATE "C" for inventory text keys.
//  5. Device MACs by (mac, address_space_id), bindings by binding_id,
//     infrastructure_devices, gear_tries by try_id, then the other
//     infrastructure tables, enrichment_schedule by
//     (device_id, address_space_id), web_pages by (address_space_id, ip, port).
//     Then dhcp_leases, lease_names and lease_parts, as a deletion does.
//     Then dhcp_scopes, dhcp_scope_days and dhcp_scopes_full, each by network.
//     For silence, lock infrastructure_devices by ID, then infrastructure_contact by ID,
//     then infrastructure_silent_days by ID and day. The timer also takes the switches lock.
//     infrastructure_unanswered_days belongs to SNMPv2c alone. The timer never touches it.
//  6. clock_state, a single row for the whole installation. Whoever looks at the clock (observe_clock) does it in
//     a statement of its own and holds nothing. After it, there's only what's logged or queued.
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
// See dbtest's lock tracer for the subset checked during integration tests.
