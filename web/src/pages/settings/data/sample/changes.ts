import { Code, ConnectError } from "@connectrpc/connect";
import type { ChangeDetail, ChangeEntry, Named, SettingsApi } from "../types";

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

const actions = [
  "user.signed_in", "user.sign_in_failed", "user.set_up", "user.created", "user.role_changed", "user.password_reset", "user.password_changed", "user.confirmation_failed", "user.signed_out_everywhere", "user.let_in", "user.turned_away", "user.linked", "user.link_removed", "user.disabled", "user.enabled", "user.removed", "user.made_owner", "user.shut_out", "user.keys_resumed",
  "export.made", "lookup_key.created", "lookup_key.revoked", "device.changed", "device.scan_requested", "device.scan_all_ports_requested", "device.all_ports_allowed", "device.scan_cancelled", "device.scans_changed", "device.port_own", "device.port_not_own", "device.vnc_pictures_on", "device.vnc_pictures_off", "device.camera_pictures_on", "device.camera_pictures_off", "camera_pictures.on", "camera_pictures.off", "device.vulnerability_suppressed", "device.vulnerability_unsuppressed", "device.merged", "device.split", "device.kept_apart", "device.decision_undone", "device.deleted",
  "devices.tagged", "devices.untagged", "devices.known", "devices.not_known", "devices.change_undone",
  "device.tag_declined", "device.tag_allowed", "tag_rule.created", "tag_rule.changed", "tag_rule.deleted",
  "search.shared", "search.changed", "search.unshared", "search.deleted", "search.tracked", "search.untracked", "alert_rule.created", "alert_rule.changed", "alert_rule.deleted",
  "address.reserved", "address.reservation_canceled", "address.dhcp_part_set", "address.let_go", "address.all_reachable_said", "address.all_reachable_taken_back",
  "directory.turned_on", "directory.changed", "directory.turned_off", "directory.removed",
  "directory_computers.created", "directory_computers.changed", "directory_computers.deleted", "directory_computers.turned_on", "directory_computers.turned_off", "directory_computers.read",
  "sign_in_draft.created", "sign_in_draft.changed", "sign_in_draft.deleted", "sign_in_draft.tested",
  "channel.created", "channel.changed", "channel.deleted", "channel.tested", "channel.retried", "trigger.changed", "site.created", "site.changed", "site.deleted", "site.common_ports_changed",
  "script_key.created", "script_key.revoked", "script_key.woken",
  "device.whose_set", "devices.whose_set", "devices.names_dismissed", "signin_policy.marked", "signin_account.marked", "domain_computers.answered",
  "signin_server.created", "signin_server.revoked", "signin_server.deleted",
  "lease_server.created", "lease_server.deleted",
  "address_space.created", "address_space.changed", "address_space.deleted", "range.created", "range.changed", "range.deleted", "range.every_port_off", "range.every_port_on", "exclusion.created", "exclusion.changed", "exclusion.deleted",
  "old_devices.on", "old_devices.off", "device_deletion.on", "device_deletion.off",
  "dhcp_server.allowed", "dhcp_server.removed",
  "owned_network.added", "owned_network.removed", "mac_convention.added", "mac_convention.removed", "clock.confirmed", "wifi_name.added", "wifi_name.removed", "eye.changed", "eye.revoked", "eye.asked_to_collect", "enrollment_token.created", "enrollment_token.revoked", "switch.added", "switch.changed", "switch.deleted", "switch.out_of_service", "switch.brought_back",
  "switch.tested", "switch.polled", "switch.read_by_itself", "switch.moved_by_itself", "switch.displaced", "switch.mac_approved", "switch.replaced", "switch.read_by_press", "switch.mac_removed", "management_network.asked", "management_network.added_by_itself", "management_network.left_alone", "management_network.looked_at_again", "range_offer.dismissed", "range_offer.restored", "suggestion.dismissed", "suggestion.restored", "snmp_login.created", "snmp_login.changed", "snmp_login.deleted", "snmp_login.put_together", "single_snmp_login.created", "single_snmp_login.changed", "single_snmp_login.deleted", "single_snmp.tested", "single_snmp.saved", "single_snmp.stopped", "management_network.added", "management_network.changed", "management_network.gear_chosen", "management_network.deleted",
  "worker.created", "worker.changed", "worker.site_by_itself", "worker.token_created", "worker.token_revoked", "worker.revoked",
  "visitor_network.marked", "visitor_network.changed", "visitor_network.unmarked",
  "installation.whole_blocks_changed", "gear.goes_out_by_itself",
];

const is = (name: string, value: string): ChangeDetail => ({ name, kind: "is", value });
const became = (name: string, before: string, after: string): ChangeDetail => ({ name, kind: "became", before, after });
const pageSize = 12;

/** A log of what the sample's users did, which the server keeps in the same words. It doesn't grow with what's changed in the sample. */
export function sampleChanges({ now, empty }: { now: number; empty: boolean }): Pick<SettingsApi, "changes" | "undoMany"> {
  const [sam, ash, robin] = ["sam", "ash", "robin"].map((name): Named => ({ id: `user_${name}`, name })) as [Named, Named, Named];
  const done = (ago: number, user: Named | undefined, action: string, object: Partial<Named> = {}, details: ChangeDetail[] = [], from = "192.0.2.101"): Omit<ChangeEntry, "id"> => ({
    at: new Date(now - ago), by: user ? "user" : "nobody", user, from, action, objectId: object.id ?? "", objectName: object.name ?? "", details,
  });
  const all = [
    done(4 * minute, sam, "user.signed_in", sam),
    done(22 * minute, ash, "range.changed", { id: "range_guest", name: "203.0.113.0/24" }, [became("sweep_minutes", "30", "15"), { name: "ports", kind: "count", added: 2, removed: 1 }]),
    done(51 * minute, robin, "device.changed", { id: "dev_02", name: "tank" }, [{ name: "tags", kind: "count", added: 1, removed: 0 }, { name: "notes", kind: "different" }]),
    { ...done(55 * minute, robin, "devices.tagged", { id: "batch_1", name: "voip" }, [is("devices", "15")]), canUndo: true },
    done(hour, undefined, "user.sign_in_failed", {}, [is("more", "212"), is("not_checked", "40")], ""),
    done(1.2 * hour, undefined, "user.sign_in_failed", ash, [], "198.51.100.77"),
    done(2 * hour, robin, "device.vulnerability_suppressed", { id: "dev_01", name: "gw-office" }, [is("vulnerability", "CVE-2999-10003"), is("reason", "false_positive"), is("until", "2027-01-31")]),
    done(3 * hour, ash, "enrollment_token.created", { id: "token_dock" }, [is("site", "Warehouse")]),
    done(5 * hour, ash, "export.made", {}, [is("format", "csv"), is("per", "device"), is("devices", "64")], "2001:db8:10::/64"),
    done(day, ash, "switch.added", { id: "switch_warehouse", name: "sw-warehouse" }, [
      is("name", "sw-warehouse"), is("address", "198.51.100.8"), is("port", "161"), is("site", "Warehouse"), is("address_space", "main"), is("eye", "eye-warehouse"), is("profile", "cisco-ios"), is("snmp", "v2c"),
    ]),
    done(day + hour, sam, "user.role_changed", robin, [became("role", "viewer", "member")]),
    done(day + 2 * hour, robin, "search.shared", { id: "saved_odd", name: "<b>printers</b>\u202e" }),
    done(2 * day, ash, "exclusion.created", { id: "exclusion_1", name: "192.0.2.51/32" }, [is("address_space", "lab")]),
    done(2 * day + hour, sam, "channel.changed", { id: "channel_hook", name: "On call" }, [{ name: "url", kind: "different" }, became("enabled", "no", "yes")]),
    done(6 * day, sam, "user.created", { id: "user_kit", name: "kit@example.com" }, [is("role", "viewer")]),
    done(12 * day, ash, "lookup_key.created", { id: "key_2", name: "Log enrichment" }, [is("per_minute", "60000"), { name: "address_spaces", kind: "count", added: 3, removed: 0 }]),
    { ...done(90 * day, undefined, "user.made_owner", sam, [became("owner", "lee", "sam")], ""), by: "host" as const },
    done(400 * day, sam, "user.set_up", sam),
  ].map((entry, i): ChangeEntry => ({ ...entry, id: `change_${i}` }));
  return {
    async undoMany(batch) {
      const entry = all.find((e) => e.objectId === batch && e.canUndo);
      if (!entry) throw new ConnectError("somebody has taken that back already", Code.FailedPrecondition);
      entry.canUndo = false;
      all.unshift({ ...done(0, sam, "devices.change_undone", { id: batch, name: entry.objectName }, [is("devices", "14"), is("was", "tagged")]), id: `undo_${batch}` });
      return { changed: 14, left: { total: 1, devices: [{ device: { id: "dev_02", name: "tank" }, why: "changed" }] } };
    },
    async changes({ user, kind, action, object, from, until }, cursor) {
      const found = (empty ? all.slice(-1).map((e) => ({ ...e, at: new Date(now - minute) })) : all).filter(
        (e) => (!user || e.user?.id === user) && (!kind || e.action.startsWith(`${kind}.`)) && (!action || e.action === action) && (!object || e.objectId === object) && (!from || e.at >= from) && (!until || e.at < until),
      );
      const start = Number(cursor ?? 0);
      return { entries: structuredClone(found.slice(start, start + pageSize)), next: start + pageSize < found.length ? String(start + pageSize) : undefined, actions };
    },
  };
}
