import { Link } from "react-router";
import { CopyText } from "../../../parts/CopyText";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { partQuery, useSettingsApi } from "../data/source";
import type { Network, Worker } from "../data/types";
import { Loaded } from "../parts";
import { applyGuard, guardFile } from "../ranges/PortScans";

/** The networks that a worker scans: the ranges of its sites, in its address spaces, each once. */
export function networksOf({ sites, spaces }: Worker, { ranges }: Network): { cidr: string; site: string }[] {
  const mine = ranges.filter((r) => sites.some((s) => s.id === r.site.id) && spaces.some((s) => s.id === r.space.id));
  return [...new Map(mine.map((r) => [r.settings.cidr, { cidr: r.settings.cidr, site: r.site.name }])).values()];
}

/** One for each network, with the site's name once above those that are its own. */
const section = (networks: { cidr: string; site: string }[]) =>
  [...Map.groupBy(networks, (n) => n.site)]
    .map(([site, those]) => `# ${visible(site).replaceAll("\n", " ")}\n${those.map(({ cidr }) => `[[worker.routed]]\ncidr = "${visible(cidr)}"\ninterface = "?"`).join("\n\n")}`)
    .join("\n\n");

/** What to put into the firewall guard's settings on a worker's host, so that it only gets to the networks of its sites. It's a choice. */
export function GuardSection({ worker, close }: { worker: Worker; close: () => void }) {
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="its networks">
      {(network) => {
        const networks = networksOf(worker, network);
        return (
          <div className="guard">
            <p>
              <Untrusted text={worker.name} /> only gets scans for its sites. If its host shouldn't let it anywhere else either, the firewall guard there can see to that. Only somebody with root on that host can set it, so that nobody can send the worker elsewhere from here.
            </p>
            {networks.length === 0 ? (
              <p>
                There's no range at its sites yet. <Link to="/settings/ranges">Go to the ranges</Link>
              </p>
            ) : (
              <>
                <p>
                  Put {networks.length === 1 ? "this" : `these ${counted(networks.length, "section")}`} at the end of <code>{guardFile}</code>, below its section <code>[worker]</code>. If there's none, take it from <code>hostguard.example.toml</code> first. In place of each question mark, put
                  the interface that <code>ip route get</code> names after “dev” for an address in that network. Leave out networks that are in <code>vlan_interfaces</code> already.
                </p>
                <CopyText label="The sections for its networks" text={section(networks)} />
                <p>Then have the guard check it, and use it:</p>
                <CopyText label="The command that applies it" text={applyGuard} />
                <p className="entry__aside">
                  Do this again when a range is added to its sites. With <code>PANOPTES_WORKER_NEEDS_GUARD=true</code> in <code>.env</code> on that host, the worker scans nothing unless the guard is in place.
                </p>
              </>
            )}
            <div className="form__buttons">
              <button className="button button--quiet" type="button" onClick={close}>
                Close
              </button>
            </div>
          </div>
        );
      }}
    </Loaded>
  );
}
