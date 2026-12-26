import { Link } from "react-router";
import { CopyText } from "../../../parts/CopyText";
import { Untrusted } from "../../../text/Untrusted";
import { partQuery, useSettingsApi } from "../data/source";
import type { Network, Worker } from "../data/types";
import { Loaded } from "../parts";
import { allowCommand } from "../eyes/commands";

/** The networks that a worker scans: the ranges of its sites, in its address spaces, each once. */
export function networksOf({ sites, spaces }: Worker, { ranges }: Network): { cidr: string; site: string }[] {
  const mine = ranges.filter((r) => sites.some((s) => s.id === r.site.id) && spaces.some((s) => s.id === r.space.id));
  return [...new Map(mine.map((r) => [r.settings.cidr, { cidr: r.settings.cidr, site: r.site.name }])).values()];
}

/** What has the firewall guard on a worker's host only let it into the networks of its sites. It's a choice. */
export function GuardSection({ worker, close }: { worker: Worker; close: () => void }) {
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="its networks">
      {(network) => {
        const networks = networksOf(worker, network);
        return (
          <div className="guard">
            <p>
              Run on its host, this only lets <Untrusted text={worker.name} /> into the networks of its sites.
            </p>
            {networks.length === 0 ? (
              <p>
                There's no range at its sites yet. <Link to="/settings/ranges">Go to the ranges</Link>
              </p>
            ) : (
              <CopyText
                label="The command that lets it in there"
                text={allowCommand({ only: true, networks: networks.map((n) => n.cidr), addresses: worker.guardAddresses, canAllow: worker.guardCanAllow ?? false })}
              />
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
