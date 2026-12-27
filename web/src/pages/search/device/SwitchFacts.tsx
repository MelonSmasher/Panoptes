import type { ReactNode } from "react";
import { Link } from "react-router";
import { wattsOf, type PowerUnit } from "../../../parts/portHealth";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { SwitchPorts, SwitchSpanningTree } from "../data/network";
import { Ago } from "../parts/Ago";

/** What a switch says about itself, beside each other. */
export function SwitchFacts({ of: { description, location, contact, portsRead, hostsRead, spanningTree, ports, powerUnits } }: { of: SwitchPorts }) {
  const facts: [name: string, value: ReactNode][] = [
    ["System", description && <Untrusted text={description} multiline />],
    ["Place", location && <Untrusted text={location} />],
    ["Contact", contact && <Untrusted text={contact} />],
    ["Power given", powerUnits && powerUnits.length > 0 && <Power units={powerUnits} />],
    ["Spanning tree", spanningTree && <Tree of={spanningTree} />],
    ["Ports read", portsRead ? <Ago date={portsRead} /> : "Not yet"],
    ["Devices read", hostsRead ? <Ago date={hostsRead} /> : ports.length > 0 && "Not yet"],
  ];
  return (
    <dl className="switchfacts">
      {facts.map(
        ([name, value]) =>
          value && (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ),
      )}
    </dl>
  );
}

/** All of a stack together, and then each switch of it. */
const Power = ({ units }: { units: PowerUnit[] }) => (
  <>
    {wattsOf(units)}
    {units.length > 1 && <span className="switchfacts__each"> {units.map((u) => `unit ${u.unit}: ${wattsOf([u])}`).join(", ")}</span>}
  </>
);

/** Who's its root, and when it last changed. Of several trees, only one is read that far. */
function Tree({ of: { isRoot, root, rootMac, rootPort, topologyChanged, multipleTrees, readAt } }: { of: SwitchSpanningTree }) {
  const name = root ? (
    root.id ? (
      <Link to={`/device/${encodeURIComponent(root.id)}/network`}>
        <Untrusted text={called(root, "switch")} />
      </Link>
    ) : (
      <Untrusted text={root.name} />
    )
  ) : (
    rootMac && <Untrusted text={rootMac} />
  );
  const said: ReactNode[] = [
    isRoot ? (multipleTrees ? "Root of one of several" : "Root") : multipleTrees && "Several",
    !isRoot && name && <>root {name}{rootPort && <> through <Untrusted text={rootPort} /></>}</>,
    topologyChanged && <>changed <Ago date={topologyChanged} /></>,
    readAt && <>as of <Ago date={readAt} /></>,
  ].filter(Boolean);
  return (
    <span>
      {said.map((one, i) => (
        <span key={i}>
          {i > 0 && ", "}
          {one}
        </span>
      ))}
    </span>
  );
}
