import { useMemo } from "react";
import { counted } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { Chooser } from "./Chooser";
import type { MapNode } from "./data/types";
import { isGear, kinds, nameOf } from "./view";

interface Props {
  /** Those that the map can start from. */
  nodes: MapNode[];
  /** The one at the top now. */
  root: MapNode;
  onChoose(node: MapNode): void;
}

const inOrder = new Intl.Collator("en", { numeric: true });

/** What's typed can be any parts of a name, in any order: "lib 2" finds sw-library-2fl-03. */
const has = (name: string, typed: string) => typed.toLowerCase().split(/\s+/).every((part) => name.toLowerCase().includes(part));

/** Which switch is at the top. A campus has a hundred, so a part of the name finds it. */
export function SwitchChooser({ nodes, root, onChoose }: Props) {
  const all = useMemo(
    () =>
      nodes
        .toSorted((a, b) => Number(isGear(b)) - Number(isGear(a)) || inOrder.compare(nameOf(a), nameOf(b)))
        .map((node) => ({ id: node.id, node, says: <Untrusted text={nameOf(node)} />, note: node.stale ? "doesn't answer" : isGear(node) ? node.devices > 0 && counted(node.devices, "device") : kinds[node.kind].one.toLowerCase() })),
    [nodes],
  );
  return (
    <Chooser
      label="Switch"
      listed="Switches"
      find={(typed) => (typed === undefined ? all : all.filter(({ node }) => has(visible(nameOf(node)), typed.trim())))}
      chosen={root.id}
      value={visible(nameOf(root))}
      none="No switch has that in its name."
      onChoose={(id) => onChoose(nodes.find((n) => n.id === id)!)}
    />
  );
}
