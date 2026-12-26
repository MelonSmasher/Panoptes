import { Entries } from "../../../parts/Section";
import { Notice } from "../../../shell/Notice";
import { partQuery, useSettingsApi } from "../../settings/data/source";
import type { LookupKey, ScriptKey } from "../../settings/data/types";
import { Loaded } from "../../settings/parts";
import { LookupKeyEntry } from "./LookupKeys";
import { isOver, ScriptKeyEntry } from "./ScriptKeys";

/** What each kind of key may do. */
export const kindNames = { search: "Search and export", lookup: "Look up an address" };

type Key = { kind: "search"; key: ScriptKey } | { kind: "lookup"; key: LookupKey };

/** Every key that a program can have, the newest first. */
export function Keys() {
  const api = useSettingsApi();
  return (
    <Loaded query={partQuery(api, "scriptKeys")} what="the keys">
      {(scripts) => (
        <Loaded query={partQuery(api, "keys")} what="the keys">
          {(lookups) => <List of={[...scripts.map((key): Key => ({ kind: "search", key })), ...lookups.map((key): Key => ({ kind: "lookup", key }))]} />}
        </Loaded>
      )}
    </Loaded>
  );
}

function List({ of: all }: { of: Key[] }) {
  const newest = all.toSorted((a, b) => b.key.created.getTime() - a.key.created.getTime());
  const { working = [], over = [] } = Object.groupBy(newest, (one) => ((one.kind === "search" ? isOver(one.key) : one.key.revoked) ? "over" : "working"));
  return (
    <>
      {working.length > 0 ? <Shown keys={working} /> : <Notice title="No program has a key" />}
      {over.length > 0 && (
        <details className="more">
          <summary>Keys that no longer work ({over.length})</summary>
          <Shown keys={over} />
        </details>
      )}
    </>
  );
}

const Shown = ({ keys }: { keys: Key[] }) => (
  <Entries>{keys.map((one) => (one.kind === "search" ? <ScriptKeyEntry key={one.key.id} of={one.key} /> : <LookupKeyEntry key={one.key.id} of={one.key} />))}</Entries>
);
