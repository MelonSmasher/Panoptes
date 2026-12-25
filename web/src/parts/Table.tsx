import type { ReactNode } from "react";
import "./table.css";

interface Props {
  /** What's in it, for people who can't see the heading above it. */
  label: string;
  columns: string[];
  /** One row each, whose first cell is a th with the scope "row". */
  children: ReactNode;
}

/** Facts in columns. On a phone, each row becomes a short block of its own. */
export function Table({ label, columns, children }: Props) {
  return (
    <table className="table" aria-label={label}>
      <thead>
        <tr>
          {columns.map((c) => (
            <th key={c} scope="col">
              {c}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  );
}

/** Facts one by one, each with its name. */
export function FactList({ facts }: { facts: [name: string, value: ReactNode][] }) {
  return (
    <dl className="factlist">
      {facts.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
