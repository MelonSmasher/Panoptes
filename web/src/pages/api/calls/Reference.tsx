import { Table } from "../../../parts/Table";
import { Untrusted } from "../../../text/Untrusted";
import type { Field, ProblemKind, ProgramCall } from "../data/types";

/** Every field that an answer can have. */
export function Fields({ of: fields }: { of: Field[] }) {
  return (
    <details className="more">
      <summary>Fields of the answer ({fields.length})</summary>
      <Table label="Fields of the answer" columns={["Field", "Type", "What it is"]}>
        {fields.map(({ path, type, about, optional }) => (
          <tr key={path}>
            <th className="mono" scope="row">
              <Untrusted text={path} name />
            </th>
            <td>
              <Untrusted text={type} />
              {optional && ", not always there"}
            </td>
            <td>
              <Untrusted text={about} />
            </td>
          </tr>
        ))}
      </Table>
    </details>
  );
}

/** The columns of a file, for each kind of row. */
export function Columns({ of: { by, of } }: { of: NonNullable<ProgramCall["columns"]> }) {
  return (
    <details className="more">
      <summary>Columns of the file</summary>
      <Table label="Columns of the file" columns={["Rows", "Columns"]}>
        {of.map(({ value, names }) => (
          <tr key={value}>
            <th className="mono" scope="row">
              <Untrusted text={`${by}=${value}`} />
            </th>
            <td className="mono">
              <Untrusted text={names.join(", ")} />
            </td>
          </tr>
        ))}
      </Table>
    </details>
  );
}

/** What can go wrong. */
export function Problems({ of: problems }: { of: ProblemKind[] }) {
  const coded = problems.some((p) => p.code);
  return (
    <details className="more">
      <summary>Errors ({problems.length})</summary>
      <Table label="Errors" columns={["Status", ...(coded ? ["Code"] : []), "What it means"]}>
        {problems.map(({ status, code, about }) => (
          <tr key={`${status} ${code}`}>
            <th className="mono" scope="row">
              {status}
            </th>
            {coded && <td className="mono">{code && <Untrusted text={code} />}</td>}
            <td>
              <Untrusted text={about} />
            </td>
          </tr>
        ))}
      </Table>
    </details>
  );
}
