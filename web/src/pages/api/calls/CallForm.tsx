import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useSession } from "../../../auth/SessionGate";
import { CopyText } from "../../../parts/CopyText";
import { Checks, Choice, CodeField, LinesField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePhone } from "../../../parts/usePhone";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { useProgramsApi } from "../data/source";
import type { Answer, Param, ProgramCall, Sight } from "../data/types";
import { Example, Reply } from "./Reply";
import { Columns, Fields, Problems } from "./Reference";
import { QueryField } from "./QueryField";
import { curlOf, requestOf, type Values } from "./request";

/** What a key of each kind can get to see besides, as when it's made. */
const sights: Record<ProgramCall["key"], { value: Sight; label: string }[]> = {
  search: [
    { value: "vulnerabilities", label: "Known vulnerabilities" },
    { value: "notes", label: "Notes about devices" },
  ],
  lookup: [
    { value: "services", label: "Open ports, protocols and software" },
    { value: "vulnerabilities", label: "Known vulnerabilities" },
  ],
};

/** These have an example of the network's own, so that there's something in the answer. */
const ofADevice = ["id", "ip", "ips"];

interface Props {
  call: ProgramCall;
  /** A key for it that was just made. */
  secret?: string;
  /** Puts the cursor into the first field. */
  ready: boolean;
}

/** A call to fill in and send, and what comes back. */
export function CallForm({ call, secret, ready }: Props) {
  const { searchOff } = useSession().session;
  const search = useSearchApi();
  const wanted = !searchOff && call.params.some((p) => ofADevice.includes(p.name));
  const { data, isLoading } = useQuery({
    queryKey: ["programs", "example"],
    async queryFn({ signal }): Promise<Values> {
      const [hit] = (await search.search({ query: "", page: 1, pageSize: 1, facets: [] }, signal)).hits;
      const ip = hit?.addresses[0]?.ip;
      return { ...(hit && { id: hit.id }), ...(ip && { ip, ips: ip }) };
    },
    enabled: wanted,
    retry: false,
    staleTime: Infinity,
  });
  if (isLoading) return <p role="status">Loading an example…</p>;
  return <Filled call={call} secret={secret} ready={ready} examples={wanted ? (data ?? {}) : {}} />;
}

function Filled({ call, secret, ready, examples }: Props & { examples: Values }) {
  const api = useProgramsApi();
  const phone = usePhone(); // where half of the screen would be a keyboard
  const [values, setValues] = useState<Values>(() => Object.fromEntries(call.params.map((p) => [p.name, examples[p.name] ?? p.example])));
  const [sees, setSees] = useState<string[]>([]);
  const [answer, setAnswer] = useState<Answer>();
  const request = requestOf(call, values);
  return (
    <div className="callform">
      <div className="callform__ask">
        <Form
          action="Send"
          busyAction="Sending…"
          submit={async () => {
            try {
              // The last answer stays until there's another one, so that somebody sees what changes.
              setAnswer(await api.tryCall({ id: call.id, ...request, sees: sights[call.key].map((s) => s.value).filter((s) => sees.includes(s)) }));
            } catch (err) {
              setAnswer(undefined);
              throw err;
            }
          }}
        >
          {call.params.map((param, i) => (
            <ParamField key={param.name} param={param} autoFocus={ready && !phone && i === 0} initial={examples[param.name] ?? param.example} value={values[param.name]!} onChange={(value) => setValues((before) => ({ ...before, [param.name]: value }))} />
          ))}
          <Checks label="The key also sees" name="sees" value={sees} onChange={setSees} options={sights[call.key]} />
        </Form>
        <CopyText label="The same with curl" text={curlOf(call, request, window.location.origin, secret)} />
      </div>
      {answer ? <Reply answer={answer} /> : <Example of={call.example} />}
      <div className="callform__reference">
        {call.fields.length > 0 && <Fields of={call.fields} />}
        {call.columns && <Columns of={call.columns} />}
        <Problems of={call.problems} />
      </div>
    </div>
  );
}

function ParamField({ param, initial, value, autoFocus, onChange }: { param: Param; initial: string; value: string; autoFocus: boolean; onChange(value: string): void }) {
  const name = visible(param.name);
  const field = { label: name, name: param.name, value, required: param.required, autoFocus, hint: <Untrusted text={param.about} /> };
  switch (param.how) {
    case "search":
      return <QueryField name={param.name} hint={param.about} query={initial} autoFocus={autoFocus} onChange={onChange} />;
    case "one":
      return <Choice label={name} name={param.name} value={value} hint={field.hint} onChange={onChange} options={param.options.map((option) => ({ value: option, label: visible(option) }))} />;
    case "lines":
      return <LinesField {...field} onChange={(event) => onChange(event.target.value)} />;
    case "number":
      return <CodeField {...field} type="number" min={param.min} max={param.max} onChange={(event) => onChange(event.target.value)} />;
    case "text":
      return <CodeField {...field} onChange={(event) => onChange(event.target.value)} />;
  }
}
