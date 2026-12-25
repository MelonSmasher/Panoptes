import { useQuery } from "@tanstack/react-query";
import { useSignIns, type SignIn } from "../../../api/networkSignIns";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At } from "../parts/Ago";

export function NetworkSignIns({ id }: { id: string }) {
  const api = useSignIns();
  const admin = useSession().session.role === "admin";
  const { data, error, refetch } = useQuery({
    queryKey: ["network-signins", "device", id],
    queryFn: ({ signal }) => api.device(id, signal),
    enabled: admin,
    refetchInterval: 60000,
  });
  if (!admin) return null;
  if (error) return <p className="network-signins">Couldn't read network sign-ins. <button className="link" type="button" onClick={() => void refetch()}>Try again</button></p>;
  if (!data || (!data.entries.length && !data.reportsMissing)) return null;

  const [last, ...others] = data.entries.filter((e) => e.kind === "person");
  const computer = data.entries.find((e) => e.kind === "computer");
  const hint = data.entries.find((e) => e.kind === "hint" || e.kind === "uncertain");
  return (
    <section className="network-signins" aria-labelledby="signins">
      <h2 id="signins">Who signed in</h2>
      {data.reportsMissing && <p>Newer sign-ins may be missing because a server has stopped reporting.</p>}
      {last && <p><Account entry={last} strong /></p>}
      {others.length > 0 && (
        <details>
          <summary>{others.length} more</summary>
          <ul>{others.map((e, i) => <li key={i}><Account entry={e} /></li>)}</ul>
        </details>
      )}
      {computer && <p>As the computer <Account entry={computer} /></p>}
      {hint?.kind === "uncertain" && <p>It may be the computer <Untrusted text={hint.account} />. The sign-in server couldn't confirm that.</p>}
      {hint?.kind === "hint" && <p>Calls itself <Untrusted text={hint.account} />, but the server refused that <Ago date={hint.last} />.</p>}
      {data.gap && <p className="quiet">Sign-ins from <At date={data.gap.since} /> to <At date={data.gap.until} /> may be missing, because there's a gap in a server's log.</p>}
    </section>
  );
}

function Account({ entry: { account, last, days }, strong = false }: { entry: SignIn; strong?: boolean }) {
  const today = last.toDateString() === new Date().toDateString();
  return (
    <>
      {strong ? <strong><Untrusted text={account} /></strong> : <Untrusted text={account} />}, <Ago date={last} words={today ? "today" : dayWords(last)} />
      <span className="quiet">, on {days} of the last 90 days</span>
    </>
  );
}
