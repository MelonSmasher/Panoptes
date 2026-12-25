import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Table } from "../../../parts/Table";
import { called, counted, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Waiting, WaitingFilter } from "../data/network";
import { waitingQuery } from "../data/queries";
import type { Named } from "../data/types";
import { Ago, At } from "./Ago";

interface Props {
  /** Which ones to list: those in a range, or those that wait for a router. */
  filter: WaitingFilter;
  count: number;
  /** What they wait for, such as the names of routers. */
  children: ReactNode;
}

/** Says how many addresses are waiting for a router, and lists them once it's opened. */
export function WaitingAddresses({ filter, count, children }: Props) {
  const [open, setOpen] = useState(false);
  return (
    <details className="more waiting" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        {counted(count, "address is", "addresses are")} waiting for {children}
      </summary>
      {open && <Addresses filter={filter} />}
    </details>
  );
}

const names = (routers: Named[]) => list(routers.map((router) => called(router, "router")));

/** The names of routers, for the line above. */
export const Routers = ({ routers }: { routers: Named[] }) => (routers.length > 0 ? <Untrusted text={names(routers)} /> : "a router that knows more");

function Addresses({ filter }: { filter: WaitingFilter }) {
  const { data, error, refetch } = useQuery(waitingQuery(useSearchApi(), filter));
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading the addresses…</p>;
  if (data.addresses.length === 0) return <p>None are waiting any more.</p>;
  const { routers, addresses, total } = data;
  const one = addresses.length === 1;
  // Most often there's one router, and then the sentence has said so.
  const differ = routers.length > 1 || (routers.length === 1 && addresses.some((a) => a.routers.length !== 1));
  return (
    <div className="waiting__list">
      {routers.length === 0 ? (
        <p>
          Somebody answers at {one ? "this address" : "these addresses"}, and no router that has been read since knows who. {one ? "It" : "Each"} becomes a device
          without a MAC address after a day.
        </p>
      ) : (
        <p>
          Somebody answers at {one ? "this address" : "these addresses"}, and only the {routers.length === 1 ? "router knows" : "routers know"} who.
          <LastRead routers={routers} /> Once {routers.length === 1 ? "it answers" : "they answer"} again, {one ? "it becomes a device" : "they become devices"}. Without that,{" "}
          {one ? "it" : "each"} becomes a device without a MAC address after a day.
        </p>
      )}
      <Table label="Addresses that are waiting" columns={["Address", ...(differ ? ["Waiting for"] : []), "Since", "A device anyway on"]}>
        {addresses.map((a) => (
          <tr key={`${a.space.id} ${a.ip}`}>
            <th scope="row">{a.ip}</th>
            {differ && <td>{a.routers.length > 0 ? <Untrusted text={names(a.routers)} /> : "Nothing any more"}</td>}
            <td data-label="Since">
              <Ago date={a.since} />
            </td>
            <td data-label="A device anyway on">
              <At date={a.until} />
            </td>
          </tr>
        ))}
      </Table>
      {total > addresses.length && <p>And {(total - addresses.length).toLocaleString("en")} more, which haven't waited as long.</p>}
    </div>
  );
}

function LastRead({ routers }: { routers: Waiting["routers"] }) {
  return routers.map(({ router, lastRead }) => (
    <span key={router.id}>
      {" "}
      <Untrusted text={called(router, "router")} />{" "}
      {lastRead ? (
        <>
          was last read <Ago date={lastRead} />
        </>
      ) : (
        "has never been read"
      )}
      .
    </span>
  ));
}
