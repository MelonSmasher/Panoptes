import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { CodeField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { called, counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { DhcpServerName, macInDuid } from "../../search/parts/dhcp";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useSettingsApi } from "../data/source";
import type { DhcpSegment, DhcpServer } from "../data/types";
import { Loaded } from "../parts";
import { belongs, useServerChange } from "./allow";
import { LeaseServers } from "./LeaseServers";

/** What a network is called: by its addresses if they're known, or else by where it's heard. */
const networkName = ({ cidrs, interface: iface, eye }: DhcpSegment) => (cidrs.length > 0 ? list(cidrs) : `${visible(iface)} of ${visible(called(eye, "eye"))}`);
const keyOf = ({ eye, interface: iface }: DhcpSegment) => `${eye.id} ${iface}`;
/** Whether there's something to find out: a server that nobody knows, or somebody who makes them up. */
const odd = ({ servers, refused }: DhcpSegment) => refused !== undefined || servers.some((s) => !s.allowed);

/** Which DHCP servers belong on which network. */
export function DhcpServers() {
  return (
    <Section
      title="DHCP servers"
      intro="They give devices their addresses, and a wrong one can lead everybody's traffic somewhere else. The first that are heard on a network count as the ones that belong there. Any other sets off an alert, until somebody says that it belongs there too."
      add={{ name: "Add a server", panel: (close) => <AddServer close={close} /> }}
    >
      <Loaded query={partQuery(useSettingsApi(), "dhcp")} what="the DHCP servers">
        {(segments) => <Networks segments={segments} />}
      </Loaded>
      <LeaseServers />
    </Section>
  );
}

function Networks({ segments }: { segments: DhcpSegment[] }) {
  const admin = useSession().session.role === "admin";
  if (segments.length === 0) {
    return (
      <Notice title="No eye listens to a network yet" actions={admin && <Link to="/settings/ranges">Go to the ranges</Link>}>
        <p>An eye hears the DHCP servers on the networks that it has a range on.</p>
      </Notice>
    );
  }
  const heard = segments.filter((s) => s.servers.length > 0 || !s.learning || s.refused).toSorted((a, b) => Number(odd(b)) - Number(odd(a)));
  const quiet = segments.filter((s) => !heard.includes(s));
  return (
    <>
      {heard.map((segment) => (
        <Network key={keyOf(segment)} segment={segment} />
      ))}
      {quiet.length > 0 && (
        <Part
          title={`Nothing heard yet on ${counted(quiet.length, heard.length > 0 ? "other network" : "network")}`}
          intro={
            <p>
              {quiet.slice(0, 20).map((s) => `${networkName(s)} at ${visible(called(s.site, "site"))}`).join(", ")}
              {quiet.length > 20 && `, and ${counted(quiet.length - 20, "more", "more")}`}
            </p>
          }
        >
          {null}
        </Part>
      )}
    </>
  );
}

function Network({ segment }: { segment: DhcpSegment }) {
  const { eye, interface: iface, servers, learning, more, refused } = segment;
  const where = (
    <>
      Heard on <Untrusted text={iface} /> of <Pivot filter="eye" value={called(eye, "eye")} />.
    </>
  );
  return (
    <Part
      title={networkName(segment)}
      intro={
        <p>
          {where}{" "}
          {learning
            ? "It's still finding out who belongs here: whoever is heard counts, and nobody is alerted. Add the right server to end that now. Otherwise it ends once one of them has been heard a few times."
            : !servers.some((s) => s.allowed) && "Nobody belongs here, so there are no alerts about any of them."}
        </p>
      }
    >
      {refused && (
        <p className="entry__alarm">
          A device there seems to make up DHCP servers. There was no room for a new one {refused.times === 1 ? "once" : `${refused.times.toLocaleString("en")} times`}, the last time <Ago date={refused.last} />. At most 5 new ones a day
          count from one device, and 20 on the whole network, so a real one can be missing here.
        </p>
      )}
      <Entries>
        {servers.toSorted((a, b) => Number(a.allowed) - Number(b.allowed)).map((server) => (
          <Server key={server.server} server={server} segment={segment} />
        ))}
      </Entries>
      {more > 0 && <p className="entry__aside">And {counted(more, "more that nobody knows", "more that nobody knows")}, heard longer ago. A device can make them up.</p>}
    </Part>
  );
}

function Server({ server: { server, allowed, first, last }, segment }: { server: DhcpServer; segment: DhcpSegment }) {
  const allow = useServerChange((api, name: string) => api.allowDhcpServer(segment, name));
  const done = useDone();
  const mac = macInDuid(server);
  return (
    <Entry
      name={server}
      title={<DhcpServerName server={server} />}
      actions={[
        allowed
          ? { name: "Take it off the list", panel: (close) => <RemoveServer server={server} segment={segment} close={close} /> }
          : {
              name: belongs,
              run: async () => {
                await allow(server);
                done(`${server} belongs on ${networkName(segment)} from now on, so there are no more alerts about it.`);
              },
            },
      ]}
    >
      {!allowed && <p className="entry__alarm">Not approved: nobody has said that it belongs here</p>}
      {mac && (
        <p>
          Hands out IPv6 addresses. Its ID has the MAC address <Pivot filter="mac" value={mac} /> in it
        </p>
      )}
      <p className="entry__aside">
        {last ? (
          <>
            Last heard <Ago date={last} />
            {first && first.getTime() !== last.getTime() && (
              <>
                , the first time <Ago date={first} />
              </>
            )}
          </>
        ) : (
          "Hasn't been heard yet"
        )}
      </p>
    </Entry>
  );
}

function AddServer({ close }: { close: () => void }) {
  const allow = useServerChange((api, segment: DhcpSegment, server: string) => api.allowDhcpServer(segment, server));
  const done = useDone();
  return (
    <Loaded query={partQuery(useSettingsApi(), "dhcp")} what="the networks">
      {(segments) =>
        segments.length === 0 ? (
          <p>There's no network to add it to: no eye has a range on one yet.</p>
        ) : (
          <Form
            action="Add the server"
            busyAction="Adding it…"
            onCancel={close}
            submit={async (field) => {
              const segment = segments.find((s) => keyOf(s) === field("network")) ?? segments[0]!;
              const { server } = await allow(segment, field("server").trim());
              done(`${server} belongs on ${networkName(segment)} from now on.`);
              close();
            }}
          >
            {segments.length > 1 && (
              <SelectField label="Network" name="network" autoFocus>
                {segments.map((segment) => (
                  <option key={keyOf(segment)} value={keyOf(segment)}>
                    {segment.cidrs.length > 0 ? `${networkName(segment)}, ${visible(segment.interface)} of ${visible(called(segment.eye, "eye"))}` : networkName(segment)}
                  </option>
                ))}
              </SelectField>
            )}
            <CodeField
              label="Server"
              name="server"
              placeholder="192.0.2.1"
              hint="Its address. A DHCPv6 server goes by its DUID, in hexadecimal: its own settings show that."
              maxLength={400}
              required
              autoFocus={segments.length === 1}
            />
          </Form>
        )
      }
    </Loaded>
  );
}

function RemoveServer({ server, segment, close }: { server: string; segment: DhcpSegment; close: () => void }) {
  const remove = useServerChange((api, name: string) => api.removeDhcpServer(segment, name));
  const done = useDone();
  const last = segment.servers.filter((s) => s.allowed).length === 1;
  return (
    <Form
      action="Take it off the list"
      busyAction="Taking it off…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(server);
        done(`${server} isn't on the list any more.`);
        close();
      }}
    >
      <p>
        {last
          ? "It's the only one on the list. Without any, nobody is alerted about DHCP servers on this network, not even about this one."
          : segment.learning
            ? "It doesn't get back on by itself. Alerts begin once another one has been heard a few times."
            : "The next time it's heard, there's an alert about it."}
      </p>
    </Form>
  );
}
