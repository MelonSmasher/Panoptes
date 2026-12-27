import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { useDirectoryComputers, type DirectoryComputer } from "../../../api/directoryComputers";
import { useSession } from "../../../auth/SessionGate";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../parts/Ago";

/**
 * What Active Directory says about the computer that this device is. It's for administrators, as the list is. It stays apart from
 * what the device itself says, because the directory only heard it from the computer, some time ago.
 */
export function InDirectory({ id }: { id: string }) {
  const api = useDirectoryComputers();
  const admin = useSession().session.role === "admin";
  const { data, error, refetch } = useQuery({ queryKey: ["directory-computers", "device", id], queryFn: ({ signal }) => api.ofDevice(id, signal), enabled: admin });
  if (!admin) return null;
  if (error) {
    return (
      <p className="whose">
        Couldn't read what Active Directory says about it.{" "}
        <button className="link" type="button" onClick={() => void refetch()}>
          Try again
        </button>
      </p>
    );
  }
  if (!data) return null;
  const heard = heardAt(data);
  return (
    <section className="whose" aria-labelledby="in-directory">
      <h2 id="in-directory">In Active Directory</h2>
      <dl className="facts whose__facts">
        <dt>Computer</dt>
        <dd>
          {data.probably && "Probably "}
          <Link to="/settings/directory-computers">
            <Untrusted text={data.cn || data.accountName || data.dnsHostName} />
          </Link>{" "}
          in <Untrusted text={data.sourceName} />
          {data.disabled && ", disabled there"}
        </dd>
        {(data.release || data.os) && (
          <>
            <dt>System</dt>
            <dd>
              {data.probably && "Probably "}
              <Untrusted text={data.release || data.os} />
              {data.release && data.os && data.os !== data.release && (
                <>
                  {" "}
                  (<Untrusted text={data.os} />)
                </>
              )}
              {!data.isWindows && <span className="quiet">, as of joining the domain</span>}
            </dd>
          </>
        )}
        {data.isWindows && heard && (
          <>
            <dt>Last heard</dt>
            <dd>
              <Ago date={heard} />
            </dd>
          </>
        )}
      </dl>
    </section>
  );
}

/** When the directory last heard from the computer: the latest of what it has. */
function heardAt({ osChanged, lastLogon, pwdLastSet }: DirectoryComputer): Date | undefined {
  return [osChanged, lastLogon, pwdLastSet].reduce((a, b) => (!a || (b && b > a) ? b : a), undefined);
}
