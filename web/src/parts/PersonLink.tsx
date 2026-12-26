import { Link } from "react-router";
import { Untrusted } from "../text/Untrusted";

/** The page of an account, or of a name that somebody has said by hand. The name can have any character, so it isn't a part of the path. */
export const personPath = (name: string): string => `/person?${new URLSearchParams({ name })}`;

/** A person's name that leads to their devices. */
export function PersonLink({ name }: { name: string }) {
  return (
    <Link className="person" to={personPath(name)}>
      <Untrusted text={name} />
    </Link>
  );
}
