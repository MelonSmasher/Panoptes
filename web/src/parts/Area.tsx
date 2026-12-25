import type { ReactNode } from "react";
import "./area.css";
import { MenuProvider } from "./Menu";
import { SearchBar } from "./SearchBar";
import { Tabs } from "./Tabs";

export interface AreaPart {
  path: string;
  name: string;
  page: ReactNode;
}

interface Props {
  /** What the area is called, for its navigation. */
  label: string;
  /** Where it is, such as /settings. */
  base: string;
  /** Its parts, in groups that belong together. */
  groups: AreaPart[][];
  /** What the groups of a menu are called, for those that need a name. */
  names?: (string | undefined)[];
  /** Set for more parts than fit in a row of tabs. It's what leads to all of them on a phone. */
  menu?: string;
  /** What's below that menu. */
  foot?: ReactNode;
  children: ReactNode;
}

/** Pages that belong together, with a way between them: tabs above, or a menu beside them. */
export function Area({ label, base, groups, names, menu, foot, children }: Props) {
  const links = groups.flat().length > 1 ? groups.map((group) => group.map(({ path, name }) => ({ to: `${base}/${path}`, name }))) : [];
  return (
    <div className="area">
      <SearchBar />
      {links.length === 0 ? (
        children
      ) : menu ? (
        <MenuProvider value={{ label, all: menu, groups: links, names, foot }}>{children}</MenuProvider>
      ) : (
        <>
          <Tabs label={label} groups={links} />
          {children}
        </>
      )}
    </div>
  );
}
