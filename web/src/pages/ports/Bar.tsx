import type { CSSProperties } from "react";

export interface BarPart {
  name: string;
  count: number;
  /** What's counted, after the number. */
  words: string;
  /** Solid is in use, hollow is free or empty, and faint is what nobody can use. */
  look: "solid" | "hollow" | "faint";
  /** Set for one that nobody can ask for. */
  still?: boolean;
}

interface Props {
  label: string;
  /** Not set while it isn't known. */
  parts?: BarPart[];
  /** The one that all that's listed below is in. The others go dim. */
  chosen?: string;
  /** The one that somebody has asked for. */
  pressed?: string;
  onPress(name: string): void;
}

/** All of something as one bar across the window. Each part is as long as there are many, and shows only those below. */
export function Bar({ label, parts, chosen, pressed, onPress }: Props) {
  if (!parts) return <div className="portbar bleed" aria-hidden="true" />;
  const shown = parts.filter((p) => p.count > 0 || p.name === pressed);
  if (shown.length === 0) return null;
  return (
    <div className="portbar bleed" role="group" aria-label={label}>
      {shown.map(({ name, count, words, look, still }) => {
        const all = {
          className: `portbar__part portbar__part--${look}${chosen && chosen !== name ? " portbar__part--other" : ""}`,
          style: { flexGrow: count } satisfies CSSProperties,
          children: (
            <>
              <span className="portbar__count num">{count.toLocaleString("en")}</span> <span>{words}</span>
            </>
          ),
        };
        return still ? <span key={name} {...all} /> : <button key={name} type="button" aria-pressed={name === pressed} onClick={() => onPress(name)} {...all} />;
      })}
    </div>
  );
}
