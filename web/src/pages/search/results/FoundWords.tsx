import type { ReactNode } from "react";
import { Link } from "react-router";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { list } from "../../../parts/words";
import type { FoundWord, Hit, ParsedQuery } from "../data/types";
import { shortLineOf } from "../parts/line";
import { searchPath } from "../query/build";
import { tokenize } from "../query/tokens";

const before: Record<FoundWord["place"], string> = { name: "Also called", note: "Its notes say", mac: "Its MAC address is", maker: "Made by", model: "Its model is" };

const Found = ({ word: { place, text, mark } }: { word: FoundWord }) => (
  <>
    {before[place]} <Untrusted text={text} marks={mark && [mark]} />
  </>
);

/** Where the words are that somebody searched for, if nothing else on the card shows them. */
export function FoundWords({ hit: { found = [] } }: { hit: Hit }) {
  const elsewhere = found.filter(({ place }) => place !== "maker" && place !== "model"); // the card has both
  if (elsewhere.length === 0) return null;
  return (
    <ul className="result__words">
      {elsewhere.map((word) => (
        <li key={`${word.place} ${word.text}`}>
          <Found word={word} />
        </li>
      ))}
    </ul>
  );
}

const inShort: Record<FoundWord["place"], string> = { name: "Also", note: "Notes", mac: "MAC", maker: "By", model: "Model" };
/** How much of the text comes before the word if there's little room, so that the word isn't cut off. */
const lead = 8;

/** The first of them, for a result in one line. */
export function foundInLine(hit: Hit): { text: string; shown: ReactNode } | undefined {
  const line = shortLineOf(hit);
  const word = hit.found?.find(({ place, text }) => (place !== "maker" && place !== "model") || !line.includes(text));
  if (!word) return undefined;
  const { place, text, mark } = word;
  let cut = Math.max(0, (mark?.start ?? 0) - lead);
  if (/[\udc00-\udfff]/.test(text.charAt(cut))) cut++; // not through the middle of a character
  // Next to an ellipsis that was there before, a second one says nothing.
  const from = cut > 1 ? cut : 0;
  const shown = (
    <>
      {inShort[place]} {from > 0 && "…"}
      <Untrusted text={text.slice(from)} marks={mark && [{ start: mark.start - from, end: mark.end - from }]} />
    </>
  );
  return { text: `${before[place]} ${text}`, shown };
}

/** The words that a query with a filter on services has besides, which can be about either. */
function besides({ alternatives }: ParsedQuery): string[] {
  return [...new Set(alternatives.flatMap((way) => way.device.filter((t) => t.called && !t.text.startsWith("-")).map((t) => t.text)))];
}

/** The same query with those words looked for in names only. */
export function inNames(query: string, parsed: ParsedQuery): string {
  const words = new Set(besides(parsed));
  const at = tokenize(query).filter((t, i, all) => t.kind === "text" && all[i - 1]?.kind !== "minus" && words.has(query.slice(t.start, t.end)));
  return at.reduceRight((text, { start }) => `${text.slice(0, start)}name:${text.slice(start)}`, query);
}

const read = (word: string) => visible(word.replace(/^"(.*)"$/, "$1").replace(/\\(.)/g, "$1"));

/** What a word means next to a filter on services, because that isn't obvious: "nas port:443". */
export function EitherWay({ query, parsed }: { query: string; parsed: ParsedQuery }) {
  const words = besides(parsed);
  if (words.length === 0) return null;
  const names = inNames(query, parsed);
  return (
    <>
      {words.length === 1 ? `${read(words[0]!)} is` : `${list(words.map(read))} are each`} what a device is called here, or what the service in question says.
      {names !== query && (
        <>
          {" "}
          <Link to={searchPath(names)}>Only look in names</Link>.
        </>
      )}
    </>
  );
}
