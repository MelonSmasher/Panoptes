import { useEffect, useRef, useState } from "react";
import { useSettled } from "./useSettled";

/** What's being typed, which only counts once it makes sense. When the address changes, such as with the back button, the field follows. */
export function useTyped(value: string, onChange: (value: string) => void, makesSense: (text: string) => boolean = () => true): [string, (text: string) => void] {
  const [text, setText] = useState(value);
  const settled = useSettled(text, 300).trim();
  /** What the address has from here. When that arrives there, somebody may have typed on. */
  const sent = useRef(value);
  useEffect(() => {
    if (settled === value || (settled !== "" && !makesSense(settled))) return;
    sent.current = settled;
    onChange(settled);
    // Only what's typed here changes it.
  }, [settled]);
  useEffect(() => {
    if (value === sent.current) return;
    sent.current = value;
    setText(value);
  }, [value]);
  return [text, setText];
}
