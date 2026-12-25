import { visible } from "../text/untrusted";
import { SelectField } from "./fields";
import "./words.css";

interface Option {
  value: string;
  /** It may be text from the network. */
  name: string;
}

interface Props {
  /** What's being chosen. */
  label: string;
  options: Option[];
  value: string;
  onChange(value: string): void;
}

/** More than these, or longer ones, are a list to choose from. */
const [most, longest] = [5, 60];

/** One of a few, as words in a row. The chosen one has a thick line under it. */
export function Words({ label, options, value, onChange }: Props) {
  const shown = options.map((o) => ({ ...o, name: visible(o.name) }));
  if (options.length > most || shown.reduce((all, o) => all + o.name.length + 2, 0) > longest) {
    return (
      <SelectField label={label} name={label.toLowerCase()} value={value} onChange={(event) => onChange(event.target.value)}>
        {shown.map((o) => (
          <option key={o.value} value={o.value}>
            {o.name}
          </option>
        ))}
      </SelectField>
    );
  }
  return (
    <div className="words" role="group" aria-label={label}>
      {shown.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>
          {o.name}
        </button>
      ))}
    </div>
  );
}
