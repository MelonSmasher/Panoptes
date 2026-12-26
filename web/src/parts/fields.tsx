import { useContext, useId, useState, type ComponentProps, type ReactNode } from "react";
import { shortestPassword } from "../auth/auth";
import { Untrusted } from "../text/Untrusted";
import { WrongField } from "./useSubmit";
import "./form.css";

interface FieldProps {
  label: string;
  /** What the label doesn't say, below the field. */
  hint?: ReactNode;
}

/** What an input needs to say that it's wrong, and what goes below it. */
function useField(name: string | undefined, hint: ReactNode) {
  const id = useId();
  const refused = useContext(WrongField);
  const wrong = name !== undefined && refused?.field === name ? refused.message : undefined;
  return {
    id,
    wrong,
    about: {
      id,
      "aria-invalid": wrong !== undefined || undefined,
      "aria-describedby": [wrong && `${id}-wrong`, hint && `${id}-hint`].filter(Boolean).join(" ") || undefined,
    },
  };
}

function Field({ id, label, hint, wrong, children }: FieldProps & { id: string; wrong?: string; children: ReactNode }) {
  return (
    <div className={wrong === undefined ? "field" : "field field--wrong"}>
      <label htmlFor={id}>{label}</label>
      {children}
      {wrong !== undefined && (
        <small id={`${id}-wrong`} className="field__wrong" role="alert">
          <Untrusted text={wrong} />
        </small>
      )}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

type TextFieldProps = FieldProps & { name: string } & ComponentProps<"input">;

export function TextField({ label, hint, ...input }: TextFieldProps) {
  const { id, wrong, about } = useField(input.name, hint);
  return (
    <Field id={id} label={label} hint={hint} wrong={wrong}>
      <input className="input" {...about} autoComplete="off" {...input} />
    </Field>
  );
}

/** For addresses, codes and names of interfaces, which nobody wants corrected. */
export function CodeField(props: TextFieldProps) {
  return <TextField className="input input--code" spellCheck={false} autoCapitalize="off" autoCorrect="off" {...props} />;
}

/** Several of something, one on each line. */
export function LinesField({ label, hint, ...area }: FieldProps & { name: string } & ComponentProps<"textarea">) {
  const { id, wrong, about } = useField(area.name, hint);
  return (
    <Field id={id} label={label} hint={hint} wrong={wrong}>
      <textarea
        className="input input--code"
        {...about}
        rows={3}
        spellCheck={false}
        autoCapitalize="off"
        {...area}
      />
    </Field>
  );
}

/** Something that's either so or not. */
export function CheckField({ label, hint, ...input }: FieldProps & { name: string } & ComponentProps<"input">) {
  const id = useId();
  return (
    <div className="choices__option">
      <input id={id} type="checkbox" aria-describedby={hint ? `${id}-hint` : undefined} {...input} />
      <label htmlFor={id}>{label}</label>
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

export function SelectField({ label, hint, children, ...select }: FieldProps & { name: string } & ComponentProps<"select">) {
  const { id, wrong, about } = useField(select.name, hint);
  return (
    <Field id={id} label={label} hint={hint} wrong={wrong}>
      <select className="input" {...about} {...select}>
        {children}
      </select>
    </Field>
  );
}

interface NewSecretProps extends FieldProps {
  name: string;
  minLength?: number;
  maxLength?: number;
  required?: boolean;
  autoFocus?: boolean;
  readOnly?: boolean;
  /** Offers to make one up. Not set if it's somebody else who decides what it is. */
  makeUp?: () => string;
}

/** A password for somebody to have from now on. */
export function NewPasswordField(props: { label: string; name: string; autoFocus?: boolean }) {
  return (
    <NewSecretField
      hint={`At least ${shortestPassword} characters.`}
      minLength={shortestPassword}
      makeUp={madeUpPassword}
      required
      {...props}
    />
  );
}

/** A secret to be kept from now on. It can be shown while it's typed, and never again. */
export function NewSecretField({ label, hint, name, makeUp, ...input }: NewSecretProps) {
  const { id, wrong, about } = useField(name, hint);
  const [value, setValue] = useState("");
  const [shown, setShown] = useState(false);
  return (
    <Field id={id} label={label} hint={hint} wrong={wrong}>
      <div className="field__with">
        <input
          className={shown ? "input input--code" : "input"}
          {...about}
          name={name}
          type={shown ? "text" : "password"}
          autoComplete="new-password"
          spellCheck={false}
          {...input}
          value={value}
          onChange={(event) => setValue(event.target.value)}
        />
        <button className="button button--quiet" type="button" aria-pressed={shown} onClick={() => setShown(!shown)}>
          Show
        </button>
        {makeUp && (
          <button
            className="button button--quiet"
            type="button"
            onClick={() => {
              setValue(makeUp());
              setShown(true);
            }}
          >
            Make one up
          </button>
        )}
      </div>
    </Field>
  );
}

/** A secret whose value the form around it knows, such as to put it into a command. */
export function SecretField({ label, name, value, shown, onChange }: { label: string; name: string; value: string; shown: boolean; onChange(value: string): void }) {
  return (
    <TextField
      label={label}
      name={name}
      className={shown ? "input input--code" : "input"}
      type={shown ? "text" : "password"}
      autoComplete="new-password"
      spellCheck={false}
      minLength={8}
      required
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}

/** Four groups of five characters, without those that look alike: about 99 bits. */
export function madeUpPassword(): string {
  const characters = "abcdefghijkmnpqrstuvwxyz23456789"; // 32, so that no character is likelier
  const random = crypto.getRandomValues(new Uint8Array(20));
  const text = Array.from(random, (n) => characters[n % characters.length]).join("");
  return text.match(/.{5}/g)!.join("-");
}

interface Option {
  value: string;
  label: ReactNode;
  hint?: ReactNode;
}

interface ChoicesProps {
  label: string;
  name: string;
  options: Option[];
  hint?: ReactNode;
}

type ChoiceProps = Omit<ChoicesProps, "options"> & { options: (Option & { label: string })[]; /** Not set if nothing is chosen yet. */ value?: string; onChange(value: string): void };

/** More than these are easier to choose from in a list. */
const mostInARow = 3;
/** Letters of all of them together that fit next to each other. */
const longestRow = 40;

/** One of a few options: next to each other if they're short, below each other if they aren't, and a list if they're many. */
export function Choice({ label, name, options, hint, value, onChange }: ChoiceProps) {
  const id = useId();
  const about = options.find((o) => o.value === value)?.hint;
  if (options.length > mostInARow) {
    return (
      <SelectField label={label} name={name} value={value ?? ""} hint={about ?? hint} onChange={(event) => onChange(event.target.value)}>
        {value === undefined && (
          <option value="" disabled>
            Choose one
          </option>
        )}
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </SelectField>
    );
  }
  if (options.reduce((all, option) => all + option.label.length, 0) > longestRow) {
    return <Choices label={label} name={name} options={options} hint={hint} type="radio" chosen={value === undefined ? [] : [value]} onChange={onChange} />;
  }
  return (
    <fieldset className="field pick" aria-describedby={about || hint ? `${id}-hint` : undefined}>
      <legend>{label}</legend>
      <div>
        {options.map((option) => (
          <label key={option.value}>
            <input type="radio" name={name} value={option.value} checked={option.value === value} onChange={() => onChange(option.value)} />
            {option.label}
          </label>
        ))}
      </div>
      {(about || hint) && <small id={`${id}-hint`}>{about ?? hint}</small>}
    </fieldset>
  );
}

/** Any number of options. */
export function Checks({ label, name, options, hint, value, onChange }: ChoicesProps & { value: string[]; onChange(value: string[]): void }) {
  const toggle = (one: string) => onChange(value.includes(one) ? value.filter((v) => v !== one) : [...value, one]);
  return (
    <Choices label={label} name={name} options={options} hint={hint} type="checkbox" chosen={value} onChange={toggle} />
  );
}

export function Choices(props: ChoicesProps & { type: "radio" | "checkbox"; chosen: string[]; onChange(value: string): void }) {
  const { label, name, options, hint, type, chosen, onChange } = props;
  const id = useId();
  return (
    <fieldset className="field choices" aria-describedby={hint ? `${id}-hint` : undefined}>
      <legend>{label}</legend>
      {options.map((option) => (
        <div className="choices__option" key={option.value}>
          <input
            id={`${id}-${option.value}`}
            type={type}
            name={name}
            value={option.value}
            checked={chosen.includes(option.value)}
            aria-describedby={option.hint ? `${id}-${option.value}-hint` : undefined}
            onChange={() => onChange(option.value)}
          />
          <label htmlFor={`${id}-${option.value}`}>{option.label}</label>
          {option.hint && <small id={`${id}-${option.value}-hint`}>{option.hint}</small>}
        </div>
      ))}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </fieldset>
  );
}
