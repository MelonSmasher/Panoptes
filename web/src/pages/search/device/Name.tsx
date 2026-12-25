import { DeviceName } from "../../../parts/DeviceName";
import { useWidth } from "../../../parts/useWidth";
import { visible } from "../../../text/untrusted";

/** In pixels. The name takes the largest one that it fits into, and breaks at the smallest. */
const sizes = [104, 72, 48, 34];

/** Roughly how wide a letter is, for the size of the type. */
const letter = 0.74;

export function sizeFor(name: string, width: number): number {
  const needed = [...visible(name)].length * letter;
  return sizes.find((size) => needed * size <= width) ?? sizes.at(-1)!;
}

/** The device's name, as large as there's room for. A long one breaks after a dot or a dash, and never within a word. */
export function Name({ name }: { name: string }) {
  const [box, width] = useWidth<HTMLHeadingElement>(1000);
  return (
    <h1 ref={box} className="device__name" style={{ fontSize: `${sizeFor(name, width) / 16}rem` }}>
      <DeviceName text={name} name />
    </h1>
  );
}
