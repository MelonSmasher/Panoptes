// For tests that try random input. Set VITE_SEED to start from another seed and VITE_ROUNDS to
// try more of them:
//   VITE_SEED=5000 VITE_ROUNDS=1000000 pnpm test untrusted -t "any text" --testTimeout=0

const env = import.meta.env as Record<string, string | undefined>;
const firstSeed = Number(env.VITE_SEED ?? 0);
const rounds = Number(env.VITE_ROUNDS ?? 300);

export interface Random {
  /** A whole number from 0 up to but not including n. */
  below(n: number): number;
  pick<T>(from: readonly T[]): T;
}

/** Runs a check with many seeds, and names the one that failed. */
export function forEachSeed(check: (random: Random) => void) {
  for (let seed = firstSeed; seed < firstSeed + rounds; seed++) {
    try {
      check(randomFrom(seed));
    } catch (err) {
      throw new Error(`failed with VITE_SEED=${seed} VITE_ROUNDS=1`, { cause: err });
    }
  }
}

function randomFrom(seed: number): Random {
  let state = seed | 0;
  const next = () => {
    state = (state + 0x6d2b79f5) | 0; // mulberry32
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const below = (n: number) => Math.floor(next() * n);
  return { below, pick: (from) => from[below(from.length)]! };
}
