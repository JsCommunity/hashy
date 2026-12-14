export type Algorithm = "argon2" | "bcrypt";

export interface Argon2Options {
  hashLength?: number;
  memoryCost?: number;
  parallelism?: number;
  timeCost?: number;
  /** 0: argon2d, 1: argon2i, 2: argon2id (default) */
  type?: 0 | 1 | 2;
  version?: number;
}

export interface BcryptOptions {
  /** Integer between 4 and 31. */
  cost?: number;
}

export interface AlgorithmOptions {
  argon2: Argon2Options;
  bcrypt: BcryptOptions;
}

export type HashInfo =
  | {
      algorithm: "argon2";
      id: "argon2d" | "argon2i" | "argon2id";
      options: {
        memoryCost: number;
        parallelism: number;
        timeCost: number;
        version?: number;
      };
    }
  | {
      algorithm: "bcrypt";
      id: "2" | "2a" | "2b" | "2x" | "2y";
      options: { cost: number };
    };

export type Callback<T> = (error: Error | undefined, result?: T) => void;

export const DEFAULT_ALGO: Algorithm;

/** Default options of each algorithm, can be changed globally. */
export const options: AlgorithmOptions;

export function hash(
  password: string,
  callback: Callback<string>,
): Promise<string>;
export function hash<A extends Algorithm = "argon2">(
  password: string,
  algo?: A,
  options?: AlgorithmOptions[A],
  callback?: Callback<string>,
): Promise<string>;
export function hash<A extends Algorithm = "argon2">(
  password: string,
  algo: A | undefined,
  callback: Callback<string>,
): Promise<string>;

export function getInfo(hash: string): HashInfo;

export function needsRehash<A extends Algorithm = "argon2">(
  hash: string,
  algo?: A,
  options?: AlgorithmOptions[A],
): boolean;

export function verify(
  password: string,
  hash: string,
  callback?: Callback<boolean>,
): Promise<boolean>;
