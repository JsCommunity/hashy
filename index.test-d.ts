// Type-checked by `npm run test:types`, never executed.

import * as hashy from "./index.js";

export async function check() {
  const h: string = await hashy.hash("secret");
  await hashy.hash("secret", "bcrypt", { cost: 12 });
  await hashy.hash("secret", "argon2", { memoryCost: 65536, type: 2 });
  await hashy.hash("secret", (error, result) => {
    const e: Error | undefined = error;
    const r: string | undefined = result;
  });
  await hashy.hash("secret", "bcrypt", () => {});
  await hashy.hash("secret", "bcrypt", { cost: 12 }, () => {});

  // @ts-expect-error: unknown algorithm
  await hashy.hash("secret", "md5");
  // @ts-expect-error: argon2 option given to bcrypt
  await hashy.hash("secret", "bcrypt", { memoryCost: 1 });

  const ok: boolean = await hashy.verify("secret", h);
  await hashy.verify("secret", h, (error, result) => {
    const r: boolean | undefined = result;
  });

  const rehash: boolean = hashy.needsRehash(h, "bcrypt", { cost: 12 });

  const info = hashy.getInfo(h);
  if (info.algorithm === "bcrypt") {
    const cost: number = info.options.cost;
  } else {
    const timeCost: number = info.options.timeCost;
  }

  hashy.options.bcrypt.cost = 12;
  hashy.options.argon2.memoryCost = 65536;
  const algo: hashy.Algorithm = hashy.DEFAULT_ALGO;
}
