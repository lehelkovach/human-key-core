import { base64urlEncode } from './base64url.js';
import { randomBytesOf } from './bytes.js';

export type RandomSource = (length: number) => Uint8Array;

/** Opaque random identifier: prefix + '_' + base64url(16 random bytes). */
export function newId(prefix: string, random: RandomSource = randomBytesOf): string {
  return `${prefix}_${base64urlEncode(random(16))}`;
}
