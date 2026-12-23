// Base64url (RFC 4648 §5) without padding, over Uint8Array. Implemented here so
// the package does not depend on Buffer typings and so encoding is identical
// everywhere it is used (digests, challenges, JWS segments, key ids).

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const LOOKUP = new Map<string, number>(Array.from(ALPHABET, (c, i) => [c, i] as const));

export function base64urlEncode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]! + ALPHABET[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/** Decodes unpadded base64url. Throws on padding, invalid characters or an impossible length. */
export function base64urlDecode(text: string): Uint8Array {
  if (text.length % 4 === 1) throw new Error('base64url: invalid length');
  const full = Math.floor(text.length / 4);
  const rest = text.length % 4;
  const out = new Uint8Array(full * 3 + (rest === 0 ? 0 : rest - 1));
  let o = 0;
  const val = (idx: number): number => {
    const v = LOOKUP.get(text[idx]!);
    if (v === undefined) throw new Error('base64url: invalid character');
    return v;
  };
  let i = 0;
  for (let b = 0; b < full; b++, i += 4) {
    const n = (val(i) << 18) | (val(i + 1) << 12) | (val(i + 2) << 6) | val(i + 3);
    out[o++] = (n >> 16) & 255;
    out[o++] = (n >> 8) & 255;
    out[o++] = n & 255;
  }
  if (rest === 2) {
    const n = (val(i) << 18) | (val(i + 1) << 12);
    if (n & 0xffff) throw new Error('base64url: non-canonical trailing bits');
    out[o++] = (n >> 16) & 255;
  } else if (rest === 3) {
    const n = (val(i) << 18) | (val(i + 1) << 12) | (val(i + 2) << 6);
    if (n & 0xff) throw new Error('base64url: non-canonical trailing bits');
    out[o++] = (n >> 16) & 255;
    out[o++] = (n >> 8) & 255;
  }
  return out;
}
