// JSON Canonicalization Scheme (RFC 8785), restricted to the value space the
// civic-lab/0.1 profile uses: strings, safe integers, booleans, arrays and
// objects with string keys. Anything else (null, non-integer numbers, bigint,
// undefined, functions, class instances, Dates) is rejected rather than coerced,
// so a digest can never be computed over a value the profile does not define.

export type CanonicalValue = string | number | boolean | CanonicalValue[] | { [key: string]: CanonicalValue };

export class CanonicalizationError extends Error {
  readonly code = 'UNSUPPORTED_VALUE' as const;
  readonly path: string;
  constructor(message: string, path: string) {
    super(`${message} at ${path || '$'}`);
    this.name = 'CanonicalizationError';
    this.path = path;
  }
}

/** Returns the RFC 8785 canonical serialization of `value` (restricted subset). */
export function canonicalize(value: unknown): string {
  const parts: string[] = [];
  writeValue(value, '', parts);
  return parts.join('');
}

function writeValue(value: unknown, path: string, out: string[]): void {
  switch (typeof value) {
    case 'string':
      out.push(serializeString(value));
      return;
    case 'boolean':
      out.push(value ? 'true' : 'false');
      return;
    case 'number':
      if (!Number.isSafeInteger(value)) {
        throw new CanonicalizationError('only safe integers are supported', path);
      }
      // RFC 8785 §3.2.2.3: negative zero serializes as 0.
      out.push(Object.is(value, -0) ? '0' : String(value));
      return;
    case 'object':
      if (value === null) throw new CanonicalizationError('null is not supported', path);
      if (Array.isArray(value)) {
        out.push('[');
        value.forEach((item, index) => {
          if (index > 0) out.push(',');
          writeValue(item, `${path}[${index}]`, out);
        });
        out.push(']');
        return;
      }
      if (!isPlainObject(value)) throw new CanonicalizationError('only plain objects are supported', path);
      writeObject(value as Record<string, unknown>, path, out);
      return;
    default:
      throw new CanonicalizationError(`unsupported type ${typeof value}`, path);
  }
}

function writeObject(obj: Record<string, unknown>, path: string, out: string[]): void {
  // Array.prototype.sort on strings compares UTF-16 code units, which is the
  // RFC 8785 §3.2.3 ordering.
  const keys = Object.keys(obj).sort();
  out.push('{');
  keys.forEach((key, index) => {
    if (index > 0) out.push(',');
    out.push(serializeString(key), ':');
    writeValue(obj[key], `${path}.${key}`, out);
  });
  out.push('}');
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

// RFC 8785 §3.2.2.2: escape ", \, and control characters; use the short forms
// \b \t \n \f \r where they exist and lowercase \u00xx otherwise. JSON.stringify
// implements exactly this for well-formed strings.
function serializeString(text: string): string {
  return JSON.stringify(text);
}
