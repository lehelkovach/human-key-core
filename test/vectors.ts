import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface Vector {
  name: string;
  action: Record<string, unknown>;
  canonical: string;
  actionDigest: string;
}

export interface VectorFile {
  profile: string;
  now: number;
  digestPrefix: string;
  vectors: Vector[];
}

// Compiled tests live in dist/test/; the vectors stay in the source tree.
const VECTOR_PATH = join(import.meta.dirname, '..', '..', 'test', 'vectors', 'civic_lab_v0_1.json');

export function loadVectors(): VectorFile {
  return JSON.parse(readFileSync(VECTOR_PATH, 'utf8')) as VectorFile;
}
