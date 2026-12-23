import { base64urlEncode } from '../util/base64url.js';
import { sha256, utf8Encode } from '../util/bytes.js';
import { canonicalize } from './jcs.js';

/** Domain-separation prefix for civic-lab/0.1 action digests (INTEGRATION-PROFILE). */
export const ACTION_DIGEST_PREFIX = 'civic-lab/0.1/action\n';

/**
 * actionDigest = base64url(no padding)( SHA-256( UTF-8(prefix + JCS(action)) ) ).
 * Reproduces test/vectors/civic_lab_v0_1.json byte for byte.
 */
export function actionDigest(action: unknown): string {
  const canonical = canonicalize(action);
  return base64urlEncode(sha256(utf8Encode(ACTION_DIGEST_PREFIX + canonical)));
}
