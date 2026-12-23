// Fixed-window rate limiter keyed by caller (remote address), for the recovery
// channel. In memory; a deployment behind a proxy keys on the forwarded
// address it trusts, which is the proxy's concern, not this file's.

import type { Clock } from '../core/clock.js';

export interface RateLimitOptions {
  clock: Clock;
  limit: number;
  windowSeconds: number;
}

export class RateLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();
  constructor(private readonly options: RateLimitOptions) {}

  /** Returns true when the call is allowed and counts it. */
  allow(key: string): boolean {
    const now = this.options.clock.now();
    const current = this.windows.get(key);
    if (!current || now - current.start >= this.options.windowSeconds) {
      this.windows.set(key, { start: now, count: 1 });
      if (this.windows.size > 10000) this.prune(now);
      return true;
    }
    if (current.count >= this.options.limit) return false;
    current.count += 1;
    return true;
  }

  private prune(now: number): void {
    for (const [key, w] of this.windows) if (now - w.start >= this.options.windowSeconds) this.windows.delete(key);
  }
}
