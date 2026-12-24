import { AittpsError } from '@aittpsprotocol/core';

export interface RateLimiter {
  /** Counts one request against `key`. Throws `rate_limited` once `limit` is passed in the window. */
  take(key: string, limit: number, windowSeconds?: number): void;
}

/** A fixed-window counter held in memory. One per process; put a shared one in front of a fleet. */
export function createRateLimiter(clock: () => number): RateLimiter {
  const windows = new Map<string, { start: number; count: number }>();
  let calls = 0;
  return {
    take(key, limit, windowSeconds = 60) {
      const now = clock();
      if (++calls % 1024 === 0) {
        for (const [k, w] of windows) if (now - w.start >= 3600) windows.delete(k);
      }
      const id = `${windowSeconds}\n${key}`;
      let window = windows.get(id);
      if (!window || now - window.start >= windowSeconds) {
        window = { start: now, count: 0 };
        windows.set(id, window);
      }
      window.count++;
      if (window.count > limit) {
        throw new AittpsError('rate_limited', 'Too many requests. Try again shortly.', {
          retryAfter: Math.max(1, window.start + windowSeconds - now),
        });
      }
    },
  };
}
