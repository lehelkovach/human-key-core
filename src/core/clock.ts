/** Time source in integer Unix seconds. Production uses SystemClock; tests use FixedClock. */
export interface Clock {
  now(): number;
}

export class SystemClock implements Clock {
  now(): number {
    return Math.floor(Date.now() / 1000);
  }
}

export class FixedClock implements Clock {
  private current: number;
  constructor(start: number) {
    this.current = start;
  }
  now(): number {
    return this.current;
  }
  set(seconds: number): void {
    this.current = seconds;
  }
  advance(seconds: number): void {
    this.current += seconds;
  }
}
