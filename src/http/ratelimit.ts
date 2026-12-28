import { createHash, randomBytes } from "node:crypto";

/**
 * Per-client token buckets. Clients are keyed by a salted hash of their address; the salt
 * rotates daily, so nothing stored can be tied back to an IP for longer than a day.
 */
export class RateLimiter {
  private buckets = new Map<string, { tokens: number; at: number }>();
  private salt = randomBytes(16);
  private saltDay = new Date().toISOString().slice(0, 10);

  constructor(
    readonly perMinute: number,
    readonly burst: number,
    private readonly maxClients = 100_000,
  ) {}

  key(addr: string): string {
    const day = new Date().toISOString().slice(0, 10);
    if (day !== this.saltDay) {
      this.salt = randomBytes(16);
      this.saltDay = day;
      this.buckets.clear();
    }
    // IPv6 clients are limited per /64, as one host usually owns the whole prefix.
    const norm = addr.includes(":") && !addr.startsWith("::ffff:") ? addr.split(":").slice(0, 4).join(":") : addr.replace(/^::ffff:/, "");
    return createHash("sha256").update(this.salt).update(norm).digest("base64url").slice(0, 16);
  }

  /** true when allowed; otherwise the seconds to wait. */
  take(addr: string, cost = 1, now = Date.now()): true | number {
    const k = this.key(addr);
    let b = this.buckets.get(k);
    if (!b) {
      if (this.buckets.size >= this.maxClients) this.prune(now);
      b = { tokens: this.burst, at: now };
      this.buckets.set(k, b);
    }
    const rate = this.perMinute / 60_000;
    b.tokens = Math.min(this.burst, b.tokens + (now - b.at) * rate);
    b.at = now;
    if (b.tokens >= cost) {
      b.tokens -= cost;
      return true;
    }
    return Math.ceil((cost - b.tokens) / rate / 1000);
  }

  private prune(now: number): void {
    const full = this.burst / (this.perMinute / 60_000);
    for (const [k, b] of this.buckets) if (now - b.at > full) this.buckets.delete(k);
    if (this.buckets.size >= this.maxClients) this.buckets.clear();
  }
}
