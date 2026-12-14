/**
 * spendCap.ts: a tiny app-side hard cap for LLM spend (TypeScript, no dependencies).
 *
 * Before every paid call, reserve what it could cost at most; if that would pass today's or this month's limit,
 * reserve() throws BudgetExceeded and the call never happens. After the call, commit what it really cost
 * (or release the reservation if it failed).
 *
 *   const cap = new SpendCap(new MemoryStore(), { dailyLimitUsd: 20, monthlyLimitUsd: 200 });
 *   const est = estimateCost(1200, 800, PRICE_IN, PRICE_OUT); // your provider's prices, USD per million tokens
 *   const r = await cap.reserve(est);                         // throws BudgetExceeded: nothing is sent
 *   try {
 *     const res = await openai.chat.completions.create({ ..., max_completion_tokens: 800 }, { timeout: 30_000 });
 *     await cap.commit(r, estimateCost(res.usage!.prompt_tokens, res.usage!.completion_tokens, PRICE_IN, PRICE_OUT));
 *   } catch (e) {
 *     await cap.release(r);
 *     throw e;
 *   }
 *
 * MemoryStore counts inside ONE process and forgets on restart: fine for a single server or a script.
 * Serverless functions and several instances need a shared store: implement SpendStore on Redis (one Lua script
 * per reserve) or Postgres (one transaction per reserve) so the check and the insert happen atomically.
 * Days and months are UTC. Keep a hard cap at the provider as well.
 */

const MICROS = 1_000_000; // integer micro-dollars: no float drift in the sums

export class BudgetExceeded extends Error {
  constructor(
    public readonly period: "daily" | "monthly",
    public readonly limitUsd: number,
    public readonly spentUsd: number,
    public readonly requestedUsd: number,
  ) {
    super(
      `${period} LLM budget reached: ${spentUsd.toFixed(4)} of ${limitUsd.toFixed(2)} USD used, ` +
        `this call needs up to ${requestedUsd.toFixed(4)}`,
    );
    this.name = "BudgetExceeded";
  }
}

export function estimateCost(
  inputTokens: number,
  maxOutputTokens: number,
  priceInPerMTok: number,
  priceOutPerMTok: number,
): number {
  for (const v of [inputTokens, maxOutputTokens, priceInPerMTok, priceOutPerMTok]) {
    if (!Number.isFinite(v) || v < 0) throw new RangeError("token counts and prices must be numbers >= 0");
  }
  return (inputTokens * priceInPerMTok + maxOutputTokens * priceOutPerMTok) / 1_000_000;
}

export interface Limits {
  dailyLimitUsd?: number;
  monthlyLimitUsd?: number;
}

/** A store must make reserve() atomic: check both sums and insert in one step. */
export interface SpendStore {
  /** Returns a reservation id, or the period whose limit would be passed (plus what is already spent there). */
  reserve(
    day: string,
    month: string,
    micros: number,
    dailyLimit: number | null,
    monthlyLimit: number | null,
  ): Promise<{ id: string } | { period: "daily" | "monthly"; spent: number }>;
  commit(id: string, micros: number): Promise<boolean>;
  release(id: string): Promise<void>;
  spent(day: string, month: string): Promise<{ day: number; month: number }>;
}

type Row = { day: string; month: string; micros: number; state: "reserved" | "committed" };

/** In-process store. JavaScript runs reserve() to completion without interleaving, so it is atomic here. */
export class MemoryStore implements SpendStore {
  private rows = new Map<string, Row>();
  private next = 0;

  private sum(field: "day" | "month", key: string): number {
    let total = 0;
    for (const r of this.rows.values()) if (r[field] === key) total += r.micros;
    return total;
  }

  async reserve(day: string, month: string, micros: number, dailyLimit: number | null, monthlyLimit: number | null) {
    const d = this.sum("day", day);
    if (dailyLimit !== null && d + micros > dailyLimit) return { period: "daily" as const, spent: d };
    const m = this.sum("month", month);
    if (monthlyLimit !== null && m + micros > monthlyLimit) return { period: "monthly" as const, spent: m };
    const id = `r${++this.next}`;
    this.rows.set(id, { day, month, micros, state: "reserved" });
    return { id };
  }

  async commit(id: string, micros: number): Promise<boolean> {
    const r = this.rows.get(id);
    if (!r || r.state !== "reserved") return false;
    r.micros = micros;
    r.state = "committed";
    return true;
  }

  async release(id: string): Promise<void> {
    const r = this.rows.get(id);
    if (r && r.state === "reserved") this.rows.delete(id);
  }

  async spent(day: string, month: string) {
    return { day: this.sum("day", day), month: this.sum("month", month) };
  }
}

function toMicros(usd: number): number {
  if (!Number.isFinite(usd) || usd < 0) throw new RangeError("amount must be a number >= 0");
  return Math.round(usd * MICROS);
}

export class SpendCap {
  private readonly daily: number | null;
  private readonly monthly: number | null;

  constructor(
    private readonly store: SpendStore,
    limits: Limits,
    private readonly clock: () => Date = () => new Date(),
  ) {
    if (limits.dailyLimitUsd === undefined && limits.monthlyLimitUsd === undefined) {
      throw new RangeError("set dailyLimitUsd, monthlyLimitUsd or both");
    }
    this.daily = limits.dailyLimitUsd === undefined ? null : toMicros(limits.dailyLimitUsd);
    this.monthly = limits.monthlyLimitUsd === undefined ? null : toMicros(limits.monthlyLimitUsd);
    if (this.daily === 0 || this.monthly === 0) throw new RangeError("limits must be > 0");
  }

  private periods(): { day: string; month: string } {
    const iso = this.clock().toISOString(); // UTC
    return { day: iso.slice(0, 10), month: iso.slice(0, 7) };
  }

  /** Hold estimatedUsd against today's and this month's budget; throws BudgetExceeded if either would be passed. */
  async reserve(estimatedUsd: number): Promise<string> {
    const micros = toMicros(estimatedUsd);
    const { day, month } = this.periods();
    const r = await this.store.reserve(day, month, micros, this.daily, this.monthly);
    if ("id" in r) return r.id;
    const limit = r.period === "daily" ? this.daily! : this.monthly!;
    throw new BudgetExceeded(r.period, limit / MICROS, r.spent / MICROS, micros / MICROS);
  }

  /** Replace the reservation with the real cost (it may be more than the estimate). */
  async commit(reservationId: string, actualUsd: number): Promise<void> {
    if (!(await this.store.commit(reservationId, toMicros(actualUsd)))) {
      throw new Error(`no open reservation ${reservationId}`);
    }
  }

  /** Give a reservation back (the call failed before anything was billed). */
  async release(reservationId: string): Promise<void> {
    await this.store.release(reservationId);
  }

  async spent(): Promise<{ day: number; month: number }> {
    const { day, month } = this.periods();
    const s = await this.store.spent(day, month);
    return { day: s.day / MICROS, month: s.month / MICROS };
  }
}
