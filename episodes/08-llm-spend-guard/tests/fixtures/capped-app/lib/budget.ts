import { SpendCap, MemoryStore } from "./spendCap";

// One store per process here; use a shared store (Redis, Postgres) when you run more than one instance.
const cap = new SpendCap(new MemoryStore(), { dailyLimitUsd: 20, monthlyLimitUsd: 200 });

export async function checkBudget(estimatedUsd: number): Promise<string> {
  return cap.reserve(estimatedUsd);
}

export async function recordSpend(reservation: string, usage: unknown): Promise<void> {
  // Price the real usage with your provider's rates, then commit it.
  void usage;
  await cap.commit(reservation, 0.01);
}
