"""spend_cap.py: a tiny app-side hard cap for LLM spend (python3 stdlib only, SQLite).

Copy this file into your project. Before every paid call, reserve what the call could cost at most; if that would
pass today's or this month's limit, `reserve` raises BudgetExceeded and the call never happens. After the call,
commit what it really cost (or release the reservation if it failed).

    from spend_cap import SpendCap, BudgetExceeded, estimate_cost

    cap = SpendCap("spend.db", daily_limit_usd=20, monthly_limit_usd=200)

    est = estimate_cost(input_tokens=1200, max_output_tokens=800,
                        price_in_per_mtok=PRICE_IN, price_out_per_mtok=PRICE_OUT)  # your provider's prices
    r = cap.reserve(est)                      # raises BudgetExceeded: nothing is sent
    try:
        resp = client.chat.completions.create(..., max_completion_tokens=800, timeout=30)
    except Exception:
        cap.release(r)
        raise
    cap.commit(r, estimate_cost(resp.usage.prompt_tokens, resp.usage.completion_tokens, PRICE_IN, PRICE_OUT))

Why reserve the maximum first: the cap must hold while 20 requests are in flight at once. Each reservation is
taken inside one SQLite write transaction (BEGIN IMMEDIATE), so threads and processes on one machine cannot both
squeeze under the limit. For several servers, put the same logic in your shared database.

This is your own brake, not the provider's: it only counts calls that go through it. Keep a hard cap at the
provider as well (Google Cloud spend caps, AWS spend limits, Anthropic Console spend limits).

Days and months are UTC. A reservation that is never committed or released (the process crashed) keeps counting
against the budget: the safe side. `release_stale(max_age_s)` clears old ones.
"""
import datetime as _dt
import sqlite3
import threading
import time
import uuid

__all__ = ["SpendCap", "BudgetExceeded", "estimate_cost"]

MICROS = 1_000_000  # amounts are stored as integer micro-dollars: no float drift in the sums


class BudgetExceeded(Exception):
    """Raised by SpendCap.reserve when a call would pass the daily or monthly limit."""

    def __init__(self, period, limit_usd, spent_usd, requested_usd):
        self.period, self.limit_usd, self.spent_usd, self.requested_usd = period, limit_usd, spent_usd, requested_usd
        super().__init__(f"{period} LLM budget reached: {spent_usd:.4f} of {limit_usd:.2f} USD used, "
                         f"this call needs up to {requested_usd:.4f}")


def estimate_cost(input_tokens, max_output_tokens, price_in_per_mtok, price_out_per_mtok):
    """Worst-case USD cost of one call. Prices are USD per million tokens, from YOUR provider's pricing page
    (they change; nothing is hardcoded here). Pass max_output_tokens before the call and the real output count
    after it."""
    for name, v in (("input_tokens", input_tokens), ("max_output_tokens", max_output_tokens),
                    ("price_in_per_mtok", price_in_per_mtok), ("price_out_per_mtok", price_out_per_mtok)):
        if v is None or v < 0:
            raise ValueError(f"{name} must be a number >= 0")
    return (input_tokens * price_in_per_mtok + max_output_tokens * price_out_per_mtok) / 1_000_000


def _micros(usd):
    if usd is None or usd < 0:
        raise ValueError("amount must be >= 0")
    return int(round(usd * MICROS))


def _utc_now():
    return _dt.datetime.now(_dt.timezone.utc)


class SpendCap:
    def __init__(self, db_path, daily_limit_usd=None, monthly_limit_usd=None, clock=None):
        """db_path: a SQLite file (shared by every thread and process on this machine) or ":memory:".
        Limits are USD; None means no limit for that period. clock: returns an aware datetime (tests)."""
        if daily_limit_usd is None and monthly_limit_usd is None:
            raise ValueError("set daily_limit_usd, monthly_limit_usd or both")
        for v in (daily_limit_usd, monthly_limit_usd):
            if v is not None and v <= 0:
                raise ValueError("limits must be > 0")
        self.db_path = db_path
        self.daily = None if daily_limit_usd is None else _micros(daily_limit_usd)
        self.monthly = None if monthly_limit_usd is None else _micros(monthly_limit_usd)
        self.clock = clock or _utc_now
        self._lock = threading.Lock()
        self._mem = None
        if db_path == ":memory:":
            self._mem = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        with self._tx() as c:
            c.execute("CREATE TABLE IF NOT EXISTS llm_spend ("
                      " id TEXT PRIMARY KEY, day TEXT NOT NULL, month TEXT NOT NULL,"
                      " micros INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)")
            c.execute("CREATE INDEX IF NOT EXISTS llm_spend_day ON llm_spend(day)")
            c.execute("CREATE INDEX IF NOT EXISTS llm_spend_month ON llm_spend(month)")

    # -- one write transaction, held across threads (lock) and processes (BEGIN IMMEDIATE)
    def _tx(self):
        cap = self

        class _Tx:
            def __enter__(self):
                cap._lock.acquire()
                try:
                    self.c = cap._mem or sqlite3.connect(cap.db_path, timeout=30, isolation_level=None)
                    self.c.execute("BEGIN IMMEDIATE")
                except BaseException:
                    cap._lock.release()
                    raise
                return self.c

            def __exit__(self, exc_type, exc, tb):
                try:
                    self.c.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    if self.c is not cap._mem:
                        self.c.close()
                    cap._lock.release()
                return False

        return _Tx()

    def _periods(self):
        now = self.clock().astimezone(_dt.timezone.utc)
        return now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")

    @staticmethod
    def _sum(c, col, key):
        return c.execute(f"SELECT COALESCE(SUM(micros), 0) FROM llm_spend WHERE {col} = ?", (key,)).fetchone()[0]

    def reserve(self, estimated_usd):
        """Hold `estimated_usd` against today's and this month's budget. Returns a reservation id.
        Raises BudgetExceeded (and holds nothing) if either limit would be passed."""
        amount = _micros(estimated_usd)
        day, month = self._periods()
        with self._tx() as c:
            for period, col, key, limit in (("daily", "day", day, self.daily), ("monthly", "month", month, self.monthly)):
                if limit is None:
                    continue
                spent = self._sum(c, col, key)
                if spent + amount > limit:
                    raise BudgetExceeded(period, limit / MICROS, spent / MICROS, amount / MICROS)
            rid = uuid.uuid4().hex
            c.execute("INSERT INTO llm_spend VALUES (?, ?, ?, ?, 'reserved', ?)", (rid, day, month, amount, time.time()))
        return rid

    def commit(self, reservation_id, actual_usd):
        """Replace the reservation with what the call really cost (it may be more than the estimate; later
        reserve() calls see it). Counted in the period the reservation was made."""
        amount = _micros(actual_usd)
        with self._tx() as c:
            n = c.execute("UPDATE llm_spend SET micros = ?, state = 'committed' WHERE id = ? AND state = 'reserved'",
                          (amount, reservation_id)).rowcount
        if n != 1:
            raise KeyError(f"no open reservation {reservation_id!r}")

    def release(self, reservation_id):
        """Give a reservation back (the call failed before anything was billed). Safe to call twice."""
        with self._tx() as c:
            c.execute("DELETE FROM llm_spend WHERE id = ? AND state = 'reserved'", (reservation_id,))

    def release_stale(self, max_age_s=3600):
        """Drop reservations older than max_age_s that were never committed (a crashed worker)."""
        with self._tx() as c:
            return c.execute("DELETE FROM llm_spend WHERE state = 'reserved' AND created < ?",
                             (time.time() - max_age_s,)).rowcount

    def spent(self):
        """{'day': usd, 'month': usd}: committed + reserved, for the current UTC day and month."""
        day, month = self._periods()
        with self._tx() as c:
            return {"day": self._sum(c, "day", day) / MICROS, "month": self._sum(c, "month", month) / MICROS}
