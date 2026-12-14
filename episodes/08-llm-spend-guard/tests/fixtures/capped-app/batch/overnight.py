"""Overnight job, done right: bounded batches, capped output, bounded retries, a budget check before every call."""
from google import genai
from google.genai import types
from tenacity import retry, stop_after_attempt, wait_exponential

from db import fetch_new_tickets, save_summary
from spend_cap import BudgetExceeded, SpendCap, estimate_cost

MAX_BATCHES = 20          # at most 20 x 500 tickets per run
MAX_OUTPUT_TOKENS = 512
# Prices are yours to fill in from the provider's pricing page (USD per million tokens).
PRICE_IN, PRICE_OUT = 0.30, 2.50

client = genai.Client(
    vertexai=True, project="my-project", location="us-central1",
    http_options=types.HttpOptions(timeout=60_000),
)
cap = SpendCap("spend.db", daily_limit_usd=20, monthly_limit_usd=200)
config = types.GenerateContentConfig(max_output_tokens=MAX_OUTPUT_TOKENS)


@retry(stop=stop_after_attempt(3), wait=wait_exponential(max=30))
def summarize(ticket):
    prompt = f"Summarize this support ticket:\n\n{ticket['body']}"
    est = estimate_cost(len(prompt) // 3, MAX_OUTPUT_TOKENS, PRICE_IN, PRICE_OUT)
    r = cap.reserve(est)  # raises BudgetExceeded before the call if the day or month is used up
    try:
        resp = client.models.generate_content(model="gemini-2.5-flash", contents=prompt, config=config)
    except Exception:
        cap.release(r)
        raise
    u = resp.usage_metadata
    cap.commit(r, estimate_cost(u.prompt_token_count, u.candidates_token_count or 0, PRICE_IN, PRICE_OUT))
    return resp.text


def main():
    for _ in range(MAX_BATCHES):
        tickets = fetch_new_tickets(limit=500)
        if not tickets:
            break
        for t in tickets:
            try:
                save_summary(t["id"], summarize(t))
            except BudgetExceeded as e:
                print(f"stopping: {e}")
                return


if __name__ == "__main__":
    main()
