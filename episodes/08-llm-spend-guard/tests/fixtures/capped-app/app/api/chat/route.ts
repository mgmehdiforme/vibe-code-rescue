import OpenAI from "openai";
import { checkBudget, recordSpend } from "@/lib/budget";
import { ratelimit } from "@/lib/ratelimit";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, timeout: 30_000, maxRetries: 2 });

export async function POST(req: Request) {
  const userId = req.headers.get("x-user-id") ?? "anon";
  const { success } = await ratelimit.limit(userId);
  if (!success) return new Response("Too many requests", { status: 429 });

  const reservation = await checkBudget(0.01); // refuses with BudgetExceeded past the daily / monthly limit
  const { messages } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-5-mini",
    messages,
    max_completion_tokens: 800,
  });
  await recordSpend(reservation, completion.usage);
  return Response.json({ reply: completion.choices[0].message.content });
}
