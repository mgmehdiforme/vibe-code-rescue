"use client";

// the browser only talks to our own server route; the key never leaves the server
export async function ask(q: string) {
  const r = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ q }) });
  return (await r.json()).output_text;
}
