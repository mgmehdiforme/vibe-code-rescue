import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const { id } = await req.json();
  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data } = await supabase.from("projects").select("*, db_key").eq("id", id).single();
  return new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json" } });
});
