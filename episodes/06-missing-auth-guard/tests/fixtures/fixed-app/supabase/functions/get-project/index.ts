import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { id } = await req.json();
  const { data } = await admin.from("projects").select("id, name").eq("id", id).eq("user_id", user.id).single();
  if (!data) return new Response("Not found", { status: 404 });
  return Response.json(data);
});
