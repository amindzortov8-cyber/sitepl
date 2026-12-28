import { withSupabase } from "npm:@supabase/server@1";
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const ordinaryRoles = ["citizen", "cadet", "officer", "senior_officer", "instructor"] as const;
const allRoles = [...ordinaryRoles, "management", "deputy_admin", "admin"] as const;
type AppRole = typeof allRoles[number];

const inviteHandler = withSupabase({ auth: "user" }, async (req, ctx) => {
  if (req.method !== "POST") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return Response.json({ error: "Некорректный JSON" }, { status: 400 });
  }

  const email = String(body.email ?? "").trim().toLowerCase();
  const displayName = String(body.display_name ?? "").trim().slice(0, 100);
  const department = String(body.department ?? "").trim().slice(0, 100);
  const requestedRole = String(body.role ?? "citizen") as AppRole;

  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return Response.json({ error: "Укажите корректный адрес электронной почты" }, { status: 400 });
  }
  if (!allRoles.includes(requestedRole)) {
    return Response.json({ error: "Неизвестная роль пользователя" }, { status: 400 });
  }

  const callerId = ctx.userClaims?.sub;
  if (!callerId) {
    return Response.json({ error: "Не удалось определить пользователя" }, { status: 401 });
  }

  // Проверяем полномочия вызывающего пользователя по RLS-доступному профилю.
  const { data: callerProfile, error: callerError } = await ctx.supabase
    .from("profiles")
    .select("role,is_active")
    .eq("id", callerId)
    .maybeSingle();

  if (callerError || !callerProfile?.is_active) {
    return Response.json({ error: "Активный профиль не найден" }, { status: 403 });
  }

  const callerRole = callerProfile.role as string;
  if (callerRole !== "admin" && callerRole !== "deputy_admin") {
    return Response.json({ error: "Недостаточно прав для приглашения пользователей" }, { status: 403 });
  }
  if (callerRole === "deputy_admin" && !(ordinaryRoles as readonly string[]).includes(requestedRole)) {
    return Response.json({ error: "Заместитель может выдавать только базовые роли" }, { status: 403 });
  }

  // Секретный ключ читается только из Supabase Edge Function Secrets.
  // Он никогда не попадает в браузерный код или GitHub.
  const projectUrl = Deno.env.get("SUPABASE_URL");
  const portalSecret = Deno.env.get("PORTAL_SECRET_KEY");
  if (!projectUrl || !portalSecret) {
    return Response.json({ error: "На сервере не настроен PORTAL_SECRET_KEY" }, { status: 500 });
  }
  const supabaseAdmin = createClient(projectUrl, portalSecret, {
    auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
  });

  const { data: inviteData, error: inviteError } = await supabaseAdmin.auth.admin.inviteUserByEmail(
    email,
    { data: { display_name: displayName || email.split("@")[0] } },
  );

  if (inviteError || !inviteData.user) {
    return Response.json(
      { error: inviteError?.message ?? "Не удалось создать приглашение" },
      { status: 400 },
    );
  }

  const invitedUser = inviteData.user;
  const { error: profileError } = await supabaseAdmin
    .from("profiles")
    .upsert({
      id: invitedUser.id,
      email,
      display_name: displayName || email.split("@")[0],
      department: department || null,
      role: requestedRole,
      is_active: true,
      updated_at: new Date().toISOString(),
    }, { onConflict: "id" });

  if (profileError) {
    return Response.json(
      { error: "Пользователь приглашён, но профиль не обновлён: " + profileError.message },
      { status: 500 },
    );
  }

  await supabaseAdmin.from("audit_logs").insert({
    actor_id: callerId,
    action: "user_invited",
    target_type: "profile",
    target_id: invitedUser.id,
    details: { email, role: requestedRole, department },
  });

  return Response.json({ ok: true, email, user_id: invitedUser.id });
});

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const response = await inviteHandler(req);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(corsHeaders)) headers.set(key, value);
  return new Response(response.body, { status: response.status, headers });
});
