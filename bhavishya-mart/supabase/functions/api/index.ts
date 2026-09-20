// Supabase Edge Function "api" — runs server-side, so the service-role key never reaches the browser.
// IMPORTANT: deploy with JWT verification OFF (login/forgot run before any user session exists;
// protected actions verify the caller's token inside this function). CLI: supabase functions deploy api --no-verify-jwt
// Actions: login, forgot, password-changed, create-user (admin), reset-password (admin)
import { createClient } from 'npm:@supabase/supabase-js@2';

const URL = Deno.env.get('SUPABASE_URL')!;
const opt = { auth: { persistSession: false, autoRefreshToken: false } };
const admin = createClient(URL, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, opt);
const anon = createClient(URL, Deno.env.get('SUPABASE_ANON_KEY')!, opt);
const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};
const out = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, 'Content-Type': 'application/json' } });
const uname = (s: unknown) => String(s ?? '').trim().toLowerCase();

async function caller(req: Request) {
  const token = (req.headers.get('Authorization') || '').replace('Bearer ', '');
  const { data } = await admin.auth.getUser(token);
  if (!data.user) return null;
  const { data: p } = await admin.from('profiles').select('role').eq('id', data.user.id).maybeSingle();
  return { id: data.user.id, isAdmin: p?.role === 'admin' };
}

async function handle(req: Request) {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  const { action, ...b } = await req.json();

  if (action === 'login') {
    const { data: p } = await admin.from('profiles').select('email,is_active').eq('username', uname(b.username)).maybeSingle();
    const bad = () => out({ error: 'Wrong username or password' }, 401);
    if (!p || !p.is_active) return bad();
    const { data, error } = await anon.auth.signInWithPassword({ email: p.email, password: b.password });
    return error ? bad() : out({ session: data.session });
  }

  if (action === 'forgot') {   // always answers ok, so usernames can't be guessed
    const { data: p } = await admin.from('profiles').select('email').eq('username', uname(b.username)).maybeSingle();
    if (p?.email) await anon.auth.resetPasswordForEmail(p.email, { redirectTo: b.redirectTo });
    return out({ ok: true });
  }

  const me = await caller(req);
  if (!me) return out({ error: 'Login required' }, 401);

  if (action === 'password-changed') {
    await admin.from('profiles').update({ must_change_password: false }).eq('id', me.id);
    return out({ ok: true });
  }

  if (!me.isAdmin) return out({ error: 'Admin only' }, 403);

  if (action === 'create-user') {
    const username = uname(b.username);
    if (!username || !b.email || String(b.password || '').length < 8)
      return out({ error: 'Username, email and a password of 8+ characters are required' }, 400);
    const { data, error } = await admin.auth.admin.createUser({ email: b.email, password: b.password, email_confirm: true });
    if (error) return out({ error: error.message }, 400);
    const { error: e2 } = await admin.from('profiles').insert({
      id: data.user.id, username, full_name: b.full_name || null, mobile: b.mobile || null,
      email: b.email, created_by: me.id,
    });
    if (e2) {
      await admin.auth.admin.deleteUser(data.user.id);
      return out({ error: e2.message.includes('duplicate') ? 'Username already exists' : e2.message }, 400);
    }
    return out({ ok: true });
  }

  if (action === 'reset-password') {
    const { error } = await admin.auth.admin.updateUserById(b.user_id, { password: b.password });
    if (error) return out({ error: error.message }, 400);
    await admin.from('profiles').update({ must_change_password: true }).eq('id', b.user_id);
    return out({ ok: true });
  }

  return out({ error: 'Unknown action' }, 400);
}

Deno.serve(async (req) => {
  try { return await handle(req); }
  catch (e) { return out({ error: 'Server error: ' + (e as Error).message }, 500); }
});
