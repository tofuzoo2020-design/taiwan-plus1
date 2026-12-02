// functions/api/stats.js — 讀取各區開票統計
export async function onRequestGet({ env }) {
  const headers = { apikey: env.SUPABASE_SECRET_KEY };
  if (!env.SUPABASE_SECRET_KEY.startsWith('sb_')) {
    headers.Authorization = `Bearer ${env.SUPABASE_SECRET_KEY}`;
  }

  const res = await fetch(
    `${env.SUPABASE_URL}/rest/v1/district_stats?select=*&order=total_count.desc`,
    { headers }
  );

  if (!res.ok) {
    return Response.json({ error: '讀取統計失敗' }, { status: 500 });
  }

  const districts = await res.json();
  return Response.json(
    { districts },
    { headers: { 'Cache-Control': 'public, max-age=15' } }
  );
}
