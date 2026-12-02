async function hmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function getSupabaseHeaders(key) {
  const headers = { apikey: key, 'Content-Type': 'application/json' };
  if (!key.startsWith('sb_')) headers.Authorization = `Bearer ${key}`;
  return headers;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. 讀取各區開票統計
    if (url.pathname === '/api/stats' && request.method === 'GET') {
      const res = await fetch(
        `${env.SUPABASE_URL}/rest/v1/district_stats?select=*&order=total_count.desc`,
        { headers: getSupabaseHeaders(env.SUPABASE_SECRET_KEY) }
      );
      if (!res.ok) return Response.json({ error: '讀取統計失敗' }, { status: 500 });
      const districts = await res.json();
      return Response.json(
        { districts },
        { headers: { 'Cache-Control': 'public, max-age=15' } }
      );
    }

    // 2. LINE Login 驗證 + 防重複報到
    if (url.pathname === '/api/checkin' && request.method === 'POST') {
      try {
        const { code, districtId, cheer } = await request.json();
        if (!code || !districtId) {
          return Response.json({ error: '缺少必要參數' }, { status: 400 });
        }

        const tokenRes = await fetch('https://api.line.me/oauth2/v2.1/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: url.origin,
            client_id: env.LINE_CHANNEL_ID,
            client_secret: env.LINE_CHANNEL_SECRET
          })
        });
        const tokenData = await tokenRes.json();
        if (!tokenData.id_token) {
          return Response.json({ error: 'LINE 登入驗證失敗' }, { status: 401 });
        }

        const verifyRes = await fetch('https://api.line.me/oauth2/v2.1/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            id_token: tokenData.id_token,
            client_id: env.LINE_CHANNEL_ID
          })
        });
        const userPayload = await verifyRes.json();
        if (!userPayload.sub) {
          return Response.json({ error: '無法驗證 LINE 身分' }, { status: 401 });
        }

        const lineHash = await hmacSha256(env.HASH_PEPPER, userPayload.sub);
        const rpcRes = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/submit_checkin`, {
          method: 'POST',
          headers: getSupabaseHeaders(env.SUPABASE_SECRET_KEY),
          body: JSON.stringify({
            p_line_hash: lineHash,
            p_district_id: districtId,
            p_cheer: (cheer || '').slice(0, 40)
          })
        });
        if (!rpcRes.ok) return Response.json({ error: '資料庫寫入失敗' }, { status: 500 });

        const result = await rpcRes.json();
        if (!result.success && result.code === 'ALREADY_CHECKED_IN') {
          return Response.json(
            { error: '這個 LINE 帳號已經報到過囉！', districtId: result.district_id },
            { status: 409 }
          );
        }

        return Response.json({
          message: '報到成功 +1！',
          districtId: result.district_id,
          newTotal: result.new_total
        });
      } catch (err) {
        return Response.json({ error: '伺服器處理失敗' }, { status: 500 });
      }
    }

    // 3. 其他網址交給靜態網頁 (public/index.html)
    return env.ASSETS.fetch(request);
  }
};
