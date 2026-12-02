// functions/api/checkin.js — LINE 驗證 + 防重複報到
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

export async function onRequestPost({ request, env }) {
  try {
    const { code, districtId, cheer } = await request.json();
    if (!code || !districtId) {
      return Response.json({ error: '缺少必要參數' }, { status: 400 });
    }

    const redirectUri = new URL(request.url).origin;

    // 1. 用授權碼向 LINE 換取 id_token
    const tokenRes = await fetch('https://api.line.me/oauth2/v2.1/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: env.LINE_CHANNEL_ID,
        client_secret: env.LINE_CHANNEL_SECRET
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.id_token) {
      return Response.json({ error: 'LINE 登入驗證失敗' }, { status: 401 });
    }

    // 2. 驗證 id_token 並取得唯一 userId (sub)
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

    // 3. 雜湊 userId 並呼叫 Supabase 原子性報到函式
    const lineHash = await hmacSha256(env.HASH_PEPPER, userPayload.sub);
    const headers = {
      apikey: env.SUPABASE_SECRET_KEY,
      'Content-Type': 'application/json'
    };
    if (!env.SUPABASE_SECRET_KEY.startsWith('sb_')) {
      headers.Authorization = `Bearer ${env.SUPABASE_SECRET_KEY}`;
    }

    const rpcRes = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/submit_checkin`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        p_line_hash: lineHash,
        p_district_id: districtId,
        p_cheer: (cheer || '').slice(0, 40)
      })
    });

    if (!rpcRes.ok) {
      return Response.json({ error: '資料庫寫入失敗' }, { status: 500 });
    }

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
