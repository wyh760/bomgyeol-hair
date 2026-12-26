// =============================================================================
// 경옥 헤어샵 — 사장님용 Edge Function: admin-api  [2026-12-26]
// -----------------------------------------------------------------------------
// · 사장님 CRM(bomgyeol-crm/index.html)이 호출하는 유일한 서버 창구입니다.
// · 모든 요청(OPTIONS 제외)은 Authorization: Bearer <사장님 로그인 JWT> 가 필수입니다.
//     → supabase.auth.getUser(token) 로 유효한 로그인 세션인지 확인하고, 없거나 틀리면 401 을 돌려줍니다.
// · POST /functions/v1/admin-api   body: { action, ... }
//     list          { }                                             → 회원(복호화된 전체 번호)·쿠폰·이력
//     create        { name, phone, memo, pin? }                     → 신규 회원
//     update        { id, name, phone, memo }                       → 회원 정보 수정
//     delete        { id }                                          → 회원 삭제
//     add-stamp     { memberId, count, note }                       → 스탬프 적립(+20P/개 · 15개마다 무료권)
//     remove-stamp  { memberId, count, note }                       → 스탬프 취소(-20P/개 회수)
//     use-points    { memberId, amount, note }                      → 포인트 차감
//     use-coupon    { couponId }                                    → 무료 커트권 사용 처리
//     delete-coupon { couponId, note }                              → 무료 커트권 삭제
//     issue-coupon  { memberId, note }                              → 무료 커트권 1매 수동 발급
// · JWT 검증 뒤의 DB 작업은 service_role 키로만 실행합니다 (anon/authenticated 는 테이블·RPC 권한 없음).
// · 암호화 키·해시 솔트는 Edge Function Secrets(PHONE_ENC_KEY, PHONE_HASH_SALT)에만 있고
//   DB 래퍼 RPC(api_admin_list_members / api_admin_create_member / api_admin_update_member)에 인자로 넘깁니다.
// · verify_jwt = false 로 배포하고, 이 함수 안에서 auth.getUser() 로 직접 검증합니다 (401 응답을 일관되게 돌려주기 위함).
// =============================================================================

import { createClient } from 'npm:@supabase/supabase-js@2';

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

const HISTORY_LIMIT = 1000;

const ACTION_ALIASES: Record<string, string> = {
  'list': 'list',
  'members': 'list',
  'get-members': 'list',
  'admin-list-members': 'list',
  'create': 'create',
  'create-member': 'create',
  'admin-create-member': 'create',
  'update': 'update',
  'update-member': 'update',
  'admin-update-member': 'update',
  'delete': 'delete',
  'delete-member': 'delete',
  'admin-delete-member': 'delete',
  'add-stamp': 'add-stamp',
  'stamp-add': 'add-stamp',
  'admin-add-stamp': 'add-stamp',
  'remove-stamp': 'remove-stamp',
  'stamp-remove': 'remove-stamp',
  'admin-remove-stamp': 'remove-stamp',
  'use-points': 'use-points',
  'deduct-points': 'use-points',
  'admin-use-points': 'use-points',
  'use-coupon': 'use-coupon',
  'admin-use-coupon': 'use-coupon',
  'delete-coupon': 'delete-coupon',
  'admin-delete-coupon': 'delete-coupon',
  'issue-coupon': 'issue-coupon',
  'admin-issue-coupon': 'issue-coupon',
};

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extra,
    },
  });
}

function preflight(): Response {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

function unauthorized(reason: string): Response {
  return json(
    { ok: false, error: 'unauthorized', reason, message: '사장님 로그인이 필요합니다.' },
    401,
    { 'WWW-Authenticate': 'Bearer' },
  );
}

/* ---------- 환경값 ---------- */

// service_role 키: 새 API 키(sb_secret_...)·레거시 JWT 어느 쪽이 주입돼도 동작하도록 이름을 모두 확인합니다.
function serviceKey(): string {
  const direct = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? Deno.env.get('SUPABASE_SECRET_KEY');
  if (direct) return direct;
  const multi = Deno.env.get('SUPABASE_SECRET_KEYS');
  if (multi) {
    try {
      const parsed = JSON.parse(multi);
      if (parsed && typeof parsed === 'object') {
        const values = Object.values(parsed as Record<string, unknown>);
        const first = (parsed as Record<string, unknown>).default ?? values[0];
        if (typeof first === 'string') return first;
      }
    } catch (_e) {
      // 형식이 다르면 무시하고 미설정으로 처리
    }
  }
  return '';
}

// Edge Function Secrets (PHONE_ENC_KEY / PHONE_HASH_SALT) — 값은 로그·응답에 절대 쓰지 않습니다.
function serverSecrets(): { encKey: string; salt: string } | null {
  const encKey = (Deno.env.get('PHONE_ENC_KEY') ?? '').trim();
  const salt = (Deno.env.get('PHONE_HASH_SALT') ?? '').trim();
  if (!encKey || !salt) return null;
  return { encKey, salt };
}

type DbClient = ReturnType<typeof createClient>;
let _client: DbClient | null = null;

function db(): DbClient {
  if (_client) return _client;
  const url = (Deno.env.get('SUPABASE_URL') ?? '').trim();
  const key = serviceKey();
  if (!url || !key) throw new Error('supabase_not_configured');
  _client = createClient(url, key, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
  return _client;
}

/* ---------- 유틸 ---------- */

function str(v: unknown): string {
  return v === undefined || v === null ? '' : String(v);
}

function pick(body: Record<string, unknown>, ...keys: string[]): unknown {
  for (const k of keys) {
    if (body[k] !== undefined && body[k] !== null) return body[k];
  }
  return undefined;
}

function intOr(v: unknown, fallback: number): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function normalizeAction(raw: unknown): string {
  const k = String(raw ?? '').trim().toLowerCase().replace(/[\s]+/g, '-').replace(/_/g, '-');
  return ACTION_ALIASES[k] ?? '';
}

async function readBody(req: Request): Promise<Record<string, unknown>> {
  try {
    const text = await req.text();
    if (!text) return {};
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : {};
  } catch (_e) {
    return {};
  }
}

/* ---------- DB (service_role 전용 RPC · REST) ---------- */

type RpcErrorLike = { code?: string; message?: string; details?: string | null; hint?: string | null };

type DynamicRpc = {
  rpc: (fn: string, args?: Record<string, unknown>) => Promise<{ data: unknown; error: unknown }>;
};

async function rpc(name: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  // supabase-js 의 타입 제네릭은 스키마 타입이 없을 때 동적 rpc 이름을 막으므로, 이름을 문자열로 받는 최소 형태로 캐스팅합니다.
  const { data, error } = await (db() as unknown as DynamicRpc).rpc(name, params);
  if (error) throw error;
  if (typeof data === 'string') {
    try {
      return JSON.parse(data);
    } catch (_e) {
      return {};
    }
  }
  return (data && typeof data === 'object') ? data as Record<string, unknown> : {};
}

function errorStatus(err: RpcErrorLike): number {
  const code = String(err?.code ?? '');
  if (code.startsWith('22')) return 400;            // 22023 등 입력값 오류
  if (code === '23505') return 409;                 // 중복 번호
  if (code === 'P0002') return 404;                 // 찾을 수 없음
  if (code === '28000' || code === '42501') return 401;
  if (code === 'PGRST301' || code === 'PGRST303') return 401; // JWT 만료·무효
  return 500;
}

/* ---------- 액션 ---------- */

async function doList(s: { encKey: string; salt: string }): Promise<Response> {
  const client = db();
  const [membersRes, couponsRes, historyRes] = await Promise.all([
    (client as unknown as DynamicRpc).rpc('api_admin_list_members', { p_enc_key: s.encKey }),
    client.from('coupons').select('*').order('issued_at', { ascending: false }),
    client.from('history').select('*').order('created_at', { ascending: false }).limit(HISTORY_LIMIT),
  ]);
  if (membersRes.error) throw membersRes.error;
  if (couponsRes.error) throw couponsRes.error;
  if (historyRes.error) throw historyRes.error;

  let members = membersRes.data as unknown;
  if (typeof members === 'string') {
    try {
      members = JSON.parse(members);
    } catch (_e) {
      members = [];
    }
  }
  return json({
    ok: true,
    members: Array.isArray(members) ? members : [],
    coupons: Array.isArray(couponsRes.data) ? couponsRes.data : [],
    history: Array.isArray(historyRes.data) ? historyRes.data : [],
  });
}

async function doCreate(body: Record<string, unknown>, s: { encKey: string; salt: string }): Promise<Response> {
  const pinRaw = pick(body, 'pin', 'p_pin', 'password');
  const pin = pinRaw === undefined ? null : (str(pinRaw).trim() || null);
  const res = await rpc('api_admin_create_member', {
    p_name: str(pick(body, 'name', 'p_name')),
    p_phone: str(pick(body, 'phone', 'p_phone')),
    p_memo: str(pick(body, 'memo', 'p_memo')),
    p_pin: pin,
    p_enc_key: s.encKey,
    p_hash_salt: s.salt,
  });
  return json(res);
}

async function doUpdate(body: Record<string, unknown>, s: { encKey: string; salt: string }): Promise<Response> {
  const res = await rpc('api_admin_update_member', {
    p_id: str(pick(body, 'id', 'memberId', 'member_id', 'p_id')),
    p_name: str(pick(body, 'name', 'p_name')),
    p_phone: str(pick(body, 'phone', 'p_phone')),
    p_memo: str(pick(body, 'memo', 'p_memo')),
    p_enc_key: s.encKey,
    p_hash_salt: s.salt,
  });
  return json(res);
}

async function doDelete(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_delete_member', {
    p_id: str(pick(body, 'id', 'memberId', 'member_id', 'p_id')),
  }));
}

async function doAddStamp(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_add_stamp', {
    p_member_id: str(pick(body, 'memberId', 'member_id', 'p_member_id')),
    p_count: intOr(pick(body, 'count', 'p_count'), 1),
    p_note: str(pick(body, 'note', 'p_note')),
  }));
}

async function doRemoveStamp(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_remove_stamp', {
    p_member_id: str(pick(body, 'memberId', 'member_id', 'p_member_id')),
    p_count: intOr(pick(body, 'count', 'p_count'), 1),
    p_note: str(pick(body, 'note', 'p_note')) || '스탬프 취소',
  }));
}

async function doUsePoints(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_use_points', {
    p_member_id: str(pick(body, 'memberId', 'member_id', 'p_member_id')),
    p_amount: intOr(pick(body, 'amount', 'p_amount'), 0),
    p_note: str(pick(body, 'note', 'p_note')),
  }));
}

async function doUseCoupon(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_use_coupon', {
    p_coupon_id: str(pick(body, 'couponId', 'coupon_id', 'p_coupon_id')),
  }));
}

async function doDeleteCoupon(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_delete_coupon', {
    p_coupon_id: str(pick(body, 'couponId', 'coupon_id', 'p_coupon_id')),
    p_note: str(pick(body, 'note', 'p_note')) || '쿠폰 취소',
  }));
}

async function doIssueCoupon(body: Record<string, unknown>): Promise<Response> {
  return json(await rpc('admin_issue_coupon', {
    p_member_id: str(pick(body, 'memberId', 'member_id', 'p_member_id')),
    p_note: str(pick(body, 'note', 'p_note')),
  }));
}

/* ---------- 진입점 ---------- */

export async function handler(req: Request): Promise<Response> {
  if (req.method === 'OPTIONS') return preflight();

  if (req.method === 'GET') {
    return json({
      ok: true,
      service: 'admin-api',
      auth: 'Authorization: Bearer <access_token> (Supabase Auth JWT)',
      actions: Object.values(ACTION_ALIASES).filter((v, i, a) => a.indexOf(v) === i),
    });
  }
  if (req.method !== 'POST') {
    return json({ ok: false, error: 'method_not_allowed' }, 405, { Allow: 'POST, OPTIONS' });
  }

  // 1) Authorization: Bearer <JWT> 검증 — supabase.auth.getUser() 로 실제 로그인 세션인지 확인
  const authHeader = (req.headers.get('Authorization') ?? req.headers.get('authorization') ?? '').trim();
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match || !match[1].trim()) return unauthorized('missing_token');

  const secrets = serverSecrets();
  if (!secrets) {
    console.error('[admin-api] PHONE_ENC_KEY / PHONE_HASH_SALT secrets are not configured');
    return json({ ok: false, error: 'server_not_configured' }, 500);
  }

  try {
    const { data, error } = await db().auth.getUser(match[1].trim());
    if (error || !data?.user) return unauthorized('invalid_token');
    const u = data.user as unknown as { id?: string; aud?: string | string[]; is_anonymous?: boolean };
    if (u.is_anonymous === true) return unauthorized('anonymous_user');
    const aud = u.aud;
    const audOk = aud === 'authenticated' || (Array.isArray(aud) && aud.includes('authenticated'));
    if (aud && !audOk) return unauthorized('invalid_audience');
  } catch (e) {
    console.error('[admin-api] auth check failed:', e instanceof Error ? e.message : String(e));
    return unauthorized('invalid_token');
  }

  // 2) action 라우팅
  const url = new URL(req.url);
  const body = await readBody(req);
  let rawAction = pick(body, 'action', 'type', 'op');
  if (rawAction === undefined) {
    const m = /\/admin-api\/?([^/]+)?\/?$/.exec(url.pathname);
    if (m && m[1]) rawAction = decodeURIComponent(m[1]);
  }
  const action = normalizeAction(rawAction);
  if (!action) {
    return json({ ok: false, error: 'unknown_action' }, 400);
  }

  try {
    switch (action) {
      case 'list': return await doList(secrets);
      case 'create': return await doCreate(body, secrets);
      case 'update': return await doUpdate(body, secrets);
      case 'delete': return await doDelete(body);
      case 'add-stamp': return await doAddStamp(body);
      case 'remove-stamp': return await doRemoveStamp(body);
      case 'use-points': return await doUsePoints(body);
      case 'use-coupon': return await doUseCoupon(body);
      case 'delete-coupon': return await doDeleteCoupon(body);
      case 'issue-coupon': return await doIssueCoupon(body);
      default: return json({ ok: false, error: 'unknown_action' }, 400);
    }
  } catch (e) {
    const err = (e && typeof e === 'object') ? e as RpcErrorLike : { message: String(e) };
    const status = errorStatus(err);
    console.error('[admin-api] action failed:', action, err.code ?? '', err.message ?? '');
    if (status === 500) {
      return json({ ok: false, error: err.code || 'server_error', message: '서버 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' }, 500);
    }
    return json({ ok: false, error: err.code || 'request_failed', message: err.message || '요청을 처리하지 못했습니다.' }, status);
  }
}

if (import.meta.main) {
  Deno.serve(handler);
}
