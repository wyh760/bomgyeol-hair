// =============================================================================
// 경옥 헤어샵 — 손님용 Edge Function: member-api  [2026-12-26]
// -----------------------------------------------------------------------------
// · 손님용 멤버십 앱(bomgyeol-membership/index.html)이 호출하는 유일한 서버 창구입니다.
// · POST /functions/v1/member-api   body: { action, ... }
//     lookup    { phone, pin }                 → 본인 조회 (마스킹된 전화번호만 반환)
//     find-id   { name }                       → 아이디 찾기 (마스킹된 휴대폰 번호 목록)
//     reset-pin { phone, name, newPin }        → 비밀번호 재설정 (6~32자 영문·숫자·특수문자)
// · 이 함수는 service_role 키로만 DB 에 접근합니다 (anon 키로는 테이블·RPC 모두 권한 없음).
// · 암호화 키·해시 솔트는 Edge Function Secrets(PHONE_ENC_KEY, PHONE_HASH_SALT)에만 있고
//   DB 래퍼 RPC(api_guest_*)에 인자로 넘깁니다. 응답·로그 어디에도 키를 남기지 않습니다.
// · 응답에는 평문 전화번호·회원 id·pin·memo 를 절대 포함하지 않습니다 — 마스킹된 번호만 반환.
// · verify_jwt = false 로 배포합니다 (손님은 로그인 세션이 없음 · 아래 CORS/입력 검증으로 보호).
// =============================================================================

import { createClient } from 'npm:@supabase/supabase-js@2';

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

const MASKED_PHONE_RE = /^\d{3}-\d{3,4}-\*{4}$/;
const NEW_PIN_RE = /^[!-~]{6,32}$/;
const LOOKUP_PIN_RE = /^[!-~]{4,32}$/;
const RESET_PIN_MSG = '비밀번호는 6자리 이상, 공백 없이 영문·숫자·특수문자로 입력해 주세요.';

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

/* ---------- 유틸 (SQL 함수와 같은 규칙) ---------- */

function normalizePhone(v: unknown): string {
  let d = String(v ?? '').replace(/\D/g, '');
  if (/^82\d{9,10}$/.test(d)) d = '0' + d.slice(2);
  return d;
}

function maskPhone(phone: string): string {
  const d = normalizePhone(phone);
  if (/^\d{11}$/.test(d)) return `${d.slice(0, 3)}-${d.slice(3, 7)}-****`;
  if (/^\d{10}$/.test(d)) return `${d.slice(0, 3)}-${d.slice(3, 6)}-****`;
  return '***-****-****';
}

function pick(body: Record<string, unknown>, ...keys: string[]): unknown {
  for (const k of keys) {
    if (body[k] !== undefined && body[k] !== null) return body[k];
  }
  return undefined;
}

function str(v: unknown): string {
  return v === undefined || v === null ? '' : String(v);
}

function actionOf(url: URL, body: Record<string, unknown>): string {
  let raw = String(pick(body, 'action', 'type', 'op') ?? '').trim();
  if (!raw) {
    const m = /\/member-api\/?([^/]+)?\/?$/.exec(url.pathname);
    raw = m && m[1] ? decodeURIComponent(m[1]) : '';
  }
  const a = raw.toLowerCase().replace(/[_\s]+/g, '-').replace(/^member-api-/, '').replace(/^member-/, '');
  if (a === 'lookup' || a === 'look-up') return 'lookup';
  if (a === 'find-id' || a === 'findid' || a === 'id') return 'find-id';
  if (a === 'reset-pin' || a === 'resetpin' || a === 'reset-password' || a === 'reset') return 'reset-pin';
  return '';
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

/* ---------- DB 래퍼 RPC (service_role 전용) ---------- */

type DynamicRpc = {
  rpc: (fn: string, args?: Record<string, unknown>) => Promise<{ data: unknown; error: unknown }>;
};

async function rpcGuest(name: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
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

/* ---------- 응답 정제 — 마스킹된 번호 외에는 내보내지 않습니다 ---------- */

function sanitizeLookup(raw: Record<string, unknown>, phone: string): Record<string, unknown> {
  if (!raw || raw.found !== true) return { found: false };
  const m = (raw.member && typeof raw.member === 'object') ? raw.member as Record<string, unknown> : {};
  const dbMasked = String(m.phone ?? '');
  const masked = MASKED_PHONE_RE.test(dbMasked) ? dbMasked : maskPhone(phone);

  const couponsIn = Array.isArray(raw.coupons) ? raw.coupons as Record<string, unknown>[] : [];
  const coupons = couponsIn.slice(0, 30).map((c) => ({
    title: c.title,
    amount: c.amount,
    status: c.status,
    issued_at: c.issued_at,
    used_at: c.used_at,
  }));

  const historyIn = Array.isArray(raw.history) ? raw.history as Record<string, unknown>[] : [];
  const history = historyIn.slice(0, 20).map((h) => ({
    type: h.type,
    stamp_delta: h.stamp_delta,
    point_delta: h.point_delta,
    note: h.note,
    created_at: h.created_at,
  }));

  return {
    found: true,
    member: {
      member_code: m.member_code,
      name: m.name,
      phone: masked,
      stamps: Number(m.stamps) || 0,
      points: Number(m.points) || 0,
      created_at: m.created_at,
    },
    coupons,
    history,
  };
}

/* ---------- 액션 ---------- */

async function doLookup(body: Record<string, unknown>, s: { encKey: string; salt: string }): Promise<Response> {
  const phone = normalizePhone(pick(body, 'phone', 'p_phone', 'tel'));
  const pin = str(pick(body, 'pin', 'p_pin', 'password')).trim();
  if (!/^\d{10,11}$/.test(phone) || !LOOKUP_PIN_RE.test(pin)) {
    return json({ found: false });
  }
  const raw = await rpcGuest('api_guest_lookup', {
    p_phone: phone,
    p_pin: pin,
    p_enc_key: s.encKey,
    p_hash_salt: s.salt,
  });
  return json(sanitizeLookup(raw, phone));
}

async function doFindId(body: Record<string, unknown>, s: { encKey: string; salt: string }): Promise<Response> {
  const name = str(pick(body, 'name', 'p_name')).trim();
  if (!name) return json({ found: false, phones: [] });
  const raw = await rpcGuest('api_guest_find_id', { p_name: name, p_hash_salt: s.salt });
  const phones = (Array.isArray(raw.phones) ? raw.phones : [])
    .map((p) => String(p))
    .filter((p) => MASKED_PHONE_RE.test(p));
  return json({ found: phones.length > 0, phones });
}

async function doResetPin(body: Record<string, unknown>, s: { encKey: string; salt: string }): Promise<Response> {
  const phone = normalizePhone(pick(body, 'phone', 'p_phone'));
  const name = str(pick(body, 'name', 'p_name')).trim();
  const newPin = str(pick(body, 'newPin', 'new_pin', 'p_new_pin', 'pin')).trim();
  if (!/^\d{10,11}$/.test(phone)) {
    return json({ ok: false, message: '휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)' });
  }
  if (!name) return json({ ok: false, message: '이름을 입력해 주세요.' });
  if (!NEW_PIN_RE.test(newPin)) return json({ ok: false, message: RESET_PIN_MSG });

  const raw = await rpcGuest('api_guest_reset_pin', {
    p_phone: phone,
    p_name: name,
    p_new_pin: newPin,
    p_hash_salt: s.salt,
  });
  if (raw && raw.ok === true) return json({ ok: true });
  const message = str(raw && raw.message) || '이름과 휴대폰 번호가 일치하는 회원을 찾을 수 없어요.';
  return json({ ok: false, message });
}

/* ---------- 진입점 ---------- */

export async function handler(req: Request): Promise<Response> {
  if (req.method === 'OPTIONS') return preflight();

  const url = new URL(req.url);
  if (req.method === 'GET') {
    return json({ ok: true, service: 'member-api', actions: ['lookup', 'find-id', 'reset-pin'] });
  }
  if (req.method !== 'POST') {
    return json({ ok: false, error: 'method_not_allowed' }, 405, { Allow: 'POST, OPTIONS' });
  }

  const secrets = serverSecrets();
  if (!secrets) {
    console.error('[member-api] PHONE_ENC_KEY / PHONE_HASH_SALT secrets are not configured');
    return json({ ok: false, error: 'server_not_configured' }, 500);
  }

  const body = await readBody(req);
  const action = actionOf(url, body);
  if (!action) {
    return json({ ok: false, error: 'unknown_action', actions: ['lookup', 'find-id', 'reset-pin'] }, 400);
  }

  try {
    if (action === 'lookup') return await doLookup(body, secrets);
    if (action === 'find-id') return await doFindId(body, secrets);
    return await doResetPin(body, secrets);
  } catch (e) {
    console.error('[member-api] action failed:', action, e instanceof Error ? e.message : String(e));
    const message = '일시적인 오류가 발생했어요. 잠시 후 다시 시도해 주세요.';
    if (action === 'lookup') return json({ found: false, ok: false, error: 'server_error', message }, 500);
    if (action === 'find-id') return json({ found: false, phones: [], ok: false, error: 'server_error', message }, 500);
    return json({ ok: false, error: 'server_error', message }, 500);
  }
}

if (import.meta.main) {
  Deno.serve(handler);
}
