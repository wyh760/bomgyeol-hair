-- =============================================================================
-- 경옥 헤어샵 회원 멤버십 · 사장님 CRM — Supabase DB 스키마 & 보안 SQL
-- =============================================================================
-- 사용 방법
--   1) Supabase Dashboard → SQL Editor → New query
--   2) 이 파일 전체를 붙여넣고 Run (한 번에 실행)
--   3) 여러 번 다시 실행해도 안전하도록 작성했습니다 (idempotent).
--
-- 변경 이력 (2026-12-26)
--   · [2026-12-26] 룰 변경 — 무료 커트 15회 · 1회 방문 적립 +20P
--       - members_stamps_check 0~14 (스탬프 15개 = 커트 기본권 18,000원)
--       - admin_add_stamp  : 스탬프 1개당 +20P, 15개마다 무료 커트권 자동 발급, stamps % 15
--       - admin_remove_stamp : 스탬프 취소 시 -20P 회수 (0P 미만 없음)
--   · [2026-12-26] 전화번호 뒷자리 마스킹 · DB 양방향 암호화
--       - pgcrypto(pgp_sym_encrypt / digest) 사용, 암호화 키는 private.app_secrets 에 보관
--       - members 의 평문 phone 컬럼 제거 → phone_enc / phone_masked / phone_hash 만 저장
--       - 손님용 RPC(lookup_member_by_phone / find_member_id / reset_member_pin)는 phone_hash 로 매칭
--       - 사장님 CRM 전용 RPC(admin_list_members / admin_update_member / admin_delete_member)만
--         복호화된 전체 전화번호를 반환/수정
--       - anon(손님)은 members → private.app_secrets → admin_* RPC 어떤 것도 직접 접근 불가
--   · [2026-12-26] Edge Functions 2개 분리 — 손님용 member-api · 사장님용 admin-api (5개 파일 구조)
--       - 구성: 손님용 프론트(bomgyeol-membership) · 사장님 CRM(bomgyeol-crm) · 이 DB 스키마
--               · supabase/functions/member-api/index.ts · supabase/functions/admin-api/index.ts
--       - 브라우저(손님 앱·CRM)는 DB 를 직접 호출하지 않고 Edge Function(member-api / admin-api)만 호출합니다.
--         · member-api : action = lookup · find-id · reset-pin  (손님 응답에는 마스킹된 번호만 반환)
--         · admin-api  : Authorization: Bearer <JWT> 검증(auth.getUser) 후 action = list · create · update · delete ·
--                        add-stamp · remove-stamp · use-points · use-coupon · delete-coupon · issue-coupon
--       - 권한 정리: 테이블(coupons·history)과 모든 RPC 에서 anon·authenticated 권한을 전부 회수 → service_role 전용.
--         Edge Function 이 service_role 키로만 DB 에 접근합니다.
--       - 암호화 키·솔트 분리: Edge Function Secrets(PHONE_ENC_KEY / PHONE_HASH_SALT)에 보관하고,
--         Edge Function 이 매 요청 api_guest_* / api_admin_* 래퍼 RPC 인자(p_enc_key, p_hash_salt)로 넘깁니다.
--         private.phone_key()/phone_salt() 는 current_setting('app.phone_enc_key'/'app.phone_hash_salt') 를 우선 쓰고
--         없으면 private.app_secrets 로 폴백합니다 → 기존 실서버 회원(phone_enc·phone_hash)과 100% 호환.
--         (실서버에서는 private.app_secrets 의 phone_enc_key·phone_hash_salt 를 그대로 PHONE_ENC_KEY·PHONE_HASH_SALT 로 설정)
--
-- 이 파일이 만드는 것
--   · 테이블 3개 : members(회원), coupons(무료 커트권), history(적립·사용 이력)
--   · 비공개 저장소: private.app_secrets (암호화 키 · 해시 솔트, RLS + 권한 전면 차단 · 래퍼 키 미지정 시 폴백)
--   · RLS        : 모든 테이블 anon/authenticated 권한 회수(service_role 전용). 클라이언트는 Edge Function 으로만 접근
--   · Edge Function 전용 래퍼 RPC (service_role 전용 · 키/솔트 주입):
--       api_guest_lookup(p_phone, p_pin, p_enc_key, p_hash_salt)
--       api_guest_find_id(p_name, p_hash_salt)
--       api_guest_reset_pin(p_phone, p_name, p_new_pin, p_hash_salt)
--       api_admin_list_members(p_enc_key)
--       api_admin_create_member(p_name, p_phone, p_memo, p_pin, p_enc_key, p_hash_salt)
--       api_admin_update_member(p_id, p_name, p_phone, p_memo, p_enc_key, p_hash_salt)
--   · 내부 RPC (service_role 전용 · Edge Function 이 호출):
--       손님 : lookup_member_by_phone / find_member_id / reset_member_pin
--       사장님: admin_list_members / admin_update_member / admin_delete_member / admin_create_member
--               admin_add_stamp / admin_remove_stamp / admin_use_points / admin_use_coupon / admin_delete_coupon / admin_issue_coupon
--
-- 실행 순서 (실서버)
--   1) 이 파일을 SQL Editor(또는 Management API)에서 실행
--   2) Edge Function Secrets 설정: PHONE_ENC_KEY, PHONE_HASH_SALT ← select name, value from private.app_secrets;
--   3) supabase/functions/member-api · admin-api 배포 (verify_jwt = false, 인증은 각 함수에서 처리)
--

-- 비밀번호(PIN) 규칙
--   · 손님 조회용 비밀번호는 6자리 이상 32자 이하, 공백 없는 영문·숫자·특수문자(출력 가능 ASCII)입니다.
--     (members.pin, 정규식 ^[!-~]{6,32}$)
--   · 비워두고 등록하면 휴대폰 번호 뒤 6자리가 초기 비밀번호가 됩니다.
--   · 기존 4자리 숫자 비밀번호(^[0-9]{4}$)도 그대로 유효합니다 — 두 형식을 모두 허용합니다.
--   · 손님은 멤버십 앱의 '비밀번호 재설정'에서 이름·휴대폰 번호가 일치하면 직접 바꿀 수 있습니다.
--     사장님(CRM)은 손님 비밀번호를 보거나 부여·변경하지 않습니다.
--   · 비밀번호가 맞지 않으면 전화번호가 등록돼 있든 말든 똑같이 {"found": false} 만 돌려줍니다.
--
-- 용어
--   · 스탬프 15개 = 커트 기본권(18,000원) 1매 자동 발급, 스탬프는 stamps % 15 로 라운드 리셋
--   · 스탬프 1개당 20P 자동 적립 (1P = 1원)
--   · [2026-12-26] 전화번호는 어느 컬럼에도 평문으로 저장하지 않습니다.
--       phone_enc    = pgp_sym_decrypt 로 복원 가능한 양방향 암호문 (hex)
--       phone_masked = 010-1234-**** (뒷 4자리 마스킹)
--       phone_hash   = sha256(정규화번호 || ':' || 솔트) (unique, 손님 조회 매칭용)
-- =============================================================================


-- -----------------------------------------------------------------------------
-- 0) 공통 유틸리티 — pgcrypto 확장 · 전화번호 정규화
-- -----------------------------------------------------------------------------

-- [2026-12-26] pgcrypto 확장: pgp_sym_encrypt/pgp_sym_decrypt(양방향) · digest(단방향 해시) · gen_random_bytes
--   · Supabase 는 extensions 스키마에 확장이 설치되므로 extensions 스키마가 있으면 그곳에 설치합니다.
--   · 확장 함수는 아래 함수들의 search_path(public, extensions, pg_temp) 로 찾습니다.
do $$
begin
  if exists (select 1 from information_schema.schemata where schema_name = 'extensions') then
    execute 'create extension if not exists pgcrypto with schema extensions';
  else
    execute 'create extension if not exists pgcrypto';
  end if;
end $$;

-- 전화번호 정규화: 숫자만 남기고, 국가번호 82로 들어오면 0으로 시작하는 국내 형식으로 바꿉니다.
create or replace function public.normalize_phone(p_phone text)
returns text
language sql
immutable
set search_path = public, pg_temp
as $$
  select case
           when d like '82%' and length(d) >= 11 then '0' || substr(d, 3)
           else d
         end
  from (select regexp_replace(coalesce(p_phone, ''), '[^0-9]', '', 'g') as d) s;
$$;

comment on function public.normalize_phone(text) is '전화번호에서 숫자만 추출하고 +82 국가번호를 국내 형식(0...)으로 정규화';


-- -----------------------------------------------------------------------------
-- 0-2) [2026-12-26] DB 내부 비공개 비밀 저장소 — 암호화 키 · 해시 솔트
--   · private 스키마는 PostgREST(API)에 노출되지 않습니다.
--   · anon / authenticated 는 스키마·테이블·함수 어떤 권한도 없습니다 (전부 revoke).
--   · security definer 함수(소유자)만 private.app_secrets 를 읽습니다.
--   · 암호화 키는 이 SQL 파일 · GitHub 공개 저장소 · 프론트엔드 HTML 어디에도 적지 않습니다.
--     DB 안에서 무작위(gen_random_bytes)로 생성해 private.app_secrets 에만 보관합니다.
--     (한 번 만든 키는 다시 실행해도 그대로 유지 — on conflict do nothing)
-- -----------------------------------------------------------------------------
create schema if not exists private;

revoke all on schema private from public;
revoke all on schema private from anon;
revoke all on schema private from authenticated;

create table if not exists private.app_secrets (
  name       text primary key,
  value      text not null,
  created_at timestamptz not null default now()
);

alter table private.app_secrets enable row level security;

revoke all on table private.app_secrets from public;
revoke all on table private.app_secrets from anon;
revoke all on table private.app_secrets from authenticated;

-- [2026-12-26] 암호화 키(32바이트 hex) · 해시 솔트(16바이트 hex) 최초 1회 생성
do $$
begin
  perform set_config('search_path', 'private, public, extensions, pg_temp', true);
  execute $sql$
    insert into private.app_secrets (name, value)
    values ('phone_enc_key', encode(gen_random_bytes(32), 'hex'))
    on conflict (name) do nothing
  $sql$;
  execute $sql$
    insert into private.app_secrets (name, value)
    values ('phone_hash_salt', encode(gen_random_bytes(16), 'hex'))
    on conflict (name) do nothing
  $sql$;
end $$;

-- [2026-12-26] 전화번호 암호화/마스킹/해시 도우미 (private 전용)
--   · [2026-12-26] Edge Functions 분리: api_guest_* / api_admin_* 래퍼 RPC 가 매 요청 transaction-local 설정으로
--     넣어 준 app.phone_enc_key / app.phone_hash_salt (Edge Function Secrets: PHONE_ENC_KEY / PHONE_HASH_SALT)를
--     먼저 사용하고, 설정이 없을 때만 private.app_secrets 로 폴백합니다 (SQL Editor 직접 조회·기존 데이터 호환).
create or replace function private.phone_key()
returns text
language sql
stable
security definer
set search_path = private, pg_temp
as $$
  select coalesce(
           nullif(current_setting('app.phone_enc_key', true), ''),
           (select value from private.app_secrets where name = 'phone_enc_key')
         );
$$;

create or replace function private.phone_salt()
returns text
language sql
stable
security definer
set search_path = private, pg_temp
as $$
  select coalesce(
           nullif(current_setting('app.phone_hash_salt', true), ''),
           (select value from private.app_secrets where name = 'phone_hash_salt')
         );
$$;

-- 양방향 암호화: 정규화한 전화번호 전체를 AES(pgp_sym_encrypt) 암호문 hex 로
create or replace function private.enc_phone(p_phone text)
returns text
language sql
stable
security definer
set search_path = private, public, extensions, pg_temp
as $$
  select encode(pgp_sym_encrypt(public.normalize_phone(p_phone), private.phone_key()), 'hex');
$$;

-- 양방향 복호화: phone_enc 를 원래 정규화 번호(숫자만)로 되돌립니다
create or replace function private.dec_phone(p_enc text)
returns text
language sql
stable
security definer
set search_path = private, public, extensions, pg_temp
as $$
  select pgp_sym_decrypt(decode(p_enc, 'hex'), private.phone_key())::text;
$$;

-- 마스킹: 010-1234-**** (11자리) / 010-123-**** (10자리) — 뒷 4자리 숨김
create or replace function private.mask_phone(p_phone text)
returns text
language sql
immutable
set search_path = private, public, pg_temp
as $$
  select case
           when d ~ '^[0-9]{11}$' then substr(d, 1, 3) || '-' || substr(d, 4, 4) || '-****'
           when d ~ '^[0-9]{10}$' then substr(d, 1, 3) || '-' || substr(d, 4, 3) || '-****'
           else d
         end
  from (select public.normalize_phone(p_phone) as d) s;
$$;

-- 단방향 해시: sha256(정규화번호 || ':' || 솔트) hex — 손님 조회·재설정 매칭과 중복 방지(unique)용
create or replace function private.hash_phone(p_phone text)
returns text
language sql
stable
security definer
set search_path = private, public, extensions, pg_temp
as $$
  select encode(digest(public.normalize_phone(p_phone) || ':' || private.phone_salt(), 'sha256'), 'hex');
$$;

-- private 함수는 소유자(security definer 함수) 외에는 실행할 수 없게 권한을 모두 회수합니다.
revoke all on function private.phone_key() from public;
revoke all on function private.phone_salt() from public;
revoke all on function private.enc_phone(text) from public;
revoke all on function private.dec_phone(text) from public;
revoke all on function private.mask_phone(text) from public;
revoke all on function private.hash_phone(text) from public;
revoke all on all functions in schema private from anon;
revoke all on all functions in schema private from authenticated;


-- -----------------------------------------------------------------------------
-- 1) 테이블 3개
-- -----------------------------------------------------------------------------

-- (1) members — 회원
--   [2026-12-26] 평문 phone 컬럼을 없애고 전화번호는 아래 3개 컬럼에만 저장합니다.
--     · phone_enc    : 전체 전화번호 양방향 암호화 (pgp_sym_encrypt, hex)
--     · phone_masked : 010-1234-**** 마스킹 값 (테이블을 직접 열어도 뒷 4자리 없음)
--     · phone_hash   : sha256(정규화번호 || ':' || 솔트) hex — unique, 손님 조회·재설정 매칭용
create table if not exists public.members (
  id           uuid primary key default gen_random_uuid(),
  name         text not null check (char_length(btrim(name)) between 1 and 40),
  phone_enc    text,
  phone_masked text,
  phone_hash   text,
  pin          text,
  stamps       int  not null default 0 check (stamps between 0 and 14),
  points       int  not null default 0 check (points >= 0),
  memo         text not null default '',
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

-- (1-0) [2026-12-26] 암호화 컬럼 추가 (기존 DB에도 안전하게 적용 · idempotent)
alter table public.members add column if not exists phone_enc    text;
alter table public.members add column if not exists phone_masked text;
alter table public.members add column if not exists phone_hash   text;
alter table public.members add column if not exists pin text;

-- (1-1) [2026-12-26] 기존 평문 phone → phone_enc / phone_masked / phone_hash 이관
--   · 구 DB 에 평문 phone 컬럼이 있으면 모든 회원의 전화번호를 암호화·마스킹·해시로 옮깁니다.
--   · 하나라도 빠지면 아래에서 예외를 내고 멈춥니다 (평문 컬럼 삭제 전 안전장치).
do $$
declare
  v_has_phone boolean;
  v_left      int;
begin
  select exists (
    select 1 from information_schema.columns
     where table_schema = 'public' and table_name = 'members' and column_name = 'phone'
  ) into v_has_phone;

  if v_has_phone then
    execute $sql$
      update public.members
         set phone_enc    = private.enc_phone(phone),
             phone_masked = private.mask_phone(phone),
             phone_hash   = private.hash_phone(phone)
       where phone is not null
         and (phone_enc is null or phone_masked is null or phone_hash is null)
    $sql$;
  end if;

  select count(*) into v_left
    from public.members
   where phone_enc is null or phone_masked is null or phone_hash is null;
  if v_left > 0 then
    raise exception '전화번호 암호화 이관이 끝나지 않은 회원이 %명 있습니다. phone 값을 확인해 주세요.', v_left;
  end if;
end $$;

-- (1-2) 손님 조회용 비밀번호 컬럼 마이그레이션 (기존 DB에도 안전하게 적용 · idempotent)
--   · 기존 회원 중 pin 이 없거나 형식이 깨진 행만 휴대폰 번호 뒤 6자리로 백필합니다.
--   · 이미 들어있는 4자리 숫자 PIN 행은 그대로 유지합니다 (두 형식 모두 허용).
--   · [2026-12-26] 평문 phone 컬럼이 있으면 phone 에서, 없으면 복호화한 phone_enc 에서 뒤 6자리를 가져옵니다.
--   · 그다음 NOT NULL 과 CHECK 제약(members_pin_check)을 적용합니다.
do $$
declare
  v_has_phone boolean;
begin
  select exists (
    select 1 from information_schema.columns
     where table_schema = 'public' and table_name = 'members' and column_name = 'phone'
  ) into v_has_phone;

  if v_has_phone then
    execute $sql$
      update public.members
         set pin = right(public.normalize_phone(phone), 6)
       where pin is null
          or btrim(pin) = ''
          or not (pin ~ '^[0-9]{4}$' or pin ~ '^[!-~]{6,32}$')
    $sql$;
  end if;

  -- [2026-12-26] phone 컬럼이 없거나 비어 있는 행은 암호문을 풀어서 뒤 6자리로 채웁니다.
  update public.members
     set pin = right(private.dec_phone(phone_enc), 6)
   where phone_enc is not null
     and (pin is null or btrim(pin) = ''
          or not (pin ~ '^[0-9]{4}$' or pin ~ '^[!-~]{6,32}$'));

  execute $sql$ alter table public.members alter column pin set not null $sql$;
  execute $sql$ alter table public.members drop constraint if exists members_pin_check $sql$;
  execute $sql$
    alter table public.members
      add constraint members_pin_check check (pin ~ '^[0-9]{4}$' or pin ~ '^[!-~]{6,32}$')
  $sql$;
end $$;

-- (1-3) 스탬프 상한 마이그레이션 [2026-12-26] 스탬프 15회 기준
--   · 무료 커트권 기준이 10회 → 15회로 바뀌어 현재 라운드 스탬프가 0~14개입니다.
--   · 기존 DB의 check 제약(0~9)을 0~14로 넓혀 10~14개 스탬프도 저장할 수 있게 합니다. (idempotent)
--   · 이미 10~14개를 가진 회원이 있어도 그대로 유효합니다.
alter table public.members drop constraint if exists members_stamps_check;
alter table public.members add constraint members_stamps_check check (stamps between 0 and 14);

-- (1-4) [2026-12-26] 암호화 컬럼 제약 — 평문 전화번호 컬럼이 없는 구조를 강제합니다.
alter table public.members alter column phone_enc    set not null;
alter table public.members alter column phone_masked set not null;
alter table public.members alter column phone_hash   set not null;

alter table public.members drop constraint if exists members_phone_masked_check;
alter table public.members add constraint members_phone_masked_check check (phone_masked ~ '^[0-9]{3}-[0-9]{3,4}-\*{4}$');
alter table public.members drop constraint if exists members_phone_hash_check;
alter table public.members add constraint members_phone_hash_check check (phone_hash ~ '^[0-9a-f]{64}$');
alter table public.members drop constraint if exists members_phone_enc_check;
alter table public.members add constraint members_phone_enc_check check (char_length(phone_enc) >= 32);

-- 평문 phone 의 unique 대신 phone_hash 를 unique 로 (중복 번호 등록 방지)
create unique index if not exists members_phone_hash_key on public.members (phone_hash);

-- 사장님 CRM 에 돌려줄 회원 JSON (service_role — admin-api Edge Function 경유로만 복호화된 전체 전화번호 포함)
create or replace function private.member_json(p public.members)
returns jsonb
language sql
stable
security definer
set search_path = private, public, extensions, pg_temp
as $$
  select jsonb_build_object(
           'id',           p.id,
           'name',         p.name,
           'phone',        private.dec_phone(p.phone_enc),
           'phone_masked', p.phone_masked,
           'stamps',       p.stamps,
           'points',       p.points,
           'memo',         p.memo,
           'created_at',   p.created_at,
           'updated_at',   p.updated_at
         );
$$;

revoke all on function private.member_json(public.members) from public;
revoke all on function private.member_json(public.members) from anon;
revoke all on function private.member_json(public.members) from authenticated;

-- (2) coupons — 무료 커트권
create table if not exists public.coupons (
  id          uuid primary key default gen_random_uuid(),
  member_id   uuid not null references public.members(id) on delete cascade,
  title       text not null default '커트 기본권 (18,000원)',
  amount      int  not null default 18000 check (amount >= 0),
  status      text not null default 'available' check (status in ('available', 'used')),
  issued_at   timestamptz not null default now(),
  used_at     timestamptz,
  constraint coupons_used_at_check check ((status = 'used') = (used_at is not null))
);

-- (3) history — 적립·발급·사용 이력
create table if not exists public.history (
  id          uuid primary key default gen_random_uuid(),
  member_id   uuid not null references public.members(id) on delete cascade,
  type        text not null check (type in ('stamp_add', 'stamp_cancel', 'point_use', 'coupon_issue', 'coupon_use', 'coupon_cancel', 'member_create')),
  stamp_delta int  not null default 0,
  point_delta int  not null default 0,
  note        text not null default '',
  created_at  timestamptz not null default now()
);

-- history.type 제약조건을 최신 목록으로 갱신 (기존 DB에도 반영되도록 재정의 — 여러 번 실행해도 안전)
alter table public.history drop constraint if exists history_type_check;
alter table public.history add constraint history_type_check
  check (type in ('stamp_add', 'stamp_cancel', 'point_use', 'coupon_issue', 'coupon_use', 'coupon_cancel', 'member_create'));

create index if not exists idx_coupons_member_id     on public.coupons (member_id);
create index if not exists idx_coupons_member_status on public.coupons (member_id, status);
create index if not exists idx_history_member_created on public.history (member_id, created_at desc);
create index if not exists idx_history_created       on public.history (created_at desc);


-- -----------------------------------------------------------------------------
-- 2) [2026-12-26] members 저장 전처리 트리거
--    · 이름 공백 정리 · memo 기본값 · updated_at 갱신
--    · 전화번호: admin_create_member / admin_update_member 가 transaction-local 설정
--      app.phone_raw 에 정규화 번호를 넣어 주면, 이 트리거가
--      phone_enc / phone_masked / phone_hash 를 만들어 저장합니다.
--      (평문 전화번호는 어느 컬럼에도 남지 않습니다.)
--    · 비밀번호가 비어 있으면 휴대폰 번호 뒤 6자리를 기본값으로 채웁니다.
-- -----------------------------------------------------------------------------
create or replace function public.members_before_write()
returns trigger
language plpgsql
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_raw text := nullif(public.normalize_phone(coalesce(current_setting('app.phone_raw', true), '')), '');
begin
  new.name := btrim(coalesce(new.name, ''));

  -- [2026-12-26] 전화번호 암호화 컬럼 생성 (평문 phone 컬럼 없음)
  if v_raw is not null then
    if v_raw !~ '^[0-9]{10,11}$' then
      raise exception '휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)' using errcode = '22023';
    end if;
    new.phone_enc    := private.enc_phone(v_raw);
    new.phone_masked := private.mask_phone(v_raw);
    new.phone_hash   := private.hash_phone(v_raw);
  end if;

  if new.phone_enc is null or new.phone_masked is null or new.phone_hash is null then
    raise exception '전화번호는 admin_create_member / admin_update_member 로만 저장할 수 있습니다.' using errcode = '22023';
  end if;

  -- [2026-12-26] 비밀번호 기본값: 휴대폰 번호 뒤 6자리
  new.pin := nullif(btrim(coalesce(new.pin, '')), '');
  if new.pin is null then
    new.pin := right(coalesce(v_raw, private.dec_phone(new.phone_enc)), 6);
  end if;
  new.memo       := coalesce(new.memo, '');
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists trg_members_before_write on public.members;
create trigger trg_members_before_write
before insert or update on public.members
for each row execute function public.members_before_write();

-- (2-2) [2026-12-26] 평문 phone 컬럼 제거
--   · 위 (1-1) 이관 검증(v_left = 0)을 통과한 뒤에만 실행되며, 이미 없으면 아무 일도 하지 않습니다.
--   · phone 의 unique 제약/인덱스도 컬럼과 함께 자동 삭제됩니다 (중복 방지는 members_phone_hash_key).
alter table public.members drop column if exists phone;


-- -----------------------------------------------------------------------------
-- 3) RLS(Row Level Security) & 테이블 권한  [2026-12-26] Edge Functions 분리
--    · [2026-12-26] 브라우저(손님 앱·사장님 CRM)는 더 이상 DB 테이블·RPC 를 직접 호출하지 않습니다.
--      Edge Function(member-api / admin-api)이 service_role 키로 DB 에 접근합니다.
--    · anon·authenticated: members / coupons / history 어떤 테이블에도 권한 없음 (권한 회수 + RLS).
--    · authenticated 도 테이블 직접 CRUD 권한을 회수했습니다 — CRM 의 목록·수정·삭제·등록은
--      admin-api Edge Function → security definer RPC(service_role 전용)로만 처리합니다.
--    · service_role(Edge Function 전용 키): RPC 실행 권한만 부여 (테이블 직접 권한은 security definer 소유자 권한으로 동작)
-- -----------------------------------------------------------------------------
alter table public.members enable row level security;
alter table public.coupons enable row level security;
alter table public.history enable row level security;

-- [2026-12-26] 모든 클라이언트 정책 제거 + anon/authenticated/public 테이블 권한 전부 회수
drop policy if exists "members_authenticated_all" on public.members;
revoke all on table public.members from anon;
revoke all on table public.members from authenticated;
revoke all on table public.members from public;

drop policy if exists "coupons_authenticated_all" on public.coupons;
drop policy if exists "history_authenticated_all" on public.history;
revoke all on table public.coupons, public.history from anon;
revoke all on table public.coupons, public.history from authenticated;
revoke all on table public.coupons, public.history from public;

-- [2026-12-26] Edge Function(service_role)만 스키마 public 의 RPC 를 실행
--   · coupons/history 는 admin-api 의 목록 조회(list)가 읽기만 합니다 (쓰기는 security definer RPC 로만)
revoke all on schema public from anon;
revoke all on schema public from authenticated;
grant usage on schema public to service_role;
grant select on table public.coupons, public.history to service_role;


-- -----------------------------------------------------------------------------
-- 4) 손님용 안전 조회 RPC — lookup_member_by_phone(p_phone text, p_pin text)
--    [2026-12-26] service_role 전용 — 손님 앱은 member-api Edge Function(action=lookup)을 통해서만 호출합니다.
--    (anon·authenticated 실행 권한 회수 · 실제 호출은 api_guest_lookup 래퍼가 키·솔트를 주입)
--    · [2026-12-26] 전화번호 원문 대신 phone_hash(해시) 로 매칭합니다.
--    · 전화번호(숫자만)와 비밀번호(4~32자, 기존 4자리·새 6자리 이상 모두 허용)가 모두 정확히 일치하는 회원 1명만 조회
--    · 번호가 없거나 PIN 이 틀리면 둘 다 똑같이 {"found": false} 만 반환 → 번호 존재 여부 비노출
--    · 반환: found 여부, 이름(가운데 마스킹), 전화번호(뒷자리 마스킹 phone_masked), 현재 스탬프, 포인트,
--            쿠폰 목록, 최근 이력 20건  (회원 id·평문 전화번호·PIN·메모·전체 고객 정보는 반환하지 않음)
--    · 조회 전용 — 아무것도 수정할 수 없습니다.
--    · 예전 PIN 없는 1인자 버전이 남아 있으면 PIN 우회가 가능하므로 반드시 drop 합니다.
-- -----------------------------------------------------------------------------
drop function if exists public.lookup_member_by_phone(text);

create or replace function public.lookup_member_by_phone(p_phone text, p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_phone   text := public.normalize_phone(p_phone);
  v_pin     text := btrim(coalesce(p_pin, ''));
  v_member  public.members%rowtype;
  v_name    text;
  v_len     int;
  v_code    text;
  v_coupons jsonb;
  v_history jsonb;
begin
  -- 정확한 휴대폰 번호(10~11자리 숫자)와 비밀번호(공백 없는 ASCII 4~32자)가 아니면 아무것도 알려주지 않습니다.
  -- (기존 4자리 숫자 비밀번호와 새 6자리 이상 비밀번호 모두 조회 가능)
  if v_phone !~ '^[0-9]{10,11}$'
     or char_length(v_pin) < 4
     or char_length(v_pin) > 32
     or v_pin !~ '^[!-~]{4,32}$' then
    return jsonb_build_object('found', false);
  end if;

  -- [2026-12-26] 평문 phone 대신 phone_hash 로 회원을 찾습니다.
  select * into v_member
    from public.members
   where phone_hash = private.hash_phone(v_phone)
     and pin = v_pin
   limit 1;
  if not found then
    return jsonb_build_object('found', false);
  end if;

  -- 이름 마스킹 (예: 김서연 → 김*연, 김철 → 김*)
  v_len := char_length(v_member.name);
  if v_len <= 1 then
    v_name := '*';
  elsif v_len = 2 then
    v_name := substr(v_member.name, 1, 1) || '*';
  else
    v_name := substr(v_member.name, 1, 1) || repeat('*', v_len - 2) || substr(v_member.name, v_len, 1);
  end if;

  -- 회원번호(표시용): id 앞 4자리 → GY-1A2B
  v_code := 'GY-' || upper(substr(replace(v_member.id::text, '-', ''), 1, 4));

  -- 쿠폰 목록: 사용 가능한 쿠폰을 먼저, 최대 30건
  select coalesce(jsonb_agg(t.c order by (t.c->>'status' <> 'available'), t.c->>'issued_at' desc), '[]'::jsonb)
    into v_coupons
  from (
    select jsonb_build_object(
             'title',      title,
             'amount',     amount,
             'status',     status,
             'issued_at',  issued_at,
             'used_at',    used_at
           ) as c
    from public.coupons
    where member_id = v_member.id
    order by issued_at desc
    limit 30
  ) t;

  -- 최근 이력 20건 (최신순)
  select coalesce(jsonb_agg(t.h order by t.h->>'created_at' desc), '[]'::jsonb)
    into v_history
  from (
    select jsonb_build_object(
             'type',        type,
             'stamp_delta', stamp_delta,
             'point_delta', point_delta,
             'note',        note,
             'created_at',  created_at
           ) as h
    from public.history
    where member_id = v_member.id
    order by created_at desc
    limit 20
  ) t;

  return jsonb_build_object(
    'found',   true,
    'member',  jsonb_build_object(
                 'member_code',  v_code,
                 'name',         v_name,
                 'phone',        v_member.phone_masked,  -- [2026-12-26] 반환 전화번호는 뒷자리 마스킹
                 'stamps',       v_member.stamps,
                 'points',       v_member.points,
                 'created_at',   v_member.created_at
               ),
    'coupons', v_coupons,
    'history', v_history
  );
end;
$$;

comment on function public.lookup_member_by_phone(text, text) is '손님용 본인 조회 — 전화번호 해시와 비밀번호(4~32자)가 모두 일치하는 1명의 마스킹된 요약 정보만 반환(조회 전용)';

revoke all on function public.lookup_member_by_phone(text, text) from public;
revoke all on function public.lookup_member_by_phone(text, text) from anon;
revoke all on function public.lookup_member_by_phone(text, text) from authenticated;
grant execute on function public.lookup_member_by_phone(text, text) to service_role;


-- -----------------------------------------------------------------------------
-- 4-2) 손님용 아이디 찾기 RPC — find_member_id(p_name text)
--    [2026-12-26] service_role 전용 — member-api Edge Function(action=find-id) → api_guest_find_id 래퍼가 호출
--    · [2026-12-26] 이름이 일치하는 회원의 phone_masked(010-1234-****) 목록만 반환합니다.
--    · 이름이 비어 있거나 일치하는 회원이 없으면 { found: false, phones: [] }.
-- -----------------------------------------------------------------------------
drop function if exists public.find_member_id(text);

create or replace function public.find_member_id(p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_name   text := btrim(coalesce(p_name, ''));
  v_phones jsonb;
begin
  if v_name = '' then
    return jsonb_build_object('found', false, 'phones', '[]'::jsonb);
  end if;

  -- [2026-12-26] 평문 phone 대신 phone_masked 컬럼을 그대로 돌려줍니다 (뒷 4자리 없음).
  select coalesce(jsonb_agg(t.masked order by t.created_at), '[]'::jsonb)
    into v_phones
  from (
    select phone_masked as masked, created_at
      from public.members
     where btrim(name) = v_name
  ) t;

  return jsonb_build_object(
    'found',  jsonb_array_length(v_phones) > 0,
    'phones', v_phones
  );
end;
$$;

comment on function public.find_member_id(text) is '손님용 아이디(휴대폰 번호) 찾기 — 이름이 일치하는 회원의 뒤 4자리 마스킹된 휴대폰 번호 목록만 반환';

revoke all on function public.find_member_id(text) from public;
revoke all on function public.find_member_id(text) from anon;
revoke all on function public.find_member_id(text) from authenticated;
grant execute on function public.find_member_id(text) to service_role;


-- -----------------------------------------------------------------------------
-- 4-3) 손님용 비밀번호 재설정 RPC — reset_member_pin(p_phone text, p_name text, p_new_pin text)
--    [2026-12-26] service_role 전용 — member-api Edge Function(action=reset-pin) → api_guest_reset_pin 래퍼가 호출
--    · [2026-12-26] 전화번호는 phone_hash 로 매칭합니다.
--    · 이름과 휴대폰 번호가 일치하는 회원 1명의 비밀번호를 새 값으로 바꿉니다.
--    · 새 비밀번호: 6자리 이상 32자 이하, 공백 없는 영문·숫자·특수문자(출력 가능 ASCII)
--    · 성공 { ok: true } / 실패 { ok: false, message: '...' }
-- -----------------------------------------------------------------------------
drop function if exists public.reset_member_pin(text, text, text);

create or replace function public.reset_member_pin(
  p_phone   text,
  p_name    text,
  p_new_pin text
)
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_phone text := public.normalize_phone(p_phone);
  v_name  text := btrim(coalesce(p_name, ''));
  v_pin   text := btrim(coalesce(p_new_pin, ''));
  v_count int;
begin
  if v_phone !~ '^[0-9]{10,11}$' then
    return jsonb_build_object('ok', false, 'message', '휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)');
  end if;
  if v_name = '' then
    return jsonb_build_object('ok', false, 'message', '이름을 입력해 주세요.');
  end if;
  if char_length(v_pin) < 6
     or char_length(v_pin) > 32
     or v_pin !~ '^[!-~]{6,32}$' then
    return jsonb_build_object('ok', false, 'message', '비밀번호는 6자리 이상, 공백 없이 영문·숫자·특수문자로 입력해 주세요.');
  end if;

  -- [2026-12-26] phone_hash + 이름 일치 시 비밀번호 재설정
  update public.members
     set pin = v_pin,
         updated_at = now()
   where phone_hash = private.hash_phone(v_phone)
     and btrim(name) = v_name;
  get diagnostics v_count = row_count;

  if v_count = 0 then
    return jsonb_build_object('ok', false, 'message', '이름과 휴대폰 번호가 일치하는 회원을 찾을 수 없어요.');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

comment on function public.reset_member_pin(text, text, text) is '손님용 비밀번호 재설정 — 이름과 휴대폰 번호(해시)가 일치하는 회원의 비밀번호를 6~32자(영문·숫자·특수문자)로 변경';

revoke all on function public.reset_member_pin(text, text, text) from public;
revoke all on function public.reset_member_pin(text, text, text) from anon;
revoke all on function public.reset_member_pin(text, text, text) from authenticated;
grant execute on function public.reset_member_pin(text, text, text) to service_role;


-- -----------------------------------------------------------------------------
-- 4-4) [2026-12-26] Edge Function 전용 래퍼 RPC — 암호화 키 · 솔트 주입 (service_role 전용)
--   · 손님용 Edge Function(member-api) → api_guest_lookup / api_guest_find_id / api_guest_reset_pin
--   · 사장님용 Edge Function(admin-api) → api_admin_list_members / api_admin_create_member / api_admin_update_member
--   · 키·솔트는 브라우저나 DB 가 아니라 Edge Function Secrets(PHONE_ENC_KEY / PHONE_HASH_SALT)에 있고,
--     Edge Function 이 매 요청마다 인자(p_enc_key, p_hash_salt)로 넘깁니다.
--   · 이 함수는 transaction-local 설정(app.phone_enc_key / app.phone_hash_salt)으로 넣은 뒤 기존 RPC 를 그대로 호출합니다.
--     → private.phone_key()/phone_salt() 가 이 설정을 우선 사용하므로 저장 형식·알고리즘은 기존 실서버 회원과 100% 동일합니다.
--   · public/anon/authenticated 권한은 모두 회수하고 service_role 만 실행할 수 있습니다.
-- -----------------------------------------------------------------------------

create or replace function public.api_guest_lookup(
  p_phone text, p_pin text, p_enc_key text, p_hash_salt text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_enc_key, '') = '' or coalesce(p_hash_salt, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_enc_key', p_enc_key, true);
  perform set_config('app.phone_hash_salt', p_hash_salt, true);
  return public.lookup_member_by_phone(p_phone, p_pin);
end;
$$;

comment on function public.api_guest_lookup(text, text, text, text) is '[2026-12-26] member-api 전용 — Edge Function Secrets 키·솔트로 lookup_member_by_phone 실행';

revoke all on function public.api_guest_lookup(text, text, text, text) from public;
revoke all on function public.api_guest_lookup(text, text, text, text) from anon;
revoke all on function public.api_guest_lookup(text, text, text, text) from authenticated;
grant execute on function public.api_guest_lookup(text, text, text, text) to service_role;


create or replace function public.api_guest_find_id(
  p_name text, p_hash_salt text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_hash_salt, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_hash_salt', p_hash_salt, true);
  return public.find_member_id(p_name);
end;
$$;

comment on function public.api_guest_find_id(text, text) is '[2026-12-26] member-api 전용 — Edge Function Secrets 솔트로 find_member_id 실행';

revoke all on function public.api_guest_find_id(text, text) from public;
revoke all on function public.api_guest_find_id(text, text) from anon;
revoke all on function public.api_guest_find_id(text, text) from authenticated;
grant execute on function public.api_guest_find_id(text, text) to service_role;


create or replace function public.api_guest_reset_pin(
  p_phone text, p_name text, p_new_pin text, p_hash_salt text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_hash_salt, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_hash_salt', p_hash_salt, true);
  return public.reset_member_pin(p_phone, p_name, p_new_pin);
end;
$$;

comment on function public.api_guest_reset_pin(text, text, text, text) is '[2026-12-26] member-api 전용 — Edge Function Secrets 솔트로 reset_member_pin 실행';

revoke all on function public.api_guest_reset_pin(text, text, text, text) from public;
revoke all on function public.api_guest_reset_pin(text, text, text, text) from anon;
revoke all on function public.api_guest_reset_pin(text, text, text, text) from authenticated;
grant execute on function public.api_guest_reset_pin(text, text, text, text) to service_role;


create or replace function public.api_admin_list_members(
  p_enc_key text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_enc_key, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_enc_key', p_enc_key, true);
  return public.admin_list_members();
end;
$$;

comment on function public.api_admin_list_members(text) is '[2026-12-26] admin-api 전용 — Edge Function Secrets 키로 회원 목록(복호화된 전체 번호) 반환';

revoke all on function public.api_admin_list_members(text) from public;
revoke all on function public.api_admin_list_members(text) from anon;
revoke all on function public.api_admin_list_members(text) from authenticated;
grant execute on function public.api_admin_list_members(text) to service_role;


create or replace function public.api_admin_create_member(
  p_name text, p_phone text, p_memo text, p_pin text, p_enc_key text, p_hash_salt text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_enc_key, '') = '' or coalesce(p_hash_salt, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_enc_key', p_enc_key, true);
  perform set_config('app.phone_hash_salt', p_hash_salt, true);
  return public.admin_create_member(p_name, p_phone, p_memo, p_pin);
end;
$$;

comment on function public.api_admin_create_member(text, text, text, text, text, text) is '[2026-12-26] admin-api 전용 — Edge Function Secrets 키·솔트로 admin_create_member 실행';

revoke all on function public.api_admin_create_member(text, text, text, text, text, text) from public;
revoke all on function public.api_admin_create_member(text, text, text, text, text, text) from anon;
revoke all on function public.api_admin_create_member(text, text, text, text, text, text) from authenticated;
grant execute on function public.api_admin_create_member(text, text, text, text, text, text) to service_role;


create or replace function public.api_admin_update_member(
  p_id uuid, p_name text, p_phone text, p_memo text, p_enc_key text, p_hash_salt text
) returns jsonb
language plpgsql security definer
set search_path = public, private, extensions, pg_temp
as $$
begin
  if coalesce(p_enc_key, '') = '' or coalesce(p_hash_salt, '') = '' then
    raise exception '서버 암호화 설정이 비어 있습니다.' using errcode = '22023';
  end if;
  perform set_config('app.phone_enc_key', p_enc_key, true);
  perform set_config('app.phone_hash_salt', p_hash_salt, true);
  return public.admin_update_member(p_id, p_name, p_phone, p_memo);
end;
$$;

comment on function public.api_admin_update_member(uuid, text, text, text, text, text) is '[2026-12-26] admin-api 전용 — Edge Function Secrets 키·솔트로 admin_update_member 실행';

revoke all on function public.api_admin_update_member(uuid, text, text, text, text, text) from public;
revoke all on function public.api_admin_update_member(uuid, text, text, text, text, text) from anon;
revoke all on function public.api_admin_update_member(uuid, text, text, text, text, text) from authenticated;
grant execute on function public.api_admin_update_member(uuid, text, text, text, text, text) to service_role;


-- -----------------------------------------------------------------------------
-- 5) 사장님 전용 원자적 RPC 함수  [2026-12-26] service_role 전용 (admin-api Edge Function 이 JWT 검증 후 호출)
--    · 클라이언트(anon·authenticated)는 실행 권한이 없습니다 (모든 함수 revoke → service_role 만 grant).
--    · 사장님 인증은 admin-api Edge Function 이 Authorization: Bearer <JWT> 를 supabase.auth.getUser() 로 확인합니다.
--    · 암호화 키가 필요한 admin_list_members / admin_create_member / admin_update_member 는
--      위 4-4) 의 api_admin_* 래퍼(키·솔트 주입)를 통해 호출합니다.
-- -----------------------------------------------------------------------------

-- (0) [2026-12-26] 회원 목록 (service_role 전용 · 복호화된 전체 전화번호 포함)
--     · admin-api Edge Function(action=list) → api_admin_list_members 래퍼가 키를 주입해 호출합니다.
--     · anon·authenticated 에게는 실행 권한이 없습니다.
create or replace function public.admin_list_members()
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_rows jsonb;
begin
  select coalesce(jsonb_agg(private.member_json(m) order by m.created_at), '[]'::jsonb)
    into v_rows
  from public.members m;

  return v_rows;
end;
$$;

comment on function public.admin_list_members() is '[2026-12-26] admin-api Edge Function 전용(service_role) — 회원 목록을 복호화된 전체 전화번호와 함께 반환';

revoke all on function public.admin_list_members() from public;
revoke all on function public.admin_list_members() from anon;
revoke all on function public.admin_list_members() from authenticated;
grant execute on function public.admin_list_members() to service_role;


-- (0-2) [2026-12-26] 회원 정보 수정 (이름 · 전화번호 · 메모)
--     · admin-api Edge Function(action=update) → api_admin_update_member 래퍼가 호출합니다 (service_role 전용).
--     · 전화번호를 바꾸면 phone_enc / phone_masked / phone_hash 를 트리거가 다시 계산합니다.
--     · 다른 회원과 같은 번호(phone_hash)면 23505 오류.
create or replace function public.admin_update_member(
  p_id    uuid,
  p_name  text,
  p_phone text,
  p_memo  text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_name   text := btrim(coalesce(p_name, ''));
  v_phone  text := public.normalize_phone(p_phone);
  v_memo   text := coalesce(btrim(coalesce(p_memo, '')), '');
  v_hash   text;
  v_member public.members%rowtype;
begin
  if v_name = '' then
    raise exception '회원 이름을 입력해 주세요.' using errcode = '22023';
  end if;
  if char_length(v_name) > 40 then
    raise exception '이름은 40자 이하로 입력해 주세요.' using errcode = '22023';
  end if;
  if v_phone !~ '^[0-9]{10,11}$' then
    raise exception '휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)' using errcode = '22023';
  end if;

  select * into v_member from public.members where id = p_id for update;
  if not found then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  v_hash := private.hash_phone(v_phone);
  if exists (select 1 from public.members where phone_hash = v_hash and id <> p_id) then
    raise exception '이미 같은 번호로 등록된 회원이 있습니다.' using errcode = '23505';
  end if;

  -- [2026-12-26] 트리거가 phone_enc / phone_masked / phone_hash 를 다시 만들도록 원본 번호를 넘깁니다.
  perform set_config('app.phone_raw', v_phone, true);

  update public.members
     set name = v_name,
         memo = v_memo
   where id = p_id
  returning * into v_member;

  return jsonb_build_object('ok', true, 'member', private.member_json(v_member));
end;
$$;

comment on function public.admin_update_member(uuid, text, text, text) is '사장님 전용 — 회원 이름·전화번호·메모 수정(전화번호는 암호화 컬럼 재계산)';

revoke all on function public.admin_update_member(uuid, text, text, text) from public;
revoke all on function public.admin_update_member(uuid, text, text, text) from anon;
revoke all on function public.admin_update_member(uuid, text, text, text) from authenticated;
grant execute on function public.admin_update_member(uuid, text, text, text) to service_role;


-- (0-3) [2026-12-26] 회원 삭제 (쿠폰·이력은 외래키 on delete cascade 로 함께 삭제)
create or replace function public.admin_delete_member(p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, private, pg_temp
as $$
declare
  v_count int;
begin
  delete from public.members where id = p_id;
  get diagnostics v_count = row_count;
  if v_count = 0 then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  return jsonb_build_object('ok', true, 'member_id', p_id);
end;
$$;

comment on function public.admin_delete_member(uuid) is '사장님 전용 — 회원 삭제(쿠폰·이력 cascade 삭제)';

revoke all on function public.admin_delete_member(uuid) from public;
revoke all on function public.admin_delete_member(uuid) from anon;
revoke all on function public.admin_delete_member(uuid) from authenticated;
grant execute on function public.admin_delete_member(uuid) to service_role;


-- (1) 스탬프 적립 +N  [2026-12-26] 스탬프 1개당 +20P · 15개마다 자동 발급
--     · 스탬프 1개당 +20P 자동 적립
--     · 15개에 도달할 때마다 자동으로 coupons 에 커트 기본권 발급 + stamps % 15 리셋
--     · history 에 stamp_add 1건, 발급된 쿠폰마다 coupon_issue 1건 기록
create or replace function public.admin_add_stamp(
  p_member_id uuid,
  p_count     int  default 1,
  p_note      text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_member         public.members%rowtype;
  v_count          int := coalesce(p_count, 1);
  v_note           text := btrim(coalesce(p_note, ''));
  v_total          int;
  v_new_stamps     int;
  v_rounds         int;
  v_points_added   int;
  v_new_points     int;
  v_i              int;
  v_coupon_title   constant text := '커트 기본권 (18,000원)';
  v_coupon_amount  constant int  := 18000;
begin
  if v_count < 1 or v_count > 20 then
    raise exception '스탬프는 한 번에 1~20개까지 적립할 수 있습니다.' using errcode = '22023';
  end if;

  -- 같은 회원에 대한 동시 적립을 막기 위해 행 잠금
  select * into v_member from public.members where id = p_member_id for update;
  if not found then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  v_total        := v_member.stamps + v_count;
  v_rounds       := v_total / 15;        -- [2026-12-26] 무료 커트 15회 기준
  v_new_stamps   := v_total % 15;
  v_points_added := v_count * 20;        -- [2026-12-26] 1회 방문(스탬프 1개) +20P
  v_new_points   := v_member.points + v_points_added;

  update public.members
     set stamps = v_new_stamps,
         points = v_new_points,
         updated_at = now()
   where id = v_member.id;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (v_member.id, 'stamp_add', v_count, v_points_added,
          case when v_note = '' then '스탬프 ' || v_count || '개 적립' else v_note end);

  for v_i in 1..v_rounds loop
    insert into public.coupons (member_id, title, amount, status)
    values (v_member.id, v_coupon_title, v_coupon_amount, 'available');

    insert into public.history (member_id, type, stamp_delta, point_delta, note)
    values (v_member.id, 'coupon_issue', 0, 0, '스탬프 15개 달성 자동 발급');
  end loop;

  return jsonb_build_object(
    'ok',             true,
    'member_id',      v_member.id,
    'stamp_delta',    v_count,
    'point_delta',    v_points_added,
    'stamps',         v_new_stamps,
    'points',         v_new_points,
    'coupons_issued', v_rounds
  );
end;
$$;

comment on function public.admin_add_stamp(uuid, int, text) is '[2026-12-26] 사장님 전용 — 스탬프 +N, +20P/개 적립, 15개마다 무료 커트권 자동 발급, 이력 기록';

revoke all on function public.admin_add_stamp(uuid, int, text) from public;
revoke all on function public.admin_add_stamp(uuid, int, text) from anon;
revoke all on function public.admin_add_stamp(uuid, int, text) from authenticated;
grant execute on function public.admin_add_stamp(uuid, int, text) to service_role;


-- (1-2) 스탬프 삭제(취소) -N  [2026-12-26] 스탬프 1개당 -20P 회수
--     · 잘못 적립한 스탬프를 되돌립니다. (한 번에 1개 이상, 보유 스탬프를 넘길 수 없음)
--     · 스탬프 1개당 적립됐던 20P도 함께 회수합니다. (포인트가 모자라면 0P까지 차감)
--     · history 에 stamp_cancel 1건 기록
create or replace function public.admin_remove_stamp(
  p_member_id uuid,
  p_count     int  default 1,
  p_note      text default '스탬프 취소'
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_member     public.members%rowtype;
  v_count      int := coalesce(p_count, 1);
  v_note       text := btrim(coalesce(p_note, ''));
  v_new_stamps int;
  v_points_cut int;
  v_new_points int;
begin
  if v_count <= 0 then
    raise exception '삭제할 스탬프 개수는 1개 이상이어야 합니다.' using errcode = '22023';
  end if;

  -- 같은 회원에 대한 동시 변경을 막기 위해 행 잠금
  select * into v_member from public.members where id = p_member_id for update;
  if not found then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  if v_member.stamps < v_count then
    raise exception '차감할 스탬프가 부족합니다.' using errcode = '22023';
  end if;

  v_new_stamps := v_member.stamps - v_count;
  v_points_cut := least(v_member.points, v_count * 20);            -- [2026-12-26] 1회 방문 적립 20P 회수
  v_new_points := greatest(0, v_member.points - v_count * 20);

  update public.members
     set stamps = v_new_stamps,
         points = v_new_points,
         updated_at = now()
   where id = v_member.id;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (v_member.id, 'stamp_cancel', -v_count, -v_points_cut,
          case when v_note = '' then '스탬프 ' || v_count || '개 삭제' else v_note end);

  return jsonb_build_object(
    'ok',          true,
    'member_id',   v_member.id,
    'stamp_delta', -v_count,
    'point_delta', -v_points_cut,
    'stamps',      v_new_stamps,
    'points',      v_new_points
  );
end;
$$;

comment on function public.admin_remove_stamp(uuid, int, text) is '[2026-12-26] 사장님 전용 — 잘못 적립한 스탬프 -N, 적립됐던 20P/개 회수(0P 미만 없음), stamp_cancel 이력 기록';

revoke all on function public.admin_remove_stamp(uuid, int, text) from public;
revoke all on function public.admin_remove_stamp(uuid, int, text) from anon;
revoke all on function public.admin_remove_stamp(uuid, int, text) from authenticated;
grant execute on function public.admin_remove_stamp(uuid, int, text) to service_role;


-- (2) 포인트 차감 사용
--     · 보유 포인트 검증(부족하면 오류) 후 차감 + history(point_use) 기록
create or replace function public.admin_use_points(
  p_member_id uuid,
  p_amount    int,
  p_note      text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_member public.members%rowtype;
  v_amount int := coalesce(p_amount, 0);
  v_note   text := btrim(coalesce(p_note, ''));
  v_new_points int;
begin
  if v_amount <= 0 then
    raise exception '차감할 포인트는 1P 이상의 정수여야 합니다.' using errcode = '22023';
  end if;

  select * into v_member from public.members where id = p_member_id for update;
  if not found then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  if v_amount > v_member.points then
    raise exception '보유 포인트가 부족합니다. (보유 %P)', v_member.points using errcode = '22023';
  end if;

  v_new_points := v_member.points - v_amount;

  update public.members
     set points = v_new_points,
         updated_at = now()
   where id = p_member_id;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (p_member_id, 'point_use', 0, -v_amount,
          case when v_note = '' then '포인트 ' || v_amount || 'P 사용' else v_note end);

  return jsonb_build_object(
    'ok',          true,
    'member_id',   p_member_id,
    'point_delta', -v_amount,
    'points',      v_new_points
  );
end;
$$;

comment on function public.admin_use_points(uuid, int, text) is '사장님 전용 — 보유 포인트 검증 후 차감 + 이력 기록';

revoke all on function public.admin_use_points(uuid, int, text) from public;
revoke all on function public.admin_use_points(uuid, int, text) from anon;
revoke all on function public.admin_use_points(uuid, int, text) from authenticated;
grant execute on function public.admin_use_points(uuid, int, text) to service_role;


-- (3) 무료 커트권 사용 처리
--     · 사용 가능(available) 쿠폰을 used 로 변경 + used_at 기록 + history(coupon_use) 기록
create or replace function public.admin_use_coupon(p_coupon_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_coupon public.coupons%rowtype;
begin
  select * into v_coupon from public.coupons where id = p_coupon_id for update;
  if not found then
    raise exception '쿠폰을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  if v_coupon.status <> 'available' then
    raise exception '이미 사용 완료된 쿠폰입니다.' using errcode = '22023';
  end if;

  update public.coupons
     set status = 'used',
         used_at = now()
   where id = p_coupon_id;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (v_coupon.member_id, 'coupon_use', 0, 0, v_coupon.title || ' 사용');

  return jsonb_build_object(
    'ok',        true,
    'coupon_id', p_coupon_id,
    'member_id', v_coupon.member_id,
    'status',    'used'
  );
end;
$$;

comment on function public.admin_use_coupon(uuid) is '사장님 전용 — 사용 가능한 무료 커트권을 사용 완료 처리 + 이력 기록';

revoke all on function public.admin_use_coupon(uuid) from public;
revoke all on function public.admin_use_coupon(uuid) from anon;
revoke all on function public.admin_use_coupon(uuid) from authenticated;
grant execute on function public.admin_use_coupon(uuid) to service_role;


-- (3-2) 무료 커트권 삭제(취소)
--     · 아직 사용하지 않은(available) 무료 커트권만 삭제할 수 있습니다. (사용 완료된 쿠폰은 예외)
--     · coupons 행을 삭제하고 history 에 coupon_cancel 1건 기록
create or replace function public.admin_delete_coupon(
  p_coupon_id uuid,
  p_note      text default '쿠폰 취소'
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_coupon public.coupons%rowtype;
  v_note   text := btrim(coalesce(p_note, ''));
begin
  select * into v_coupon from public.coupons where id = p_coupon_id for update;
  if not found then
    raise exception '쿠폰을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  if v_coupon.status <> 'available' then
    raise exception '이미 사용 완료된 쿠폰은 삭제할 수 없습니다.' using errcode = '22023';
  end if;

  delete from public.coupons where id = p_coupon_id;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (v_coupon.member_id, 'coupon_cancel', 0, 0,
          case when v_note = '' then v_coupon.title || ' 삭제' else v_note end);

  return jsonb_build_object(
    'ok',        true,
    'coupon_id', p_coupon_id,
    'member_id', v_coupon.member_id,
    'status',    'deleted'
  );
end;
$$;

comment on function public.admin_delete_coupon(uuid, text) is '사장님 전용 — 사용 가능한 무료 커트권 삭제 + coupon_cancel 이력 기록';

revoke all on function public.admin_delete_coupon(uuid, text) from public;
revoke all on function public.admin_delete_coupon(uuid, text) from anon;
revoke all on function public.admin_delete_coupon(uuid, text) from authenticated;
grant execute on function public.admin_delete_coupon(uuid, text) to service_role;


-- -----------------------------------------------------------------------------
-- 6) 편의용 사장님 RPC (CRM 화면에서 사용)
-- -----------------------------------------------------------------------------

-- 사장님 PIN 변경 RPC는 더 이상 제공하지 않습니다 (손님이 앱에서 직접 재설정).
drop function if exists public.admin_update_pin(uuid, text);

-- (1) 신규 회원 등록 + member_create 이력 기록 (한 트랜잭션)
--     · p_pin 을 지정하면 6자리 이상 비밀번호로, 비워두거나 null 이면 휴대폰 번호 뒤 6자리로 저장합니다.
--     · CRM 화면은 p_pin 을 넘기지 않습니다 (초기 비밀번호는 항상 휴대폰 번호 뒤 6자리).
--     · [2026-12-26] 전화번호는 트리거가 phone_enc / phone_masked / phone_hash 로 암호화해 저장합니다.
--       (app.phone_raw 로 원본 번호를 넘기고, 평문은 어느 컬럼에도 남지 않습니다)
--     · 예전 3인자 버전이 남지 않도록 drop 후 4인자 버전을 만듭니다.
drop function if exists public.admin_create_member(text, text, text);

create or replace function public.admin_create_member(
  p_name  text,
  p_phone text,
  p_memo  text default '',
  p_pin   text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, private, extensions, pg_temp
as $$
declare
  v_name   text := btrim(coalesce(p_name, ''));
  v_phone  text := public.normalize_phone(p_phone);
  v_memo   text := coalesce(btrim(coalesce(p_memo, '')), '');
  v_pin    text := nullif(btrim(coalesce(p_pin, '')), '');
  v_member public.members%rowtype;
begin
  if v_name = '' then
    raise exception '회원 이름을 입력해 주세요.' using errcode = '22023';
  end if;
  if char_length(v_name) > 40 then
    raise exception '이름은 40자 이하로 입력해 주세요.' using errcode = '22023';
  end if;
  if v_phone !~ '^[0-9]{10,11}$' then
    raise exception '휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)' using errcode = '22023';
  end if;
  if v_pin is not null and (
       char_length(v_pin) < 6
       or char_length(v_pin) > 32
       or v_pin !~ '^[!-~]{6,32}$'
     ) then
    raise exception '비밀번호는 6자리 이상, 공백 없이 영문·숫자·특수문자로 입력해 주세요.' using errcode = '22023';
  end if;

  -- [2026-12-26] 평문 phone 대신 phone_hash 로 중복 번호를 확인합니다.
  if exists (select 1 from public.members where phone_hash = private.hash_phone(v_phone)) then
    raise exception '이미 같은 번호로 등록된 회원이 있습니다.' using errcode = '23505';
  end if;

  v_pin := coalesce(v_pin, right(v_phone, 6));

  -- [2026-12-26] 트리거가 phone_enc / phone_masked / phone_hash 를 만들도록 원본 번호를 넘깁니다.
  perform set_config('app.phone_raw', v_phone, true);

  insert into public.members (name, memo, pin)
  values (v_name, v_memo, v_pin)
  returning * into v_member;

  insert into public.history (member_id, type, note)
  values (v_member.id, 'member_create', '신규 회원 등록');

  return jsonb_build_object(
    'ok',     true,
    'member', private.member_json(v_member)
  );
end;
$$;

comment on function public.admin_create_member(text, text, text, text) is '사장님 전용 — 신규 회원 등록(전화번호 암호화 저장, 비밀번호 미지정 시 휴대폰 뒤 6자리) + member_create 이력 기록';

revoke all on function public.admin_create_member(text, text, text, text) from public;
revoke all on function public.admin_create_member(text, text, text, text) from anon;
revoke all on function public.admin_create_member(text, text, text, text) from authenticated;
grant execute on function public.admin_create_member(text, text, text, text) to service_role;


-- (2) 무료 커트권 1매 수동 발급 + coupon_issue 이력 기록
create or replace function public.admin_issue_coupon(
  p_member_id uuid,
  p_note      text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_member public.members%rowtype;
  v_note   text := btrim(coalesce(p_note, ''));
  v_coupon public.coupons%rowtype;
begin
  select * into v_member from public.members where id = p_member_id;
  if not found then
    raise exception '회원을 찾을 수 없습니다.' using errcode = 'P0002';
  end if;

  insert into public.coupons (member_id, title, amount, status)
  values (v_member.id, '커트 기본권 (18,000원)', 18000, 'available')
  returning * into v_coupon;

  insert into public.history (member_id, type, stamp_delta, point_delta, note)
  values (v_member.id, 'coupon_issue', 0, 0,
          case when v_note = '' then '무료 커트권 수동 발급' else v_note end);

  return jsonb_build_object(
    'ok',        true,
    'coupon_id', v_coupon.id,
    'member_id', v_member.id
  );
end;
$$;

comment on function public.admin_issue_coupon(uuid, text) is '사장님 전용 — 무료 커트권 1매 수동 발급 + coupon_issue 이력 기록';

revoke all on function public.admin_issue_coupon(uuid, text) from public;
revoke all on function public.admin_issue_coupon(uuid, text) from anon;
revoke all on function public.admin_issue_coupon(uuid, text) from authenticated;
grant execute on function public.admin_issue_coupon(uuid, text) to service_role;


-- =============================================================================
-- 7) (선택) 테스트용 샘플 데이터 — 실제 운영 전에는 실행하지 마세요.
--    [2026-12-26] 전화번호는 평문 컬럼이 없으므로 app.phone_raw 를 넘겨 트리거가 암호화하게 합니다.
--    아래 주석을 해제하고 실행하면 CRM·회원 앱에서 바로 시험해 볼 수 있습니다.
-- =============================================================================
/*
do $$
declare
  m1 uuid := '1a2b3c4d-0001-4000-8000-000000000001';
  m2 uuid := '2b3c4d5e-0002-4000-8000-000000000002';
begin
  perform set_config('app.phone_raw', '01028457316', true);
  insert into public.members (id, name, stamps, points, memo) values
    (m1, '김서연', 12, 3400, '자연 갈색 베이스. 8레벨 탈색 후 9NB 톤다운. 끝머리 건조 주의');
  perform set_config('app.phone_raw', '01091572048', true);
  insert into public.members (id, name, stamps, points, memo) values
    (m2, '박민지', 14, 4800, '애쉬 브라운 컬러. 6% 비누컬 20분. 두피 민감');

  insert into public.coupons (member_id, title, amount, status, issued_at) values
    (m1, '커트 기본권 (18,000원)', 18000, 'available', '2026-10-18T15:20:00+09:00');

  insert into public.history (member_id, type, stamp_delta, point_delta, note, created_at) values
    (m1, 'member_create', 0, 0, '신규 회원 등록', '2026-08-12T11:00:00+09:00'),
    (m1, 'coupon_issue', 0, 0, '스탬프 15개 달성 자동 발급', '2026-10-18T15:20:00+09:00'),
    (m1, 'stamp_add', 1, 20, '커트 + 클리닉', '2026-12-23T18:40:00+09:00'),
    (m2, 'member_create', 0, 0, '신규 회원 등록', '2026-05-08T14:30:00+09:00');
end $$;
*/
