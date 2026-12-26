# 경옥 헤어샵 회원 멤버십 & 고객 관리

- 손님용 멤버십: https://wyh760.github.io/bomgyeol-hair/
- 사장님 CRM: https://wyh760.github.io/bomgyeol-hair/admin/

## 파일 구조 (2026-12-26 · 5개 핵심 파일)

| 역할 | 경로 |
|---|---|
| 손님용 프론트엔드 | `index.html` |
| 사장님 CRM | `admin/index.html` |
| DB 스키마·보안 SQL | `supabase/schema.sql` |
| 손님용 Edge Function | `supabase/functions/member-api/index.ts` |
| 사장님용 Edge Function | `supabase/functions/admin-api/index.ts` |

- 브라우저는 DB 를 직접 호출하지 않고 Edge Function 만 호출합니다.
  - 손님: `POST /functions/v1/member-api` — `action: lookup | find-id | reset-pin`
  - 사장님: `POST /functions/v1/admin-api` — `Authorization: Bearer <로그인 JWT>` 필수
- 암호화 키·해시 솔트는 Edge Function Secrets(`PHONE_ENC_KEY`, `PHONE_HASH_SALT`)에만 있습니다.
