-- Run this ONCE in Supabase: Dashboard -> SQL Editor -> New query -> paste -> Run
create table if not exists public.scan_records (
  id          uuid primary key,
  kind        text not null check (kind in ('forensic_scan','link_check','password_check','malware_scan')),
  title       text,
  risk_level  text,
  risk_score  integer,
  summary     text,
  payload     jsonb,
  hostname    text,
  created_at  timestamptz not null default now()
);
create index if not exists scan_records_kind_created on public.scan_records (kind, created_at desc);

-- Lock the table: nobody can read it with the public (anon) key.
-- Only this app, using the secret/service_role key from your .env file, can read and write.
alter table public.scan_records enable row level security;
