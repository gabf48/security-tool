-- Support Reports: clients flag their latest scan so the developer can review it.
-- Run this ONCE in the Supabase SQL editor: https://supabase.com/dashboard → your project → SQL → New query → Run

create table if not exists support_reports (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  scan_created_at timestamptz,
  computer_name text,
  score numeric,
  recipient_email text not null default 'gabf48@gmail.com',
  resolved boolean not null default false,
  created_at timestamptz not null default now()
);

-- If you already ran the earlier version of this script, just add the column:
alter table support_reports add column if not exists recipient_email text not null default 'gabf48@gmail.com';

alter table support_reports enable row level security;

-- Any signed-in user can flag their OWN scan
create policy "Users can insert their own support reports"
  on support_reports for insert to authenticated
  with check (auth.uid() = user_id);

-- Admins see and handle all reports
create policy "Admins can read support reports"
  on support_reports for select to authenticated
  using (exists (select 1 from profiles p where p.id = auth.uid() and p.role = 'admin'));

create policy "Admins can resolve support reports"
  on support_reports for update to authenticated
  using (exists (select 1 from profiles p where p.id = auth.uid() and p.role = 'admin'));

-- ── Insert via RPC (SECURITY DEFINER) ──────────────────────────────────────
-- The function takes the user id from the JWT session, not from client input,
-- and writes with table-owner rights — immune to RLS-policy edge cases.
create or replace function submit_support_report(
  p_scan_created_at timestamptz,
  p_computer_name text,
  p_score numeric
) returns void
language sql
security definer
set search_path = public
as $$
  insert into support_reports (user_id, scan_created_at, computer_name, score, recipient_email)
  values (auth.uid(), p_scan_created_at, p_computer_name, p_score, 'gabf48@gmail.com');
$$;

grant execute on function submit_support_report(timestamptz, text, numeric) to authenticated;

-- NOTE: if the Admin Dashboard already works for you (Users/All Scans tabs load),
-- your profile already has role='admin' and these policies will match you.
-- Otherwise set it: update profiles set role = 'admin' where email = 'your@email';