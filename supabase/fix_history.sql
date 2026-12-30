-- Fix History: telemetry for automatic fixes applied by SmartScan clients.
-- Lets the developer (admin) monitor fix efficiency per user, and lets each
-- user review their own applied fixes ("My Fixes" in the app).
-- Run this ONCE in the Supabase SQL editor: https://supabase.com/dashboard → your project → SQL → New query → Run

create table if not exists fix_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  fix_id text not null,               -- check id the fix applies to (e.g. 'firewall')
  risk text,                          -- 'low' | 'medium'
  success boolean not null,
  computer_name text,
  tool_version text,
  output text,                        -- truncated script output (OK:/FAIL: lines)
  created_at timestamptz not null default now()
);

create index if not exists fix_history_user_idx on fix_history (user_id, created_at desc);
create index if not exists fix_history_fix_idx on fix_history (fix_id);

alter table fix_history enable row level security;

-- Users can log their OWN fix attempts (success OR failure — both matter)
create policy "Users can insert their own fixes"
  on fix_history for insert to authenticated
  with check (auth.uid() = user_id);

-- Users can read their OWN fix history
create policy "Users can read own fixes"
  on fix_history for select to authenticated
  using (auth.uid() = user_id);

-- Admins read ALL fixes (mirrors support_reports policy style — no is_admin() dependency)
create policy "Admins can read all fixes"
  on fix_history for select to authenticated
  using (exists (select 1 from profiles p where p.id = auth.uid() and p.role = 'admin'));