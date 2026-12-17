-- Admin dashboard: RLS policies + role setup
-- Run once in the Supabase SQL Editor (Dashboard > SQL Editor > New query).
-- v2: uses a SECURITY DEFINER function — querying profiles from inside a
-- profiles policy directly causes "infinite recursion detected in policy".

-- 1. Make your account the admin (replace email if needed)
update public.profiles set role = 'admin' where lower(email) = 'gabf48@gmail.com';

-- 2. Helper: is the current user an admin? (bypasses RLS, no recursion)
create or replace function public.is_admin()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'admin'
  );
$$;

-- 3. Admins can read ALL profiles and ALL scans (other users keep their own policies)
drop policy if exists "admin reads all profiles" on public.profiles;
create policy "admin reads all profiles" on public.profiles
  for select using (public.is_admin());

drop policy if exists "admin reads all scans" on public.scans;
create policy "admin reads all scans" on public.scans
  for select using (public.is_admin());