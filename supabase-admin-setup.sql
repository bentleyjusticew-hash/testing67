-- Abyss Client admin roles and moderation
-- Run this in Supabase SQL Editor AFTER the existing social schema.
-- This script grants the admin role to the account whose username is exactly "bentley".
-- If that profile does not exist yet, create/sign into it first, then run this script again.

create table if not exists public.abyss_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  granted_at timestamptz not null default now()
);
alter table public.abyss_admins enable row level security;
revoke all on public.abyss_admins from anon, authenticated;
grant select on public.abyss_admins to authenticated;

drop policy if exists "Admins can read their own role" on public.abyss_admins;
create policy "Admins can read their own role" on public.abyss_admins
for select to authenticated using (user_id = auth.uid());

create or replace function public.abyss_is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.abyss_admins a
    where a.user_id = (select auth.uid())
  );
$$;
revoke all on function public.abyss_is_admin() from public;
grant execute on function public.abyss_is_admin() to authenticated;

drop policy if exists "Admins can view all player profiles" on public.profiles;
create policy "Admins can view all player profiles" on public.profiles
for select to authenticated using ((select public.abyss_is_admin()));

drop policy if exists "Admins can remove community server listings" on public.community_servers;
create policy "Admins can remove community server listings" on public.community_servers
for delete to authenticated using ((select public.abyss_is_admin()));

-- Promote @bentley to Abyss administrator / OP.
do $$
declare target_id uuid;
begin
  select id into target_id from public.profiles where lower(username) = 'bentley';
  if target_id is null then
    raise exception 'No Abyss profile named @bentley exists yet. Create/sign into that account, then run this script again.';
  end if;
  insert into public.abyss_admins(user_id) values (target_id)
  on conflict (user_id) do nothing;
end;
$$;
