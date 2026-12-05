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

-- Player moderation: warn, temporary timeout, permanent Abyss Social ban, unban.
create table if not exists public.abyss_player_moderation (
  target_user_id uuid primary key references auth.users(id) on delete cascade,
  action text not null check (action in ('warn','timeout','ban','unban')),
  reason text not null default '',
  expires_at timestamptz,
  moderator_id uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now()
);
alter table public.abyss_player_moderation enable row level security;
revoke all on public.abyss_player_moderation from anon, authenticated;
grant select on public.abyss_player_moderation to authenticated;
drop policy if exists "Admins can view player moderation" on public.abyss_player_moderation;
create policy "Admins can view player moderation" on public.abyss_player_moderation
for select to authenticated using ((select public.abyss_is_admin()));

create table if not exists public.abyss_moderation_log (
  id bigint generated always as identity primary key,
  target_user_id uuid references auth.users(id) on delete set null,
  moderator_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('warn','timeout','ban','unban')),
  reason text not null default '',
  expires_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.abyss_moderation_log enable row level security;
revoke all on public.abyss_moderation_log from anon, authenticated;
grant select on public.abyss_moderation_log to authenticated;
drop policy if exists "Admins can view moderation log" on public.abyss_moderation_log;
create policy "Admins can view moderation log" on public.abyss_moderation_log
for select to authenticated using ((select public.abyss_is_admin()));

create or replace function public.abyss_moderate_player(
  target_user_id uuid,
  moderation_action text,
  moderation_reason text default '',
  duration_minutes integer default 0
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  target_username text;
  expiry timestamptz;
begin
  if not public.abyss_is_admin() then
    raise exception 'Administrator access required.';
  end if;
  if moderation_action not in ('warn','timeout','ban','unban') then
    raise exception 'Unsupported moderation action.';
  end if;
  if length(trim(coalesce(moderation_reason,''))) = 0 then
    raise exception 'A moderation reason is required.';
  end if;
  select username into target_username from public.profiles where id = target_user_id;
  if target_username is null then raise exception 'Player profile not found.'; end if;
  if lower(target_username) = 'bentley' then raise exception 'The owner account is protected.'; end if;
  if moderation_action = 'timeout' then
    if duration_minutes < 1 or duration_minutes > 10080 then
      raise exception 'Timeout must be between 1 and 10080 minutes.';
    end if;
    expiry := now() + make_interval(mins => duration_minutes);
  elsif moderation_action = 'ban' then
    expiry := null;
  else
    expiry := null;
  end if;

  insert into public.abyss_moderation_log(target_user_id,moderator_id,action,reason,expires_at)
  values(target_user_id,auth.uid(),moderation_action,left(trim(moderation_reason),500),expiry);

  if moderation_action = 'warn' then
    -- A warning is recorded in the audit log but does not restrict the account.
    return jsonb_build_object('ok',true,'action',moderation_action);
  end if;

  insert into public.abyss_player_moderation(target_user_id,action,reason,expires_at,moderator_id,updated_at)
  values(target_user_id,moderation_action,left(trim(moderation_reason),500),expiry,auth.uid(),now())
  on conflict (target_user_id) do update set
    action=excluded.action, reason=excluded.reason, expires_at=excluded.expires_at,
    moderator_id=excluded.moderator_id, updated_at=now();

  return jsonb_build_object('ok',true,'action',moderation_action,'expires_at',expiry);
end;
$$;
revoke all on function public.abyss_moderate_player(uuid,text,text,integer) from public;
grant execute on function public.abyss_moderate_player(uuid,text,text,integer) to authenticated;
