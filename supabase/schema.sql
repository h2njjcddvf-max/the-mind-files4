-- THE MIND FILES: initial shared-game schema
create extension if not exists pgcrypto;
create table if not exists public.player_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  detective_code text unique not null check (detective_code in ('ROMA','NASTYA')),
  display_name text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.shared_game_state (
  case_id text primary key,
  state jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now()
);
create table if not exists public.private_notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  case_id text not null,
  body text not null default '',
  updated_at timestamptz not null default now(),
  unique(user_id,case_id)
);
create table if not exists public.activity_logs (
  id uuid primary key default gen_random_uuid(),
  case_id text not null,
  actor_id uuid references auth.users(id),
  action text not null,
  created_at timestamptz not null default now()
);
alter table public.player_profiles enable row level security;
alter table public.shared_game_state enable row level security;
alter table public.private_notes enable row level security;
alter table public.activity_logs enable row level security;
-- Two-player allowlist: profiles are created by an administrator only.
create policy "authenticated players can read profiles" on public.player_profiles for select to authenticated using (true);
create policy "authenticated players can read shared state" on public.shared_game_state for select to authenticated using (exists(select 1 from public.player_profiles p where p.id=auth.uid()));
create policy "authenticated players can insert shared state" on public.shared_game_state for insert to authenticated with check (exists(select 1 from public.player_profiles p where p.id=auth.uid()));
create policy "authenticated players can update shared state" on public.shared_game_state for update to authenticated using (exists(select 1 from public.player_profiles p where p.id=auth.uid())) with check (exists(select 1 from public.player_profiles p where p.id=auth.uid()));
create policy "players manage own private notes" on public.private_notes for all to authenticated using (user_id=auth.uid()) with check (user_id=auth.uid());
create policy "players read activity" on public.activity_logs for select to authenticated using (exists(select 1 from public.player_profiles p where p.id=auth.uid()));
create policy "players add activity" on public.activity_logs for insert to authenticated with check (actor_id=auth.uid() and exists(select 1 from public.player_profiles p where p.id=auth.uid()));
alter publication supabase_realtime add table public.shared_game_state;
