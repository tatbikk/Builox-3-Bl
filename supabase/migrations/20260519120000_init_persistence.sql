-- ============================================================================
-- Migration 0001 — persistence schema for the bolt platform (Phase 1, light path)
--
-- Scope: chats + snapshots, owned per user, with Row Level Security so one
-- user can never read or write another user's data. Auth-ready: every row is
-- tied to auth.users(id) and policies use auth.uid(). No app code is wired to
-- this yet — that is a later step.
--
-- How to apply (pick one):
--   A) Supabase CLI:  drop this file in supabase/migrations/ then `supabase db push`
--   B) Dashboard:     open the project's SQL Editor, paste this file, run it
-- ============================================================================

-- --- Extensions --------------------------------------------------------------
create extension if not exists pgcrypto;  -- gen_random_uuid()

-- --- updated_at helper -------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- --- profiles: one row per authenticated user, extends auth.users ------------
create table if not exists public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  display_name text,
  avatar_url   text,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

create trigger profiles_set_updated_at
  before update on public.profiles
  for each row execute function public.set_updated_at();

-- Auto-create a profile row whenever a new auth user signs up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, display_name, avatar_url)
  values (
    new.id,
    new.raw_user_meta_data ->> 'name',
    new.raw_user_meta_data ->> 'avatar_url'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- --- chats: a project / conversation owned by one user ----------------------
-- `messages` and `metadata` are stored as JSONB, matching how the app reads
-- and writes a whole chat at once (the current IndexedDB access pattern).
create table if not exists public.chats (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users (id) on delete cascade,
  url_id       text,
  description  text,
  messages     jsonb not null default '[]'::jsonb,
  metadata     jsonb,                              -- { gitUrl, gitBranch, netlifySiteId }
  locked_items jsonb not null default '[]'::jsonb, -- per-chat file/folder locks
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

-- url_id is unique per user (not globally) so each user owns their own slugs.
create unique index if not exists chats_user_url_id_key
  on public.chats (user_id, url_id)
  where url_id is not null;

create index if not exists chats_user_id_idx on public.chats (user_id);
create index if not exists chats_user_updated_idx on public.chats (user_id, updated_at desc);

create trigger chats_set_updated_at
  before update on public.chats
  for each row execute function public.set_updated_at();

-- --- snapshots: at most one snapshot per chat -------------------------------
create table if not exists public.snapshots (
  chat_id    uuid primary key references public.chats (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  chat_index text,
  files      jsonb not null default '{}'::jsonb,
  summary    text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists snapshots_user_id_idx on public.snapshots (user_id);

create trigger snapshots_set_updated_at
  before update on public.snapshots
  for each row execute function public.set_updated_at();

-- ============================================================================
-- Row Level Security — the core of multi-tenant isolation.
-- With RLS enabled and these policies, every query is implicitly filtered to
-- the authenticated user; there is no way to reach another user's rows.
-- ============================================================================
alter table public.profiles  enable row level security;
alter table public.chats     enable row level security;
alter table public.snapshots enable row level security;

-- profiles: a user sees and edits only their own profile.
create policy profiles_select_own on public.profiles
  for select using (auth.uid() = id);
create policy profiles_update_own on public.profiles
  for update using (auth.uid() = id) with check (auth.uid() = id);

-- chats: full CRUD restricted to the owner.
create policy chats_select_own on public.chats
  for select using (auth.uid() = user_id);
create policy chats_insert_own on public.chats
  for insert with check (auth.uid() = user_id);
create policy chats_update_own on public.chats
  for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy chats_delete_own on public.chats
  for delete using (auth.uid() = user_id);

-- snapshots: same ownership rule.
create policy snapshots_select_own on public.snapshots
  for select using (auth.uid() = user_id);
create policy snapshots_insert_own on public.snapshots
  for insert with check (auth.uid() = user_id);
create policy snapshots_update_own on public.snapshots
  for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy snapshots_delete_own on public.snapshots
  for delete using (auth.uid() = user_id);
