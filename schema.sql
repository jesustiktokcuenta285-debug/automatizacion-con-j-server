-- Automatización con J: run once in Supabase > SQL Editor
create table if not exists accounts (
  network text primary key,
  account_id text,
  name text,
  token_enc text,
  refresh_enc text,
  expires_at timestamptz,
  updated_at timestamptz default now()
);
create table if not exists queue (
  id uuid primary key,
  title text,
  description text,
  networks text[] not null,
  publish_at timestamptz not null,
  status text not null default 'pending',
  video_path text,
  video_type text,
  duration numeric,
  made_for_kids boolean default false,
  tiktok_privacy text,
  youtube_privacy text default 'public',
  results jsonb default '{}'::jsonb,
  created_at timestamptz default now(),
  approved_at timestamptz,
  finished_at timestamptz
);
-- Only the server (service key) may read or write these tables.
alter table accounts enable row level security;
alter table queue enable row level security;
