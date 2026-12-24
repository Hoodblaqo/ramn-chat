-- RAMN CHAT database setup
-- Run once in Supabase SQL Editor for project tuiehgyscvwummvqyerm.
-- Uses the existing public.profiles table created by RAMN SITE.

create extension if not exists pgcrypto;

create table if not exists public.chat_rooms (
  id uuid primary key default gen_random_uuid(),
  direct_key text not null unique,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.chat_members (
  room_id uuid not null references public.chat_rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (room_id,user_id)
);

create table if not exists public.chat_messages (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.chat_rooms(id) on delete cascade,
  sender_id uuid not null references auth.users(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 4000),
  created_at timestamptz not null default now()
);

create index if not exists chat_messages_room_created_idx
  on public.chat_messages(room_id,created_at);
create index if not exists chat_members_user_idx
  on public.chat_members(user_id,room_id);

alter table public.chat_rooms enable row level security;
alter table public.chat_members enable row level security;
alter table public.chat_messages enable row level security;

create or replace function public.is_chat_member(p_room_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.chat_members m
    where m.room_id = p_room_id and m.user_id = (select auth.uid())
  );
$$;

revoke all on function public.is_chat_member(uuid) from public;
grant execute on function public.is_chat_member(uuid) to authenticated;

drop policy if exists "chat rooms member read" on public.chat_rooms;
create policy "chat rooms member read" on public.chat_rooms
for select to authenticated using (public.is_chat_member(id));

drop policy if exists "chat members room read" on public.chat_members;
create policy "chat members room read" on public.chat_members
for select to authenticated using (public.is_chat_member(room_id));

drop policy if exists "chat messages member read" on public.chat_messages;
create policy "chat messages member read" on public.chat_messages
for select to authenticated using (public.is_chat_member(room_id));

drop policy if exists "chat messages member send" on public.chat_messages;
create policy "chat messages member send" on public.chat_messages
for insert to authenticated
with check (
  sender_id = (select auth.uid())
  and public.is_chat_member(room_id)
);

grant select on public.chat_rooms, public.chat_members, public.chat_messages to authenticated;
grant insert on public.chat_messages to authenticated;

create or replace function public.open_direct_chat(target_user uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  current_user_id uuid := auth.uid();
  first_id uuid;
  second_id uuid;
  pair_key text;
  result_room uuid;
begin
  if current_user_id is null then
    raise exception 'You must be signed in.';
  end if;
  if target_user is null or target_user = current_user_id then
    raise exception 'Choose another user.';
  end if;
  if not exists (select 1 from public.profiles p where p.id = target_user) then
    raise exception 'User not found.';
  end if;

  first_id := least(current_user_id,target_user);
  second_id := greatest(current_user_id,target_user);
  pair_key := first_id::text || ':' || second_id::text;

  insert into public.chat_rooms(direct_key,created_by)
  values(pair_key,current_user_id)
  on conflict (direct_key) do nothing;

  select r.id into result_room
  from public.chat_rooms r where r.direct_key = pair_key;

  insert into public.chat_members(room_id,user_id)
  values(result_room,current_user_id),(result_room,target_user)
  on conflict do nothing;

  return result_room;
end;
$$;

revoke all on function public.open_direct_chat(uuid) from public;
grant execute on function public.open_direct_chat(uuid) to authenticated;

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'chat_messages'
  ) then
    alter publication supabase_realtime add table public.chat_messages;
  end if;
exception when undefined_object then
  raise notice 'Realtime publication is unavailable; messages will still load on refresh.';
end $$;


-- Keep conversations ordered by their latest message.
create or replace function public.touch_chat_room()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.chat_rooms set updated_at = new.created_at where id = new.room_id;
  return new;
end;
$$;
revoke all on function public.touch_chat_room() from public;
drop trigger if exists chat_messages_touch_room on public.chat_messages;
create trigger chat_messages_touch_room after insert on public.chat_messages
for each row execute function public.touch_chat_room();
