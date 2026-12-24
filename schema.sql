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


-- RAMN CHAT social features + owner controls migration
create extension if not exists pgcrypto;
alter table public.profiles add column if not exists display_name text not null default '';
alter table public.profiles add column if not exists avatar_url text not null default '';
alter table public.chat_rooms add column if not exists is_group boolean not null default false;
alter table public.chat_rooms add column if not exists room_name text not null default '';
alter table public.chat_rooms add column if not exists invite_code text unique;
create index if not exists chat_rooms_group_idx on public.chat_rooms(is_group,updated_at desc);

-- Authenticated users can discover public usernames and edit only their own profile.
drop policy if exists "profiles authenticated discover" on public.profiles;
create policy "profiles authenticated discover" on public.profiles for select to authenticated using (true);
drop policy if exists "profiles owner update" on public.profiles;
create policy "profiles owner update" on public.profiles for update to authenticated using (id=(select auth.uid())) with check (id=(select auth.uid()));
grant select on public.profiles to authenticated;
revoke update on public.profiles from authenticated;
grant update(username,display_name,avatar_url,bio) on public.profiles to authenticated;

-- Public avatar images; uploads are restricted to the signed-in user's own folder.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('ramn-avatars','ramn-avatars',true,3145728,array['image/png','image/jpeg','image/webp','image/gif'])
on conflict(id) do update set public=true,file_size_limit=3145728,allowed_mime_types=array['image/png','image/jpeg','image/webp','image/gif'];
drop policy if exists "ramn avatars public read" on storage.objects;
create policy "ramn avatars public read" on storage.objects for select using (bucket_id='ramn-avatars');
drop policy if exists "ramn avatars owner upload" on storage.objects;
create policy "ramn avatars owner upload" on storage.objects for insert to authenticated with check (bucket_id='ramn-avatars' and (storage.foldername(name))[1]=(select auth.uid())::text);
drop policy if exists "ramn avatars owner update" on storage.objects;
create policy "ramn avatars owner update" on storage.objects for update to authenticated using (bucket_id='ramn-avatars' and (storage.foldername(name))[1]=(select auth.uid())::text) with check (bucket_id='ramn-avatars' and (storage.foldername(name))[1]=(select auth.uid())::text);

create or replace function public.create_group_chat(p_name text,p_members uuid[] default '{}') returns uuid
language plpgsql security definer set search_path=''
as $$
declare me uuid:=auth.uid(); rid uuid; member_id uuid;
begin
 if me is null then raise exception 'Sign in first.'; end if;
 if length(trim(coalesce(p_name,'')))<1 or length(trim(p_name))>60 then raise exception 'Group name must be 1–60 characters.'; end if;
 insert into public.chat_rooms(direct_key,created_by,is_group,room_name,invite_code)
 values('group:'||gen_random_uuid()::text,me,true,trim(p_name),replace(gen_random_uuid()::text,'-','')) returning id into rid;
 insert into public.chat_members(room_id,user_id) values(rid,me);
 foreach member_id in array coalesce(p_members,'{}'::uuid[]) loop
  if member_id<>me and exists(select 1 from public.profiles p where p.id=member_id) then
   insert into public.chat_members(room_id,user_id) values(rid,member_id) on conflict do nothing;
  end if;
 end loop;
 return rid;
end $$;
revoke all on function public.create_group_chat(text,uuid[]) from public;
grant execute on function public.create_group_chat(text,uuid[]) to authenticated;

create or replace function public.make_group_invite(p_room uuid) returns text
language plpgsql security definer set search_path=''
as $$ declare code text; begin
 if not exists(select 1 from public.chat_members m join public.chat_rooms r on r.id=m.room_id where m.room_id=p_room and m.user_id=auth.uid() and r.is_group) then raise exception 'You are not a member of this group.'; end if;
 update public.chat_rooms set invite_code=coalesce(invite_code,replace(gen_random_uuid()::text,'-','')) where id=p_room returning invite_code into code;
 return code;
end $$;
revoke all on function public.make_group_invite(uuid) from public;
grant execute on function public.make_group_invite(uuid) to authenticated;

create or replace function public.join_group_invite(p_code text) returns uuid
language plpgsql security definer set search_path=''
as $$ declare me uuid:=auth.uid(); rid uuid; begin
 if me is null then raise exception 'Sign in first.'; end if;
 select id into rid from public.chat_rooms where is_group and invite_code=p_code;
 if rid is null then raise exception 'This invite link is invalid.'; end if;
 insert into public.chat_members(room_id,user_id) values(rid,me) on conflict do nothing;
 return rid;
end $$;
revoke all on function public.join_group_invite(text) from public;
grant execute on function public.join_group_invite(text) to authenticated;

create or replace function public.is_ramn_admin() returns boolean
language sql stable security definer set search_path=''
as $$ select exists(select 1 from public.ramn_admins a where a.user_id=(select auth.uid())); $$;
revoke all on function public.is_ramn_admin() from public;
grant execute on function public.is_ramn_admin() to authenticated;

create table if not exists public.chat_announcements(
 id uuid primary key default gen_random_uuid(), body text not null check(char_length(body) between 1 and 240), created_at timestamptz not null default now(), created_by uuid not null references auth.users(id) on delete cascade
);
alter table public.chat_announcements enable row level security;
drop policy if exists "announcements authenticated read" on public.chat_announcements;
create policy "announcements authenticated read" on public.chat_announcements for select to authenticated using(true);
grant select on public.chat_announcements to authenticated;

create or replace function public.admin_overview() returns jsonb
language plpgsql stable security definer set search_path=''
as $$ declare result jsonb; begin
 if not public.is_ramn_admin() then raise exception 'Owner access only.'; end if;
 select jsonb_build_object(
  'users',(select count(*) from auth.users),
  'rooms',(select count(*) from public.chat_rooms),
  'groups',(select count(*) from public.chat_rooms where is_group),
  'messages',(select count(*) from public.chat_messages),
  'recent_groups',(select coalesce(jsonb_agg(x),'[]'::jsonb) from (select r.id,r.room_name as name,(select count(*) from public.chat_members m where m.room_id=r.id) as members from public.chat_rooms r where r.is_group order by r.updated_at desc limit 8) x),
  'recent_messages',(select coalesce(jsonb_agg(x),'[]'::jsonb) from (select m.id,m.body,m.created_at,p.username from public.chat_messages m left join public.profiles p on p.id=m.sender_id order by m.created_at desc limit 8) x)
 ) into result;
 return result;
end $$;
revoke all on function public.admin_overview() from public;
grant execute on function public.admin_overview() to authenticated;

create or replace function public.admin_post_announcement(p_body text) returns uuid
language plpgsql security definer set search_path=''
as $$ declare aid uuid; begin
 if not public.is_ramn_admin() then raise exception 'Owner access only.'; end if;
 if length(trim(coalesce(p_body,'')))<1 or length(trim(p_body))>240 then raise exception 'Announcement must be 1–240 characters.'; end if;
 insert into public.chat_announcements(body,created_by) values(trim(p_body),auth.uid()) returning id into aid; return aid;
end $$;
revoke all on function public.admin_post_announcement(text) from public;
grant execute on function public.admin_post_announcement(text) to authenticated;

create or replace function public.admin_delete_message(p_message uuid) returns boolean
language plpgsql security definer set search_path=''
as $$ begin
 if not public.is_ramn_admin() then raise exception 'Owner access only.'; end if;
 delete from public.chat_messages where id=p_message; return found;
end $$;
revoke all on function public.admin_delete_message(uuid) from public;
grant execute on function public.admin_delete_message(uuid) to authenticated;

create or replace function public.admin_delete_group(p_room uuid) returns boolean
language plpgsql security definer set search_path=''
as $$ begin
 if not public.is_ramn_admin() then raise exception 'Owner access only.'; end if;
 delete from public.chat_rooms where id=p_room and is_group; return found;
end $$;
revoke all on function public.admin_delete_group(uuid) from public;
grant execute on function public.admin_delete_group(uuid) to authenticated;
