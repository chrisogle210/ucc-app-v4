begin;
-- Additive member foundation. Existing staff and publishing tables remain intact.
create table if not exists public.ucc_v4_members (
 id uuid primary key references auth.users(id) on delete cascade,
 full_name text not null check(char_length(trim(full_name)) between 1 and 150),
 active boolean not null default true,
 preferences jsonb not null default '{"layout":"essential","size":"standard","contrast":"no"}'::jsonb,
 created_at timestamptz not null default now(),
 check(jsonb_typeof(preferences)='object' and preferences->>'layout' in ('essential','modern') and preferences->>'size' in ('standard','large','extra') and preferences->>'contrast' in ('no','yes'))
);
alter table public.ucc_v4_members enable row level security;
revoke all on public.ucc_v4_members from public,anon,authenticated;
grant select on public.ucc_v4_members to authenticated;
grant update(full_name,preferences) on public.ucc_v4_members to authenticated;
drop policy if exists v4_member_read on public.ucc_v4_members;
create policy v4_member_read on public.ucc_v4_members for select to authenticated using(id=(select auth.uid()) and active);
drop policy if exists v4_member_edit on public.ucc_v4_members;
create policy v4_member_edit on public.ucc_v4_members for update to authenticated using(id=(select auth.uid()) and active) with check(id=(select auth.uid()) and active);
-- Prevent staff/member overlap, including through the existing staff assignment RPC.
create or replace function public.ucc_v4_no_overlap() returns trigger language plpgsql security definer set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(78314501);
 if TG_TABLE_NAME='ucc_users' then
  if exists(select 1 from public.ucc_v4_members where id=new.id) then raise exception 'Member accounts cannot be assigned staff access'; end if;
 else
  if exists(select 1 from public.ucc_users where id=new.id) then raise exception 'Staff accounts must remain separate'; end if;
 end if;
 return new;
end;$$;
revoke all on function public.ucc_v4_no_overlap() from public,anon,authenticated;
drop trigger if exists v4_staff_separation on public.ucc_users;
create trigger v4_staff_separation before insert or update of id on public.ucc_users for each row execute function public.ucc_v4_no_overlap();
drop trigger if exists v4_member_separation on public.ucc_v4_members;
create trigger v4_member_separation before insert or update of id on public.ucc_v4_members for each row execute function public.ucc_v4_no_overlap();
-- Protect members from existing staff deletion RPC (auth deletion cascades through member records).
create or replace function public.ucc_v4_guard_member_delete() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is not null and auth.uid() <> old.id and exists(select 1 from public.ucc_v4_members where id=old.id) then raise exception 'Member account: use the system administrator member-management process'; end if;
 return old;
end;$$;
revoke all on function public.ucc_v4_guard_member_delete() from public,anon,authenticated;
drop trigger if exists v4_guard_member_delete on auth.users;
create trigger v4_guard_member_delete before delete on auth.users for each row execute function public.ucc_v4_guard_member_delete();
create or replace function public.ucc_list_staff()
returns table(id uuid,email text,full_name text,role text,ministry text,active boolean)
language plpgsql security definer set search_path='' as $$
declare elevated boolean;
begin
 if not public.ucc_access(array['administrator','super_admin']) then raise exception 'Access denied'; end if;
 elevated := public.ucc_access(array['super_admin']);
 return query select a.id,a.email::text,p.full_name,p.role,p.ministry,p.active
 from auth.users a left join public.ucc_users p on p.id=a.id
 where a.email is not null and p.id is not null and not exists(select 1 from public.ucc_v4_members m where m.id=a.id) and (elevated or (p.role in ('viewer','contributor','editor','publisher','ministry_admin')) or p.id is null or a.id=auth.uid())
 order by a.email;
end;$$;
revoke all on function public.ucc_list_staff() from public,anon;
grant execute on function public.ucc_list_staff() to authenticated;


-- Registration defaults CLOSED until security checks and email setup are complete.
create table if not exists public.ucc_v4_registration_settings (id integer primary key check(id=1), enabled boolean not null default false);
insert into public.ucc_v4_registration_settings(id,enabled) values(1,false) on conflict(id) do update set enabled=false;
alter table public.ucc_v4_registration_settings enable row level security;
revoke all on public.ucc_v4_registration_settings from public,anon,authenticated;
create or replace function public.ucc_v4_signup_ready() returns boolean language sql stable security definer set search_path='' as $$
 select coalesce((select enabled from public.ucc_v4_registration_settings where id=1),false);
$$;
revoke all on function public.ucc_v4_signup_ready() from public,anon,authenticated;
grant execute on function public.ucc_v4_signup_ready() to anon,authenticated;
-- Only the app's explicitly marked signups are provisioned. No privileges are granted from user metadata.
create or replace function public.ucc_v4_register_member() returns trigger language plpgsql security definer set search_path='' as $$
declare member_name text;
begin
 if new.raw_user_meta_data->>'ucc_member_signup' is distinct from 'true' then return new; end if;
 if not public.ucc_v4_signup_ready() then raise exception 'Registration is closed'; end if;
 member_name := trim(coalesce(new.raw_user_meta_data->>'full_name',''));
 if char_length(member_name) not between 1 and 150 then raise exception 'Invalid member name'; end if;
 insert into public.ucc_v4_members(id,full_name) values(new.id,member_name);
 return new;
end;$$;
revoke all on function public.ucc_v4_register_member() from public,anon,authenticated;
drop trigger if exists v4_register_member on auth.users;
create trigger v4_register_member after insert on auth.users for each row execute function public.ucc_v4_register_member();
create or replace function public.ucc_v4_email_verified() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from auth.users where id=auth.uid() and email_confirmed_at is not null);
$$;
revoke all on function public.ucc_v4_email_verified() from public,anon,authenticated;
grant execute on function public.ucc_v4_email_verified() to authenticated;
-- Member profile access requires confirmed email, including when a token was issued before verification.
drop policy if exists v4_member_read on public.ucc_v4_members;
create policy v4_member_read on public.ucc_v4_members for select to authenticated using(id=(select auth.uid()) and active and public.ucc_v4_email_verified());
drop policy if exists v4_member_edit on public.ucc_v4_members;
create policy v4_member_edit on public.ucc_v4_members for update to authenticated using(id=(select auth.uid()) and active and public.ucc_v4_email_verified()) with check(id=(select auth.uid()) and active and public.ucc_v4_email_verified());
create or replace function public.ucc_v4_delete_my_account() returns void language plpgsql security definer set search_path='' as $$
declare caller uuid := auth.uid();
begin
 perform pg_catalog.pg_advisory_xact_lock(78314501);
 if caller is null or not public.ucc_v4_email_verified() or not exists(select 1 from public.ucc_v4_members where id=caller and active) or exists(select 1 from public.ucc_users where id=caller) then raise exception 'Member access required'; end if;
 if exists(select 1 from storage.objects where owner_id=caller::text) then raise exception 'Account owns media; contact support'; end if;
 delete from auth.users where id=caller;
end;$$;
revoke all on function public.ucc_v4_delete_my_account() from public,anon,authenticated;
grant execute on function public.ucc_v4_delete_my_account() to authenticated;
commit;
