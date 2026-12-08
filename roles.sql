begin;
-- Additive migration: preserves published content, existing accounts and drafts.
create table if not exists public.ucc_user_audit (
 id bigint generated always as identity primary key,
 actor uuid not null, target uuid not null, action text not null,
 details jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
alter table public.ucc_user_audit enable row level security;
revoke all on public.ucc_user_audit from public,anon,authenticated;

create or replace function public.ucc_list_staff()
returns table(id uuid,email text,full_name text,role text,ministry text,active boolean)
language plpgsql security definer set search_path='' as $$
declare elevated boolean;
begin
 if not public.ucc_access(array['administrator','super_admin']) then raise exception 'Access denied'; end if;
 elevated := public.ucc_access(array['super_admin']);
 return query select a.id,a.email::text,p.full_name,p.role,p.ministry,p.active
 from auth.users a left join public.ucc_users p on p.id=a.id
 where a.email is not null and (elevated or (p.role in ('viewer','contributor','editor','publisher','ministry_admin')) or p.id is null or a.id=auth.uid())
 order by a.email;
end;$$;
revoke all on function public.ucc_list_staff() from public,anon;
grant execute on function public.ucc_list_staff() to authenticated;

create or replace function public.ucc_set_staff(target_id uuid, staff_name text, staff_role text, staff_ministry text, staff_active boolean)
returns void language plpgsql security definer set search_path='' as $$
declare actor_role text; old_profile public.ucc_users%rowtype;
begin
 -- Serialize role changes, including concurrent attempts to remove administrators.
 perform pg_catalog.pg_advisory_xact_lock(78314501);
 select role into actor_role from public.ucc_users where id=auth.uid() and active and ministry='All ministries';
 if actor_role is null or actor_role not in ('administrator','super_admin') then raise exception 'Access denied'; end if;
 if target_id is null or target_id=auth.uid() then raise exception 'You cannot modify your own access'; end if;
 if staff_role is null or staff_role not in ('viewer','contributor','editor','publisher','ministry_admin','administrator') then raise exception 'Invalid or protected role'; end if;
 if staff_name is null or char_length(trim(staff_name)) not between 1 and 150 or staff_ministry is null or staff_ministry not in ('All ministries','Faith stories','Outreach','Food pantry','Global missions','Church life','Outdoors ministry','Worship','Youth ministry','Children''s ministry','Prayer ministry','Men''s ministry','Women''s ministry') or staff_active is null then raise exception 'Invalid profile'; end if;
 if staff_role='ministry_admin' and staff_ministry='All ministries' then raise exception 'Choose a ministry'; end if;
 if staff_role='administrator' and staff_ministry<>'All ministries' then raise exception 'Administrator requires global scope'; end if;
 if not exists(select 1 from auth.users where id=target_id and email is not null) then raise exception 'Create the authentication account first'; end if;
 select * into old_profile from public.ucc_users where id=target_id;
 if old_profile.role='super_admin' then raise exception 'Super Admin is protected'; end if;
 if actor_role='administrator' and (staff_role='administrator' or old_profile.role='administrator') then raise exception 'Only Super Admin may manage administrators'; end if;
 insert into public.ucc_users(id,full_name,role,ministry,active) values(target_id,trim(staff_name),staff_role,staff_ministry,staff_active)
 on conflict(id) do update set full_name=excluded.full_name,role=excluded.role,ministry=excluded.ministry,active=excluded.active;
 insert into public.ucc_user_audit(actor,target,action,details) values(auth.uid(),target_id,'staff permissions updated',jsonb_build_object('old_role',old_profile.role,'old_active',old_profile.active,'old_ministry',old_profile.ministry,'role',staff_role,'active',staff_active,'ministry',staff_ministry));
end;$$;
revoke all on function public.ucc_set_staff(uuid,text,text,text,boolean) from public,anon;
grant execute on function public.ucc_set_staff(uuid,text,text,text,boolean) to authenticated;

create or replace function public.ucc_staff_audit()
returns table(created_at timestamptz,actor uuid,target uuid,action text,details jsonb)
language plpgsql security definer set search_path='' as $$
begin
 if not public.ucc_access(array['super_admin']) then raise exception 'Access denied'; end if;
 return query select l.created_at,l.actor,l.target,l.action,l.details from public.ucc_user_audit l order by l.id desc limit 100;
end;$$;
revoke all on function public.ucc_staff_audit() from public,anon;
grant execute on function public.ucc_staff_audit() to authenticated;
commit;
