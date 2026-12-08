begin;
-- Permanent account removal: only active global super admins.
-- Same advisory lock as ucc_set_staff; no direct client access to auth.users.
create or replace function public.ucc_delete_staff(target_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
 actor_id uuid := auth.uid();
 target_role text;
 target_email text;
begin
 perform pg_catalog.pg_advisory_xact_lock(78314501);
 if actor_id is null or not exists (
   select 1 from public.ucc_users p where p.id=actor_id
   and p.active and p.role='super_admin' and p.ministry='All ministries'
 ) then raise exception 'Only an active Super Admin can permanently delete accounts'; end if;
 if target_id is null or target_id=actor_id then raise exception 'Your own account is protected'; end if;
 select p.role into target_role from public.ucc_users p where p.id=target_id for update;
 if target_role='super_admin' then raise exception 'Super Admin accounts are protected'; end if;
 select a.email into target_email from auth.users a where a.id=target_id for update;
 if not found or target_email is null then raise exception 'Account not found; refresh the user list'; end if;
 -- Do not delete or alter storage objects, including published church media.
 if exists(select 1 from storage.objects o where o.owner_id=target_id::text) then
   raise exception 'This account owns uploaded media. Disable the account until a system administrator transfers ownership safely';
 end if;
 -- Existing foreign keys cascade to ucc_users and ucc_drafts. Other dependencies
 -- may prevent deletion; in that case the entire operation rolls back.
 delete from auth.users a where a.id=target_id;
 insert into public.ucc_user_audit(actor,target,action,details)
 values(actor_id,target_id,'staff account permanently deleted',jsonb_build_object('old_role',target_role));
end;$$;
revoke all on function public.ucc_delete_staff(uuid) from public,anon,authenticated;
grant execute on function public.ucc_delete_staff(uuid) to authenticated;
commit;
