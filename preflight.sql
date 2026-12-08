-- READ ONLY. Return results for review before applying any migration.
select 'function' as kind, n.nspname||'.'||p.proname as name, pg_get_functiondef(p.oid) as definition
from pg_proc p join pg_namespace n on n.oid=p.pronamespace
where n.nspname='public' and p.proname in ('ucc_access','ucc_list_staff','ucc_set_staff','ucc_delete_staff')
union all
select 'trigger', n.nspname||'.'||c.relname||'.'||t.tgname, pg_get_triggerdef(t.oid)||E'\n'||pg_get_functiondef(t.tgfoid)
from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
where not t.tgisinternal and ((n.nspname='auth' and c.relname='users') or (n.nspname='public' and c.relname='ucc_users'))
union all
select 'policy', schemaname||'.'||tablename||'.'||policyname, concat('roles=',roles::text,' command=',cmd,' using=',qual,' check=',with_check)
from pg_policies where schemaname='public' and tablename in ('ucc_users','ucc_public_content','ucc_v4_members');
