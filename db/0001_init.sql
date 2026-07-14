-- ============================================================================
-- method-lab · 0001_init.sql
-- نموذج البيانات الكامل: أنواع · جداول · قيود · دوال · محفّزات · صلاحيات · سياسات · فهارس
--
-- يُشغَّل مرة واحدة، في تشغيلة واحدة، في محرّر Supabase SQL.
-- محرّر Supabase يغلّف التشغيلة الواحدة في معاملة واحدة — لذا لا BEGIN/COMMIT هنا،
-- ولذلك أيضاً يجب أن يُلصق الملف كاملاً ويُشغَّل دفعة واحدة. تجزئته تُبطل الذرّية.
--
-- استعلام التحقق في نهاية الملف، في التشغيلة نفسها (CONTRACT §6).
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1) الأنواع
-- ----------------------------------------------------------------------------
create type public.user_role    as enum ('user', 'admin');
create type public.actor_kind   as enum ('user', 'admin', 'system', 'anon');
create type public.audit_action as enum ('insert', 'soft_delete', 'role_change', 'purge');


-- ----------------------------------------------------------------------------
-- 2) الجداول
-- ----------------------------------------------------------------------------

-- 2.1 profiles — الدور والحذف الناعم للمستخدم. لا يمكن حمل أيّهما في auth.users.
create table public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  display_name text        not null,
  role         public.user_role not null default 'user',
  created_at   timestamptz not null default now(),
  deleted_at   timestamptz,

  constraint profiles_display_name_len
    check (char_length(btrim(display_name)) between 1 and 80)
);
comment on table public.profiles is
  'الدور والحذف الناعم. auth.users لا يقبل أعمدة إضافية، فبدون هذا الجدول لا سبيل لتنفيذ GUARDRAILS §3 ولا §4.';

-- 2.2 notes — ملاحظات المستخدمين المسجَّلين. anon بلا أي صلة به.
create table public.notes (
  id         uuid primary key default gen_random_uuid(),
  owner_id   uuid        not null references public.profiles (id) on delete restrict,
  title      text        not null,
  body       text        not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,

  constraint notes_title_len check (char_length(btrim(title)) between 1 and 200),
  constraint notes_body_len  check (char_length(body)         between 1 and 10000)
);

-- 2.3 visitor_notes — جدول الاستقبال. سطح الهجوم كلّه محصور هنا.
--     يُكتب فيه من الدالة الخادمية وحدها. لا anon ولا authenticated يُدرج فيه.
create table public.visitor_notes (
  id                    uuid primary key default gen_random_uuid(),
  title                 text        not null,
  body                  text        not null,
  source_hash           text,
  source_hash_purged_at timestamptz,
  created_at            timestamptz not null default now(),
  deleted_at            timestamptz,

  constraint visitor_notes_title_len check (char_length(btrim(title)) between 1 and 120),
  constraint visitor_notes_body_len  check (char_length(body)         between 1 and 2000),

  -- بصمة المصدر: sha-256 بالنظام السادس عشر، لا العنوان نفسه.
  constraint visitor_notes_source_hash_shape
    check (source_hash is null or source_hash ~ '^[0-9a-f]{64}$'),

  -- دورة حياة البصمة: إمّا موجودة ولم تُمسح، أو ممسوحة ومعها وقت المسح. لا حالة ثالثة.
  -- هذا القيد يجعل انقضاء الـ 24 ساعة قابلاً للإثبات من الجدول نفسه، لا بالثقة في المهمة.
  constraint visitor_notes_hash_lifecycle
    check ((source_hash is null) = (source_hash_purged_at is not null))
);

-- 2.4 audit_log — من اليوم الأول. غير قابل للتعديل ولا الحذف (محفّز أدناه).
create table public.audit_log (
  id           bigint generated always as identity primary key,
  occurred_at  timestamptz not null default now(),
  actor_id     uuid references public.profiles (id) on delete restrict,
  actor_kind   public.actor_kind   not null,
  action       public.audit_action not null,
  target_table text not null,
  target_id    uuid,
  reason       text,
  detail       jsonb,

  constraint audit_target_table_allowed
    check (target_table in ('profiles', 'notes', 'visitor_notes')),

  -- سبب الحذف إلزامي — قرار فهد، مُنفَّذ في قاعدة البيانات لا في التطبيق.
  constraint audit_reason_required_on_soft_delete
    check (action <> 'soft_delete'
           or (reason is not null and char_length(btrim(reason)) between 3 and 500)),

  constraint audit_actor_consistency
    check ((actor_kind in ('user', 'admin')  and actor_id is not null)
        or (actor_kind in ('system', 'anon') and actor_id is null))
);


-- ----------------------------------------------------------------------------
-- 3) الدوال
-- ----------------------------------------------------------------------------

-- 3.1 قراءة الدور دون تكرار دوري في السياسات (قرار فهد رقم 4).
--     SECURITY DEFINER يتجاوز RLS على profiles، فلا تُستدعى سياسة profiles من داخل سياسة أخرى.
--     المستخدم المحذوف ناعماً يعود بـ NULL — أي يفقد كل صلاحياته فوراً.
create or replace function public.current_user_role()
returns public.user_role
language sql
stable
security definer
set search_path = ''
as $$
  select p.role
  from public.profiles p
  where p.id = (select auth.uid())
    and p.deleted_at is null
$$;

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(public.current_user_role() = 'admin', false)
$$;

-- 3.2 updated_at
create or replace function public.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- 3.3 إنشاء profile عند إنشاء مستخدم يدوياً من لوحة Supabase (التسجيل الذاتي مغلق).
--     بدون هذا، المستخدم المُنشأ يدوياً يبقى بلا دور وبلا صف في profiles.
create or replace function public.handle_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_name text;
begin
  v_name := coalesce(
    nullif(btrim(new.raw_user_meta_data ->> 'display_name'), ''),
    nullif(split_part(coalesce(new.email, ''), '@', 1), ''),
    'user'
  );

  insert into public.profiles (id, display_name, role)
  values (new.id, left(v_name, 80), 'user');

  insert into public.audit_log (actor_id, actor_kind, action, target_table, target_id)
  values (null, 'system', 'insert', 'profiles', new.id);

  return new;
end;
$$;

-- 3.4 تحديد المعدّل على المدخل العام (GUARDRAILS §5).
--     محفّز لا سياسة: service_role يتجاوز RLS، ولا يتجاوز المحفّزات.
--     هذا هو الموضع الوحيد الذي يصمد أمام مفتاح الخدمة.
--     الثابتان معلنان هنا صراحةً: 3/ساعة · 20/24 ساعة.
create or replace function public.enforce_visitor_note_rate()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  k_per_hour constant integer := 3;
  k_per_day  constant integer := 20;
  v_hour     integer;
  v_day      integer;
begin
  if new.source_hash is null then
    raise exception 'visitor_notes: بصمة المصدر إلزامية عند الإدراج'
      using errcode = '23514';
  end if;

  select count(*) into v_hour
  from public.visitor_notes v
  where v.source_hash = new.source_hash
    and v.created_at > now() - interval '1 hour';

  if v_hour >= k_per_hour then
    raise exception 'visitor_notes: تجاوز الحدّ — % في الساعة', k_per_hour
      using errcode = 'P0001';
  end if;

  select count(*) into v_day
  from public.visitor_notes v
  where v.source_hash = new.source_hash
    and v.created_at > now() - interval '24 hours';

  if v_day >= k_per_day then
    raise exception 'visitor_notes: تجاوز الحدّ — % في 24 ساعة', k_per_day
      using errcode = 'P0001';
  end if;

  return new;
end;
$$;

-- 3.5 مسح بصمات المصدر بعد 24 ساعة، بضمان من الخادم، مع أثر في audit_log.
create or replace function public.purge_visitor_source_hashes()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_count integer;
begin
  with purged as (
    update public.visitor_notes
       set source_hash           = null,
           source_hash_purged_at = now()
     where source_hash is not null
       and created_at <= now() - interval '24 hours'
    returning 1
  )
  select count(*) into v_count from purged;

  insert into public.audit_log (actor_id, actor_kind, action, target_table, target_id, detail)
  values (null, 'system', 'purge', 'visitor_notes', null,
          jsonb_build_object('purged_rows', v_count, 'retention_hours', 24));

  return v_count;
end;
$$;

-- 3.6 تحصين audit_log: لا تعديل ولا حذف — ولا حتى بمفتاح الخدمة.
create or replace function public.audit_log_immutable()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'audit_log غير قابل للتعديل ولا للحذف' using errcode = '42501';
end;
$$;


-- ----------------------------------------------------------------------------
-- 4) المحفّزات
-- ----------------------------------------------------------------------------
create trigger notes_touch_updated_at
  before update on public.notes
  for each row execute function public.touch_updated_at();

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_auth_user();

create trigger visitor_notes_rate_limit
  before insert on public.visitor_notes
  for each row execute function public.enforce_visitor_note_rate();

create trigger audit_log_no_mutation
  before update or delete on public.audit_log
  for each row execute function public.audit_log_immutable();


-- ----------------------------------------------------------------------------
-- 5) الصلاحيات — الطبقة الأولى، قبل RLS
--    Supabase يمنح anon و authenticated كل الصلاحيات على جداول public افتراضياً.
--    غياب السياسة وحده لا يكفي: تُسحب الصلاحية أولاً، ثم تُعاد الحدّ الأدنى منها.
-- ----------------------------------------------------------------------------
revoke all on table public.profiles, public.notes, public.visitor_notes, public.audit_log
  from anon, authenticated;

-- anon: لا شيء. لا SELECT ولا INSERT ولا أي عمود، على أي جدول.
-- authenticated: الحدّ الأدنى، وأعمدة محدّدة عند التحديث.
grant select                       on table public.profiles      to authenticated;
grant update (display_name)        on table public.profiles      to authenticated;

grant select, insert               on table public.notes         to authenticated;
grant update (title, body)         on table public.notes         to authenticated;

grant select                       on table public.visitor_notes to authenticated; -- تحكمه سياسة: المشرف وحده
grant select                       on table public.audit_log     to authenticated; -- تحكمه سياسة: المشرف وحده

-- role و deleted_at غير ممنوحين لأحد: تغييرهما عبر مفتاح الخدمة حصراً.
-- الدوال: EXECUTE ممنوح لـ PUBLIC افتراضياً — يُسحب.
revoke all on function public.current_user_role()          from public, anon, authenticated;
revoke all on function public.is_admin()                   from public, anon, authenticated;
revoke all on function public.purge_visitor_source_hashes() from public, anon, authenticated;
revoke all on function public.handle_new_auth_user()       from public, anon, authenticated;
revoke all on function public.enforce_visitor_note_rate()  from public, anon, authenticated;
revoke all on function public.touch_updated_at()           from public, anon, authenticated;
revoke all on function public.audit_log_immutable()        from public, anon, authenticated;

grant execute on function public.current_user_role() to authenticated;
grant execute on function public.is_admin()          to authenticated;


-- ----------------------------------------------------------------------------
-- 6) RLS — مفعّل في نفس الكتلة التي أُنشئت فيها الجداول (GUARDRAILS §3)
-- ----------------------------------------------------------------------------
alter table public.profiles      enable row level security;
alter table public.notes         enable row level security;
alter table public.visitor_notes enable row level security;
alter table public.audit_log     enable row level security;

-- profiles
create policy profiles_select_self_or_admin on public.profiles
  for select to authenticated
  using ( (id = (select auth.uid()) and deleted_at is null) or public.is_admin() );

create policy profiles_update_self on public.profiles
  for update to authenticated
  using      ( id = (select auth.uid()) and deleted_at is null )
  with check ( id = (select auth.uid()) and deleted_at is null );
-- لا سياسة INSERT ولا DELETE: الإنشاء بالمحفّز، والحذف ناعم بمفتاح الخدمة.

-- notes
create policy notes_select_own_or_admin on public.notes
  for select to authenticated
  using ( (owner_id = (select auth.uid())
           and deleted_at is null
           and public.current_user_role() is not null)
          or public.is_admin() );

create policy notes_insert_own on public.notes
  for insert to authenticated
  with check ( owner_id = (select auth.uid())
               and deleted_at is null
               and public.current_user_role() is not null );

create policy notes_update_own on public.notes
  for update to authenticated
  using      ( owner_id = (select auth.uid())
               and deleted_at is null
               and public.current_user_role() is not null )
  with check ( owner_id = (select auth.uid()) and deleted_at is null );
-- لا سياسة DELETE: الحذف الفعلي غير متاح لأي دور تطبيقي.

-- visitor_notes — المشرف يقرأ فحسب. لا أحد يُدرج إلا مفتاح الخدمة.
create policy visitor_notes_select_admin on public.visitor_notes
  for select to authenticated
  using ( public.is_admin() );

-- audit_log — المشرف يقرأ فحسب. لا كتابة من أي دور تطبيقي.
create policy audit_log_select_admin on public.audit_log
  for select to authenticated
  using ( public.is_admin() );


-- ----------------------------------------------------------------------------
-- 7) الفهارس
-- ----------------------------------------------------------------------------
create index notes_owner_active_idx
  on public.notes (owner_id, created_at desc) where deleted_at is null;

create index visitor_notes_rate_idx
  on public.visitor_notes (source_hash, created_at desc) where source_hash is not null;

create index visitor_notes_active_idx
  on public.visitor_notes (created_at desc) where deleted_at is null;

create index audit_log_occurred_idx on public.audit_log (occurred_at desc);
create index audit_log_target_idx   on public.audit_log (target_table, target_id);


-- ============================================================================
-- 8) التحقق — في التشغيلة نفسها. مخرَجه هو الدليل، لا الادّعاء.
-- ============================================================================
with checks as (

  select 1 as ord,
         'RLS مفعّل على الجداول الأربعة' as check_name,
         (select count(*) = 4
            from pg_class k join pg_namespace n on n.oid = k.relnamespace
           where n.nspname = 'public'
             and k.relname in ('profiles','notes','visitor_notes','audit_log')
             and k.relrowsecurity) as ok,
         (select string_agg(k.relname || '=' || k.relrowsecurity::text, ' · ' order by k.relname)
            from pg_class k join pg_namespace n on n.oid = k.relnamespace
           where n.nspname = 'public'
             and k.relname in ('profiles','notes','visitor_notes','audit_log')) as detail

  union all
  select 2,
         'لا صلاحية جدول واحدة لـ anon',
         (select count(*) = 0 from information_schema.role_table_grants
           where table_schema = 'public' and grantee = 'anon'),
         (select coalesce(string_agg(distinct table_name || ':' || privilege_type, ' · '), 'لا شيء')
            from information_schema.role_table_grants
           where table_schema = 'public' and grantee = 'anon')

  union all
  select 3,
         'لا صلاحية عمود واحدة لـ anon',
         (select count(*) = 0 from information_schema.role_column_grants
           where table_schema = 'public' and grantee = 'anon'),
         (select coalesce(string_agg(distinct table_name || '.' || column_name, ' · '), 'لا شيء')
            from information_schema.role_column_grants
           where table_schema = 'public' and grantee = 'anon')

  union all
  select 4,
         'لا سياسة USING (true)',
         (select count(*) = 0 from pg_policies
           where schemaname = 'public' and qual = 'true'),
         (select coalesce(string_agg(tablename || '.' || policyname, ' · '), 'لا شيء')
            from pg_policies where schemaname = 'public' and qual = 'true')

  union all
  select 5,
         'كل مفتاح أجنبي له سياسة حذف صريحة (لا NO ACTION)',
         (select count(*) = 0
            from pg_constraint c
            join pg_class t on t.oid = c.conrelid
            join pg_namespace n on n.oid = t.relnamespace
           where n.nspname = 'public' and c.contype = 'f' and c.confdeltype = 'a'),
         (select string_agg(t.relname || '.' || c.conname || ' ⇐ ' ||
                   case c.confdeltype when 'c' then 'CASCADE' when 'r' then 'RESTRICT'
                                      when 'n' then 'SET NULL' when 'a' then 'NO ACTION'
                                      else c.confdeltype::text end, ' · ' order by t.relname)
            from pg_constraint c
            join pg_class t on t.oid = c.conrelid
            join pg_namespace n on n.oid = t.relnamespace
           where n.nspname = 'public' and c.contype = 'f')

  union all
  select 6,
         'قيود CHECK على الطول والصيغة (المتوقّع 10 فأكثر)',
         (select count(*) >= 10
            from pg_constraint c
            join pg_class t on t.oid = c.conrelid
            join pg_namespace n on n.oid = t.relnamespace
           where n.nspname = 'public' and c.contype = 'c'
             and t.relname in ('profiles','notes','visitor_notes','audit_log')),
         (select count(*)::text || ' قيداً'
            from pg_constraint c
            join pg_class t on t.oid = c.conrelid
            join pg_namespace n on n.oid = t.relnamespace
           where n.nspname = 'public' and c.contype = 'c'
             and t.relname in ('profiles','notes','visitor_notes','audit_log'))

  union all
  select 7,
         'audit_log موجود ومحصَّن ضد التعديل والحذف',
         (select count(*) = 1 from pg_trigger
           where tgrelid = 'public.audit_log'::regclass
             and tgname = 'audit_log_no_mutation' and not tgisinternal),
         (select coalesce(string_agg(tgname, ' · '), 'لا محفّز')
            from pg_trigger
           where tgrelid = 'public.audit_log'::regclass and not tgisinternal)

  union all
  select 8,
         'تحديد المعدّل على المدخل العام مفروض في قاعدة البيانات',
         (select count(*) = 1 from pg_trigger
           where tgrelid = 'public.visitor_notes'::regclass
             and tgname = 'visitor_notes_rate_limit' and not tgisinternal),
         (select coalesce(string_agg(tgname, ' · '), 'لا محفّز')
            from pg_trigger
           where tgrelid = 'public.visitor_notes'::regclass and not tgisinternal)

  union all
  select 9,
         'لا جدول بلا سياسة',
         (select count(*) = 0
            from pg_class k join pg_namespace n on n.oid = k.relnamespace
           where n.nspname = 'public' and k.relkind = 'r'
             and k.relname in ('profiles','notes','visitor_notes','audit_log')
             and not exists (select 1 from pg_policies p
                              where p.schemaname = 'public' and p.tablename = k.relname)),
         (select coalesce(string_agg(k.relname, ' · '), 'لا شيء')
            from pg_class k join pg_namespace n on n.oid = k.relnamespace
           where n.nspname = 'public' and k.relkind = 'r'
             and k.relname in ('profiles','notes','visitor_notes','audit_log')
             and not exists (select 1 from pg_policies p
                              where p.schemaname = 'public' and p.tablename = k.relname))

  union all
  select 10,
         'كل دالة SECURITY DEFINER بمسار بحث مثبَّت',
         (select count(*) = 0 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.prosecdef
             and (p.proconfig is null
                  or not exists (select 1 from unnest(p.proconfig) cfg where cfg like 'search_path=%'))),
         (select coalesce(string_agg(p.proname, ' · '), 'لا شيء')
            from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.prosecdef
             and (p.proconfig is null
                  or not exists (select 1 from unnest(p.proconfig) cfg where cfg like 'search_path=%')))
)
select check_name                                as "الفحص",
       case when ok then 'PASS' else 'FAIL' end  as "النتيجة",
       detail                                    as "التفصيل"
from checks
order by ok asc, ord asc;
