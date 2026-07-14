-- اختبارات سلوكية سلبية. كل اختبار قادر على الفشل — وإلا فليس اختباراً.
\set ON_ERROR_STOP 0
\pset pager off

create table public.results (n int generated always as identity, name text, expected text, actual text);
grant all on table public.results to anon, authenticated, service_role;

-- SECURITY INVOKER عمداً: p_sql يجب أن يُنفَّذ بصلاحيات الدور المُختبَر، لا بصلاحيات المالك.
create or replace function public.try(p_name text, p_expected text, p_sql text)
returns void language plpgsql as $$
declare v_actual text; v_rows bigint;
begin
  begin
    execute p_sql;
    get diagnostics v_rows = row_count;
    v_actual := 'نجح (' || v_rows || ' صف)';
  exception when others then
    v_actual := 'مُنع: ' || sqlstate;
  end;
  insert into public.results (name, expected, actual) values (p_name, p_expected, v_actual);
end;
$$;
grant execute on function public.try(text,text,text) to anon, authenticated, service_role;

-- ── تجهيز: مستخدمان + مشرف، عبر auth.users (المحفّز ينشئ profiles) ──
insert into auth.users (id, email) values
  ('11111111-1111-1111-1111-111111111111', 'alice@example.com'),
  ('22222222-2222-2222-2222-222222222222', 'bob@example.com'),
  ('33333333-3333-3333-3333-333333333333', 'admin@example.com'),
  ('44444444-4444-4444-4444-444444444444', 'ghost@example.com');

update public.profiles set role = 'admin' where id = '33333333-3333-3333-3333-333333333333';
update public.profiles set deleted_at = now() where id = '44444444-4444-4444-4444-444444444444';

insert into public.notes (owner_id, title, body) values
  ('11111111-1111-1111-1111-111111111111', 'ملاحظة أليس', 'نص'),
  ('22222222-2222-2222-2222-222222222222', 'ملاحظة بوب', 'نص');

-- ═════════════ anon ═════════════
set role anon;
select set_config('request.jwt.claim.sub', '', false);
select public.try('anon يقرأ notes',          'مُنع', 'select * from public.notes');
select public.try('anon يقرأ visitor_notes',  'مُنع', 'select * from public.visitor_notes');
select public.try('anon يقرأ profiles',       'مُنع', 'select * from public.profiles');
select public.try('anon يقرأ audit_log',      'مُنع', 'select * from public.audit_log');
select public.try('anon يُدرج في visitor_notes','مُنع',
  $$insert into public.visitor_notes (title, body, source_hash)
    values ('x','y', repeat('a',64))$$);
select public.try('anon يستدعي is_admin',     'مُنع', 'select public.is_admin()');
reset role;

-- ═════════════ مستخدم عادي: أليس ═════════════
set role authenticated;
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', false);

do $$
declare v int;
begin
  select count(*) into v from public.notes;
  insert into public.results (name, expected, actual)
  values ('أليس ترى عدد ملاحظات', '1', v::text);
end $$;

select public.try('أليس تعدّل ملاحظة بوب', 'مُنع/صفر',
  $$update public.notes set title = 'اختُطفت'
     where owner_id = '22222222-2222-2222-2222-222222222222'$$);

do $$
declare v text;
begin
  select title into v from public.notes where owner_id = '22222222-2222-2222-2222-222222222222';
  insert into public.results (name, expected, actual)
  values ('عنوان ملاحظة بوب بعد محاولة أليس (من منظورها)', 'غير مرئي', coalesce(v, 'غير مرئي'));
end $$;

select public.try('أليس ترفع نفسها إلى admin', 'مُنع',
  $$update public.profiles set role = 'admin' where id = '11111111-1111-1111-1111-111111111111'$$);
select public.try('أليس تحذف ملاحظتها حذفاً ناعماً', 'مُنع',
  $$update public.notes set deleted_at = now() where owner_id = '11111111-1111-1111-1111-111111111111'$$);
select public.try('أليس تحذف ملاحظتها حذفاً فعلياً', 'مُنع/صفر',
  $$delete from public.notes where owner_id = '11111111-1111-1111-1111-111111111111'$$);
select public.try('أليس تُدرج ملاحظة باسم بوب', 'مُنع',
  $$insert into public.notes (owner_id, title, body)
    values ('22222222-2222-2222-2222-222222222222','انتحال','نص')$$);
select public.try('أليس تقرأ audit_log', 'مُنع/صفر', 'select * from public.audit_log');
select public.try('أليس تُدرج في audit_log', 'مُنع',
  $$insert into public.audit_log (actor_kind, action, target_table)
    values ('system','insert','notes')$$);
select public.try('أليس تُدرج في visitor_notes', 'مُنع',
  $$insert into public.visitor_notes (title, body, source_hash)
    values ('x','y', repeat('b',64))$$);
select public.try('أليس تُدرج ملاحظة بعنوان فارغ', 'مُنع',
  $$insert into public.notes (owner_id, title, body)
    values ('11111111-1111-1111-1111-111111111111','   ','نص')$$);
reset role;

-- ═════════════ مستخدم محذوف ناعماً ═════════════
set role authenticated;
select set_config('request.jwt.claim.sub', '44444444-4444-4444-4444-444444444444', false);
do $$
declare v int;
begin
  select count(*) into v from public.profiles;
  insert into public.results (name, expected, actual)
  values ('المحذوف ناعماً يرى عدد صفوف profiles', '0', v::text);
end $$;
select public.try('المحذوف ناعماً يُدرج ملاحظة', 'مُنع',
  $$insert into public.notes (owner_id, title, body)
    values ('44444444-4444-4444-4444-444444444444','بعد الحذف','نص')$$);
reset role;

-- ═════════════ المشرف ═════════════
set role authenticated;
select set_config('request.jwt.claim.sub', '33333333-3333-3333-3333-333333333333', false);
do $$
declare v int; w int;
begin
  select count(*) into v from public.notes;
  select count(*) into w from public.audit_log;
  insert into public.results (name, expected, actual) values ('المشرف يرى كل الملاحظات', '2', v::text);
  insert into public.results (name, expected, actual) values ('المشرف يقرأ audit_log (>0)', '>0', w::text);
end $$;
select public.try('المشرف يحذف ملاحظة من الواجهة مباشرة', 'مُنع',
  $$update public.notes set deleted_at = now()$$);
reset role;

-- ═════════════ مفتاح الخدمة (الدالة الخادمية) ═════════════
set role service_role;
select public.try('الخدمة تُدرج ملاحظة زائر', 'نجح',
  $$insert into public.visitor_notes (title, body, source_hash)
    values ('من زائر','نص', repeat('c',64))$$);
select public.try('الخدمة تُدرج ببصمة غير صحيحة الصيغة', 'مُنع',
  $$insert into public.visitor_notes (title, body, source_hash)
    values ('x','y','not-a-hash')$$);
select public.try('الخدمة تُدرج بلا بصمة', 'مُنع',
  $$insert into public.visitor_notes (title, body) values ('x','y')$$);

-- تحديد المعدّل: الرابع في الساعة يجب أن يُمنع
select public.try('الزائر #2 في الساعة', 'نجح',
  $$insert into public.visitor_notes (title,body,source_hash) values ('2','ن', repeat('c',64))$$);
select public.try('الزائر #3 في الساعة', 'نجح',
  $$insert into public.visitor_notes (title,body,source_hash) values ('3','ن', repeat('c',64))$$);
select public.try('الزائر #4 في الساعة (يجب المنع)', 'مُنع',
  $$insert into public.visitor_notes (title,body,source_hash) values ('4','ن', repeat('c',64))$$);
select public.try('بصمة أخرى لا تتأثر بحدّ الأولى', 'نجح',
  $$insert into public.visitor_notes (title,body,source_hash) values ('آخر','ن', repeat('d',64))$$);

-- audit_log: سبب إلزامي عند soft_delete
select public.try('audit soft_delete بلا سبب', 'مُنع',
  $$insert into public.audit_log (actor_id, actor_kind, action, target_table, target_id)
    values ('33333333-3333-3333-3333-333333333333','admin','soft_delete','notes', gen_random_uuid())$$);
select public.try('audit soft_delete بسبب', 'نجح',
  $$insert into public.audit_log (actor_id, actor_kind, action, target_table, target_id, reason)
    values ('33333333-3333-3333-3333-333333333333','admin','soft_delete','notes', gen_random_uuid(), 'محتوى مخالف')$$);
select public.try('audit بفاعل admin بلا actor_id', 'مُنع',
  $$insert into public.audit_log (actor_kind, action, target_table, reason)
    values ('admin','soft_delete','notes','سبب')$$);
select public.try('الخدمة تعدّل audit_log', 'مُنع',
  $$update public.audit_log set reason = 'تلاعب'$$);
select public.try('الخدمة تحذف من audit_log', 'مُنع',
  $$delete from public.audit_log$$);
reset role;

-- ═════════════ RESTRICT: حذف مستخدم له أثر في audit_log ═════════════
select public.try('حذف auth.users فعلياً لمستخدم له أثر', 'مُنع',
  $$delete from auth.users where id = '33333333-3333-3333-3333-333333333333'$$);

-- ═════════════ مسح البصمات بعد 24 ساعة ═════════════
update public.visitor_notes set created_at = now() - interval '30 hours' where source_hash = repeat('c',64);
do $$
declare v int; w int;
begin
  v := public.purge_visitor_source_hashes();
  select count(*) into w from public.visitor_notes where source_hash is not null;
  insert into public.results (name, expected, actual) values ('purge مسح بصمات (>=3)', '>=3', v::text);
  insert into public.results (name, expected, actual) values ('بصمات باقية بعد المسح (الحديثة فقط)', '1', w::text);
end $$;
do $$
declare v int;
begin
  select count(*) into v from public.visitor_notes
   where source_hash is null and source_hash_purged_at is null;
  insert into public.results (name, expected, actual)
  values ('صفوف تخالف قيد دورة حياة البصمة', '0', v::text);
end $$;
do $$
declare v int;
begin
  select count(*) into v from public.audit_log where action = 'purge';
  insert into public.results (name, expected, actual) values ('أثر purge في audit_log', '1', v::text);
end $$;
do $$
declare v int;
begin
  select count(*) into v from public.visitor_notes;
  insert into public.results (name, expected, actual)
  values ('ملاحظات الزوّار باقية بعد مسح البصمات', '4', v::text);
end $$;

select n as "#", name as "الاختبار", expected as "المتوقّع", actual as "الفعلي" from public.results order by n;
