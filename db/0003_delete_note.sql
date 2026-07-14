-- ============================================================================
-- method-lab · 0003_delete_note.sql
-- الدالة الخادمية الوحيدة التي تحذف. للمشرف فقط. السبب إلزامي.
--
-- يُلصق كاملاً ويُشغَّل دفعة واحدة. استعلام التحقق في نهاية الملف.
-- ============================================================================

-- الهدف نوع، لا نصّ: لا SQL ديناميكي، فلا سطح حقن.
create type public.note_target as enum ('notes', 'visitor_notes');

-- نمط GUARDRAILS §4 حرفياً:
-- الرمز ⇐ حالة الحساب ⇐ الصلاحية المحدّدة ⇐ المدخلات ⇐ التنفيذ ⇐ audit_log
create or replace function public.delete_note(
  p_target  public.note_target,
  p_note_id uuid,
  p_reason  text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor  uuid;
  v_role   public.user_role;
  v_reason text;
  v_hit    integer;
begin
  -- 1) الرمز
  v_actor := (select auth.uid());
  if v_actor is null then
    raise exception 'غير مصرّح' using errcode = '42501';
  end if;

  -- 2) حالة الحساب + 3) الصلاحية
  --    current_user_role() تعود بـ NULL للمحذوف ناعماً — الفحصان في استدعاء واحد.
  v_role := public.current_user_role();
  if v_role is distinct from 'admin'::public.user_role then
    raise exception 'غير مصرّح' using errcode = '42501';
  end if;

  -- 4) المدخلات
  if p_note_id is null then
    raise exception 'معرّف الملاحظة إلزامي' using errcode = '22023';
  end if;

  v_reason := btrim(coalesce(p_reason, ''));
  if char_length(v_reason) < 3 or char_length(v_reason) > 500 then
    raise exception 'سبب الحذف إلزامي (3 إلى 500 حرفاً)' using errcode = '22023';
  end if;

  -- 5) التنفيذ — فرعان ثابتان
  if p_target = 'notes'::public.note_target then
    update public.notes
       set deleted_at = now()
     where id = p_note_id
       and deleted_at is null;
    get diagnostics v_hit = row_count;
  else
    update public.visitor_notes
       set deleted_at = now()
     where id = p_note_id
       and deleted_at is null;
    get diagnostics v_hit = row_count;
  end if;

  if v_hit = 0 then
    raise exception 'الملاحظة غير موجودة أو محذوفة سلفاً' using errcode = 'P0002';
  end if;

  -- 6) الأثر — القيد audit_reason_required_on_soft_delete يرفض غياب السبب هنا أيضاً
  insert into public.audit_log
    (actor_id, actor_kind, action, target_table, target_id, reason)
  values
    (v_actor, 'admin', 'soft_delete', p_target::text, p_note_id, v_reason);

  return jsonb_build_object('deleted', true, 'target', p_target::text, 'id', p_note_id);
end;
$$;

revoke all on function public.delete_note(public.note_target, uuid, text)
  from public, anon, authenticated;
grant execute on function public.delete_note(public.note_target, uuid, text)
  to authenticated;

-- ── التحقق، في التشغيلة نفسها ──
select 'delete_note: SECURITY DEFINER بمسار بحث مثبَّت' as "الفحص",
       case when p.prosecdef
             and exists (select 1 from unnest(coalesce(p.proconfig, '{}')) c where c like 'search_path=%')
            then 'PASS' else 'FAIL' end as "النتيجة",
       coalesce(array_to_string(p.proconfig, ' · '), 'لا شيء') as "التفصيل"
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.proname = 'delete_note'

union all

select 'delete_note: EXECUTE لـ authenticated فقط',
       case when count(*) filter (where grantee = 'authenticated') = 1
             and count(*) filter (where grantee in ('anon', 'PUBLIC')) = 0
            then 'PASS' else 'FAIL' end,
       coalesce(string_agg(grantee, ' · '), 'لا أحد')
from information_schema.role_routine_grants
where specific_schema = 'public' and routine_name = 'delete_note';
