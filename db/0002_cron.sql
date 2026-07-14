-- ============================================================================
-- method-lab · 0002_cron.sql
-- جدولة مسح بصمات المصدر بعد 24 ساعة.
--
-- منفصل عن 0001 عمداً: إنشاء الامتداد وجدولة المهمة ليسا من نموذج البيانات،
-- وفشلهما يجب ألّا يُرجع الهجرة الأساسية.
--
-- [غير مؤكد] لم أتحقق من تفعيل pg_cron على المشروع ticecacllednzwtoobnb — لا وصول لي إليه.
--            إن فشل CREATE EXTENSION، فعّله من Dashboard ⇐ Database ⇐ Extensions ثم أعد التشغيل.
-- ============================================================================

create extension if not exists pg_cron;

-- إزالة أي جدولة سابقة بالاسم نفسه قبل إعادة الجدولة (تشغيل الملف مرتين آمن)
select cron.unschedule('purge-visitor-source-hashes')
 where exists (select 1 from cron.job where jobname = 'purge-visitor-source-hashes');

select cron.schedule(
  'purge-visitor-source-hashes',
  '17 * * * *',                                  -- كل ساعة، الدقيقة 17
  $$select public.purge_visitor_source_hashes();$$
);

-- ── التحقق، في التشغيلة نفسها ──
select 'المهمة مجدولة'                     as "الفحص",
       case when count(*) = 1 then 'PASS' else 'FAIL' end as "النتيجة",
       coalesce(string_agg(jobname || ' @ ' || schedule || ' · active=' || active::text, ' · '), 'لا شيء') as "التفصيل"
from cron.job
where jobname = 'purge-visitor-source-hashes';
