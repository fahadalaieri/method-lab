// ============================================================================
// method-lab · submit-note
// المدخل العام الوحيد. الزائر لا يلمس قاعدة البيانات — يلمس هذا.
//
// أسرار مطلوبة (Supabase ⇐ Edge Functions ⇐ Secrets):
//   SOURCE_HASH_SALT   ملح عشوائي طويل. بدونه البصمة قابلة للعكس بجدول قوس قزح لنطاق IPv4 كامل.
//   ALLOWED_ORIGIN     أصل الموقع على Netlify. لا "*".
//
// يُنشر بلا تحقق من الرمز: supabase functions deploy submit-note --no-verify-jwt
// ============================================================================

import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const SALT = Deno.env.get("SOURCE_HASH_SALT") ?? "";
const ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "";

const TITLE_MAX = 120;
const BODY_MAX = 2000;

const cors = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function reply(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
}

// sha-256 بالنظام السادس عشر. العنوان نفسه لا يُخزَّن ولا يُسجَّل.
async function fingerprint(ip: string): Promise<string> {
  const bytes = new TextEncoder().encode(`${SALT}:${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (req.method !== "POST") return reply(405, { error: "طريقة غير مسموحة" });

  // الملح شرط تشغيل، لا تحسين. بدونه لا نعمل.
  if (SALT.length < 32) {
    console.error("submit-note: SOURCE_HASH_SALT غائب أو قصير");
    return reply(503, { error: "الخدمة غير متاحة حالياً" });
  }

  // ── المدخلات: العدوّ ──
  let raw: unknown;
  try {
    raw = await req.json();
  } catch (e) {
    console.error("submit-note: JSON غير صالح", e);
    return reply(400, { error: "صيغة الطلب غير صالحة" });
  }

  const payload = raw as Record<string, unknown>;
  const title = typeof payload.title === "string" ? payload.title.trim() : "";
  const body = typeof payload.body === "string" ? payload.body.trim() : "";

  if (title.length < 1 || title.length > TITLE_MAX) {
    return reply(400, { error: `العنوان مطلوب، وطوله من 1 إلى ${TITLE_MAX} حرفاً` });
  }
  if (body.length < 1 || body.length > BODY_MAX) {
    return reply(400, { error: `النص مطلوب، وطوله من 1 إلى ${BODY_MAX} حرفاً` });
  }

  // ── بصمة المصدر ──
  const forwarded = req.headers.get("x-forwarded-for") ?? "";
  const ip = forwarded.split(",")[0].trim();
  if (!ip) {
    console.error("submit-note: تعذّر تحديد مصدر الطلب");
    return reply(400, { error: "تعذّر قبول الطلب" });
  }
  const sourceHash = await fingerprint(ip);

  // ── الإدراج. تحديد المعدّل يفرضه محفّز في قاعدة البيانات، لا هذا الملف. ──
  const admin = createClient(SUPABASE_URL, SERVICE_KEY, { auth: { persistSession: false } });

  const { data, error } = await admin
    .from("visitor_notes")
    .insert({ title, body, source_hash: sourceHash })
    .select("id")
    .single();

  if (error) {
    // P0001 = تجاوز الحدّ (محفّز enforce_visitor_note_rate)
    if (error.code === "P0001") {
      return reply(429, { error: "تجاوزت حدّ الإرسال. حاول لاحقاً." });
    }
    // 23514 = قيد CHECK
    if (error.code === "23514") {
      return reply(400, { error: "المحتوى لا يستوفي الشروط" });
    }
    // لا تُكشف بنية قاعدة البيانات للزائر. تُسجَّل ولا تُعرض.
    console.error("submit-note: فشل الإدراج", error.code, error.message);
    return reply(500, { error: "تعذّر حفظ الملاحظة" });
  }

  return reply(201, { ok: true, id: data.id });
});
