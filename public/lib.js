import { createClient } from "./vendor/supabase-js-2.45.0.esm.js";

export const sb = createClient(
  window.APP_CONFIG.SUPABASE_URL,
  window.APP_CONFIG.SUPABASE_ANON_KEY,
  { auth: { persistSession: true, autoRefreshToken: true } },
);

// كل نص يمرّ عبر textContent. لا innerHTML في هذا المشروع، ولا استثناء.
export function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function say(node, text, kind) {
  node.textContent = text;
  node.className = "msg " + (kind || "");
}

export function fmtDate(iso) {
  return new Date(iso).toLocaleString("ar-SA", { hourCycle: "h23" });
}

// حارس الجلسة. الواجهة لا تحمي شيئاً — RLS تحمي. هذا لتحسين التجربة فحسب.
export async function requireSession() {
  const { data, error } = await sb.auth.getSession();
  if (error) {
    console.error("getSession", error);
    location.replace("./index.html");
    return null;
  }
  if (!data.session) {
    location.replace("./index.html");
    return null;
  }
  return data.session;
}
