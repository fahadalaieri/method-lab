// verify/audit.ts — the machine.
//
// Reads only. Never writes to the database, never modifies source files.
// Emits verify/STATE.md — generated, never hand-edited.
//
//   deno run --allow-read --allow-write --allow-net --allow-env verify/audit.ts
//
// Env:
//   DATABASE_URL   postgres://...   (read-only role strongly recommended — see README note)
//
// Exit code 1 if any CRITICAL check fails. Wire it into CI when ready.

import { Client } from "https://deno.land/x/postgres@v0.19.3/mod.ts";
import { walk } from "https://deno.land/std@0.224.0/fs/walk.ts";

// ─────────────────────────────────────────────────────────────
// Config
// ─────────────────────────────────────────────────────────────

interface Config {
  project: string;
  repo_root: string;
  frontend_files: string[];   // globs, relative to repo_root
  server_files: string[];
  site_url?: string;
  sensitive_tables: string[];
  allowed_true_policies: string[];       // "table:policy" — each needs a written justification
  known_secret_prefixes: string[];       // publishable keys that are legitimately public
  allowed_anon_grants: string[];         // "table:PRIVILEGE" — each needs a written justification
  service_role_guarded_tables: string[]; // must hold even against the service key ⇒ trigger, not policy
  public_functions: string[];            // server functions that are public BY DESIGN — declared, never assumed
  db_ca_cert_path?: string;              // path to the database CA certificate (relative to verify/)
  suppressions: Suppression[];           // reviewed false positives — keyed on CONTENT, never on line number
}

/**
 * A suppression silences one finding that was reviewed and judged safe.
 *
 * `match` is a substring of the offending LINE, not a line number. Line numbers shift;
 * a shifted suppression silences a different, unreviewed line — the worst possible failure
 * mode for an audit tool. Content-keyed suppressions expire naturally: the moment the code
 * changes, the match stops matching and the check fires again.
 *
 * `reason` is mandatory and is printed in STATE.md. An unexplained suppression is a lie
 * with a config file around it.
 */
interface Suppression {
  check: string;    // check id, e.g. "01"
  file: string;     // path substring, e.g. "shared.js"
  match: string;    // substring of the offending line
  reason: string;   // why this is safe — printed verbatim, never omitted
}

// ─────────────────────────────────────────────────────────────
// Zero-config by default. config.json is OPTIONAL — overrides only.
//
// Every inferred default FAILS CLOSED: when the machine cannot know something,
// it reports "did not run" rather than assuming a pass. Silence is never a pass.
// ─────────────────────────────────────────────────────────────

const DEFAULTS: Config = {
  project: "",                          // inferred from the repo folder name
  repo_root: "..",
  frontend_files: ["*.html", "*.js"],
  server_files: ["*.ts"],
  site_url: "",                         // absent ⇒ check 10 reports DID NOT RUN
  sensitive_tables: [],                 // empty ⇒ every public table is treated as sensitive
  allowed_true_policies: [],            // empty ⇒ no exception. Every exception needs writing down.
  known_secret_prefixes: ["sb_publishable_"],
  allowed_anon_grants: [],
  service_role_guarded_tables: [],      // empty ⇒ audit_log is required to be guarded
  public_functions: [],                 // empty ⇒ every server function must verify its caller
  db_ca_cert_path: "",                  // auto-discovered below
  suppressions: [],                     // empty ⇒ nothing silenced
};

let overrides: Partial<Config> = {};
try {
  overrides = JSON.parse(await Deno.readTextFile(new URL("./config.json", import.meta.url)));
} catch { /* no config.json — defaults apply. This is a supported mode, not an error. */ }

const CFG: Config = { ...DEFAULTS, ...overrides };
const ROOT = new URL(CFG.repo_root + "/", import.meta.url).pathname;

// project name: from config, else the repo folder name
if (!CFG.project) CFG.project = ROOT.replace(/\/$/, "").split("/").pop() || "unknown";

// CA certificate: auto-discover any *.crt sitting in verify/
if (!CFG.db_ca_cert_path) {
  for await (const e of Deno.readDir(new URL(".", import.meta.url))) {
    if (e.isFile && e.name.endsWith(".crt")) { CFG.db_ca_cert_path = "./" + e.name; break; }
  }
}

// ─────────────────────────────────────────────────────────────
// Result model
// ─────────────────────────────────────────────────────────────

type Level = "CRITICAL" | "HIGH" | "INFO";

interface Check {
  id: string;
  title: string;
  level: Level;
  pass: boolean;
  findings: string[];
  note?: string;   // stated limits of this check — printed verbatim
}

const results: Check[] = [];
const suppressed: string[] = [];

/**
 * Records a check, filtering out findings the human has reviewed and justified.
 * Suppressions are counted and reported — silence is never invisible.
 */
function add(c: Check) {
  const rules = (CFG.suppressions ?? []).filter((s) => s.check === c.id);
  if (rules.length > 0) {
    const kept: string[] = [];
    for (const f of c.findings) {
      const rule = rules.find((s) => f.includes(s.file) && f.includes(s.match));
      if (rule) suppressed.push(`${c.id} · ${rule.file} · ${rule.reason}`);
      else kept.push(f);
    }
    c.findings = kept;
    c.pass = kept.length === 0;
  }
  results.push(c);
}

// ─────────────────────────────────────────────────────────────
// File loading
// ─────────────────────────────────────────────────────────────

interface SrcFile { path: string; text: string; lines: string[] }

async function load(patterns: string[]): Promise<SrcFile[]> {
  const exts = new Set(patterns.map((p) => p.replace("*", "")));
  const out: SrcFile[] = [];
  for await (const e of walk(ROOT, { includeDirs: false, skip: [/node_modules/, /\.git/, /__MACOSX/] })) {
    if (![...exts].some((x) => e.path.endsWith(x))) continue;
    if (e.path.includes("/verify/")) continue;
    const text = await Deno.readTextFile(e.path);
    out.push({ path: e.path.replace(ROOT, ""), text, lines: text.split("\n") });
  }
  return out;
}

const frontend = await load(CFG.frontend_files);
const server = await load(CFG.server_files);

const hit = (f: SrcFile, i: number) => `${f.path}:${i + 1}`;

// ─────────────────────────────────────────────────────────────
// 1 — Unescaped innerHTML
// ─────────────────────────────────────────────────────────────
{
  const findings: string[] = [];
  for (const f of frontend) {
    f.lines.forEach((ln, i) => {
      if (!/innerHTML\s*[+]?=/.test(ln)) return;
      const dynamic = /[+]\s*\w|[$][{]/.test(ln);           // concatenation or template interpolation
      const escaped = /escapeHtml|esc\(|encodeURIComponent/.test(ln);
      if (dynamic && !escaped) findings.push(`${hit(f, i)}  ${ln.trim().slice(0, 90)}`);
    });
  }
  add({
    id: "01", title: "innerHTML with unescaped dynamic value", level: "CRITICAL",
    pass: findings.length === 0, findings,
    note: "Line-level heuristic. A value escaped on a previous line will show as a false positive — review, do not dismiss.",
  });
}

// ─────────────────────────────────────────────────────────────
// 2 — Secrets in frontend
// ─────────────────────────────────────────────────────────────
{
  const findings: string[] = [];
  const patterns = [
    /service_role/i,
    /sb_secret_/,
    /SERVICE_ROLE_KEY/,
    /(api[_-]?key|password|secret)\s*[:=]\s*['"][^'"]{12,}/i,
  ];
  for (const f of frontend) {
    f.lines.forEach((ln, i) => {
      if (CFG.known_secret_prefixes.some((p) => ln.includes(p))) return;  // publishable key: legitimate
      if (patterns.some((p) => p.test(ln))) findings.push(`${hit(f, i)}  ${ln.trim().slice(0, 90)}`);
    });
  }
  add({ id: "02", title: "Secret material in frontend", level: "CRITICAL", pass: findings.length === 0, findings });
}

// ─────────────────────────────────────────────────────────────
// 3 — External call from the browser without an authorization header
// ─────────────────────────────────────────────────────────────
{
  const findings: string[] = [];
  const AUTH = /Authorization|apikey|x-api-key|Bearer/i;

  for (const f of frontend) {
    // consts holding an external https endpoint (Supabase itself is excluded: it carries apikey)
    const endpoints = new Set<string>();
    for (const m of f.text.matchAll(/const\s+(\w+)\s*=\s*['"]https:\/\/([^'"]+)['"]/g)) {
      if (!m[2].includes("supabase.co")) endpoints.add(m[1]);
    }

    for (const m of f.text.matchAll(/fetch\s*\(\s*([A-Z_][A-Z0-9_]*|['"]https:\/\/[^'"]+['"])/g)) {
      const target = m[1];
      const isExternal = endpoints.has(target) ||
        (target.startsWith("'") || target.startsWith('"')) && !target.includes("supabase.co");
      if (!isExternal) continue;
      const window_ = f.text.slice(m.index!, m.index! + 260);
      if (!AUTH.test(window_)) {
        const line = f.text.slice(0, m.index!).split("\n").length;
        findings.push(`${f.path}:${line}  fetch(${target}) — no authorization header`);
      }
    }
  }
  add({
    id: "03", title: "External endpoint called from browser without authorization", level: "CRITICAL",
    pass: findings.length === 0, findings,
    note: "An external endpoint with no authorization is a public endpoint, whether or not that was the intent.",
  });
}

// ─────────────────────────────────────────────────────────────
// 11 — Server function without a permission check
// ─────────────────────────────────────────────────────────────
{
  const findings: string[] = [];
  for (const f of server) {
    const declaredPublic = CFG.public_functions.some((n) => f.path.includes(n));
    const hasAuth = /auth\.getUser|verifyJwt|getUser\(/.test(f.text);

    if (declaredPublic) {
      // A public entry point is legitimate — but it must earn it. §5: treat the visitor as hostile.
      const rateLimited = /rate|limit|throttle/i.test(f.text);
      const validated = /length|typeof|test\(|trim\(|\.parse\(/.test(f.text);
      if (!rateLimited || !validated) {
        findings.push(`${f.path} — declared public, but missing ${!rateLimited ? "rate limiting" : ""}${!rateLimited && !validated ? " and " : ""}${!validated ? "input validation" : ""}`);
      }
    } else if (!hasAuth) {
      findings.push(`${f.path} — no caller identity check, and not declared public in config`);
    }
  }
  add({
    id: "11", title: "Server function: unverified caller, or public entry point without defences",
    level: "CRITICAL", pass: findings.length === 0, findings,
    note: "A public entry point is legitimate only when DECLARED. An undeclared one is a vulnerability by definition. A declared one must carry rate limiting and input validation.",
  });
}

// ─────────────────────────────────────────────────────────────
// 12 — Swallowed error channel
// ─────────────────────────────────────────────────────────────
{
  const findings: string[] = [];
  for (const f of [...frontend, ...server]) {
    // empty catch, or catch that only returns/does nothing meaningful
    for (const m of f.text.matchAll(/catch\s*\([^)]*\)\s*\{\s*\}/g)) {
      const line = f.text.slice(0, m.index!).split("\n").length;
      findings.push(`${f.path}:${line}  empty catch — failure disappears`);
    }
    // destructured await that ignores `error`
    f.lines.forEach((ln, i) => {
      if (/const\s*\{\s*data\s*\}\s*=\s*await/.test(ln)) {
        findings.push(`${hit(f, i)}  await result destructured without capturing error`);
      }
    });
  }
  add({
    id: "12", title: "Swallowed error channel", level: "HIGH",
    pass: findings.length === 0, findings,
    note: "A swallowed error is a channel through which failures leave no trace.",
  });
}

// ─────────────────────────────────────────────────────────────
// Database checks
// ─────────────────────────────────────────────────────────────

function parseUrl(u: string) {
  const url = new URL(u);
  return {
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    hostname: url.hostname,
    port: Number(url.port || 5432),
    database: url.pathname.replace(/^\//, ""),
  };
}

const dbUrl = Deno.env.get("DATABASE_URL");
let dbReached = false;

if (!dbUrl) {
  add({ id: "DB", title: "Database checks", level: "CRITICAL", pass: false,
        findings: ["DATABASE_URL not set — checks 04–09 did not run. NOT VERIFIED is not the same as PASS."] });
} else {
  // TLS is not optional. deno-postgres silently downgrades to plaintext when it cannot verify
  // the peer certificate — a machine that audits security must never speak to a database in the clear.
  let caCerts: string[] = [];
  if (CFG.db_ca_cert_path) {
    try {
      caCerts = [await Deno.readTextFile(new URL(CFG.db_ca_cert_path, import.meta.url))];
    } catch {
      add({ id: "TLS", title: "Database CA certificate", level: "CRITICAL", pass: false,
            findings: [`db_ca_cert_path set but unreadable: ${CFG.db_ca_cert_path}`] });
    }
  }

  const db = new Client({
    ...parseUrl(dbUrl),
    tls: { enabled: true, enforce: true, caCertificates: caCerts },
  });

  try {
    await db.connect();
    dbReached = true;

    const q = async (sql: string) => (await db.queryObject(sql)).rows as Record<string, unknown>[];

    // 04 — RLS disabled
    const noRls = await q(`
      SELECT tablename FROM pg_tables
      WHERE schemaname = 'public' AND NOT rowsecurity ORDER BY tablename`);
    add({ id: "04", title: "RLS disabled on a public table", level: "CRITICAL",
          pass: noRls.length === 0, findings: noRls.map((r) => `${r.tablename}`) });

    // 05 — permissive policies
    const loose = await q(`
      SELECT tablename, policyname, cmd FROM pg_policies
      WHERE schemaname = 'public'
        AND (qual = 'true' OR with_check = 'true')
      ORDER BY tablename, policyname`);
    const unjustified = loose.filter(
      (r) => !CFG.allowed_true_policies.includes(`${r.tablename}:${r.policyname}`),
    );
    add({ id: "05", title: "Policy with USING (true) and no written justification", level: "CRITICAL",
          pass: unjustified.length === 0,
          findings: unjustified.map((r) => `${r.tablename} · ${r.policyname} · ${r.cmd}`),
          note: "A permissive policy is more dangerous than no policy: it grants the feeling of protection without the fact." });

    // 06 — anon write access
    const anonWrite = await q(`
      SELECT tablename, policyname, cmd FROM pg_policies
      WHERE schemaname = 'public' AND 'anon' = ANY(roles)
        AND cmd IN ('UPDATE','DELETE','ALL')
      ORDER BY tablename`);
    add({ id: "06", title: "anon holds UPDATE/DELETE", level: "CRITICAL",
          pass: anonWrite.length === 0,
          findings: anonWrite.map((r) => `${r.tablename} · ${r.policyname} · ${r.cmd}`) });

    // 07 — FK left on the default NO ACTION
    // NOTE: information_schema.referential_constraints only shows constraints OWNED by an
    // enabled role. A read-only auditor owns nothing ⇒ it would return zero rows and PASS
    // for being blind, not for being clean. pg_catalog is not permission-filtered. Use it.
    const fks = await q(`
      SELECT c.relname AS table_name, con.conname AS constraint_name
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND con.contype = 'f' AND con.confdeltype = 'a'
      ORDER BY c.relname`);
    add({ id: "07", title: "Foreign key left on the default NO ACTION", level: "HIGH",
          pass: fks.length === 0,
          findings: fks.map((r) => `${r.table_name} · ${r.constraint_name}`),
          note: "Default is not a decision. CASCADE / SET NULL / RESTRICT must be chosen deliberately." });

    // 08 — sensitive tables with no CHECK constraints
    let tablesToCheck = CFG.sensitive_tables;
    if (tablesToCheck.length === 0) {
      // Nothing declared ⇒ treat every public table as sensitive. Fail closed.
      const all = await q(`
        SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`);
      tablesToCheck = all.map((r) => String(r.tablename));
    }
    const noCheck: string[] = [];
    for (const t of tablesToCheck) {
      const rows = await q(`
        SELECT count(*)::int AS n FROM pg_constraint
        WHERE contype = 'c' AND conrelid = 'public.${t}'::regclass`);
      if ((rows[0]?.n as number) === 0) noCheck.push(t);
    }
    add({ id: "08", title: "Sensitive table with no CHECK constraint", level: "HIGH",
          pass: noCheck.length === 0, findings: noCheck });

    // 09 — audit_log
    const audit = await q(`SELECT to_regclass('public.audit_log') IS NOT NULL AS present`);
    add({ id: "09", title: "audit_log table exists", level: "HIGH",
          pass: audit[0]?.present === true,
          findings: audit[0]?.present ? [] : ["audit_log missing — adding it later means losing all prior history"] });

    // ─────────────────────────────────────────────────────────
    // 14 · 15 · 16 — learned from method-lab, not from theory
    // ─────────────────────────────────────────────────────────

    // 14 — default grants still held by anon
    // NOTE: information_schema.role_table_grants is filtered to CURRENTLY ENABLED roles.
    // An auditor role is not a member of anon ⇒ zero rows ⇒ a PASS earned by blindness.
    // has_table_privilege() answers for ANY role, from ANY role. It cannot be blinded.
    const anonGrants = await q(`
      SELECT c.relname AS table_name, p.privilege_type
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN (VALUES ('SELECT'),('INSERT'),('UPDATE'),('DELETE')) AS p(privilege_type)
      WHERE n.nspname = 'public' AND c.relkind IN ('r','p')
        AND has_table_privilege('anon', c.oid, p.privilege_type)
      ORDER BY c.relname, p.privilege_type`);
    const unexpected = anonGrants.filter(
      (r) => !CFG.allowed_anon_grants.includes(`${r.table_name}:${r.privilege_type}`),
    );
    add({ id: "14", title: "anon still holds default table grants (no explicit REVOKE)", level: "CRITICAL",
          pass: unexpected.length === 0,
          findings: unexpected.map((r) => `${r.table_name} · ${r.privilege_type}`),
          note: "Supabase grants anon and authenticated full access to public tables by default. Absence of an RLS policy yields ZERO ROWS, not DENIED. Deny must be revoked, never assumed." });

    // 15 — SECURITY DEFINER without a pinned search_path
    const definers = await q(`
      SELECT p.proname FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public' AND p.prosecdef
        AND NOT EXISTS (
          SELECT 1 FROM unnest(coalesce(p.proconfig, '{}'::text[])) c
          WHERE c LIKE 'search_path=%')
      ORDER BY p.proname`);
    add({ id: "15", title: "SECURITY DEFINER function without a pinned search_path", level: "CRITICAL",
          pass: definers.length === 0,
          findings: definers.map((r) => `${r.proname}()`),
          note: "Without SET search_path = '', the function can be hijacked by a planted schema." });

    // 16 — table that must withstand service_role, but has no trigger guarding it
    const guarded = CFG.service_role_guarded_tables.length > 0
      ? CFG.service_role_guarded_tables
      : ["audit_log"];   // the trail must hold against the service key, always
    const unguarded: string[] = [];
    for (const t of guarded) {
      const rows = await q(`
        SELECT count(*)::int AS n FROM pg_trigger
        WHERE tgrelid = 'public.${t}'::regclass AND NOT tgisinternal`);
      if ((rows[0]?.n as number) === 0) unguarded.push(t);
    }
    add({ id: "16", title: "Table unguarded against service_role", level: "CRITICAL",
          pass: unguarded.length === 0, findings: unguarded,
          note: "service_role bypasses RLS entirely. It does not bypass triggers. Whatever must hold against the service key is a trigger, not a policy — including against you." });

  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const tlsIssue = /certificate|tls|ssl|UnknownIssuer/i.test(msg);
    add({ id: "DB", title: "Database connection", level: "CRITICAL", pass: false,
          findings: [msg, ...(tlsIssue
            ? ["TLS could not be verified. Download the CA certificate (Supabase: Settings ⇒ Database ⇒ SSL Configuration), place it in verify/, and set db_ca_cert_path in config.json.",
               "Checks 04-09 and 14-16 DID NOT RUN. Plaintext is not an acceptable fallback for a security audit."]
            : [])] });
  } finally {
    if (dbReached) await db.end();
  }
}

// ─────────────────────────────────────────────────────────────
// 10 — Security headers
// ─────────────────────────────────────────────────────────────
{
  const placeholder = !CFG.site_url ||
    /REPLACE|YOUR-|EXAMPLE|TODO|xxx/i.test(CFG.site_url);

  if (placeholder) {
    // NEVER fetch a placeholder. The previous version did — and reported a STRANGER'S headers
    // as this project's state. Confident wrong data is worse than a silent failure.
    add({
      id: "10", title: "Security headers", level: "CRITICAL", pass: false,
      findings: [`site_url is a placeholder (${CFG.site_url ?? "unset"}) — check 10 DID NOT RUN`],
      note: "Not verified is not the same as passed. The machine will not measure a system it was not pointed at.",
    });
  } else {
    const required = ["strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy"];
    try {
      const res = await fetch(CFG.site_url, { method: "HEAD" });
      const missing = required.filter((h) => !res.headers.has(h));
      add({ id: "10", title: "Security headers", level: "HIGH", pass: missing.length === 0, findings: missing });
    } catch (e) {
      add({ id: "10", title: "Security headers", level: "HIGH", pass: false,
            findings: [`could not reach ${CFG.site_url}: ${e instanceof Error ? e.message : String(e)}`] });
    }
  }
}

// ─────────────────────────────────────────────────────────────
// 13 — Source inventory (the numbers no human may write by hand)
// ─────────────────────────────────────────────────────────────
const inventory = [...frontend, ...server]
  .map((f) => ({ path: f.path, lines: f.lines.length }))
  .sort((a, b) => b.lines - a.lines);

// ─────────────────────────────────────────────────────────────
// 13 — Hand-written numbers in HANDOVER.md vs the source
// ─────────────────────────────────────────────────────────────
// This is the check that caught 1183-vs-1186 and 69-vs-90 in eox-diagnostic.
// Structural facts survive. Counts drift. A count is precisely what a machine produces free.
{
  const byName = new Map<string, number>();
  for (const f of [...frontend, ...server]) {
    byName.set(f.path.split("/").pop()!, f.lines.length);
  }

  try {
    const h = await Deno.readTextFile(new URL(CFG.repo_root + "/HANDOVER.md", import.meta.url));
    const findings: string[] = [];

    // A filename followed by a number — but NOT "file:1234", which is a line REFERENCE,
    // not a line COUNT. Conflating the two produced a false positive on rose-and-event
    // (HANDOVER said "shared.js:2590" meaning line 2590; the check read it as 2590 lines).
    // The colon form is excluded; a count must be separated by a word or symbol, not ':'.
    for (const m of h.matchAll(/([\w.-]+\.(?:ts|js|html|py|sql|css))(?!:)[^\n\d]{0,50}?(\d{2,5})/g)) {
      const [, name, claimed] = m;
      const actual = byName.get(name);
      if (actual !== undefined && Number(claimed) !== actual) {
        findings.push(`HANDOVER says ${name} = ${claimed} · source says ${actual}`);
      }
    }
    add({
      id: "13", title: "Hand-written numbers in HANDOVER.md contradict the source",
      level: "HIGH", pass: findings.length === 0, findings,
      note: "Any number a machine can produce may not be written by hand. This check exists because three of six documented errors came from trusting a summary instead of verifying.",
    });
  } catch {
    add({
      id: "13", title: "HANDOVER.md present and its numbers verified",
      level: "HIGH", pass: false,
      findings: ["No HANDOVER.md at repo root — the system's decisions and debt are undocumented"],
    });
  }
}

// ─────────────────────────────────────────────────────────────
// Emit STATE.md
// ─────────────────────────────────────────────────────────────

const SPEC_COUNT = 16;  // GUARDRAILS §10. If fewer ran, the machine says so — loudly.

const stamp = new Date().toISOString().replace("T", " ").slice(0, 16) + " UTC";
const failed = results.filter((r) => !r.pass);
const criticalFailed = failed.filter((r) => r.level === "CRITICAL");
const numbered = results.filter((r) => /^\d+$/.test(r.id));
const missing = SPEC_COUNT - numbered.length;

const icon = (c: Check) => (c.pass ? "PASS" : c.level === "CRITICAL" ? "FAIL" : "WARN");

let md = `# STATE.md — ${CFG.project}

> GENERATED BY \`verify/audit.ts\` — ${stamp}
> **Do not edit this file. Edit \`audit.ts\`.**
> Paste this into the opening message of every session. Hand-written state is not accepted.

## Verdict

`;

md += criticalFailed.length === 0
  ? `**All critical checks pass.** ${failed.length} warning(s).\n`
  : `**${criticalFailed.length} critical check(s) failed.**\n`;

if (missing > 0) {
  md += `\n> ⚠️ **${numbered.length} of ${SPEC_COUNT} specified checks ran. ${missing} did not.**\n`;
  md += `> A check that did not run is not a check that passed. This gap is the finding.\n`;
}

if (!dbReached && dbUrl) md += `\n> Database was unreachable. Checks 04–09 did not run. **Not verified is not the same as passed.**\n`;

md += `\n## Checks\n\n| # | Check | Level | Result | Findings |\n|---|---|---|---|---|\n`;
for (const c of results) {
  md += `| ${c.id} | ${c.title} | ${c.level} | **${icon(c)}** | ${c.findings.length} |\n`;
}

md += `\n## Findings\n`;
if (failed.length === 0) {
  md += `\nNone.\n`;
} else {
  for (const c of failed) {
    md += `\n### ${c.id} — ${c.title} · ${c.level}\n\n`;
    if (c.note) md += `> ${c.note}\n\n`;
    for (const f of c.findings.slice(0, 40)) md += `- \`${f}\`\n`;
    if (c.findings.length > 40) md += `- … ${c.findings.length - 40} more\n`;
  }
}

if (suppressed.length > 0) {
  md += `\n## Suppressed findings\n\n`;
  md += `These were reviewed and judged safe. Each is keyed on line CONTENT — if the code changes, the check fires again.\n\n`;
  for (const s of suppressed) md += `- ${s}\n`;
}

md += `\n## Source inventory\n\n| File | Lines |\n|---|---|\n`;
for (const f of inventory) md += `| \`${f.path}\` | ${f.lines} |\n`;

md += `\n---\n\n*Every number above was produced by a machine. None of it may be written by hand — in this file, in HANDOVER.md, or in a session message.*\n`;

await Deno.writeTextFile(new URL("./STATE.md", import.meta.url), md);

console.log(md.split("## Checks")[0]);
console.log(`STATE.md written · ${results.length} checks · ${failed.length} failing · ${suppressed.length} suppressed`);

if (criticalFailed.length > 0) Deno.exit(1);
