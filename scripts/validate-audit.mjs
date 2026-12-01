#!/usr/bin/env node
// Validador estructural de antihacker: coverage-ledger.json y findings.json.
// Solo lee los dos archivos indicados. Sin dependencias, sin red, sin escribir.
// Revisa formato, estados y referencias cruzadas; NO juzga si un hallazgo es cierto.
// Uso: node validate-audit.mjs <carpeta-del-reporte>
//      node validate-audit.mjs --ledger <archivo> --findings <archivo>

import { readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PROFILES = ["rápido", "estándar", "profundo"];
const SCOPES = ["completo", "área", "cambios"];
const METHODS = ["estático", "dinámico", "ambos"];
const UNIT_STATUS = ["planeado", "asignado", "revisado", "parcial", "pendiente", "diferido", "excluido", "fuera-de-alcance"];
const NEEDS_EVIDENCE = ["revisado", "parcial"];
const NEEDS_REASON = ["parcial", "pendiente", "diferido", "excluido", "fuera-de-alcance"];
const RUN_STATUS = ["en-curso", "completo", "incompleto"];
const CRITIC_RESULT = ["limpio", "con-huecos"];

const EVIDENCE = ["CONFIRMADO-POR-CÓDIGO", "REPRODUCIDO", "PENDIENTE", "DESCARTADO", "HARDENING"];
const CONFIRMED = ["CONFIRMADO-POR-CÓDIGO", "REPRODUCIDO"];
const SEVERITY = ["crítica", "alta", "media", "baja", "informativa"];
const FIX = ["ABIERTO", "PARCIAL", "CORREGIDO-POR-CÓDIGO", "CERRADO-REPRODUCIDO", "PENDIENTE-DE-VALIDACIÓN"];
const LENS = ["alcanzabilidad", "impacto", "defensas"];
const VERDICT = ["sostiene", "refuta", "duda"];
const BOUNDARY_KEYS = ["actor", "input", "control", "crossed", "affected", "result"];

const UNIT_ID = /^U-\d{3,}$/;
const FINDING_ID = /^[A-Z]{2,10}-\d{2,}$/;
const FINGERPRINT = /^[0-9a-f]{16,64}$/;

// Patrones de secretos frecuentes. Ayuda, no garantía de redacción.
const SECRET_PATTERNS = [
  ["JWT", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ["clave privada", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["AWS access key", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["clave sk-", /\bsk-(ant-|proj-|live_|test_)?[A-Za-z0-9_-]{20,}/],
  ["Supabase secret", /\bsb_secret_[A-Za-z0-9_-]{10,}/],
  ["GitHub token", /\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}/],
  ["Slack token", /\bxox[abpors]-[A-Za-z0-9-]{10,}/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["cabecera Authorization", /authorization:\s*(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}/i],
  ["cookie de sesión", /(set-)?cookie:\s*[^;\s]+=[A-Za-z0-9%._-]{16,}/i],
];

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string" && v.trim().length > 0;
const isTextArray = (v) => Array.isArray(v) && v.every(isText);

function walkStrings(value, path, out) {
  if (typeof value === "string") out.push([path, value]);
  else if (Array.isArray(value)) value.forEach((v, i) => walkStrings(v, `${path}[${i}]`, out));
  else if (isObj(value)) for (const [k, v] of Object.entries(value)) walkStrings(v, `${path}.${k}`, out);
  return out;
}

export function scanSecrets(doc, label) {
  const errors = [];
  for (const [path, text] of walkStrings(doc, label, [])) {
    for (const [name, re] of SECRET_PATTERNS) {
      if (re.test(text)) errors.push(`${path}: parece contener un secreto (${name}); redáctalo`);
    }
  }
  return errors;
}

export function validateLedger(L) {
  const e = [];
  if (!isObj(L)) return ["ledger: debe ser un objeto JSON"];
  if (L.version !== 1) e.push("ledger.version: debe ser 1");
  if (!isText(L.run_id)) e.push("ledger.run_id: obligatorio");
  if (!isText(L.target) || !L.target.startsWith("/")) e.push("ledger.target: ruta absoluta obligatoria");
  if (!isObj(L.revision) || !isText(L.revision.commit) || typeof L.revision.dirty !== "boolean") {
    e.push("ledger.revision: exige commit (texto) y dirty (booleano)");
  } else if (L.revision.dirty && !(isObj(L.revision.fingerprints) && Object.keys(L.revision.fingerprints).length)) {
    e.push("ledger.revision.fingerprints: con cambios sin commit registra huellas de archivos relevantes");
  }
  if (!PROFILES.includes(L.profile)) e.push(`ledger.profile: uno de ${PROFILES.join(", ")}`);
  if (!isObj(L.scope) || !SCOPES.includes(L.scope.kind)) e.push(`ledger.scope.kind: uno de ${SCOPES.join(", ")}`);
  else if (L.scope.kind === "cambios" && !(isText(L.scope.base) && isText(L.scope.head))) e.push("ledger.scope: 'cambios' exige base y head");
  else if (L.scope.kind === "área" && !(isTextArray(L.scope.paths) && L.scope.paths.length)) e.push("ledger.scope: 'área' exige paths");
  if (L.budget !== null && L.budget !== undefined) {
    const b = L.budget;
    if (!isObj(b) || !Number.isInteger(b.max_agents) || b.max_agents < 1 || !Number.isInteger(b.used_agents) || b.used_agents < 0) {
      e.push("ledger.budget: null o {max_agents >= 1, used_agents >= 0} enteros");
    } else if (b.used_agents > b.max_agents) e.push("ledger.budget: used_agents supera max_agents (presupuesto excedido)");
  }
  if (L.prior_runs !== undefined && !isTextArray(L.prior_runs)) e.push("ledger.prior_runs: lista de rutas");
  if (!Array.isArray(L.top_level_dirs) || !L.top_level_dirs.every(isText)) e.push("ledger.top_level_dirs: lista (puede estar vacía fuera de un barrido completo)");
  if (!Array.isArray(L.units) || L.units.length === 0) {
    e.push("ledger.units: al menos una unidad");
    return e;
  }

  const ids = new Set();
  L.units.forEach((u, i) => {
    const p = `ledger.units[${i}]`;
    if (!isObj(u)) return e.push(`${p}: debe ser objeto`);
    const tag = `${p}(${u.id ?? "?"})`;
    if (!UNIT_ID.test(u.id ?? "")) e.push(`${tag}.id: formato U-001`);
    else if (ids.has(u.id)) e.push(`${tag}.id: duplicado`);
    else ids.add(u.id);
    for (const k of ["component", "surface", "boundary"]) if (!isText(u[k])) e.push(`${tag}.${k}: obligatorio`);
    if (!isTextArray(u.attack_classes) || !u.attack_classes.length) e.push(`${tag}.attack_classes: al menos una`);
    if (!METHODS.includes(u.method)) e.push(`${tag}.method: uno de ${METHODS.join(", ")}`);
    if (!UNIT_STATUS.includes(u.status)) e.push(`${tag}.status: uno de ${UNIT_STATUS.join(", ")}`);
    if (NEEDS_EVIDENCE.includes(u.status) && !(isTextArray(u.evidence) && u.evidence.length)) e.push(`${tag}: '${u.status}' exige evidence (archivos/líneas o pruebas)`);
    if (NEEDS_REASON.includes(u.status) && !isText(u.reason)) e.push(`${tag}: '${u.status}' exige reason`);
    if (["asignado", "revisado", "parcial"].includes(u.status) && !isText(u.owner)) e.push(`${tag}: '${u.status}' exige owner`);
    if (u.findings !== undefined && !isTextArray(u.findings)) e.push(`${tag}.findings: lista de IDs`);
  });

  if (L.scope?.kind === "completo" && Array.isArray(L.top_level_dirs)) {
    if (!L.top_level_dirs.length) e.push("ledger.top_level_dirs: un barrido completo debe listar las carpetas de primer nivel");
    for (const dir of L.top_level_dirs) {
      const d = String(dir).replace(/\/+$/, "");
      const hit = L.units.some((u) => isObj(u) && typeof u.component === "string" && (u.component === d || u.component.startsWith(`${d}/`)));
      if (!hit) e.push(`ledger: carpeta de primer nivel '${d}' sin unidad (revisada, excluida o fuera de alcance)`);
    }
  }

  const passes = Array.isArray(L.critic_passes) ? L.critic_passes : null;
  if (!passes) e.push("ledger.critic_passes: lista (vacía al inicio)");
  else passes.forEach((c, i) => {
    if (!isObj(c) || !Number.isInteger(c.wave) || !CRITIC_RESULT.includes(c.result)) e.push(`ledger.critic_passes[${i}]: exige wave (entero) y result (${CRITIC_RESULT.join("/")})`);
    else if (c.new_units !== undefined) {
      if (!isTextArray(c.new_units)) e.push(`ledger.critic_passes[${i}].new_units: lista de IDs`);
      else for (const id of c.new_units) if (!ids.has(id)) e.push(`ledger.critic_passes[${i}]: unidad ${id} no existe`);
    }
  });

  if (!RUN_STATUS.includes(L.run_status)) e.push(`ledger.run_status: uno de ${RUN_STATUS.join(", ")}`);
  if (L.run_status === "incompleto" && !isText(L.incomplete_reason)) e.push("ledger: 'incompleto' exige incomplete_reason");
  if (L.run_status === "completo") {
    const open = L.units.filter((u) => isObj(u) && ["planeado", "asignado"].includes(u.status)).map((u) => u.id);
    if (open.length) e.push(`ledger: 'completo' con unidades sin cerrar: ${open.join(", ")}`);
    if (!passes || !passes.length) e.push("ledger: 'completo' exige al menos una pasada del crítico de cobertura");
    else if (L.profile !== "rápido" && passes[passes.length - 1]?.result !== "limpio") e.push("ledger: 'completo' en estándar/profundo exige que la última pasada del crítico sea 'limpio'");
  }
  return e;
}

export function validateFindings(F) {
  const e = [];
  if (!isObj(F)) return ["findings: debe ser un objeto JSON"];
  if (F.version !== 1) e.push("findings.version: debe ser 1");
  if (!isText(F.run_id)) e.push("findings.run_id: obligatorio");
  if (!Array.isArray(F.findings)) return [...e, "findings.findings: lista (puede estar vacía)"];

  const ids = new Set();
  const prints = new Map();
  F.findings.forEach((f, i) => {
    const p = `findings[${i}]`;
    if (!isObj(f)) return e.push(`${p}: debe ser objeto`);
    const tag = `${p}(${f.id ?? "?"})`;
    if (!FINDING_ID.test(f.id ?? "")) e.push(`${tag}.id: formato AH-01`);
    else if (ids.has(f.id)) e.push(`${tag}.id: duplicado`);
    else ids.add(f.id);
    if (!FINGERPRINT.test(f.fingerprint ?? "")) e.push(`${tag}.fingerprint: 16-64 hex en minúsculas`);
    else if (prints.has(f.fingerprint)) e.push(`${tag}.fingerprint: repetida con ${prints.get(f.fingerprint)}; deduplica por causa raíz`);
    else prints.set(f.fingerprint, f.id);
    for (const k of ["title", "category"]) if (!isText(f[k])) e.push(`${tag}.${k}: obligatorio`);
    if (f.cwe !== undefined && !/^CWE-\d+$/.test(f.cwe)) e.push(`${tag}.cwe: formato CWE-123`);
    if (!isTextArray(f.units) || !f.units.length) e.push(`${tag}.units: al menos una unidad del registro`);
    if (!isObj(f.location) || !isText(f.location.path) || f.location.path.startsWith("/")) e.push(`${tag}.location.path: ruta relativa al target`);

    const st = f.evidence_status;
    if (!EVIDENCE.includes(st)) { e.push(`${tag}.evidence_status: uno de ${EVIDENCE.join(", ")}`); return; }

    if (CONFIRMED.includes(st)) {
      if (!SEVERITY.includes(f.severity)) e.push(`${tag}: ${st} exige severity (${SEVERITY.join(", ")})`);
      if (!isObj(f.boundary) || !BOUNDARY_KEYS.every((k) => isText(f.boundary[k]))) e.push(`${tag}.boundary: exige ${BOUNDARY_KEYS.join(", ")}`);
      if (!isText(f.recommendation)) e.push(`${tag}.recommendation: obligatoria`);
      if (!isText(f.found_by)) e.push(`${tag}.found_by: obligatorio`);
      const ver = Array.isArray(f.verification) ? f.verification : [];
      ver.forEach((v, j) => {
        if (!isObj(v) || !isText(v.reviewer) || !LENS.includes(v.lens) || !VERDICT.includes(v.verdict) || !(isTextArray(v.evidence) && v.evidence.length)) {
          e.push(`${tag}.verification[${j}]: exige reviewer, lens (${LENS.join("/")}), verdict (${VERDICT.join("/")}) y evidence`);
        }
      });
      const reviewers = new Set(ver.filter((v) => isObj(v) && isText(v.reviewer) && v.reviewer !== f.found_by).map((v) => v.reviewer));
      if (!reviewers.size) e.push(`${tag}: ${st} exige al menos un revisor distinto de found_by`);
      if (ver.some((v) => isObj(v) && v.verdict === "refuta")) e.push(`${tag}: un revisor lo refuta; resuelve la defensa o pásalo a PENDIENTE`);
      if (["alta", "crítica"].includes(f.severity) && reviewers.size < 3 && !isText(f.verification_limitation)) {
        e.push(`${tag}: gravedad ${f.severity} exige 3 revisores distintos o verification_limitation`);
      }
      if (st === "REPRODUCIDO" && !(isObj(f.reproduction) && ["environment", "stimulus", "observation"].every((k) => isText(f.reproduction[k])))) {
        e.push(`${tag}.reproduction: REPRODUCIDO exige environment, stimulus y observation`);
      }
    } else if (f.severity !== undefined && f.severity !== null) {
      e.push(`${tag}: ${st} no lleva severity`);
    }
    if (st === "PENDIENTE" && !(isText(f.missing_fact) && isText(f.next_step))) e.push(`${tag}: PENDIENTE exige missing_fact y next_step`);
    if (st === "DESCARTADO") {
      if (!isText(f.refutation)) e.push(`${tag}: DESCARTADO exige refutation con la evidencia`);
      if (f.fix_status !== undefined && f.fix_status !== null) e.push(`${tag}: DESCARTADO no lleva fix_status`);
    }
    if (st === "HARDENING" && !isText(f.recommendation)) e.push(`${tag}: HARDENING exige recommendation`);

    if (f.fix_status !== undefined && f.fix_status !== null) {
      if (!FIX.includes(f.fix_status)) e.push(`${tag}.fix_status: uno de ${FIX.join(", ")}`);
      if (f.fix_status === "CERRADO-REPRODUCIDO" && !(isObj(f.regression) && ["original", "legit_control", "result"].every((k) => isText(f.regression[k])))) {
        e.push(`${tag}: CERRADO-REPRODUCIDO exige regression con original, legit_control y result`);
      }
    }
    if (f.carried_from !== undefined && !(isObj(f.carried_from) && isText(f.carried_from.run) && typeof f.carried_from.source_unchanged === "boolean" && isText(f.carried_from.rechecked_by))) {
      e.push(`${tag}.carried_from: exige run, source_unchanged (booleano) y rechecked_by`);
    }
  });
  return e;
}

export function crossCheck(L, F) {
  const e = [];
  if (!isObj(L) || !isObj(F) || !Array.isArray(L.units) || !Array.isArray(F.findings)) return e;
  if (L.run_id !== F.run_id) e.push(`run_id distinto: ledger '${L.run_id}' vs findings '${F.run_id}'`);
  const units = new Map(L.units.filter(isObj).map((u) => [u.id, u]));
  const findingIds = new Set(F.findings.filter(isObj).map((f) => f.id));
  for (const f of F.findings.filter(isObj)) {
    for (const uid of Array.isArray(f.units) ? f.units : []) {
      const u = units.get(uid);
      if (!u) e.push(`${f.id}: unidad ${uid} no existe en el ledger`);
      else if (["planeado", "excluido", "fuera-de-alcance", "diferido"].includes(u.status)) e.push(`${f.id}: su unidad ${uid} está '${u.status}', no investigada`);
    }
  }
  for (const u of L.units.filter(isObj)) {
    for (const fid of Array.isArray(u.findings) ? u.findings : []) if (!findingIds.has(fid)) e.push(`${u.id}: menciona ${fid}, que no está en findings.json`);
  }
  return e;
}

function load(file) {
  if (!existsSync(file)) return { error: `no existe ${file}` };
  try { return { data: JSON.parse(readFileSync(file, "utf8")) }; }
  catch (err) { return { error: `${file}: JSON inválido (${err.message})` }; }
}

export function validateFiles(ledgerPath, findingsPath) {
  const errors = [];
  const L = load(ledgerPath);
  const F = load(findingsPath);
  if (L.error) errors.push(L.error); else errors.push(...validateLedger(L.data), ...scanSecrets(L.data, "ledger"));
  if (F.error) errors.push(F.error); else errors.push(...validateFindings(F.data), ...scanSecrets(F.data, "findings"));
  if (!L.error && !F.error) errors.push(...crossCheck(L.data, F.data));
  return { errors, ledger: L.data, findings: F.data };
}

function main(argv) {
  let ledger, findings;
  const i = argv.indexOf("--ledger"), j = argv.indexOf("--findings");
  if (i >= 0 && j >= 0) { ledger = argv[i + 1]; findings = argv[j + 1]; }
  else if (argv.length === 1 && !argv[0].startsWith("-")) {
    ledger = join(argv[0], "coverage-ledger.json");
    findings = join(argv[0], "findings.json");
  } else {
    console.error("Uso: node validate-audit.mjs <carpeta-del-reporte>\n     node validate-audit.mjs --ledger <archivo> --findings <archivo>");
    return 2;
  }
  const { errors, ledger: L, findings: F } = validateFiles(resolve(ledger), resolve(findings));
  if (errors.length) {
    console.error(`✗ ${errors.length} problema(s):`);
    for (const err of errors) console.error(`  - ${err}`);
    return 1;
  }
  const units = L.units.length;
  const open = L.units.filter((u) => !["revisado", "excluido", "fuera-de-alcance"].includes(u.status)).length;
  const byState = {};
  for (const f of F.findings) byState[f.evidence_status] = (byState[f.evidence_status] ?? 0) + 1;
  console.log(`✓ Estructura válida. Unidades: ${units} (${open} no revisadas por completo). Run: ${L.run_status}.`);
  console.log(`  Hallazgos: ${F.findings.length} ${JSON.stringify(byState)}`);
  console.log("  Esto valida formato y coherencia, no la calidad técnica de la auditoría.");
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
