// Pruebas del validador. Ejecutar: node --test scripts/validate-audit.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { validateLedger, validateFindings, crossCheck, scanSecrets } from "./validate-audit.mjs";

function ledger() {
  return {
    version: 1,
    run_id: "r1",
    target: "/tmp/proyecto",
    revision: { commit: "abc1234", dirty: false },
    profile: "estándar",
    scope: { kind: "completo", paths: [], base: null, head: null },
    budget: { max_agents: 20, used_agents: 9 },
    prior_runs: [],
    top_level_dirs: ["app", "tests"],
    units: [
      { id: "U-001", component: "app/api/members", surface: "POST", boundary: "tenant", attack_classes: ["idor"], method: "estático", status: "revisado", owner: "hunter-01", evidence: ["app/api/members/route.ts:40-88"], reason: null, findings: ["AH-01"] },
      { id: "U-002", component: "app/login", surface: "form", boundary: "anónimo→usuario", attack_classes: ["auth"], method: "ambos", status: "pendiente", owner: null, evidence: [], reason: "falta staging", findings: ["AH-02"] },
      { id: "U-003", component: "tests", surface: "fixtures", boundary: "n/a", attack_classes: ["secretos"], method: "estático", status: "excluido", owner: null, evidence: [], reason: "solo tests, pase de secretos hecho" },
    ],
    critic_passes: [{ wave: 1, result: "con-huecos", new_units: ["U-002"] }, { wave: 2, result: "limpio", new_units: [] }],
    run_status: "completo",
    incomplete_reason: null,
  };
}

function findings() {
  return {
    version: 1,
    run_id: "r1",
    findings: [
      {
        id: "AH-01", fingerprint: "3f9a1c2e4b5d6a7f", title: "Edición entre tenants", category: "Broken Access Control", cwe: "CWE-639",
        evidence_status: "CONFIRMADO-POR-CÓDIGO", severity: "alta", units: ["U-001"],
        location: { path: "app/api/members/route.ts", symbol: "POST", lines: "52-61" },
        boundary: { actor: "usuario tenant A", input: "member_id", control: "pertenencia", crossed: "tenant", affected: "tenant B", result: "UPDATE sin filtro" },
        found_by: "hunter-01",
        verification: [{ reviewer: "rev-02", lens: "alcanzabilidad", verdict: "sostiene", evidence: ["app/api/members/route.ts:52"] }],
        verification_limitation: "Un solo revisor disponible.",
        recommendation: "Filtrar por tenant_id de la sesión.", fix_status: "ABIERTO",
      },
      {
        id: "AH-02", fingerprint: "aaaabbbbccccdddd", title: "Posible enumeración de usuarios", category: "Autenticación",
        evidence_status: "PENDIENTE", units: ["U-002"], location: { path: "app/login/page.tsx" },
        missing_fact: "Mensaje real de Supabase Auth en staging", next_step: "Probar con dos cuentas sintéticas en staging",
      },
    ],
  };
}

test("un reporte coherente pasa", () => {
  assert.deepEqual(validateLedger(ledger()), []);
  assert.deepEqual(validateFindings(findings()), []);
  assert.deepEqual(crossCheck(ledger(), findings()), []);
  assert.deepEqual(scanSecrets(findings(), "findings"), []);
});

test("completo con unidades abiertas o crítico sucio falla; rápido acepta una pasada", () => {
  const L = ledger();
  L.units[1].status = "planeado";
  assert.ok(validateLedger(L).some((m) => m.includes("sin cerrar")));
  const L2 = ledger();
  L2.critic_passes.pop();
  assert.ok(validateLedger(L2).some((m) => m.includes("'limpio'")));
  const L3 = ledger();
  L3.profile = "rápido";
  L3.critic_passes = [{ wave: 1, result: "con-huecos", new_units: [] }];
  assert.deepEqual(validateLedger(L3), []);
});

test("carpeta de primer nivel sin unidad falla solo en barrido completo", () => {
  const L = ledger();
  L.top_level_dirs.push("supabase");
  assert.ok(validateLedger(L).some((m) => m.includes("'supabase'")));
  L.scope = { kind: "área", paths: ["app"] };
  assert.ok(!validateLedger(L).some((m) => m.includes("'supabase'")));
});

test("revisado sin evidencia y excluido sin motivo fallan", () => {
  const L = ledger();
  L.units[0].evidence = [];
  L.units[2].reason = "";
  const errs = validateLedger(L);
  assert.ok(errs.some((m) => m.includes("exige evidence")));
  assert.ok(errs.some((m) => m.includes("exige reason")));
});

test("dirty sin huellas, cambios sin base/head y presupuesto excedido fallan", () => {
  const L = ledger();
  L.revision.dirty = true;
  L.scope = { kind: "cambios", base: "main", head: null };
  L.budget.used_agents = 30;
  const errs = validateLedger(L);
  assert.ok(errs.some((m) => m.includes("fingerprints")));
  assert.ok(errs.some((m) => m.includes("base y head")));
  assert.ok(errs.some((m) => m.includes("presupuesto excedido")));
});

test("incompleto exige motivo", () => {
  const L = ledger();
  L.run_status = "incompleto";
  assert.ok(validateLedger(L).some((m) => m.includes("incomplete_reason")));
});

test("PENDIENTE con gravedad falla; confirmado sin gravedad falla", () => {
  const F = findings();
  F.findings[1].severity = "media";
  delete F.findings[0].severity;
  const errs = validateFindings(F);
  assert.ok(errs.some((m) => m.includes("PENDIENTE no lleva severity")));
  assert.ok(errs.some((m) => m.includes("exige severity")));
});

test("confirmado sin revisor independiente o con refutación falla", () => {
  const F = findings();
  F.findings[0].verification[0].reviewer = "hunter-01";
  assert.ok(validateFindings(F).some((m) => m.includes("revisor distinto")));
  const F2 = findings();
  F2.findings[0].verification.push({ reviewer: "rev-03", lens: "defensas", verdict: "refuta", evidence: ["middleware.ts:10"] });
  assert.ok(validateFindings(F2).some((m) => m.includes("lo refuta")));
});

test("alta sin 3 revisores ni limitación falla; con 3 pasa", () => {
  const F = findings();
  delete F.findings[0].verification_limitation;
  assert.ok(validateFindings(F).some((m) => m.includes("3 revisores")));
  F.findings[0].verification.push(
    { reviewer: "rev-03", lens: "impacto", verdict: "sostiene", evidence: ["x.ts:1"] },
    { reviewer: "rev-04", lens: "defensas", verdict: "duda", evidence: ["y.ts:2"] },
  );
  assert.deepEqual(validateFindings(F), []);
});

test("REPRODUCIDO exige reproducción; CERRADO-REPRODUCIDO exige regresión", () => {
  const F = findings();
  F.findings[0].evidence_status = "REPRODUCIDO";
  F.findings[0].fix_status = "CERRADO-REPRODUCIDO";
  const errs = validateFindings(F);
  assert.ok(errs.some((m) => m.includes("environment, stimulus")));
  assert.ok(errs.some((m) => m.includes("regression")));
});

test("huellas duplicadas, IDs malos y rutas absolutas fallan", () => {
  const F = findings();
  F.findings[1].fingerprint = F.findings[0].fingerprint;
  F.findings[1].id = "ah-2";
  F.findings[1].location.path = "/etc/passwd";
  const errs = validateFindings(F);
  assert.ok(errs.some((m) => m.includes("repetida")));
  assert.ok(errs.some((m) => m.includes("formato AH-01")));
  assert.ok(errs.some((m) => m.includes("ruta relativa")));
});

test("referencias cruzadas rotas fallan", () => {
  const L = ledger();
  const F = findings();
  F.findings[0].units = ["U-999"];
  L.units[0].findings = ["AH-77"];
  L.units[1].status = "diferido";
  F.run_id = "otro";
  const errs = crossCheck(L, F);
  assert.ok(errs.some((m) => m.includes("U-999")));
  assert.ok(errs.some((m) => m.includes("AH-77")));
  assert.ok(errs.some((m) => m.includes("no investigada")));
  assert.ok(errs.some((m) => m.includes("run_id distinto")));
});

test("detecta secretos comunes y no marca descripciones redactadas", () => {
  const fake = {
    a: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
    b: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl",
    c: "AKIAABCDEFGHIJKLMNOP",
  };
  assert.equal(scanSecrets(fake, "x").length, 3);
  assert.deepEqual(scanSecrets({ ok: "tipo: JWT de servicio en .env.local (valor redactado)" }, "x"), []);
});

test("entradas que no son objeto no revientan", () => {
  assert.ok(validateLedger(null).length > 0);
  assert.ok(validateFindings([]).length > 0);
  const F = findings();
  F.findings.push(42);
  assert.ok(validateFindings(F).some((m) => m.includes("debe ser objeto")));
  assert.deepEqual(crossCheck(null, F), []);
  const L = ledger();
  L.units.push(null);
  assert.ok(validateLedger(L).some((m) => m.includes("debe ser objeto")));
});
