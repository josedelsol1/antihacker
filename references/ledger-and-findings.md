# Registro de cobertura y hallazgos

Dos archivos JSON acompañan al reporte Markdown y son su fuente de verdad:
`coverage-ledger.json` (qué se revisó y qué no) y `findings.json` (qué se encontró).
El agente coordinador es el único que los escribe; los subagentes devuelven resultados
y el coordinador los incorpora. El reporte se deriva de ambos y nunca los contradice.

Valídalos con `node <skill>/scripts/validate-audit.mjs <carpeta-del-reporte>` después
de crear el registro, después de cada ola y antes de entregar. El validador revisa
estructura, estados, referencias cruzadas y patrones de secretos; no juzga si un
hallazgo es correcto ni si la cobertura fue suficiente.

## Perfiles y presupuesto

Elige el perfil por tamaño y riesgo del target o por lo que pida el usuario, y
declara en el reporte qué significa. Por defecto `estándar`.

- **rápido**: unidades gruesas (superficie × frontera × clase de ataque), una ola de
  investigación y una pasada del crítico de cobertura. Lo que el crítico descubra queda
  `diferido`; no lances otra ola. Un revisor por candidato. Siempre es cobertura parcial.
- **estándar**: unidades por componente y frontera; olas hasta que el crítico de
  cobertura devuelva una pasada limpia; revisores según §3 de SKILL.md.
- **profundo**: unidades por componente y modo de ciclo de vida (alta, uso, exportación,
  borrado, restauración); validación del candidato y verificación final del registro con
  agentes distintos; las unidades heredadas de una auditoría previa reciben otra pasada.

El perfil cambia amplitud y redundancia, nunca el estándar de evidencia.

Si el usuario fija un presupuesto, regístralo como número máximo de invocaciones de
agentes. Antes de investigar reserva: una pasada del crítico por ola (más una final en
estándar/profundo) y revisores para los candidatos (en duda, 30 % del saldo). Asigna
investigadores por prioridad solo con lo que queda. Si el presupuesto no alcanza para
validar todos los candidatos, detente, valida en orden de prioridad y cierra con
`run_status: "incompleto"` y su motivo. Nunca excedas en silencio un presupuesto fijado.

## Unidades de cobertura

Una unidad es una asignación concreta: componente + superficie + frontera + clases
de ataque. Siembra las unidades desde el inventario del §1 antes de investigar.

Estados de unidad:

| Estado | Uso |
|---|---|
| `planeado` | Sembrada, sin agente aún |
| `asignado` | Un agente la está investigando |
| `revisado` | Investigada con evidencia (archivos/líneas o pruebas) |
| `parcial` | Investigada en parte; `reason` dice qué faltó |
| `pendiente` | Bloqueada por un dato o capacidad; `reason` dice cuál |
| `diferido` | No se investigó por presupuesto o perfil; `reason` |
| `excluido` | Vendorizado, generado, tests, etc.; `reason` |
| `fuera-de-alcance` | Fuera del alcance pedido; `reason`. Nunca equivale a revisado |

En un barrido completo, cada carpeta de primer nivel listada en `top_level_dirs` debe
aparecer como prefijo del `component` de alguna unidad, aunque sea `excluido`.

## Crítico de cobertura

Tras cada ola, un agente que no investigó esa ola lee el inventario, el registro y los
resultados, y busca huecos: superficies sin unidad, fronteras omitidas, clases de ataque
no probadas en una unidad `revisado`, y unidades marcadas revisadas sin evidencia real.
Devuelve unidades nuevas o reasignaciones. Registra cada pasada en `critic_passes` con
`result: "limpio"` o `"con-huecos"` y los IDs creados. La cobertura es completa para el
perfil solo cuando la última pasada es limpia (en `rápido`, cuando existe una pasada).
Si no hay subagentes, el coordinador hace la pasada en serie y lo declara.

## Auditorías previas

Si hay reportes anteriores del mismo target, lee sus `coverage-ledger.json` y
`findings.json` antes de planear:

1. Compara el código actual con cada hallazgo y unidad. Que el commit sea distinto no
   dice qué cambió; que sea igual no basta si hay cambios locales.
2. Un hallazgo confirmado cuyo código relevante no cambió se hereda con su ID y huella,
   se excluye de la búsqueda de los investigadores (solo esa causa raíz) y vuelve a pasar
   por un revisor actual. Registra `carried_from`.
3. Si su código cambió, crea una unidad de revalidación; sigue confirmado solo si la
   revisión actual lo sostiene. Si ya no existe la ruta, márcalo con su fix_status real.
4. Los PENDIENTE, diferidos, parciales y fuera de alcance anteriores son trabajo actual,
   no cobertura. Un DESCARTADO previo solo evita repetir esa hipótesis exacta.
5. Una pasada `rápido` o acotada anterior no implica que el resto esté bien.

Si no hay auditoría previa, dilo en el resumen de cobertura.

## Gravedad

Solo CONFIRMADO-POR-CÓDIGO y REPRODUCIDO llevan gravedad. PENDIENTE, DESCARTADO y
HARDENING no la llevan: un pendiente es una hipótesis bloqueada por un dato concreto,
no un hallazgo de baja confianza. La gravedad no puede superar el impacto demostrado.

- **crítica**: actor no autenticado obtiene ejecución de código, acceso total a la base
  de datos o toma de cuentas arbitrarias.
- **alta**: un actor derrota por completo un control explícito con consecuencias reales:
  bypass de autenticación, lectura/escritura entre tenants, XSS almacenado que afecta a
  otros usuarios, ejecución de código autenticada, o detener un servicio compartido.
- **media**: violación real de frontera con radio acotado, precondiciones poco comunes o
  efecto limitado a pocos recursos.
- **baja**: divulgación de datos internos no secretos o efecto que exige mucho esfuerzo
  para poca ganancia.
- **informativa**: observación confirmada de impacto mínimo, útil como pieza de otra cadena.

Discriminador alta/media: ¿el resultado derrota por completo un control explícito sobre
una acción con consecuencias, o solo lo debilita? Si no puedes nombrar el daño concreto,
la gravedad es menor de lo que parece. Afectarse a uno mismo, o usar la autoridad que el
propio usuario ya tiene, no cruza frontera.

## Formato de coverage-ledger.json

```json
{
  "version": 1,
  "run_id": "2026-12-01-ejemplo-a1",
  "target": "/ruta/absoluta/del/proyecto",
  "revision": { "commit": "abc1234", "dirty": true, "fingerprints": { "app/x.ts": "sha256:..." } },
  "profile": "estándar",
  "scope": { "kind": "área", "paths": ["app/api"], "base": null, "head": null },
  "budget": { "max_agents": 40, "used_agents": 12 },
  "prior_runs": ["/ruta/ANTIHACKER-REPORT-2026-10-05-x/"],
  "top_level_dirs": [],
  "units": [
    {
      "id": "U-001",
      "component": "app/api/members",
      "surface": "route handler POST",
      "boundary": "tenant",
      "attack_classes": ["idor", "mass-assignment"],
      "method": "estático",
      "status": "revisado",
      "owner": "hunter-01",
      "evidence": ["app/api/members/route.ts:40-88"],
      "reason": null,
      "findings": ["AH-01"]
    }
  ],
  "critic_passes": [{ "wave": 1, "result": "con-huecos", "new_units": [] }],
  "run_status": "en-curso",
  "incomplete_reason": null
}
```

- `profile`: `rápido` | `estándar` | `profundo`. `scope.kind`: `completo` | `área` | `cambios`
  (`área` exige `paths`; `cambios` exige `base` y `head`; `completo` exige `top_level_dirs`
  con todas las carpetas de primer nivel). `budget` puede ser `null`.
- `new_units` de una pasada del crítico solo nombra unidades que ya existen en `units`.
- `method`: `estático` | `dinámico` | `ambos`.
- `run_status`: `en-curso` | `completo` | `incompleto` (este último exige `incomplete_reason`).
- `completo` exige: ninguna unidad `planeado` o `asignado`, y la pasada final del crítico
  según el perfil.

## Formato de findings.json

```json
{
  "version": 1,
  "run_id": "2026-12-01-ejemplo-a1",
  "findings": [
    {
      "id": "AH-01",
      "fingerprint": "3f9a1c2e4b5d6a7f",
      "title": "Un usuario puede editar miembros de otro tenant",
      "category": "Broken Access Control",
      "cwe": "CWE-639",
      "evidence_status": "CONFIRMADO-POR-CÓDIGO",
      "severity": "alta",
      "units": ["U-001"],
      "location": { "path": "app/api/members/route.ts", "symbol": "POST", "lines": "52-61" },
      "boundary": {
        "actor": "usuario autenticado del tenant A",
        "input": "member_id en el body",
        "control": "pertenencia del socio al tenant de la sesión",
        "crossed": "aislamiento entre tenants",
        "affected": "socios del tenant B",
        "result": "UPDATE sin filtro tenant_id con service role"
      },
      "found_by": "hunter-01",
      "verification": [
        { "reviewer": "rev-02", "lens": "alcanzabilidad", "verdict": "sostiene", "evidence": ["app/api/members/route.ts:52"] }
      ],
      "verification_limitation": "Solo un revisor disponible; alta requiere tres.",
      "recommendation": "Filtrar por tenant_id de la sesión en el UPDATE y añadir test A/B.",
      "fix_status": "ABIERTO"
    }
  ]
}
```

Campos por estado de evidencia:

| Estado | Exige | Prohíbe |
|---|---|---|
| CONFIRMADO-POR-CÓDIGO | `severity`, `boundary` completo, `verification` con revisor ≠ `found_by`, `recommendation` | — |
| REPRODUCIDO | lo anterior + `reproduction` (`environment`, `stimulus`, `observation`) | — |
| PENDIENTE | `missing_fact`, `next_step` | `severity` |
| DESCARTADO | `refutation` con la evidencia que la refuta | `severity`, `fix_status` |
| HARDENING | `recommendation` | `severity` |

- `lens`: `alcanzabilidad` | `impacto` | `defensas`. `verdict`: `sostiene` | `refuta` | `duda`.
- Un confirmado con algún `refuta` es inválido: resuelve la defensa contradictoria y
  quita ese veredicto con nueva evidencia, o pasa el hallazgo a PENDIENTE.
- Gravedad alta o crítica: tres revisores distintos, o `verification_limitation` explicando
  por qué no los hubo.
- `fix_status`: `ABIERTO` | `PARCIAL` | `CORREGIDO-POR-CÓDIGO` | `CERRADO-REPRODUCIDO` |
  `PENDIENTE-DE-VALIDACIÓN`. `CERRADO-REPRODUCIDO` exige `regression` con `original`,
  `legit_control` y `result`.
- `fingerprint`: hash corto (16+ hex) de categoría, ruta relativa, símbolo y causa raíz
  normalizada; sin líneas ni secretos. Se conserva entre auditorías.
- `carried_from` (opcional): `{ "run": "...", "source_unchanged": true, "rechecked_by": "rev-03" }`.
- Ningún campo contiene valores de secretos, tokens, cookies ni PII; el validador rechaza
  los patrones más comunes, pero no sustituye la redacción manual.

## Procedencia

Adaptado de las ideas de registro de cobertura, críticos de cobertura, auditorías
aditivas, perfiles con presupuesto y anclas de gravedad de
[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(MIT, commit c1c8a8c, revisado el 2026-12-01). Formato, estados y validador son propios.
