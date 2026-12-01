# Reporte de seguridad

## Metadatos

- Target y raíz absoluta; modo: código/cambios/dinámico/corrección.
- Fecha, autorización, entorno y límites operativos cuando haya pruebas activas.
- Commit/base/head y huellas de archivos locales relevantes; sin secretos.
- Perfil (rápido/estándar/profundo), presupuesto y agentes usados, pasadas del crítico
  de cobertura y estado final (`completo` o `incompleto` con motivo).
- Auditorías previas leídas y qué se heredó o revalidó; si no había, decirlo.
- Herramientas usadas, verificación independiente real y resultado del validador.
- Para MCP/RAG: versión/modelo/configuración relevante, identidad/tenant, permisos de
  herramientas y revisión de descripciones/corpus; sin configuraciones que expongan secretos.

## Resumen

Hallazgos por severidad, reproducidos, confirmados por código y pendientes por separado.
Evita afirmar seguridad absoluta. Explica consecuencias prácticas y limitaciones.

## Cobertura

Inserta la matriz de verification-and-coverage.md, con todas las exclusiones y razones.

## Hallazgo

- ID estable, título, categoría/CWE si está sustentada.
- Severidad y justificación por impacto/explotabilidad; confianza y limitaciones.
- Estado de evidencia: REPRODUCIDO / CONFIRMADO-POR-CÓDIGO / PENDIENTE / DESCARTADO / HARDENING.
- Ruta, símbolo y líneas actuales; entrada controlada, operación sensible y fronteras.
- Atacante, permisos iniciales, precondiciones, ganancia y defensas revisadas.
- Evidencia de código y/o petición/respuesta redactadas; comandos solo si se ejecutaron.
- Verificación: revisor/lente, veredicto y ubicaciones; desacuerdos resueltos o pendientes.
- Causa raíz, rutas afectadas y recomendación.
- Fix: archivos, cambios de comportamiento previstos y revisión independiente disponible.
- Regresión: ataque original, variantes, control legítimo, pruebas ejecutadas y resultado.
- Ejecución: retorno/errores, observación correlacionada y postcondición verificada;
  distingue intento bloqueado, acción consumada y efecto desconocido.
- Estado del fix: ABIERTO / PARCIAL / CORREGIDO-POR-CÓDIGO / CERRADO-REPRODUCIDO / PENDIENTE-DE-VALIDACIÓN.

## Pendientes y riesgo residual

Conserva pendientes con la evidencia faltante y siguiente paso concreto. Guarda los
descartados en un registro separado con el motivo para evitar volver a investigarlos.
Documenta datos sintéticos creados y limpieza pendiente. No copies secretos.

## Archivos de la carpeta

- `REPORT.md`: este reporte, derivado de los JSON.
- `coverage-ledger.json` y `findings.json`: formato en ledger-and-findings.md, validados
  con `scripts/validate-audit.mjs`. La gravedad del reporte es la de `findings.json`.

## Exportación opcional

Si el usuario necesita automatización, genera JSONL con un objeto por hallazgo y campos
`id`, `title`, `category`, `severity`, `evidence_status`, `fix_status`, `location`,
`preconditions`, `evidence`, `verification`, `recommendation`, `regression` y `revision`.
No mezcles una confianza declarada con número de revisores realmente ejecutados.

Para SARIF 2.1.0 utiliza un generador disponible y valida el esquema antes de declarar
compatibilidad. Usa `ruleId` por categoría, URI relativa y línea en locations; conserva
ID estable en partialFingerprints, severidad/estados/revisión en properties. Exporta
confirmados como resultados y pendientes por separado; no publiques automáticamente.
