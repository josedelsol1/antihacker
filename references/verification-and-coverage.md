# Cobertura y verificación

## Matriz de cobertura

La fuente de verdad es `coverage-ledger.json` (formato y estados en
[ledger-and-findings.md](ledger-and-findings.md)). En el reporte Markdown se muestra
como tabla derivada:

| Unidad | Componente | Frontera | Entrada/rol | Método | Estado | Evidencia o motivo |
|---|---|---|---|---|---|---|
| U-001 | área examinada | activo protegido | origen del input | estático/dinámico | revisado/parcial/pendiente/diferido/excluido | archivos o motivo |

Incluye accesos anónimos, usuario A/B de distintos tenants y administrador cuando
apliquen. No marques una carpeta cubierta por haber listado sus archivos. Las exclusiones
de dependencias vendorizadas, código generado y tests deben ser explícitas; fixtures
pueden contener secretos aunque no sean una superficie ejecutable de producción.

Para cambios registra base y head indicados, archivos locales relevantes y consumidores
afectados. No selecciones una base inventada ni des por revisado el resto del repositorio.

## Amenazas adicionales al catálogo histórico

- SSRF: control de URL, redirects, resolución DNS y acceso a servicios internos.
  Usa un destino controlado de prueba; no consultes metadatos reales de nube ni credenciales.
- Rutas y archivos: canonicalización, traversal, permisos, tamaño/tipo de uploads,
  extracción de archivos y acceso posterior. Usa archivos canario sin datos sensibles.
- Comandos y plantillas: entrada hasta ejecución, quoting, selección de intérprete,
  expresiones y renderizado servidor. Demuestra con un marcador inocuo en entorno aislado.
- Lógica de negocio: estados, precios calculados en servidor, cupones, límites,
  idempotencia y privilegios. No realices cobros reales ni operaciones irreversibles.
- Carreras: operaciones críticas y atomicidad. Simula concurrencia pequeña solo en
  entorno de prueba; sin stress ni saturación.
- Webhooks/OAuth: firma, expiración, replay, audiencia, issuer, state, redirect URI y
  vinculación de cuentas; usa eventos y cuentas de prueba.
- Integridad y dependencias: procedencia, lockfiles, pasos de CI y configuración de
  privilegios. Un advisory de dependencia necesita contexto de uso para estimar impacto.
  Ver hardening §20.
- Supabase más allá de RLS: grants por columna, funciones `security definer` expuestas
  por RPC, vistas sin `security_invoker`, buckets de Storage y canales Realtime.
  Ver hardening §17.
- Next.js: cada Server Action y route handler como endpoint público con su propio
  control de sesión, rol y pertenencia; el middleware no basta. Ver hardening §18.
- Redirects y caché: parámetros de retorno tras auth, URLs de correos construidas desde
  `Host`, respuestas personalizadas cacheadas por CDN/ISR y framing. Ver hardening §19.
- Ciclo de vida de datos multi-tenant: exportaciones, reportes, búsqueda, respaldos,
  restauraciones, migraciones y borrado (¿la baja revoca accesos, sesiones, links
  firmados y copias?). Un dato borrado que sigue en un export o en Storage es hallazgo.
- Agotamiento de recursos compartidos: cuotas por tenant, colas, workers, límites de
  subida y gasto en APIs pagadas (LLM, SMS, correo) disparable por un usuario o anónimo.
  Revisar en código; no medir contra un servicio compartido.
- Apps nativas, helpers y servicios locales: ver [native-apps.md](native-apps.md).

## Interpretación de herramientas y controles

Registra por prueba: hipótesis, permiso esperado, control legítimo, estímulo, ejecución,
observación y conclusión. Conserva errores separados de hallazgos: dependencia ausente,
timeout, fallo de transporte, salida inválida o retorno no exitoso son PENDIENTE.
Un reporte vacío solo significa cero hallazgos si las pruebas previstas se ejecutaron
con cobertura suficiente; nunca convierte fallos de ejecución en aprobación.

Comprueba efectos y postcondiciones cuando el resultado importa: un comando de contención,
borrado o cambio de política no tuvo éxito solo porque fue invocado. Registra retorno,
evidencia observable y verificación pendiente. No repitas acciones fallidas fuera del
presupuesto o del alcance. Revisa TLS y redirects sin enviar credenciales a otro origen.

Para MCP/RAG registra componente, fuente no confiable, identidad, permiso de herramienta,
revisión de descripción/modelo y trazas disponibles. Distingue intento bloqueado, acción
consumada y resultado desconocido. El criterio es una política concreta violada; no un
keyword, puntaje de detector o respuesta extraña. Variaciones de modelo pueden requerir
repeticiones acotadas; declara la muestra y no extrapoles inmunidad universal.

## Tres lentes de refutación

1. **Alcanzabilidad**: quién controla la entrada y cómo llega a la operación sensible.
2. **Impacto**: qué gana ese actor por encima de sus permisos, datos y alcance afectados.
3. **Defensas**: controles efectivos de framework, middleware, tipos, autorización o BD.

Cada revisor entrega lente, veredicto, evidencia archivo/línea, precondiciones, defensas
leídas, severidad sustentada y dudas. No inventes una protección porque el framework
probablemente la implemente. No aceptes comentarios como demostración de seguridad.
Los veredictos no se deciden por mayoría sin evidencia: cualquier defensa concreta
contradictoria debe resolverse antes de confirmar. Documenta desacuerdos y limitaciones.

## Estados de evidencia

- CONFIRMADO-POR-CÓDIGO: ruta completa demostrada estáticamente con ubicaciones.
- REPRODUCIDO: efecto observado mediante prueba autorizada, con controles adecuados.
- PENDIENTE: falta información, tiempo, acceso o capacidad para decidir.
- DESCARTADO: evidencia concreta refuta la hipótesis; registra cuál.
- HARDENING: mejora de defensa sin ruta de explotación confirmada.

Estos estados son distintos de severidad y estado del fix. No descartar por falta de
reproducción ni convertir una recomendación en vulnerabilidad crítica.
Solo CONFIRMADO-POR-CÓDIGO y REPRODUCIDO llevan severidad, según la escala de
[ledger-and-findings.md](ledger-and-findings.md#gravedad); declara precondiciones. Si
publicas una puntuación CVSS, usa una versión explícita y vector válido; no inventes
precisión numérica. La revisión puede bajar severidad; subirla exige nueva evidencia.

## Identidad y datos sensibles

ID estable: hash de categoría/CWE, ruta relativa, símbolo y causa raíz normalizada;
excluye secretos y números de línea para tolerar desplazamientos. Declara que renombres
o cambios de causa pueden requerir reconciliación manual. No calcules el hash del secreto.
Para credenciales registra tipo, ubicación y exposición, nunca el valor ni la línea cruda.
Redacta Authorization, Cookie, Set-Cookie, tokens, contraseñas y PII en capturas y requests.

Guarda el reporte en `ANTIHACKER-REPORT-<timestamp>-<id>/` siguiendo la sección Entrega
de SKILL.md: fuera de cualquier checkout Git por defecto, con directorio 0700 y archivos
0600. Dentro del target, exige `.gitignore` propio con `*`, comprobación positiva de
`git check-ignore` y ausencia de archivos rastreados mediante `git ls-files` antes de
escribir evidencia. Si no se cumplen, usa un destino externo. No envíes hallazgos
a servicios externos ni los publiques por el hecho de disponer de una integración.

## Procedencia

Diseño adaptado, no copia del runtime de Anthropic: inventario, verificación adversarial,
revisión de parches y seguimiento de revisión. Fuentes consultadas el 2026-09-12:
- https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/README.md
- https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/agents/scan-verifier.md
- https://supabase.com/docs/guides/auth/server-side/advanced-guide
- https://supabase.com/docs/guides/auth/sessions


## Mantenimiento y validación de esta skill

Al modificar la skill, reutiliza sus referencias y conserva carga por categoría.
Valida frontmatter con el validador de skills disponible, comprueba enlaces locales y
anchors de los índices, y revisa que entrypoint/playbooks/hardening compartan límites
compatibles. No presentes esos controles estructurales como prueba de calidad técnica.

Para cambios de criterio, evalúa solicitudes realistas en una copia aislada, sin targets
activos ni secretos: prueba incompleta, resultado positivo con defensa existente y un
control legítimo. Un revisor independiente debe interpretar los casos sin recibir el
veredicto esperado. Ajusta solo lo sustentado por el comportamiento observado. Si no
hay revisor disponible, registra la limitación. No añadas un runtime o scanner por defecto.
El único script es `scripts/validate-audit.mjs`, validador estructural sin dependencias
que solo lee los dos JSON del reporte; al cambiar formatos, actualiza también
`scripts/validate-audit.test.mjs` y ejecuta `node --test scripts/validate-audit.test.mjs`.
