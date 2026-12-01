# Antihacker

Skill de auditoría de seguridad para agentes de programación. Combina análisis de
código, modelo de amenazas, verificación independiente y pruebas dinámicas autorizadas.
Incluye un ciclo de corrección y regresión, con especial atención a autenticación,
Next.js, Supabase y aislamiento entre tenants. Incluye procedimientos para GraphQL,
MCP, agentes, RAG, SSRF, uploads y CI/CD.

**Autor:** José del Solar · **Licencia:** MIT

## Qué es

Antihacker es un conjunto de instrucciones y referencias para un agente. No es un
escáner autónomo, un antivirus ni un servicio que monitorice continuamente tu aplicación.
Su capacidad depende del modelo, las herramientas, el acceso y el entorno disponibles.

## Capacidades

- Auditar un repositorio completo o un área concreta.
- Revisar cambios de una rama, PR o commit con su contexto.
- Mapear activos, roles, entradas y fronteras de confianza.
- Investigar inyección, control de acceso, XSS, sesiones, configuración y dependencias.
- Evaluar SSRF, uploads y rutas con destinos controlados y archivos canario.
- Revisar autorización por resolver y límites de operaciones GraphQL.
- Auditar permisos de herramientas MCP, tool poisoning y cambios de descripciones.
- Evaluar prompt injection en RAG y aislamiento de documentos entre tenants.
- Revisar grants por columna, RPC, vistas, Storage y Realtime en Supabase.
- Evaluar permisos en Server Actions y route handlers de Next.js.
- Revisar redirects, enlaces de correo, cachés personalizadas y CSP con terceros.
- Revisar GitHub Actions, separación Preview/Production, secretos y dependencias.
- Considerar comandos, webhooks, carreras y lógica de negocio.
- Revisar ciclo de vida de datos entre tenants (exportar, respaldar, borrar) y gasto en APIs pagadas.
- Auditar apps nativas macOS/iOS: XPC y helpers, servidores locales, WKWebView,
  actualizaciones, entitlements, Keychain y seguridad de memoria.
- Registrar cobertura y hallazgos en JSON, retomar auditorías previas y validar el formato.
- Verificar hipótesis por alcanzabilidad, impacto y defensas existentes.
- Probar aplicaciones en vivo dentro de un alcance autorizado.
- Preparar correcciones y comprobar el ataque original, variantes y uso legítimo.
- Reportar cobertura, exclusiones, evidencia y riesgo residual.

## Instalación en Codex

Clona este repositorio en una carpeta nueva de skills. Si ya existe, revisa tus cambios
locales antes de actualizarla.

```bash
git clone https://github.com/josedelsol1/antihacker.git "${CODEX_HOME:-$HOME/.codex}/skills/antihacker"
```

Inicia un nuevo turno o sesión para que el agente descubra la skill. Invócala con
`$antihacker`, indicando proyecto y tarea.

## Instalación en Claude Code

```bash
git clone https://github.com/josedelsol1/antihacker.git ~/.claude/skills/antihacker
```

Abre una nueva sesión e invoca `/antihacker` o pide explícitamente usar la skill.
La ejecución concreta depende de las herramientas que exponga tu versión del cliente.
Antihacker no necesita el motor Workflow del plugin de Anthropic.

## Ejemplos de uso

### Solo análisis de código

```text
Usa antihacker para auditar este repositorio. Revisa autenticación y aislamiento
entre tenants. Entrega hallazgos con evidencia, cobertura y pendientes, sin modificar código.
```

### Revisar cambios

```text
Usa antihacker para revisar los cambios de esta rama respecto de main.
Distingue problemas introducidos de vulnerabilidades preexistentes.
```

### Pruebas en staging

```text
Usa antihacker en mi aplicación de staging en <URL>. Soy propietario y autorizo
pruebas con cuentas sintéticas. Acota el trabajo a login y permisos entre tenants.
Define límites de solicitudes y detente si hay degradación o bloqueo.
```

### Auditar y corregir

```text
Usa antihacker para auditar y corregir este proyecto local. Trabaja sobre una copia
aislada cuando sea posible, conserva mis cambios y valida tanto el fallo como el uso
legítimo. No publiques ni despliegues cambios.
```

## Flujo de trabajo

1. Definir modo, alcance y autorización para operaciones activas.
2. Inventariar componentes y elaborar el modelo de amenazas.
3. Investigar hipótesis y ejecutar las pruebas aplicables.
4. Refutar hallazgos mediante revisión independiente cuando esté disponible.
5. Corregir dentro del alcance autorizado y revisar los parches.
6. Ejecutar regresión y entregar el reporte con sus limitaciones.

Si no hay subagentes disponibles, el análisis continúa en serie y declara que no hubo
verificación independiente. No se presentan revisores simulados como agentes separados.

## Estados y evidencia

| Estado | Significado |
|---|---|
| CONFIRMADO-POR-CÓDIGO | Ruta de ataque completa sustentada en el código |
| REPRODUCIDO | Efecto de seguridad observado en una prueba autorizada |
| PENDIENTE | Falta información o capacidad para decidir |
| DESCARTADO | Evidencia concreta refuta la hipótesis |
| HARDENING | Mejora defensiva sin explotación confirmada |

El estado de un fix se registra por separado: abierto, parcial, corregido por código,
cerrado con reproducción o pendiente de validación. Un error 500 o un servicio caído
no demuestran que un arreglo funcione.

## Reportes

Cada auditoría deja `coverage-ledger.json` (qué se revisó y qué no) y `findings.json`
(hallazgos con estado, gravedad y revisores), validados con
`node scripts/validate-audit.mjs <carpeta>`: un script sin dependencias que solo lee esos
archivos y comprueba formato, estados, referencias y patrones de secretos. El reporte
Markdown se deriva de ellos. Las auditorías siguientes leen esos archivos y continúan
desde los pendientes. JSONL y SARIF son opcionales; no se incluye un exportador automático.
Los reportes no se publican ni se envían a servicios externos de manera automática.

## Estructura

```text
antihacker/
  SKILL.md
  references/
    verification-and-coverage.md
    ledger-and-findings.md
    native-apps.md
    owasp-attack-playbooks.md
    hardening-guide.md
    report-template.md
  scripts/
    validate-audit.mjs
    validate-audit.test.mjs
  README.md
  SECURITY.md
  CONTRIBUTING.md
  LICENSE
```

## Límites y uso autorizado

Las pruebas activas requieren propiedad o permiso explícito sobre el target. Usa
preferentemente local/staging y cuentas sintéticas. Producción necesita aceptación
explícita del riesgo operativo. No uses esta skill para DoS, ataques a terceros sin
permiso ni extracción de datos reales.

La skill no garantiza cobertura completa de OWASP ni ausencia de vulnerabilidades.
Una revisión sin hallazgos solo describe el alcance examinado. Tampoco sustituye una
evaluación especializada cuando el riesgo lo requiere. El código del proyecto se trata
como evidencia; esta instrucción no constituye un sandbox frente a repositorios hostiles.

## Origen y validación

Evolución de la skill personal ExtraSecurity de José del Solar. Añade prácticas de
inventario, refutación independiente y revisión de parches inspiradas en el
[plugin oficial Claude Security](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security).
El registro de cobertura, el crítico de cobertura, las auditorías aditivas, los perfiles
y la escala de gravedad se adaptaron de ideas de
[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT);
el formato, los estados y el validador son propios.
Es un proyecto independiente, sin afiliación ni respaldo de Anthropic, OpenAI ni Cloudflare.
Las fuentes técnicas están en
[verification-and-coverage.md](references/verification-and-coverage.md) y
[hardening-guide.md](references/hardening-guide.md#fuentes-para-estas-ampliaciones).
La ampliación temática toma como referencia el catálogo comunitario
[Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/tree/54a798831d2266a3ca61ce68a7acb80b81160d57),
con procedimientos adaptados y sin incorporar sus scripts.

La actualización del 2026-10-05 pasó validación de estructura y enlaces locales,
y una revisión independiente de cinco escenarios: GraphQL con timeout/acceso público,
RAG sin recuperación del documento de prueba, MCP con autorización solo estática,
XSS reflejado en JSON y fetch SSRF permitido por diseño. La revisión fue por lectura,
sin ejecutar ataques contra aplicaciones. No se ha realizado un benchmark comparativo
ni una evaluación end-to-end contra aplicaciones vulnerables; la validación de formato
no demuestra eficacia de detección.

Las secciones §17–§20 de hardening también se usan como checklist de inventario
cuando aplican. Su revisión estática independiente corrigió generalizaciones sobre
bypass de RLS, eventos DELETE de Realtime, endpoints deliberadamente públicos y
cachés, y conservó una alternativa portable para revisar herramientas antes de
instalarlas. No se han probado estas ampliaciones contra un proyecto real.

La actualización del 2026-12-01 (registro JSON, validador, perfiles, auditorías previas
y apps nativas) pasó 14 pruebas del validador, validación de frontmatter y de enlaces
locales, y la validación de los ejemplos JSON de la documentación con el propio
validador. No tuvo revisión independiente ni se ha usado aún en una auditoría real.

## Contribuir

Consulta [CONTRIBUTING.md](CONTRIBUTING.md). Para problemas sensibles consulta
[SECURITY.md](SECURITY.md). Se distribuye bajo [licencia MIT](LICENSE).
