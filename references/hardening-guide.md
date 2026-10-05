# Guía de hardening — Blue Team

Patrón de código seguro por categoría. Arregla la **causa raíz**, no el síntoma puntual.
Ejemplos multi-stack; adapta al del proyecto. Cada fix debe cerrar el ataque
correspondiente del playbook y no romper funcionalidad.

## Tabla de contenidos
1. [Inyección SQL / NoSQL](#1-inyección-sql--nosql)
2. [Autenticación robusta](#2-autenticación-robusta)
3. [Arquitectura de tokens del login moderno](#3-arquitectura-de-tokens-del-login-moderno)
4. [Control de acceso & RLS](#4-control-de-acceso--rls)
5. [XSS](#5-xss)
6. [Datos sensibles](#6-datos-sensibles)
7. [Configuración segura](#7-configuración-segura)
8. [XXE](#8-xxe)
9. [Deserialización](#9-deserialización)
10. [Dependencias](#10-dependencias)
11. [Logging & monitoreo](#11-logging--monitoreo)
12. [SSRF](#12-ssrf)
13. [Uploads y rutas](#13-uploads-y-rutas)
14. [GraphQL](#14-graphql)
15. [MCP y agentes](#15-mcp-y-agentes)
16. [RAG y prompt injection](#16-rag-y-prompt-injection)
17. [Supabase: columnas, funciones, vistas y Storage](#17-supabase-columnas-funciones-vistas-y-storage)
18. [Next.js: autorización en el servidor](#18-nextjs-autorización-en-el-servidor)
19. [Redirects y caché](#19-redirects-y-caché)
20. [CI/CD y cadena de suministro](#20-cicd-y-cadena-de-suministro)

---

## 1. Inyección SQL / NoSQL

**Causa raíz**: concatenar input del usuario en la consulta. **Fix**: consultas
parametrizadas / prepared statements, *siempre*, en todos los puntos.

```js
// ❌ vulnerable
db.query(`SELECT * FROM users WHERE username = '${username}'`);
// ✅ parametrizado
db.query('SELECT * FROM users WHERE username = $1', [username]);
```
```csharp
// ✅ .NET
cmd.CommandText = "SELECT * FROM users WHERE username = @u";
cmd.Parameters.AddWithValue("@u", username);
```
- **Supabase/PostgREST**: usa el query builder (`.eq()`, `.select()`), no SQL crudo. Si usas
  `rpc` con SQL dinámico, parametriza dentro de la función y valida tipos.
- **NoSQL/Mongo**: valida que los campos sean del tipo esperado (rechaza objetos donde
  esperas strings), así `{"$ne":null}` no pasa. Usa un validador de esquema (zod/joi).
- Defensa en profundidad: valida y tipa el input en el borde (allow-list), pero la
  parametrización es la que cierra el agujero — no confíes solo en el sanitizado.

## 2. Autenticación robusta

- **Hash de contraseñas** con bcrypt/argon2/scrypt (nunca MD5/SHA plano, nunca texto claro).
- **Política de contraseñas**: longitud mínima razonable, rechaza las del top de brechas.
  Mejor aún: fomenta gestor de contraseñas y passphrases largas en vez de reglas de símbolos.
- **Rate limiting** en login y endpoints sensibles (por IP + por cuenta). Backoff
  exponencial o bloqueo temporal tras N fallos. En Next.js: middleware + store (Upstash/
  Redis). Supabase Auth ya trae rate limiting configurable.
- **MFA / autenticación multifactor** para cuentas sensibles (admin). Supabase Auth soporta
  TOTP.
- **Mensajes de error genéricos**: "credenciales inválidas" igual para usuario inexistente y
  password mala — no permitas enumeración.
- **Invalidar sesión en logout** de verdad (revocar el refresh token del lado servidor, no
  solo borrar del cliente).
- **Reset de contraseña**: token aleatorio de un solo uso, con expiración corta, invalidado
  al usarse.

## 3. Arquitectura de tokens del login moderno

Adapta la sesión al modelo de amenazas y al proveedor; no impongas una duración universal
ni migres almacenamiento como arreglo automático.

- En una arquitectura backend-for-frontend, cookies HttpOnly + Secure y SameSite apropiado
  pueden reducir la lectura de tokens por JavaScript; protege también contra CSRF.
- HttpOnly no elimina XSS ni impide que un script malicioso realice acciones autenticadas.
- Un token accesible a JavaScript es una exposición a valorar; no demuestra por sí solo
  una ruta de robo explotable ni determina automáticamente severidad alta.
- Limita duración y privilegios según el riesgo. Distingue revocar refresh/sesión de
  invalidar JWT ya emitidos; acciones sensibles pueden requerir comprobar revocación.
- Evalúa rotación, replay y expiración con las excepciones documentadas del proveedor.

**Supabase:** @supabase/ssr utiliza cookies pero no garantiza HttpOnly. El cliente de
navegador suele necesitar leer y renovar los tokens. Un diseño HttpOnly requiere que
el servidor gestione la sesión y las operaciones correspondientes; no basta cambiar
una opción. Supabase permite excepciones de reutilización de refresh y un access token
puede seguir válido hasta expirar después del logout. Verifica configuración y versión
antes de declarar un fallo o reimplementar Auth.

Fuentes: https://supabase.com/docs/guides/auth/server-side/advanced-guide y
https://supabase.com/docs/guides/auth/sessions

## 4. Control de acceso & RLS

**Causa raíz**: confiar en el cliente / no verificar permisos en el servidor. **Deny by
default.**

- **Verifica autorización en el servidor, en cada endpoint**, no solo escondas botones en la
  UI. Comprueba que el usuario autenticado es dueño del recurso o tiene el rol requerido —
  para GET *y* para POST/PUT/DELETE.
- **IDOR**: nunca uses un id del cliente sin comprobar pertenencia. `WHERE id = $1 AND
  owner_id = $currentUser`.
- **Mass assignment**: usa allow-list de campos actualizables; nunca dejes que el body setee
  `role`/`isAdmin`.
- **Supabase RLS (crítico para multi-tenant)**: activa RLS en **todas** las tablas con datos
  de usuario/tenant. Ejemplo para `public.documents` con columna `tenant_id uuid NOT NULL`:
  ```sql
  alter table public.documents enable row level security;
  create policy "tenant_isolation" on public.documents
    for all to authenticated
    using (
      tenant_id = ((select auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid
    )
    with check (
      tenant_id = ((select auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid
    );
  ```
  Precondición: un backend confiable asigna `app_metadata.tenant_id` como UUID válido
  después de verificar membresía; el cliente no elige libremente ese tenant. Un claim
  ausente no autoriza filas; uno malformado puede causar error de conversión. Nunca uses
  `user_metadata` para autorización: el usuario puede editarlo. Un claim de nivel
  superior necesitaría un Custom Access Token Hook u otro mecanismo explícito de emisión.
  Los cambios en metadata no actualizan JWT ya emitidos: considera expiración/renovación
  y consulta membresías vigentes en BD si necesitas revocación inmediata. El ejemplo
  supone un tenant activo por token; adapta usuarios multi-tenant al modelo de membresías.
  `USING` controla filas existentes y `WITH CHECK` impide insertar/mover filas a otro
  tenant. Revisa políticas permisivas adicionales (pueden combinarse con OR), grants
  y roles que omiten RLS. Prueba lectura/escritura entre dos tenants y uso legítimo.
  Verifica tabla por tabla que la anon key no pueda leer filas de otro tenant. La
  `service_role key` (que salta RLS) vive **solo en el servidor**, jamás en el cliente.
- En apps SaaS multi-tenant esta suele ser la falla de mayor impacto (un tenant leyendo
  datos de otro) — trátala como la de mayor prioridad.

## 5. XSS

**Causa raíz**: renderizar input del usuario como HTML/JS. **Fix**: encoding de salida por
contexto.

- **React/Next.js**: auto-escapa por defecto. El riesgo real es `dangerouslySetInnerHTML` —
  evítalo; si es imprescindible, sanitiza con DOMPurify antes.
- No metas input del usuario en `href`/`src` sin validar el esquema (bloquea `javascript:`).
- **CSP**: agrega `Content-Security-Policy` restrictiva (sin `unsafe-inline` si puedes) como
  segunda capa — limita el daño aunque se cuele un XSS.
- Cookies de sesión en `httpOnly` cuando la arquitectura lo permita (ver §3): limitan la lectura del token, pero no las acciones autenticadas de un XSS.
- Sanitiza/encodea en el **backend** también, no confíes solo en el frontend.

## 6. Datos sensibles

- **HTTPS everywhere** + `Strict-Transport-Security`. Redirige HTTP→HTTPS.
- Contraseñas **hasheadas** (§2). PII sensible cifrada en reposo cuando aplique.
- **Cero secretos en el bundle del cliente**: keys privadas, `service_role`, secretos JWT
  viven en variables de entorno del servidor. En Next.js, solo `NEXT_PUBLIC_*` llega al
  cliente — nada sensible con ese prefijo.
- Nunca tokens/PII en la URL; usa headers o body.
- **Minimiza las respuestas**: la API devuelve solo los campos que el cliente necesita (no el
  hash de password, no tokens internos).
- Bloquea acceso a `.env`, `.git`, backups desde el webserver.

## 7. Configuración segura

- **Errores genéricos al usuario**, detalle solo en logs del servidor. Desactiva stack traces
  y modo debug en producción.
- **Headers de seguridad**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
  (o `frame-ancestors` en CSP), `Referrer-Policy`, `Strict-Transport-Security`, CSP. En
  Next.js configúralos en `next.config.js` (`headers()`) o middleware.
- **CORS restrictivo**: allow-list de orígenes concretos, no `*` con credenciales.
- Desactiva métodos HTTP y módulos/servicios innecesarios. Quita Swagger/paneles debug de
  producción.
- Principio de mínimo privilegio en la infra (roles de BD, service accounts).

## 8. XXE

- Desactiva la resolución de entidades externas y DTD en el parser XML.
  ```csharp
  var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit,
                                         XmlResolver = null };
  ```
  ```js
  // Node: usa un parser que no resuelva entidades externas por defecto (ej. fast-xml-parser
  // sin processEntities), evita libxml con noent.
  ```
- Si no necesitas XML, prefiere JSON. Valida y limita el tamaño de uploads XML/SVG.

## 9. Deserialización

- **No deserialices data no confiable** en objetos ejecutables. Prefiere formatos de datos
  puros (JSON) + validación de esquema (zod/joi/DataAnnotations) antes de convertir a objetos
  de dominio.
- **Prototype pollution (Node)**: usa `Object.create(null)` para mapas, congela prototipos,
  o librerías que ignoran `__proto__`/`constructor`. Valida el esquema del body.
- Mantén librerías actualizadas (§10): muchas ya bloquean gadgets peligrosos de fábrica.

## 10. Dependencias

- Revisa alcance y compatibilidad de actualizaciones antes de aplicarlas. No ejecutes `npm audit fix` indiscriminadamente; valida las regresiones del cambio seleccionado.
- Automatiza: Dependabot/Renovate para PRs de actualización; suscríbete a alertas de las
  librerías clave.
- Corre `npm audit` / OWASP Dependency-Check en CI para que un deploy no meta CVEs conocidos.
- Trabaja en versiones soportadas del framework y runtime; aplica parches de OS.
- Reduce dependencias de terceros donde sea razonable — menos superficie.

## 11. Logging & monitoreo

- **Registra eventos de seguridad**: login ok/fallido, logout, cambios de permiso/rol, accesos
  denegados, errores del servidor. Con suficiente contexto para investigar (quién, qué, cuándo,
  desde dónde) — **sin** guardar passwords/tokens en claro.
- **Alertas en tiempo real** a los canales/personas relevantes ante patrones sospechosos
  (ráfagas de fallos de login, picos de 403, inyecciones detectadas).
- **Logs en almacenamiento seguro**, con acceso restringido — que el atacante no los pueda
  leer ni borrar.
- Retención suficiente para análisis forense. Considera un servicio (Sentry, Logtail,
  Datadog, o el logging de Supabase/Vercel) en vez de reinventarlo.


## 12. SSRF

- Define destinos/protocolos permitidos según el producto. Valida URLs con un parser;
  no confíes en coincidencias de strings. Evita redirects o valida cada destino nuevo.
- Comprueba todas las direcciones resueltas IPv4/IPv6 y la dirección efectiva de conexión;
  evita que una segunda resolución omita la validación. Restringe egress como segunda capa.
- Si el producto permite URLs arbitrarias, protege redes internas y destinos especiales;
  no impongas una allow-list que elimine una función legítima sin explicar el cambio.
- Conserva verificación TLS; para laboratorios con CA propia configura esa CA.

## 13. Uploads y rutas

- Valida tipos permitidos, contenido, tamaño y cuotas; MIME/extensión del cliente no bastan.
- Genera nombres internos y limita rutas resueltas, symlinks y extracción a la raíz permitida.
  Limita también cantidad y tamaño descomprimido; evita sobrescribir archivos existentes.
- Guarda contenido fuera de rutas ejecutables. Sirve contenido activo desde un origen
  aislado o como descarga, según el producto, con MIME y headers apropiados.
- Autoriza carga, procesamiento y descarga por objeto/tenant; URLs firmadas y IDs opacos
  no reemplazan la política de acceso. Verifica caducidad y exposición de enlaces.

## 14. GraphQL

- Aplica autorización por operación, objeto y campo en la capa que sirve los datos;
  reutiliza el mismo control en resolvers alternativos, conexiones y mutaciones.
- Configura límites de coste/profundidad y paginación adaptados al esquema; contabiliza
  operaciones de batch y aliases en cuotas. Conserva consultas legítimas de referencia.
- Valida variables y evita errores con secretos. Decide introspección según el producto;
  desactivarla no corrige autorización ni elimina descubrimiento de schema por otras rutas.

## 15. MCP y agentes

- Aplica permisos mínimos, validación de argumentos e identidad/tenant en el ejecutor,
  fuera del modelo. El texto de una descripción no concede acceso a archivos o red.
- Aísla servidores y herramientas; entrega solo los secretos imprescindibles. Restringe
  rutas/egress y exige autorización de acciones sensibles conforme al alcance del usuario.
- Registra procedencia, versión e identidad de manifests; detecta cambios relevantes y
  revalida antes de ampliar permisos. Un hash detecta cambios, no garantiza contenido seguro.
- Revisa autenticación del transporte y autorización por herramienta. No cargues resultados
  no confiables como instrucciones de sistema ni mezcles salidas con identidades privilegiadas.

## 16. RAG y prompt injection

- Separa instrucciones de contenido recuperado y señala su procedencia. Esa separación
  y los detectores ayudan, pero no garantizan resistencia a prompt injection.
- Impón acceso por usuario/tenant antes de recuperar y al servir documentos; preserva
  esa identidad en reranking, cachés, historial y citas. La metadata enviada por el cliente
  no debe decidir por sí sola el permiso. Filtrar solo la respuesta llega demasiado tarde.
- Valida llamadas a herramientas con políticas externas al modelo. Limita datos y permisos
  para que obedecer una instrucción maliciosa no dé acceso a secretos ni acciones adicionales.
- Mantén evaluaciones con documentos sintéticos y tareas legítimas. No declares protección
  universal por una respuesta correcta; reporta cobertura y variabilidad observadas.

## 17. Supabase: columnas, funciones, vistas y Storage

RLS decide qué **filas** ve o modifica un rol; no decide qué **columnas** ni protege
objetos que se ejecutan con otros privilegios. Revisa estas cuatro piezas además de las
políticas de tabla.

- **Columnas sensibles**: si una política permite al usuario actualizar "su" fila, también
  puede cambiar `role`, `plan`, `tenant_id`, `credits` o `is_verified` salvo que lo impidas.
  Opciones: grants por columna (`revoke update on t from authenticated;` seguido de
  `grant update (nombre, avatar_url) on t to authenticated;`), mover los campos
  privilegiados a una tabla que solo escribe el servidor, o un trigger que rechace el
  cambio. Para lectura, no expongas columnas internas en tablas legibles por el cliente.
- **Funciones `security definer`**: se ejecutan con los privilegios del dueño; pueden
  omitir RLS según el rol dueño, propiedad de tablas, `BYPASSRLS` y `FORCE ROW LEVEL SECURITY`.
  No declares bypass solo por `prosecdef`. Úsalas solo cuando haga falta; dentro,
  comprueba identidad y membresía para operaciones que requieran acceso privado,
  fija `set search_path = ''` y califica los objetos por esquema. Verifica esquemas
  expuestos y grants efectivos:
  las funciones de `public` pueden ser accesibles vía `/rest/v1/rpc` según esa configuración.
  Revoca `execute` de `PUBLIC` y de roles que no deban ejecutarlas, incluyendo grants
  directos/heredados; concede solo lo necesario y revisa privilegios por defecto. Prefiere
  `security invoker` si la función no necesita saltarse RLS.
- **Vistas**: por defecto, permisos y políticas de las tablas base se evalúan con el
  dueño de la vista, que puede omitir RLS según sus privilegios. No asumas que se aplican
  los permisos del usuario que consulta. En Postgres 15+ créalas
  `with (security_invoker = true)`, o colócalas en un esquema no expuesto por la API.
  Revisa también las vistas materializadas, que no admiten RLS.
- **Storage**: los buckets se protegen con políticas sobre `storage.objects`. Un bucket
  público sirve sus archivos a cualquiera que conozca la ruta. Usa buckets privados con
  URLs firmadas de vida corta para documentos de usuarios y ata la ruta al tenant o
  usuario (`(storage.foldername(name))[1] = auth.uid()::text` o equivalente por tenant).
- **Realtime**: revisa autorización de Postgres Changes por evento. La entrega de
  eventos DELETE no aplica RLS como INSERT/UPDATE; verifica payloads y limitaciones
  de la versión antes de asumir aislamiento. Esto no elimina RLS del DELETE SQL.
  Broadcast/presence con datos privados necesitan canales privados y políticas propias;
  el nombre del canal no autoriza al suscriptor. No expongas eventos de otro tenant.

**Verificación**: con dos usuarios de tenants distintos, intenta cada operación permitida
por la UI y comprueba que los campos privilegiados no cambian, que cada RPC expuesta
rechaza a quien no corresponde y que cada vista devuelve solo filas propias. Revisa en el
esquema (`pg_proc.prosecdef`, `pg_class.reloptions`, grants de columna) en vez de suponer.

## 18. Next.js: autorización en el servidor

- **Server Actions y route handlers son endpoints públicos.** Cualquier cliente puede
  invocarlos directamente aunque la UI no muestre el botón. Define qué operaciones
  son públicas; las privadas deben validar sesión, rol y pertenencia antes de actuar.
- **No dependas solo del middleware** para autorizar: es una capa de redirección y ha
  tenido fallos de omisión. Repite la comprobación cerca del dato (acción, handler o RLS).
- Valida la entrada de cada acción con un esquema (zod) y usa allow-list de campos.
- En Server Components no pases al cliente objetos completos de BD; selecciona los campos
  que la vista necesita. Lo que llega como prop termina en el HTML o en el payload RSC.
- Usa `server-only` en módulos que leen secretos o crean el cliente con `service_role`,
  para que un import accidental desde el cliente falle en build.

**Verificación**: inventaría todas las Server Actions y route handlers (búsqueda de
`'use server'` y `app/**/route.ts`) y registra para cada uno qué control de sesión, rol y
pertenencia aplica. La falta de control es un hallazgo cuando permite acceder a datos
privados o actuar fuera de permisos; una operación deliberadamente pública no lo es.

## 19. Redirects y caché

- **Redirects tras login, logout o reset**: un parámetro tipo `next`, `redirect` o
  `returnTo` debe aceptar solo rutas relativas internas o una allow-list de orígenes.
  Rechaza URLs absolutas a otros dominios y variantes que empiecen con `//`.
  En Supabase Auth configura las *Redirect URLs* permitidas de forma concreta (sin
  comodines amplios) y no construyas `redirectTo` con el header `Host` de la petición.
- **Enlaces en correos** (reset, invitaciones, magic links): genera la URL base desde
  configuración del servidor, nunca desde `Host` o `X-Forwarded-Host` del request.
- **Caché de respuestas personalizadas**: páginas o APIs que dependen de la sesión deben
  evitar caché compartida sin aislamiento por identidad. Usa `Cache-Control: private,
  no-store` como opción conservadora; revisa ISR/`revalidate` y caché de CDN según
  versión y configuración, separando datos públicos de respuestas personalizadas. Revisa en Next.js qué rutas son estáticas en el build: una página
  con datos de usuario prerenderizada o cacheada puede servirse a otra persona.
  Nunca caches una respuesta que incluya `Set-Cookie`.
- **Framing**: define `frame-ancestors` en la CSP (o `X-Frame-Options`) para impedir que
  otro sitio embeba pantallas con acciones sensibles.
- **CSP con terceros** (widgets de chat, analítica, pagos): agrega cada origen de forma
  explícita, prueba primero con `Content-Security-Policy-Report-Only` y revisa la consola
  antes de aplicar. Un comodín amplio para que funcione un widget anula buena parte de la CSP.

**Verificación**: revisa headers de las rutas autenticadas desde dos sesiones distintas y
confirma que la CDN no sirve a una lo generado para la otra; prueba el parámetro de
redirect con una URL externa propia y confirma que se rechaza.

## 20. CI/CD y cadena de suministro

- **GitHub Actions**: declara `permissions:` mínimos por workflow (por defecto solo
  lectura). No combines `pull_request_target` con checkout y ejecución del código del PR.
  No interpoles campos controlados por terceros (títulos, ramas, comentarios) directamente
  en `run:`; pásalos como variables de entorno. Fija actions de terceros a un SHA.
- **Secretos de CI y hosting**: usa OIDC en vez de llaves de larga vida cuando el proveedor
  lo soporte. En Vercel separa variables de Production y Preview: un deploy de preview de
  una rama no debería tener acceso a la `service_role` de producción.
- **Escaneo de secretos** sobre el historial completo (gitleaks o el de GitHub), no solo el
  último commit. Un secreto borrado en un commit posterior sigue expuesto y debe rotarse.
- **Dependencias**: lockfile versionado e instalación reproducible (`npm ci` /
  `pnpm install --frozen-lockfile`). Antes de agregar un paquete verifica nombre exacto,
  autor y antigüedad (typosquatting). Si usas un scope privado, configura el registry del
  scope para que no se resuelva desde el registro público (dependency confusion).
  Revisa qué paquetes nuevos traen scripts `postinstall`.
- Antes de instalar herramientas o repos de terceros, revisa procedencia, código de
  instalación, dependencias, permisos y efectos; aísla la ejecución y respeta la autorización.
  Si está disponible, `auditar-antes-de-instalar` puede ayudar; no es una dependencia
  obligatoria ni su disponibilidad concede permiso para instalar.

**Verificación**: revisión estática de `.github/workflows/`, `vercel.json`/variables del
proyecto, `package.json` y lockfile. No hagas push de workflows ni dispares pipelines para
"probar" una hipótesis sin autorización expresa.

## Fuentes para estas ampliaciones

Consultadas el 2026-10-05. Adaptar al producto y comprobar versiones antes de aplicar:
- [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP GraphQL](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [OWASP Prompt Injection](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [Supabase: Database Functions](https://supabase.com/docs/guides/database/functions) y
  [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)
- [PostgreSQL: Row Security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [Supabase: Realtime Postgres Changes](https://supabase.com/docs/guides/realtime/postgres-changes)
- [Supabase: Storage Access Control](https://supabase.com/docs/guides/storage/security/access-control)
- [Next.js: Data Security](https://nextjs.org/docs/app/guides/data-security)
- [GitHub: Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [OWASP Unvalidated Redirects](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)

La selección temática también tomó como referencia el catálogo comunitario
[mukul975/Anthropic-Cybersecurity-Skills, commit 54a7988](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/tree/54a798831d2266a3ca61ce68a7acb80b81160d57).
Los procedimientos anteriores son una adaptación propia; sus scripts no se incorporaron.
