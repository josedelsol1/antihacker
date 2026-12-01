# Apps nativas macOS/iOS

Cárgala cuando el target sea una app Swift/Objective-C/C, un helper, una extensión, un
daemon o una app que expone servicios locales. Es checklist de revisión: no autoriza
instalar herramientas, firmar, cambiar permisos del sistema ni tocar TCC del usuario.

## Fronteras que importan en local

En una app de escritorio, el usuario que la ejecuta ya controla su propia sesión. Un
crash, un archivo propio corrupto o un dato propio visible para ese mismo usuario no
cruzan frontera. Sí la cruzan:

- **Otro proceso local sin privilegios** que usa a la app como puente: hereda sus
  permisos TCC (Acceso total al disco, Accesibilidad, grabación de pantalla, cámara),
  sus entitlements, su Keychain o su helper privilegiado.
- **Contenido externo** que la app procesa: archivos abiertos, URLs y deep links,
  portapapeles, páginas en WKWebView, red local (Bonjour, sockets), actualizaciones.
- **Otro equipo en la misma red** cuando la app escucha conexiones.
- **Root o privilegios del sistema** cuando hay helper, launchd daemon o extensión.

## Clases de ataque

1. **XPC / Mach services / helpers privilegiados**: el servicio valida al cliente por
   audit token y requisito de firma (team ID + bundle), no por PID ni por ruta del
   ejecutable. Cada mensaje revalida parámetros: rutas, comandos y IDs no se usan tal
   cual. Revisa `SMAppService`/`SMJobBless`, el protocolo exportado y qué operaciones
   permite a cualquiera que conecte.
2. **Socket o servidor local** (TCP, Unix socket, WebSocket, Bonjour): escucha solo en
   loopback si no necesita red; autentica al par antes de aceptar comandos; cifra si
   cruza la red; valida tamaños y tipos; considera DNS rebinding y CSRF desde el
   navegador hacia `localhost`.
3. **Esquemas de URL, universal links, servicios y AppleScript/Apple Events**: toda
   entrada es atacante; no ejecutar acciones destructivas ni exportar datos sin
   confirmación del usuario. Revisa `NSAppleEventsUsageDescription` y los comandos
   scriptables expuestos.
4. **WKWebView y puentes JavaScript**: `WKScriptMessageHandler` acepta mensajes de
   cualquier frame cargado; valida origen; no cargues contenido remoto con acceso a
   `file://` ni a handlers privilegiados; desactiva lo que no se use.
5. **Archivos y rutas**: carreras TOCTOU y symlinks en `/tmp` o carpetas compartidas;
   extracción de zips con `../`; permisos de archivos creados; descarga en ubicaciones
   que otra app puede reemplazar antes de usarlas; quarantine (`com.apple.quarantine`)
   preservada en lo que viene de afuera.
6. **Carga de código**: `@rpath`/`@loader_path` apuntando a carpetas escribibles, plugins
   o bundles cargados sin verificar firma, variables `DYLD_*` cuando falta Hardened
   Runtime, `com.apple.security.cs.disable-library-validation` o
   `allow-unsigned-executable-memory` sin necesidad real.
7. **Actualizaciones**: el actualizador (Sparkle u otro) exige HTTPS y firma (EdDSA o
   firma de código) del paquete; el feed no se puede degradar; el instalador no corre
   con más privilegio del necesario.
8. **Entitlements, sandbox y firma**: compara entitlements declarados contra uso real;
   App Sandbox activo cuando aplica; excepciones temporales justificadas; Hardened
   Runtime y notarización para distribución fuera de la App Store.
9. **Keychain y secretos**: grupos de acceso mínimos, `kSecAttrAccessible` acorde
   (`WhenUnlocked…ThisDeviceOnly` si no hay razón para otra cosa), nada de secretos en
   `UserDefaults`, plists, logs (`os_log` con `%{public}`) ni en el binario.
10. **Datos sensibles en pantalla y portapapeles**: capturas con `sharingType`, contenido
    copiado con expiración o `localOnly`, notificaciones con datos privados.
11. **Seguridad de memoria (C, Objective-C, `Unsafe*` en Swift, parsers binarios)**:
    límites de buffers, conversiones de enteros, `&+` sin verificación, longitud
    controlada por el atacante, lifetimes de punteros fuera de `withUnsafe…`. Un crash
    solo es hallazgo si la entrada cruza frontera y el efecto afecta a otro principal o
    corrompe memoria explotable; un `fatalError` por entrada propia es calidad, no seguridad.
12. **iOS adicional**: ATS sin excepciones globales, Data Protection en archivos
    sensibles, exclusión de backups cuando corresponde, App Groups compartidos con
    extensiones, pasteboard universal.

## Evidencia válida

- Estática: ruta desde la entrada externa hasta la operación sensible, con el control
  que falta en archivo:línea. Para entitlements y firma, el archivo `.entitlements`, el
  Info.plist o la salida de `codesign -d --entitlements :- <app>` sobre un binario propio.
- Dinámica solo con un build propio, en una cuenta de usuario o VM de prueba, sin
  conceder permisos TCC nuevos a herramientas de ataque y sin desactivar SIP.
- Pruebas de fuzzing o de memoria únicamente con harness local, límites de CPU/memoria
  y sin red, sobre funciones de parseo aisladas.

## Correcciones típicas

Validar cliente XPC por requisito de código; reducir entitlements; bind a `127.0.0.1`
con autenticación; `O_NOFOLLOW` y directorios temporales propios
(`FileManager.url(for: .itemReplacementDirectory, …)`); verificar firma del paquete de
actualización antes de instalar; mover secretos al Keychain; mensajes WKWebView con
lista de orígenes permitidos.
