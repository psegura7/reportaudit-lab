# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Pedro Segura Expósito
- **Repositorio:** https://github.com/psegura7/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 26.04.1 LTS (WSL2, Linux 6.18.58.1-microsoft-standard-WSL2) · Python 3.14.4

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente | 41–42 | Inyección SQL por concatenación sin parametrizar | Parámetro cliente (request.args.get("cliente", "") en app/servicio.py, L41) |cursor.execute(query) con nombre_cliente concatenado  |
| 2 | convertir_a_pdf | 50–51 | Inyección de comandos al invocar wkhtmltopdf | Parámetro archivo (request.args.get("archivo", "") en app/servicio.py, L53) | os.system(comando) con nombre_archivo concatenado |
| 3 | cargar_configuracion | 33 | Deserialización YAML insegura | Archivo config.yaml leído desde app/servicio.py (L23) | yaml.load(f, Loader=yaml.Loader) |
| 4 | hash_password_legacy | 57 | Hash criptográfico débil (MD5 sin sal/KDF) | Argumento password recibido por la función | hashlib.md5(password.encode()).hexdigest() |
| 5 | Constantes / notificar_cliente | 21–22 y 62 | Credenciales hardcoded y fuga parcial en log | Literales NOTIFICATION_API_KEY y SMTP_PASSWORD en código | Constantes en código/historial Git y print(...) con los 6 primeros caracteres |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

1. Inyección SQL (buscar_reportes_cliente): un nombre con apóstrofo como o'brien_ltd tira el servicio con Internal Server Error y, si se explota, dejaría expuestos o modificables los reportes y datos de clientes de reportes.db.

2. Inyección de comandos (convertir_a_pdf): permitiría ejecutar órdenes arbitrarias en el servidor donde corre ReportAudit, comprometiendo el sistema operativo, los archivos de auditoría y la disponibilidad del servicio para los clientes.

3. Deserialización YAML insegura (cargar_configuracion): si alguien logra manipular config.yaml, podría alterar la configuración interna del servicio o ejecutar código arbitrario en el host de ReportAudit.

4. Hash débil con MD5 (hash_password_legacy): si se filtran las contraseñas del sistema legado, un atacante podría romperlas rápido por fuerza bruta o tablas arcoíris y comprometer las cuentas de clientes.

5. Credenciales hardcoded y fuga parcial en log (NOTIFICATION_API_KEY, SMTP_PASSWORD y notificar_cliente): quedarían expuestas las claves de notificación y del servidor SMTP (además de en el historial de Git), permitiendo enviar correos o notificaciones falsas en nombre de ReportAudit.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ |  ✓| ✗ | ✓ | ✓ | ✓ | n/a |
| H5 Clave de API escrita en el código | ✓|  | ✓ | ✗ | ✓ | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

No, ninguna herramienta lo detectó todo por sí sola (ni siquiera la auditoría manual cubrió todas las reglas automáticas, y cada escáner tuvo puntos ciegos distintos en app/reporte_auditoria.py y app/servicio.py). Por ejemplo, en la matriz se ve que SonarQube Cloud y CodeQL captan bien las inyecciones y ciertos fallos de code scanning, pero Semgrep destacó en la deserialización YAML insegura y el MD5, mientras que Trivy se centró en dependencias (requirements.txt) y no cubrió bien los secretos en esa pasada.

Para mí, esto demuestra que depender de una sola herramienta es un error en calidad y seguridad: cada analizador usa reglas, modelos de flujo de datos y alcances distintos, así que combinar defensas en capas (revisión manual + SAST + SCA/secretos) reduce mucho el riesgo de dejar coladeros en producción.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 |
| Componentes Python en el SBOM | 9 |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | 1 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva | GHSA-2g68-c3qc-8985 | High | 3.0.3 | Baja/no en prod: app/servicio.py arranca con debug=False | Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories | Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories| Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories | Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories |Actualizar  |
| werkzeug | 3.0.1 | Transitiva | GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories | Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories | Actualizar |
| werkzeug | 3.0.1 | Transitiva | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | Depende del uso concreto de Werkzeug; revisar aviso en github.com/advisories | Actualizar |
| jinja2 | 3.1.2 | Transitiva | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | Poco probable: el servicio responde con jsonify sin depender de plantillas HTML | Actualizar / VEX |
| jinja2 | 3.1.2 | Transitiva | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | Poco probable: el servicio responde con jsonify sin depender de plantillas HTML | Actualizar / VEX |
| jinja2 | 3.1.2 | Transitiva | GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | Poco probable: el servicio responde con jsonify sin depender de plantillas HTML | Actualizar / VEX |
| jinja2 | 3.1.2 | Transitiva | GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | Poco probable: el servicio responde con jsonify sin depender de plantillas HTML | Actualizar / VEX |
| jinja2 | 3.1.2 | Transitiva | GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | Poco probable: el servicio responde con jsonify sin depender de plantillas HTML | Actualizar / VEX |
| flask | 3.0.0 | Directa | GHSA-68rp-wp8r-4726 | Low | 3.1.3 | Condicionado al uso de session y caché sin Vary: Cookie | Actualizar |


**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Alcance y ecosistemas: Dependabot está configurado para pip y github-actions (de hecho en el git pull se ven PRs de acciones como checkout o sonarqube-scan-action), mientras que el escaneo de Grype del SBOM se centró en los paquetes del entorno/lockfile.

Agrupación y filtros: Dependabot puede agrupar actualizaciones de seguridad o aplicar reglas de auto-triage/severidad, así que no siempre ves cada GHSA-... suelto igual que en la tabla de Grype.

Sincronización y fuentes: el grafo de GitHub y la base de vulnerabilidades de Grype no siempre van al segundo, por lo que conviene contrastar los GHSA-... de Grype en la pestaña de Security del repo antes de darlo por cerrado

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://github.com/psegura7/reportaudit-lab/vex/2026-001",
  "author": "Pedro Segura Expósito <psegura7@alu.ucam.edu>",
  "timestamp": "2026-12-17T17:51:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": { "name": "CVE-XXXX-XXXXX" },
      "products": [ { "@id": "pkg:pypi/paquete@version" } ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "En app/servicio.py y app/reporte_auditoria.py no se renderizan plantillas HTML con Jinja2 ni se pasa entrada de usuario a xmlattr; los endpoints devuelven respuestas JSON con jsonify."
    }
  ]
}

reportaudit.openvex.json — `CVE-2024-22195` (`jinja2@3.1.2`) no es explotable en ReportAudit porque el servicio responde con `jsonify` sin renderizar plantillas HTML con `xmlattr`, aunque se mantiene prevista la actualización de dependencias en el ciclo de mantenimiento.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` |3 hallazgos bloqueantes  | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 alertas | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 issues abiertas | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 coincidencias | 13 coincidencias |
| Alertas abiertas de Dependabot | 10 | 7 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En Windows: vive el host base y el navegador (por ejemplo, para revisar GitHub, SonarQube Cloud o ver 127.0.0.1 cuando se expone).

En Ubuntu (WSL2): vive el entorno de desarrollo y auditoría (~/reportaudit-lab), el venv con Python 3.14.4, VS Code remoto en WSL, el servidor Flask local, los binarios verificados (syft, grype, trivy, gitleaks), los hooks de pre-commit/Semgrep y la bitácora/evidencias locales.

En GitHub: viven el repositorio remoto, las ramas y PRs, la protección de main, los Issues y Milestones, los workflows de GitHub Actions (CodeQL, SonarQube Cloud, gates), Dependabot, Secret scanning, el Release v1.0.0 con atestaciones y el Security policy.   

Se trabaja en Ubuntu rorque el proyecto, las utilidades del sistema (como wkhtmltopdf o comportamientos POSIX/rutas) y las herramientas CLI de cadena de suministro encajan de forma nativa en Linux, evitando fricciones de rutas, permisos o diferencias de shell con CI.

2. Directa: la que el proyecto declara explícitamente como requisito propio (en requirements.in, por ejemplo flask==3.0.0 y pyyaml==6.0.3).

Transitiva: la que entra de rebote porque una dependencia directa (u otra transitiva) la necesita, marcada en lockfiles con # via .... En sbom.cyclonedx.json aparecen componentes Python como werkzeug o jinja2 que no están pedidos a mano en requirements.in, sino arrastrados por flask

3. Source: el punto donde entra dato no confiable (por ejemplo, cliente = request.args.get("cliente", "") en app/servicio.py).

Sink: la operación sensible donde ese dato puede ejecutarse o interpretarse con privilegios (por ejemplo, cursor.execute(query) tras concatenar nombre_cliente en buscar_reportes_cliente dentro de app/reporte_auditoria.py).

4. Al concatenar nombre_cliente directamente en SELECT * FROM reportes WHERE cliente = '...', un apóstrofo legítimo rompe la comilla de cierre SQL y produce un error de sintaxis (que acaba en Internal Server Error). Eso demuestra inyección SQL porque la frontera entre código/estructura de consulta y datos no existe: si un carácter normal ya altera la gramática SQL, una entrada maliciosa puede inyectar predicados o alterar la consulta.

5. Qué aporta Semgrep en pre-commit: feedback inmediato en shift-left (antes de que el código llegue al commit/PR o a la nube), bloqueando patrones conocidos en local y ahorrando ciclos de CI.

No basta con corre ne la maquina del desarollador porque puede saltarse con --no-verify, no tener el mismo conjunto de reglas o contexto del repo completo, no analiza el historial ni dependencias en profundidad y no sustituye la revisión cruzada ni las comprobaciones obligatorias en main.

6. SAST/análisis de código (SonarQube Cloud, CodeQL, Semgrep) usa reglas sintácticas, semánticas o de flujo de datos distintas (por eso uno capta mejor taint SQL/comandos y otro patrones YAML/MD5 o code scanning).

SCA/SBOM (Trivy) se enfoca en paquetes/manifiestos y vulnerabilidades conocidas, no en la lógica de negocio ni en todos los secretos en cualquier pasada.


7. Un PR de código puede cambiar app/ sin tocar el grafo/lockfile o sin que GitHub reevalúe/cierre automáticamente alertas SCA vinculadas a advisories o ramas concretas.

Un PR de Dependabot actualiza versiones/acciones en manifiestos o workflows, pero no reescribe las rutas de taint en app/ que originaron las alertas SAST de CodeQL.

8. Borrarlo del código solo limpia la foto actual y ni siquiera borra el historial de Git, donde sigue accesible.

Para corregirlo de verdad implica  rotar/revocar la credencial expuesta porque pudo haberse copiado, moverla a un gestor de secretos/entorno, evitar fugas en logs y si el repo es público/compartido, evaluar reescritura de historial o aceptación consciente con controles.
9. «Ignorar» (dismiss/suppress) suele ser una marca local o opaca en una herramienta sin estructura ni trazabilidad interoperable.

Un VEX documenta de forma estructurada y auditable por qué un CVE/GHSA no afecta (o no es explotable) a un producto concreto, enlazando contexto y justificación para terceros/auditores.

En el VEX redactado para jinja2 se justifica que el servicio responde con JSON y no expone la ruta/condición vulnerable en el contexto auditado sin perjuicio de actualizar dependencias.

10. Lo 1ué comprueba es normalmente descarga el paquete y su checksum publicado para verificar que el archivo no se corrompió ni fue alterado en tránsito.

Lo qué no puede garantizar es que el upstream o el proceso de publicación no haya sido comprometido antes de firmar/publicar el checksum. En el incidente de suministro de Trivy en 2026, el problema fue de confianza en la cadena de publicación.

11. Gitleaks dir solo mira el árbol actual, mientras que gitleaks git recorre commits pasados donde sí existió.

Lo qué cierra el riesgo es rotar/revocar inmediatamente la clave/contraseña filtrada , junto con push protection y reglas de Gitleaks para impedir que vuelva a entrar.

12. Al empezar el laboratorio, el repo heredado traía deuda de dependencias; exigir un fallo bloqueante desde el minuto cero paralizaría el avance antes de diagnosticar y hacer triage.

Ratchet lo que hace es subir el listón de forma progresiva para que la calidad solo avance y no retroceda.

13. Una alerta de Dependabot es una notificación/seguimiento asíncrono sobre vulnerabilidades conocidas en el grafo del repo.

Un check obligatorio SCA - pip-audit es la puerta síncrona en CI que exige pasar la auditoría de paquetes en el momento del PR/merge para bloquear integraciones inseguras.

14. Un Issue público expone detalles de explotación antes de tener parche, facilitando ataques activos.

SECURITY.md define las reglas del juego: alcance soportado, cómo reportar de forma privada, plazos esperados de respuesta y coordinación del aviso.

15. La atestación verifica la procedencia, no solo que el archivo coincide con un hash y no demuestra que el código fuente en ese commit esté libre de bugs lógicos o vulnerabilidades de diseño.

SHA256SUMS no basta porque un hash solo prueba integridad si confías en el canal donde se publica, si un atacante compromete el servidor o el manifiesto de sumas, puede sustituir el binario y el SHA256SUMS a la vez.

16. No es necesariamente un fallo técnico en el código, sino una señal de actividad/mantenimiento que en un laboratorio académico o proyecto pequeño suele salir baja.

Las métricas son indicadores de contexto, hay que interpretarlas junto con el ciclo de vida real del proyecto y sus controles activos.

17. Lo que antes era hipotético y ahora existe: SBOM generado, salidas de escáneres, PRs/issues trazables, políticas/controles en el repo y release con evidencias de verificación.
Lo que sigue sin existir: evidencia operativa de producción real a escala.

---
Paso K.3 — Triage: decidir qué hacer con cada vulnerabilidad
1. ¿Qué paquete y versión? Columnas NAME e INSTALLED de Grype.

Werkzeug 3.0.1 (con avisos GHSA-2g68-c3qc-8985, GHSA-q34m-jh98-gwm2, GHSA-f9vj-2wh5-fj8j, GHSA-29vq-49wr-vm6x, GHSA-hgf8-39gv-g3f2, GHSA-87hc-h4r5-73f7 y GHSA-g6x2-hccm-hh4m)

Jinja2 3.1.2 (con avisos GHSA-h75v-3vvj-5mfj, GHSA-h5c8-rqwp-cp95, GHSA-q2x7-8rv6-6q7h, GHSA-cpwx-vrp4-4pq7 y GHSA-gmj6-6f8f-6699)

Flask 3.0.0 (con aviso GHSA-68rp-wp8r-4726

2. ¿Directa o transitiva? Busca el paquete en requirements.txt: # via -r requirements.in es directa;
# via flask es transitiva.

Flask (3.0.0) es directa (viene de requirements.in).

Werkzeug (3.0.1) y Jinja2 (3.1.2) son transitivas (entran por flask, no están puestas a mano en requirements.in).

3. ¿Qué dice el aviso? Busca el identificador en github.com/advisories (o ábrelo desde la alerta de
Dependabot) y lee qué función de la librería es vulnerable y en qué condiciones.
Calidad de Software
Laboratorio 1 · Cadena de suministro segura — SAST · SCA · SBOM 61 / 98

en Werkzeug (GHSA-2g68-c3qc-8985), el aviso trata sobre el debugger de Werkzeug cuando interactúa con un dominio controlado por un atacante bajo ciertas condiciones.

En Flask (GHSA-68rp-wp8r-4726), indica que al acceder a session de ciertas formas (como comprobar claves sin leer valores ni modificarla) no se añade la cabecera Vary: Cookie, lo que puede afectar al caché si no hay controles de caché adecuados.

En los demás GHSA-... de Werkzeug y Jinja2, cada aviso detalla la función o característica concreta afectada (como depuración, peticiones/cabeceras o renderizado/procesamiento de plantillas) y las condiciones exactas en las que ocurre (revisables en [github.com/advisories](https://github.com/advisories)).

4. ¿ReportAudit usa esa función en esas condiciones? Búscalo en app/. Esa es la pregunta que decide si es
explotable en tu contexto.

Hay que comprobarlo buscando en app/: como ReportAudit responde con jsonify y no depende de plantillas ni del debugger expuesto en producción, las rutas o funciones vulnerables de esos avisos o no se usan o no se dan en las condiciones que exige cada aviso (hay que verificarlo en los archivos de app/ antes de cerrar cada fila).

5. ¿Qué decides? Actualizar (casi siempre, si hay versión corregida y el coste es bajo), documentar con un VEX,
o ambas cosas.

Actualizar las dependencias (ya que todas tienen versión corregida disponible en Grype) y, en el caso concreto que elijamos para el VEX (distinto al ejemplo de jinja2), documentar con un VEX explicando por qué en el contexto de app/ no es explotable aunque salga en el escaneo.


## Bloque final — Publicar y demostrar (Partes O–T)
### O. Secretos en el historial (Gitleaks)
| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | |
| Historial, reglas por defecto | `gitleaks git .` |1 |c0dc56be185bd9aaedb0c637dc8e14bea9790d5d |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` |1 |c0dc56be185bd9aaedb0c637dc8e14bea9790d5d |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` |0 | |
¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo
y cuál no lo cierra?

Porque en la Parte M se retiró el secreto del archivo app/reporte_auditoria.py, pero Git conserva una instantánea inmutable de cada revisión anterior; al escanear todo el historial sigue apareciendo el commit c0dc56be185bd9aaedb0c637dc8e14bea9790d5d donde se introdujo.

Borrar o sustituir el literal en app/reporte_auditoria.py ni ocultar el log con estado_clave en notificar_cliente — el secreto ya quedó expuesto en el historial de Git y, si alguien lo copió, sigue siendo válido, esto no cierra el riesgo. Pero si rotar y revocar inmediatamente las credenciales afectadas en los proveedores externos.

### P. Puertas obligatorias en main
| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Si | Pass |
| SAST - CodeQL | Si|Pass |
| SCA - pip-audit |Si | Fail|
| Secretos - Gitleaks |Si | Pass|
### Q. Divulgación coordinada (simulacro)
- Informe recibido de (usuario de GitHub):
- Identificador del borrador de aviso (GHSA-…):
- Severidad y vector CVSS:
- CWE:
- Versiones afectadas / versión corregida:
### R. Versión 1.0.0 verificable
| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` |reportaudit-1.0.0.tar.gz: OK |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo …` | exit 0|
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` |exit 0 |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | error|
### S. Madurez (OpenSSF Scorecard)
| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | | |
| | | |
| | | |
| | | |
| | | |
| | | |
### T. Expediente de evidencias
Ver `docs/cra/expediente-evidencias.md`.
Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora
existe de verdad, y cuál sigue sin existir?
