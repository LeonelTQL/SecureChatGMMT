# Pipeline DevSecOps de SecureChatGMMT

Repositorio del equipo. [SecureChatGMMT en GitHub](https://github.com/LeonelTQL/SecureChatGMMT)

## Arquitectura

```mermaid
flowchart LR
    F["feature/*"] -->|PR| D["dev"]
    D -->|PR| T["test"]
    T -->|PR| M["main"]
    D & T & M --> P["GitHub Actions · política de ramas"]
    P --> S["VulnMiner SEMMA · modelo de la rama base"]
    P --> Q["Controles del backend · AUTH y STEGO"]
    S --> J["Reporte JSON con commit, OWASP y mitigación"]
    S --> G["Check requerido según rama"]
    Q --> G
    J --> N["Workflow de notificaciones en main"]
    N -->|HTTPS| B["Slack Incoming Webhook"]
    B --> F
```

Cada PR valida el flujo y analiza el resultado de la integración mediante `git diff BASE_SHA..MERGE_SHA`. El reporte identifica el commit fuente del PR y el análisis usa los archivos del commit de prueba de GitHub. Los trabajos de escaneo y pruebas se ejecutan en runners separados. El escáner, sus dependencias y el modelo provienen del commit de la rama base. El job de pruebas ejecuta el candidato con permisos de solo lectura y sin acceso al webhook de Slack. Una ejecución por PR permanece activa y el evento `synchronize` vuelve a evaluar cada commit nuevo. El análisis también registra los cambios integrados en los pushes a las ramas principales.

| Control | dev | test | main |
| --- | --- | --- | --- |
| Compilación de AUTH y construcción de imágenes del backend activo | ✓ | ✓ | ✓ |
| Unitarias de AUTH, STEGO y file-analyzer | ✓ | ✓ | ✓ |
| Integración con Compose, TLS y PostgreSQL | ✓ | ✓ | ✓ |
| Validación funcional, API, identidad de servicio, autenticación y RBAC | | ✓ | ✓ |
| Comprobación de protección de rama, permisos de contenedores y denegación con AUTH indisponible | | | ✓ |
| Modelo, JSON de seguridad y avisos de hallazgos | ✓ | ✓ | ✓ |

El job final exige que las validaciones de rama, el modelo y las pruebas terminen con éxito. Los errores, cancelaciones y hallazgos bloquean el check. Los controles se ejecutan antes del merge y el backend vuelve a verificarse tras la integración.

## Modelo SEMMA e instalación local

El proyecto reutiliza el clasificador logístico L2 de VulnMiner 1.1.0. Se recuperó el artefacto entrenado cuyo archivo de metadatos coincide con el previamente incorporado al repositorio. Se registran el SHA-256 del modelo y el del dataset de entrenamiento. El modelo reutiliza la transformación de datos aprendida y las señales estáticas de `features.py`. Sus metadatos documentan la selección del modelo y el F1 macro de validación de 0.9695. La cifra corresponde a esa validación del modelo.

Las etapas SEMMA se reflejan en la selección de muestras etiquetadas, la exploración por lenguaje y categoría, la transformación a señales léxicas y estructurales, el ajuste del clasificador supervisado y la evaluación de candidatos conservada en [model_metadata.json](../security/vulnminer/models/model_metadata.json). El pipeline aplica el artefacto entrenado sin reentrenar. Su salida informa las 13 etiquetas evaluadas y las categorías que quedaron fuera de la cobertura. Cada anomalía reportada bloquea el merge, incluso si requiere revisión manual. El umbral CLI es 0.45 y la severidad se estima por separado. [OWASP Top 10:2025](https://top10.owasp.org/) · [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/)

Ejecuta en PowerShell desde la raíz con Python 3.12 recomendado.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r security/vulnminer/requirements-ci.txt
$env:PYTHONPATH = 'security/vulnminer/src'
.\.venv\Scripts\python.exe -m vulnminer.cli scan . --git-diff HEAD --ci --redact-source --format json --output .local/security-report
.\.venv\Scripts\python.exe scripts/demo-devsecops.py .local/demo-devsecops
```

Para analizar un PR en local sustituye `HEAD` por `<base>..<candidato>` y añade `--policy-gate` a `--ci`. El gate de integración bloquea configuraciones verificadas por una política y errores de ejecución. Las demás predicciones siguen en el reporte como `REVIEW_REQUIRED` y se notifican para revisión. La revisión completa y el modo CLI histórico conservan el resultado de todos los hallazgos.

Las políticas iniciales verifican servicios Docker Compose en modo privilegiado y configuraciones YAML que combinan CORS abierto con depuración activa. El resto del análisis se usa para orientar la revisión. El extractor de evidencias distingue las APIs de procesos de un método genérico `.exec()`; el modelo entrenado conserva su transformación histórica y por tanto aún puede generar la predicción original. El código de pruebas cubre ambos resultados, el modelo corrupto y el alcance de las solicitudes de la notificación.

| Código | Resultado |
| --- | --- |
| 0 | Análisis completado sin hallazgos bloqueantes para la política seleccionada. |
| 1 | Al menos un hallazgo incumple la política seleccionada. |
| 2 | Fallo de ejecución, configuración o integridad del modelo. |

## Reglas y puesta en marcha en GitHub

Los rulesets `SecureChat DevSecOps - dev`, `- test` y `- main` tienen el estado `disabled` durante la preparación. Los checks obligatorios son `DevSecOps / dev`, `DevSecOps / test` y `DevSecOps / main`, vinculados a GitHub Actions. Cada regla exige PR, una aprobación, aprobación posterior al último cambio por otra persona, revisión de los cambios sujetos a CODEOWNERS y resolución de conversaciones. Elimina aprobaciones obsoletas, impide borrado y force-push y tiene la lista de bypass vacía. Se admite merge commit para conservar la historia de promoción. El modo estricto de actualización con la base está desactivado para evitar sincronizaciones en sentido inverso entre ramas con commits de merge propios. Coordina promociones concurrentes y vuelve a ejecutar la comprobación sobre el resultado actualizado si la base cambió. [GitHub · verificaciones obligatorias](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks)

1. Durante la inicialización, incorpora una sola vez los archivos revisados del pipeline en la rama predeterminada. El escáner exige una copia del modelo en la rama base. Por ello el PR de instalación inicial requiere una revisión administrativa explícita y queda registrado como arranque previo al flujo protegido.
2. Crea `dev` y `test` desde el commit de inicialización de `main` usando GitHub. A partir de ese punto, las ramas feature se crean desde `dev`.
3. Conecta el canal de Slack siguiendo los pasos de abajo.
4. Ejecuta con una cuenta administradora `./scripts/configure-devsecops.ps1 -Activate`. El script exige que el workflow, CODEOWNERS y el archivo del modelo existan en las tres ramas antes de activar la política. Comprueba en Settings que los tres rulesets estén activos y registra su URL.
5. Ejecuta los escenarios y conserva los enlaces a PR, Actions y los artefactos. Usa ramas de prueba derivadas de `dev` y colaboradores distintos para autoría y revisión.

### Conectar Slack

En **GitHub → Settings → Environments → slack-devsecops → Environment variables**, registra `SLACK_USER_IDS` como un objeto JSON que asocie cada usuario de GitHub con su ID de miembro de Slack. Los avisos etiquetan a los revisores solicitados al abrir el PR y al autor al registrarse una aprobación o un resultado de seguridad. Para obtener el ID, en Slack abre el perfil del miembro y selecciona **⋯ → Copiar ID de miembro**. Las menciones se notifican a quienes ya pertenecen al canal.

Los informes de VulnMiner se publican en JSON y HTML. El aviso de Slack incluye el enlace de descarga al archivo HTML del intento correspondiente. Inicia sesión en GitHub para descargarlo y ábrelo en el navegador. Si el análisis no pudo generar el HTML, el aviso conserva el enlace de la ejecución.

El canal también recibe un aviso cuando se abre o reabre un PR hacia `dev`, `test` o `main`, o cuando sale de borrador. El aviso lista a los usuarios o equipos que GitHub tiene como revisores solicitados. Al registrarse una aprobación del commit vigente se envía otro aviso con el nombre del revisor y un enlace al PR, donde se consultan los checks y las demás condiciones del merge. Los dos avisos usan el secreto `SLACK_WEBHOOK_URL` del mismo entorno.

Para revisar el código completo desde GitHub, abre **Actions → DevSecOps → Run workflow**, selecciona **main** e inicia la ejecución. El workflow analiza todos los archivos compatibles de ese commit, conserva el JSON en **Artifacts** y envía a Slack el resultado, los conteos por severidad y el enlace de la ejecución. Si el modelo detecta hallazgos, GitHub registra el análisis como fallido y Slack indica que terminó con hallazgos. Este escaneo manual no interviene en el check de ningún PR.

1. En **Slack API → Your Apps**, elige **Create New App → From scratch**, asigna un nombre y selecciona el workspace. [Panel de aplicaciones de Slack](https://api.slack.com/apps)
2. En la app, abre **Incoming Webhooks**, activa **Activate Incoming Webhooks** y selecciona **Add New Webhook to Workspace**. Elige el canal del equipo y pulsa **Allow**. Para elegir un canal privado, tu cuenta debe ser miembro de ese canal. Copia la URL generada. [Guía oficial de Slack](https://api.slack.com/messaging/webhooks)
3. En **GitHub → Settings → Environments → slack-devsecops → Environment secrets**, crea el secreto `SLACK_WEBHOOK_URL` con la URL completa. El entorno está limitado a `main`. Guarda la URL únicamente en el campo del secreto. [Entorno slack-devsecops](https://github.com/LeonelTQL/SecureChatGMMT/settings/environments)
4. Con el workflow publicado en `main`, reproduce E02. El workflow **Avisos DevSecOps** debe registrar `Slack confirmó el envío.` y el canal debe recibir el resumen del PR bloqueado.

El aviso se ejecuta tras un fallo del workflow de PR, desde la rama predeterminada y con código de esa rama. Lee el ZIP como datos con límites de tamaño, valida la relación entre reporte y commit y envía un resumen sin fragmentos, credenciales ni respuestas de Slack. Un fallo de envío genera un registro propio y el check de seguridad conserva su resultado. GitHub retiene el JSON durante 14 días. La visibilidad del artefacto depende del acceso al repositorio público, por lo que en CI se omiten el código fuente y la ruta absoluta. Los hallazgos contienen rutas relativas para permitir su corrección. [GitHub · seguridad de workflows](https://docs.github.com/en/actions/reference/security/secure-use)

Slack sustituye a Telegram por decisión del equipo. El enunciado original pide Telegram Bot API, así que este cambio requiere la aceptación del docente si evalúa la plataforma indicada.

## Evidencias y defensa

Las evidencias locales reproducen Git, el CLI y la decisión del control por separado. Los reportes incluyen un hallazgo simulado en un archivo de configuración inerte, clasificado como `A02:2025` y `API8:2023`. La corrección conserva el historial del caso bloqueado. [Resultados y reportes JSON](evidence/devsecops/resultados.json) · [Validación local de rutas y webhook simulado](evidence/devsecops/politicas-local.json) · [Configuración consultada en GitHub](evidence/devsecops/configuracion-github.json)

| ID | Cómo demostrarlo en GitHub | Resultado y estado |
| --- | --- | --- |
| E01 | Abrir feature → dev con un cambio limpio, obtener revisión y comprobar el check. | Merge habilitado. CLI local dio 0. |
| E02 | Abrir feature → dev con el archivo inerte de la demo, en una rama temporal. | Check fallido y aviso. CLI local dio 1. Envío real pendiente. |
| E03 | Abrir feature → test. | Ruta rechazada. |
| E04 | Abrir feature → main. | Ruta rechazada. |
| E05 | Abrir dev → main. | Ruta rechazada. |
| E06 | Abrir dev → test después de E01 y revisar el check y el reporte. | Promoción habilitada. |
| E07 | Abrir test → main después de E06 y verificar controles finales y la revisión. | Integración estable habilitada. |
| E08 | Ejecutar la demo local con un modelo corrupto. Verificar el job en un repositorio descartable con un modelo inválido en la rama base. | Error preventivo. CLI local dio 2. |
| E09 | En una feature de demostración, hacer fallar una aserción inocua y abrir PR hacia dev. | El fallo del backend mantiene el bloqueo. |
| E10 | En el mismo PR de E02, retirar la configuración que causa el hallazgo y registrar un commit. | `synchronize` ejecuta nuevamente los controles. CLI local dio 0. |
| E11 | En un repositorio de demostración con las reglas activas, intentar actualizar directamente una rama protegida con un commit inocuo. | GitHub rechaza la actualización. |
| E12 | En un entorno descartable, usar un webhook revocado y repetir E02. Revisar ambos workflows. | Error de Slack y PR todavía bloqueado. |

Para la defensa, cada integrante puede seguir la cadena PR → commit → diff → reporte → check → notificación y explicar el significado de confianza, severidad y cobertura. La defensa usa los registros y la demostración en vivo. Guarda el identificador del run, el estado del check, el artefacto y el aviso recibido por cada escenario aplicable.

### Estado de la entrega al 14 de diciembre de 2026

- Se verificaron la compilación de AUTH, sus nueve pruebas y las cuatro ejecuciones del CLI. En Docker pasaron 44 pruebas de STEGO y 152 de file-analyzer, con 14 subpruebas. También pasaron los controles de permisos, 47 comprobaciones de integración y 73 validaciones funcionales con TLS, autenticación, RBAC y PostgreSQL reales. [Suites Python](evidence/devsecops/pytest-backend.json) · [Integración](evidence/devsecops/integration.json) · [Validación funcional](evidence/devsecops/backend-v1-live.json)
- En GitHub se guardaron los rulesets [dev #29508140](https://github.com/LeonelTQL/SecureChatGMMT/rules/29508140), [test #29508143](https://github.com/LeonelTQL/SecureChatGMMT/rules/29508143) y [main #29508144](https://github.com/LeonelTQL/SecureChatGMMT/rules/29508144) desactivados, y el entorno de Slack limitado a `main`.
- Por la instrucción de no hacer push, los workflows están en el espacio local. Falta publicarlos, crear las ramas de promoción, activar los rulesets, registrar el webhook y captar evidencias reales en GitHub y Slack.
