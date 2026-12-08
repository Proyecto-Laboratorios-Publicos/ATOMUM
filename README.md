# 🤖 ATOMUM: Sistema Multi-Agente Autónomo & Auditoría de Seguridad

🚀 **[Abrir ATOMUM — Centro de Control Autónomo en Streamlit](https://atomum-4q6wztkaf77phzygcghzbl.streamlit.app/)**

Plataforma modular de ingeniería de IA y ciberseguridad ofensiva/defensiva diseñada para ejecutar directivas técnicas, coordinar agentes especialistas en un SOC autónomo, gestionar ciclos controlados de auto-mejora de código mediante Pull Requests en GitHub y realizar auditorías de red, TLS/PQC y CBOM desde un panel operativo en tiempo real.

```text
+-------------------------------------------------------+
|          ATOMUM: Centro de Control Autónomo           |
|              (Streamlit Operations UI)                |
+-----------+---------------+---------------+-----------+
|               |               |               |
+-------+-------+ +-----+-------+ +-----+-------+ +-----+-------+
|   Consola     | | Multi-Agente  | | Auto-Mejora | | PortScanner |
|   Cognitiva   | | Orquestación  | | & GitHub PR | | & CBOM/Audit|
+---------------+ +-------------+ +-------------+ +-------------+
```


## ⚙️ Componentes Clave (/core, /atomum, /autonomous_loop & /security)

- **core/governance.py & pr_guard.py:** Capa de gobernanza, control de alcance (ScopeGuard / ScopePolicy), EmergencyStop, aprobación humana obligatoria (Human-in-the-Loop), evidencia validada (ValidatedEvidence) y cadena de auditoría inmutable con SHA-256 (verify_audit_chain).

- **autonomous_loop.py & autonomous_loop/github_pr_client.py:** Bucle autónomo SOC (SOCIncidentStage y roles threat_intel, recon, mitigation, cognitive), priorización de cola en tasks.json, sanitización contra Prompt Injection, guardado atómico y creación segura de Pull Requests en GitHub mediante tokens cifrados.

- **security/cve_cbom.py:** Correlación determinista de banners y dependencias contra catálogo CPE/CVE (OfflineCPERepository con caché TTL) y análisis criptográfico / Post-Cuántico (CBOMAnalyzer y CBOMAsset sellado con SHA-256).
  
- **security/port_scanner/:** Escáner asíncrono endurecido (HardenedPortDetector) con soporte async y síncrono (scan_ports_sync), detección de anomalías de borde (CDN/WAF), extracción de cabeceras HTTP y auditoría TLS/PQC (TLSAuditor).
  
- **security/mitre/ & security/mitigation/:** Mapeo de tácticas y técnicas MITRE ATT&CK con validadores Pydantic y motor de contención/remediación.

- **atomum/inference/ & runner.py:** Orquestador multi-agente conectado a Google Gemini (gemini-3.5-flash-lite / gemini-2.5-flash) que valida sintácticamente el código candidato mediante AST, ejecuta pytest y abre PRs gobernados.

## 🧬 Gobernanza Autónoma y Aprobación Humana (Human-in-the-Loop)

Toda propuesta crítica o de alto impacto originada por los agentes autónomos atraviesa un workflow protegido e inmutable antes de impactar en el repositorio remoto:

1. **Validación Sintáctica (AST) y Pruebas:** El sistema parsea el código candidato en búsqueda de errores o truncamientos y ejecuta validaciones/tests antes de proponer cambios.

2. **Evaluación de Gobernanza:** El GovernanceController verifica ScopeGuard y EmergencyStop, clasifica el impacto de la acción y evalúa si requiere aprobación explícita.

3. **Compuerta de Revisión Humana:** En caso de requerir aprobación, se pausa la ejecución local o de PR y se requiere el visto bueno del supervisor humano a través de la interfaz de Streamlit antes de avanzar.

4. **Despliegue Asíncrono y Auditoría SHA-256:** Una vez aprobado, se publica el cambio, se sella la evidencia técnica (ValidatedEvidence) y se registra el resultado en la cadena de auditoría encadenada con SHA-256 y en la bitácora compartida.

## 🛡️ Mapeo de Seguridad con MITRE ATT&CK

La plataforma integra de forma nativa el marco MITRE ATT&CK en cada uno de sus agentes especialistas. Esto permite que la inteligencia de amenazas, la correlación CBOM/CVE, el reconocimiento de superficie y las revisiones de código utilicen un lenguaje estándar y unificado para categorizar tácticas y técnicas, facilitando la auditoría forense y la respuesta ante incidentes.

## 🧠 Orquestación Multi-Agente y Flujo Modular

El núcleo de ATOMUM desacopla el razonamiento de la ejecución mediante una arquitectura de agentes y workers especializados:

- **Agentes SOC** Enruta tareas priorizadas desde tasks.json a través de los roles threat_intel, recon, mitigation y cognitive, recorriendo las etapas formales detectado, enriquecido, evaluado, gobernado, mitigado y verificado.
  
- **Cognitive Planner & Autonomous Runner:** Descompone objetivos técnicos, coordina la inferencia con Gemini y ejecuta ciclos de auto-mejora (self_improve) o ciclos SOC (autonomous_cycle) en GitHub Actions (.github/workflows/autonomous_soc.yml).
  

## ⚡ Stack Tecnológico

- Python 3.11+

- Streamlit (Interfaz gráfica de operaciones en tiempo real)

- Google GenAI SDK / Gemini (Inferencia cognitiva y triaje técnico)

- GitHub Actions (Workers programados y bajo demanda con serialización por concurrency y publicación de artefactos forenses)

- PostgreSQL + Redis (Persistencia cloud desacoplada y caché rápida de estado)

- Aiohttp & Aiohttp-Retry (Gestión de red asíncrona de alto rendimiento)

- Pydantic & Pytest (Validación estricta de esquemas y pruebas automatizadas)


## 💾 Arquitectura de Memoria y Persistencia (Módulos /memory)

El sistema implementa un modelo de memoria híbrido y desacoplado para garantizar la trazabilidad, el contexto a largo plazo y la autoevaluación:

- **memory/store.py (PersistentStore):** Gestor central de transacciones que combina Redis (para caché rápida de estado) y PostgreSQL (para almacenamiento inmutable a largo plazo de registros de ejecución, históricos y purga de registros expirados).

- **memory/context_manager.py (ContextManager):** Administrador de contexto del sistema, conectado directamente a la infraestructura de datos para registrar y recuperar eventos críticos en formato UTC estandarizado.

- **memory/episodic/ & memory/semantic/:** Estructuras dedicadas a almacenar eventos específicos y conocimientos estructurados del dominio (amenazas, políticas, activos y snapshots de auditoría).


## 🗺️ Roadmap & Próximas Actualizaciones

- [x] Correlación CPE/CBOM y postura criptográfica/PQC (security/cve_cbom.py con caché TTL y hash SHA-256).

- [x] Escáner TCP endurecido y auditoría TLS (security/port_scanner/ con detección de anomalías de borde y modo síncrono/asíncrono).

- [x] Bucle autónomo SOC con máquina de estados, priorización en tasks.json, cadena SHA-256 y exportación de auditoría.

- [ ] Escaneo de Aplicaciones Web (DAST): Fuzzing asíncrono de directorios, detección de tecnologías web y auditoría de cabeceras HTTP/HTTPS (HSTS, CSP, X-Frame-Options).

- [ ] Mapeo Topológico de Red (CIDR): Barrido de hosts activos en rangos completos de subred (ej. 192.168.1.0/24) y graficado de nodos vivos previo al escaneo de puertos.


## 🛠️ Requisitos de Entorno y Ejecución

Para ejecutar el sistema localmente, en GitHub Actions o en Streamlit Cloud, configura las variables correspondientes:

```markdown
- **GEMINI_API_KEY:** Clave de API de Gemini para el motor cognitivo.

- **GH_TOKEN:** Token de acceso personal con permisos para crear Pull Requests.

- **POSTGRES_DATABASE_URL / UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN:** Credenciales para persistencia cloud y caché.

- **ATOMUM_ALLOWED_DOMAINS / ATOMUM_EMERGENCY_STOP:** Control de alcance de ScopeGuard y interruptor de parada de emergencia.

```

## 📂 Estructura del Proyecto
```text
ATOMUM/
├── .github/           # Workflows de CI y workers autónomos (autonomous_soc.yml)
├── atomum/            # Capa de inferencia y servicios cognitivos
├── autonomous_loop/   # Cliente de PRs en GitHub y submódulos de orquestación
├── core/              # Motor principal, gobernanza SHA-256, guardrails y políticas
├── memory/            # PersistentStore, ContextManager, memoria episódica/semántica
├── security/          # Escáner TCP/TLS, CBOM/CPE, MITRE ATT&CK y mitigación
├── skills/            # Herramientas modulares de sistema, Git y datos
├── tests/             # Suite de pruebas unitarias automatizadas (pytest)
├── app.py             # Interfaz principal de control en Streamlit
├── autonomous_loop.py # Bucle autónomo SOC v5.3 y máquina de estados
├── runner.py          # Orquestador de auto-mejora y flujo de PRs en GitHub
├── tasks.json         # Cola operativa priorizada de misiones SOC
└── cli.py             # Interfaz de ejecución por línea de comandos
```

## 🚀 Despliegue y Configuración

**1. Clonar el repositorio:**
   ```bash
git clone [https://github.com/Proyecto-Laboratorios-Publicos/ATOMUM.git](https://github.com/Proyecto-Laboratorios-Publicos/ATOMUM.git)
cd ATOMUM
   ```

**2. Instalar dependencias:**

   ```bash
pip install -r requirements.txt
   ```

**3. Configurar variables de entorno (o secrets en Streamlit):**
   ```env
GEMINI_API_KEY=tu_clave_de_api_aqui
GH_TOKEN=tu_token_de_github_aqui
ATOMUM_LLM_MODEL=gemini-3.5-flash-lite
   ```
**4. Ejecutar la interfaz de control:**
   ```bash
streamlit run app.py
   ```

## 🛡️ Principios Operativos 

- **Seguridad Primero:** Ninguna directiva evade los guardarraíses constitucionales, ScopeGuard, PromptInjectionGuard ni EmergencyStop.

- **Evidencia Verificable:** Cada ejecución relevante queda trazada con sellado SHA-256 y bitácoras sincronizadas.

- **Resiliencia:** Reintentos automáticos, guardado atómico y manejo elegante de excepciones de red o subprocesos.

---

**Versión actual:** `ATOMUM v5.0` · **Estado:** Producción / Auditoría Activa · **Licencia:** Apache-2.0
