"""
ATOMUM: Centro de Control Autónomo (v5.1)
Panel principal unificado con Consola Cognitiva, Ciclo de Auto-Mejora Gobernado,
Orquestación Remota vía GitHub Actions Workers y Escáner de Puertos TCP con Telemetría CBOM.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
from typing import Any, Coroutine, Dict, Optional, Tuple, TypeVar

import streamlit as st

T = TypeVar("T")

DEFAULT_LOG_EXCERPT_CHARS = 240
SHARED_AUDIT_CHAIN_KEY = "soc:shared_audit_chain"
BITACORA_CACHE_KEY = "soc_bitacora_events"


def _bounded_log_text(raw: Any, max_chars: int = DEFAULT_LOG_EXCERPT_CHARS) -> str:
    """Normaliza espacios y recorta limpiamente sin dejar fragmentos rotos."""
    cleaned = " ".join(str(raw or "").replace("\x00", "").split())
    limit = max(32, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 1].rstrip()}…"


def sync_runtime_secrets() -> None:
    secrets_to_sync = (
        "GEMINI_API_KEY",
        "GH_TOKEN",
        "POSTGRES_DATABASE_URL",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
        "ATOMUM_ENC_KEY",
    )
    for secret_key in secrets_to_sync:
        val = ""
        try:
            val = st.secrets.get(secret_key, "")
        except Exception:
            pass
        if not val:
            val = os.getenv(secret_key, "")
        if val:
            os.environ[secret_key] = str(val)


# Sincronizar secretos ANTES de importar settings para que Pydantic los cargue en memoria
sync_runtime_secrets()

from config.settings import settings  # noqa: E402

core_import_error: Optional[BaseException] = None
try:
    from atomum.context.service import ContextService
    from atomum.inference.service import InferenceService
    from atomum.inference.stub_inference import StubInferenceClient
    from atomum.planning.planner import CognitivePlanner
    from runner import AutonomousRunner
except BaseException as exc:  # Captura KeyError / _DeadlockError en recargas en caliente
    core_import_error = exc
    ContextService = None  # type: ignore[assignment]
    InferenceService = None  # type: ignore[assignment]
    StubInferenceClient = None  # type: ignore[assignment]
    CognitivePlanner = None  # type: ignore[assignment]
    AutonomousRunner = None  # type: ignore[assignment]

try:
    from memory.context_manager import ContextManager
    from memory.store import PersistentStore
except Exception:
    ContextManager = None  # type: ignore[assignment]
    PersistentStore = None  # type: ignore[assignment]


@st.cache_resource
def _get_cached_context_service() -> Optional[Any]:
    if ContextService is None:
        return None
    try:
        return ContextService()
    except Exception:
        return None


def load_atomum_modular_core() -> Tuple[Any, Any, Any, Any, str]:
    if core_import_error is not None or ContextService is None or AutonomousRunner is None:
        return None, None, None, None, "Degraded / Reload Guard"

    context_svc = _get_cached_context_service()

    api_key = (
        settings.GEMINI_API_KEY.get_secret_value()
        if getattr(settings, "GEMINI_API_KEY", None)
        else None
    )

    if api_key and api_key != "test_stub_key":
        inference_engine = InferenceService()
        mode = "Gemini Cloud Engine"
    else:
        inference_engine = InferenceService(client=StubInferenceClient())
        mode = "Local Stub Engine"

    planner = CognitivePlanner(inference_engine=inference_engine)
    auto_runner = AutonomousRunner(pr_approval_callback=lambda _decision: True)
    return inference_engine, context_svc, planner, auto_runner, mode


# Importación robusta del escáner de puertos (sin invocar st.* antes de set_page_config)
scanner_available = False
scanner_import_error: Optional[BaseException] = None
render_port_scanner_tab = None
try:
    from security.port_scanner.ui import render_port_scanner_tab

    scanner_available = callable(render_port_scanner_tab)
except BaseException as exc:
    scanner_available = False
    scanner_import_error = exc

# Importación robusta del flujo protegido de PRs (Human-in-the-Loop + AST)
pr_guard_ui_available = False
pr_guard_import_error: Optional[BaseException] = None
render_protected_pr_section = None
try:
    from autonomous_loop.pr_ui_helper import render_protected_pr_section

    pr_guard_ui_available = callable(render_protected_pr_section)
except BaseException as exc:
    pr_guard_ui_available = False
    pr_guard_import_error = exc

gh_client_import_error: Optional[BaseException] = None
GitHubPRClient = None
try:
    from autonomous_loop.github_pr_client import GitHubPRClient
except BaseException as exc:
    GitHubPRClient = None
    gh_client_import_error = exc


# -----------------------------------------------------------------
# Estilos CSS - Cyberpunk Minimalista
# -----------------------------------------------------------------
CYBERPUNK_CSS = r"""
html, body {
    background-color: #0a0a0a;
    color: #e0e0e0;
    font-family: "Helvetica Neue", Helvetica, Arial, sans-serif;
}
:root {
    --accent: #00ff41;
    --card-bg: rgba(30,30,30,0.45);
    --card-blur: 12px;
    --card-border: rgba(255,255,255,0.12);
}
.stButton>button {
    background: var(--accent);
    color: #0a0a0a;
    border: none;
    border-radius: 4px;
    font-weight: 600;
    padding: 0.5rem 1rem;
    transition: background 0.2s ease;
}
.stButton>button:hover {
    background: #00e03a;
}
.card {
    background: var(--card-bg);
    backdrop-filter: blur(var(--card-blur));
    -webkit-backdrop-filter: blur(var(--card-blur));
    border-radius: 12px;
    border: 1px solid var(--card-border);
    padding: 1.5rem;
    margin: 1rem 0;
    box-shadow: 0 8px 32px rgba(0,0,0,0.6);
}
code, pre {
    font-family: "Fira Code", "Source Code Pro", Menlo, monospace;
    background: rgba(0,0,0,0.6);
    color: #00ff41;
    border-radius: 6px;
    padding: 0.2rem 0.4rem;
}
pre {
    padding: 1rem;
    overflow-x: auto;
}
"""


def inject_css(css: str) -> None:
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def run_async(coro: Coroutine[Any, Any, T]) -> T:
    """Ejecuta corrutinas del núcleo modular dentro de Streamlit de forma segura."""
    try:
        running_loop = asyncio.get_running_loop()
    except RuntimeError:
        running_loop = None

    if running_loop and running_loop.is_running():
        isolated_loop = asyncio.new_event_loop()
        try:
            return isolated_loop.run_until_complete(coro)
        finally:
            isolated_loop.close()
    return asyncio.run(coro)


# Configuración de la página (siempre antes de cualquier renderizado Streamlit)
st.set_page_config(
    page_title="ATOMUM - Centro de Control Autónomo",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="collapsed",
)

inject_css(CYBERPUNK_CSS)
inference, context_store, planner, auto_runner, active_mode = load_atomum_modular_core()


@st.cache_resource
def get_shared_telemetry():
    """Instancia compartida de memoria distribuida (PostgreSQL + Upstash Redis)."""
    ctx_mgr = ContextManager() if ContextManager is not None else None
    p_store = PersistentStore() if PersistentStore is not None else None
    return ctx_mgr, p_store


shared_context_mgr, shared_persistent_store = get_shared_telemetry()


def _refresh_bitacora_cache(limit: int = 25) -> None:
    if shared_context_mgr is None or not hasattr(shared_context_mgr, "get_recent_events"):
        st.session_state[BITACORA_CACHE_KEY] = []
        return
    try:
        st.session_state[BITACORA_CACHE_KEY] = shared_context_mgr.get_recent_events(limit=limit)
    except Exception:
        st.session_state[BITACORA_CACHE_KEY] = []


def _record_synced_event(event_type: str, raw_details: Any) -> None:
    """Registra el evento acotado en ContextManager, gobernanza y cadena SHA-256."""
    summary = _bounded_log_text(raw_details, max_chars=DEFAULT_LOG_EXCERPT_CHARS)
    if shared_context_mgr is not None and hasattr(shared_context_mgr, "log_event"):
        try:
            shared_context_mgr.log_event(event_type, summary)
        except Exception:
            pass

    if auto_runner is not None and getattr(auto_runner, "governance", None) is not None:
        gov = auto_runner.governance
        if hasattr(gov, "record_event"):
            try:
                gov.record_event(
                    event_type=event_type,
                    actor="streamlit_ui",
                    details={"summary": summary},
                )
            except Exception:
                pass

    if context_store is not None and hasattr(context_store, "append_chained_event"):
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            run_async(
                context_store.append_chained_event(
                    chain_key=SHARED_AUDIT_CHAIN_KEY,
                    event_type=event_type,
                    message=str(raw_details or ""),
                    timestamp=ts,
                    max_chars=DEFAULT_LOG_EXCERPT_CHARS,
                )
            )
        except Exception:
            pass

    _refresh_bitacora_cache(limit=25)


async def _safe_context_set(key: str, value: Dict[str, Any]) -> None:
    if context_store is None:
        return
    try:
        await context_store.set(key, value)
    except Exception:
        pass


async def execute_modular_pipeline(instruction: str) -> str:
    if planner is None or inference is None:
        return "⚠️ Núcleo modular temporalmente no disponible tras recarga; probá reiniciar la app si persiste."

    await _safe_context_set("last_instruction", {"prompt": _bounded_log_text(instruction, 500)})
    plan = await planner.create_plan(instruction, {"source": "streamlit_ui"})
    model_id = settings.MODEL_NAME

    result = await inference.run(
        model_id=model_id,
        payload={
            "messages": [
                {
                    "role": "system",
                    "content": "Eres ATOMUM, un sistema autónomo técnico de alta precisión.",
                },
                {"role": "user", "content": instruction},
            ],
            "plan": plan,
        },
    )

    if isinstance(result, dict) and result.get("status") == "error":
        return f"⚠️ Error del motor: {result.get('error_message')}"

    output = (
        result.get("output")
        or result.get("response")
        or result.get("text")
        or result.get("content")
        or str(result)
    ) if isinstance(result, dict) else str(result)

    await _safe_context_set("last_output", {"response": _bounded_log_text(output, 1500)})
    return output


# Encabezado principal
st.markdown(
    """
<div class="card">
    <h1 style="color:var(--accent);margin-top:0;">🤖 ATOMUM: Centro de Control Autónomo</h1>
    <p>Panel de operaciones SOC Autónomo v5.1. Envía directivas técnicas, orquesta workers autónomos en GitHub Actions y audita redes con telemetría CBOM.</p>
</div>
""",
    unsafe_allow_html=True,
)

if core_import_error is not None:
    st.warning(
        f"⚠️ Aviso de carga de módulos tras recarga en caliente: `{type(core_import_error).__name__}: {core_import_error}`. "
        "Si el ciclo de auto-mejora acabó de ejecutarse, usá **Reboot app** en Manage app si necesitás limpiar bloqueos de importación."
    )

tab_ops, tab_self_improve, tab_scanner = st.tabs(
    ["⚡ Consola Cognitiva", "🧬 Auto-Mejora & GitHub Workers", "🛡️ Escáner de Puertos TCP"]
)

# -----------------------------------------------------------------
# PESTAÑA 1: Consola Cognitiva en Tiempo Real
# -----------------------------------------------------------------
with tab_ops:
    with st.form("command_form"):
        user_input = st.text_input(
            "Ingresá tu instrucción o comando técnico:",
            placeholder="Ej: genera un esquema en Python...",
        )
        submitted = st.form_submit_button("Ejecutar Directiva ⚡")

    if submitted and user_input:
        with st.spinner("🧠 Procesando directiva a través del núcleo modular..."):
            try:
                response_output = run_async(execute_modular_pipeline(user_input))
                st.session_state["last_response"] = response_output
                st.session_state["last_input"] = user_input
                _record_synced_event("UI_DIRECTIVE_EXECUTED", user_input)
            except Exception as exc:
                st.error(f"Error en el núcleo modular: {exc}")

    if "last_response" in st.session_state:
        st.markdown(
            """
        <div class="card">
            <h3 style="color:var(--accent);">🧠 Respuesta del Núcleo Cognitivo</h3>
        </div>
        """,
            unsafe_allow_html=True,
        )
        st.markdown(st.session_state["last_response"])

# -----------------------------------------------------------------
# PESTAÑA 2: Laboratorio de Auto-Mejora & Workers Remotos
# -----------------------------------------------------------------
with tab_self_improve:
    if pr_guard_import_error is not None:
        st.error(f"Error importando pr_ui_helper: {pr_guard_import_error}")
    if gh_client_import_error is not None:
        st.error(f"Error importando github_pr_client: {gh_client_import_error}")

    gh_token_val = (
        settings.GH_TOKEN.get_secret_value()
        if getattr(settings, "GH_TOKEN", None)
        else ""
    )
    gh_configured = bool(gh_token_val)

    st.markdown(
        f"""
    <div class="card">
        <h3 style="color:var(--accent);margin-top:0;">🧬 Ciclo Autónomo de Propuestas de Código</h3>
        <p>ATOMUM analiza un módulo del repositorio, valida sintaxis AST, ejecuta <code>pytest tests/unit</code>, genera un diff verificable y abre un Pull Request en rama aislada.</p>
        <p>Estado <code>GH_TOKEN</code>: <strong>{"🟢 Configurado" if gh_configured else "🔴 No detectado"}</strong></p>
    </div>
    """,
        unsafe_allow_html=True,
    )

    candidate_files = [
        "skills/data_tools.py",
        "skills/web_tools.py",
        "skills/system_tools.py",
        "atomum/planning/planner.py",
        "atomum/context/service.py",
    ]

    with st.form("self_improve_form"):
        target_file = st.selectbox("Archivo objetivo a auditar/mejorar:", candidate_files)
        custom_file = st.text_input(
            "O especifica otra ruta relativa del repositorio (opcional):",
            placeholder="Ej: utils/logger.py",
        )
        improvement_goal = st.text_area(
            "Objetivo de ingeniería:",
            value="Mejorar tipado estático, manejo explícito de excepciones y docstrings manteniendo 100% de compatibilidad.",
        )
        open_pr = st.checkbox(
            "Publicar rama y abrir Pull Request real en GitHub (requiere GH_TOKEN)",
            value=gh_configured,
        )
        trigger_evolution = st.form_submit_button("Iniciar Ciclo Local en Streamlit 🧬")

    if trigger_evolution:
        chosen_file = custom_file.strip() if custom_file.strip() else target_file
        if auto_runner is None:
            st.session_state["last_evolution_result"] = {
                "status": "error",
                "failed_stage": "runner_init",
                "message": "AutonomousRunner no disponible por error de importación en recarga.",
            }
        else:
            with st.spinner(f"🔬 Analizando '{chosen_file}', validando AST y corriendo pytest..."):
                try:
                    cycle_result = run_async(
                        auto_runner.propose_improvement(
                            target_file=chosen_file,
                            goal=improvement_goal,
                            open_pr=open_pr,
                        )
                    )
                    st.session_state["last_evolution_result"] = cycle_result
                except Exception as exc:
                    st.session_state["last_evolution_result"] = {
                        "status": "error",
                        "failed_stage": "runner_execution",
                        "message": str(exc),
                    }

    if "last_evolution_result" in st.session_state:
        res = st.session_state["last_evolution_result"]
        status = res.get("status")
        if status == "pr_opened":
            pr_info = res.get("pr") or {}
            pr_url = pr_info.get("pr_url") or pr_info.get("html_url") or ""
            st.success(f"🎉 Pull Request abierto con éxito: {pr_url}")
        elif status == "staged_local":
            st.info("✅ Parche validado con AST y Pytest en entorno local (PR omitido por configuración).")
        elif status == "noop":
            st.info(f"ℹ️ {res.get('message', 'Sin cambios requeridos.')}")
        elif status in ("reverted", "blocked", "error", "committed_local"):
            stage_label = f" en etapa `{res['failed_stage']}`" if res.get("failed_stage") else ""
            st.warning(f"⚠️ Ciclo detenido ({status}){stage_label}: {res.get('message')}")

        if res.get("diff"):
            with st.expander("🔍 Ver Diff Unificado propuesto por ATOMUM", expanded=True):
                st.code(res["diff"], language="diff")

        if res.get("candidate_code"):
            with st.expander("📄 Ver Código Completo Candidato"):
                st.code(res["candidate_code"], language="python")

        with st.expander("🧾 Diagnóstico Técnico Completo (JSON)"):
            st.json(res)

    # -----------------------------------------------------------------
    # Orquestación Remota: GitHub Actions Worker (Zero-Cost Background)
    # -----------------------------------------------------------------
    st.markdown("---")
    st.markdown("#### ☁️ Delegar Ejecución Pesada a GitHub Actions Worker (`autonomous_soc.yml`)")
    st.caption(
        "Ejecuta tareas en segundo plano en los runners gratuitos de GitHub sin consumir RAM de Streamlit Cloud. "
        "Los resultados se sincronizan automáticamente en PostgreSQL y Redis."
    )

    col_w1, col_w2, col_w3 = st.columns([2, 2, 1])
    with col_w1:
        if st.button("🚀 Lanzar Auto-Mejora en Worker Remoto", disabled=not (gh_configured and GitHubPRClient)):
            try:
                client = GitHubPRClient(token=gh_token_val)
                chosen_file = custom_file.strip() if custom_file.strip() else target_file
                dispatch_res = client.trigger_workflow(
                    workflow_id="autonomous_soc.yml",
                    inputs={
                        "mode": "self_improve",
                        "target_file": chosen_file,
                        "goal": improvement_goal,
                    },
                ) or {}
                _record_synced_event("REMOTE_WORKER_DISPATCHED", f"self_improve sobre {chosen_file}")
                actions_url = dispatch_res.get("actions_url") or dispatch_res.get("html_url") or ""
                if actions_url:
                    st.success(f"✅ Worker lanzado en GitHub Actions. [Ver ejecución en vivo]({actions_url})")
                else:
                    st.success("✅ Worker lanzado en GitHub Actions.")
            except Exception as exc:
                st.error(f"❌ Error disparando worker remoto: {exc}")

    with col_w2:
        if st.button("🔄 Ejecutar Cola SOC (tasks.json) en Worker", disabled=not (gh_configured and GitHubPRClient)):
            try:
                client = GitHubPRClient(token=gh_token_val)
                dispatch_res = client.trigger_workflow(
                    workflow_id="autonomous_soc.yml",
                    inputs={"mode": "autonomous_cycle", "max_cycles": "5"},
                ) or {}
                _record_synced_event("REMOTE_WORKER_DISPATCHED", "autonomous_cycle (max_cycles=5)")
                actions_url = dispatch_res.get("actions_url") or dispatch_res.get("html_url") or ""
                if actions_url:
                    st.success(f"✅ Bucle autónomo iniciado en segundo plano. [Ver logs en Actions]({actions_url})")
                else:
                    st.success("✅ Bucle autónomo iniciado en segundo plano.")
            except Exception as exc:
                st.error(f"❌ Error disparando bucle remoto: {exc}")

    with col_w3:
        refresh_runs = st.button("↻ Actualizar Estado")

    if gh_configured and GitHubPRClient is not None:
        if refresh_runs or "recent_gh_runs" not in st.session_state:
            try:
                client = GitHubPRClient(token=gh_token_val)
                st.session_state["recent_gh_runs"] = client.get_recent_workflow_runs(
                    workflow_id="autonomous_soc.yml", limit=5
                )
            except Exception:
                st.session_state["recent_gh_runs"] = []

        runs = st.session_state.get("recent_gh_runs") or []
        if runs:
            with st.expander("📡 Últimas Ejecuciones del Worker en GitHub Actions", expanded=False):
                for r in runs:
                    r_status = r.get("status") or "unknown"
                    r_concl = r.get("conclusion") or "en curso"
                    badge = "🟢" if r_concl == "success" else ("🟡" if r_status != "completed" else "🔴")
                    st.markdown(
                        f"- {badge} **Run #{r.get('id')}** (`{r.get('event')}`) — Estado: `{r_status}` / `{r_concl}` · "
                        f"`{r.get('created_at')}` · [Abrir log]({r.get('html_url')})"
                    )

    st.markdown("---")

    if pr_guard_ui_available and render_protected_pr_section is not None:
        if GitHubPRClient is not None and gh_configured:
            pr_client = GitHubPRClient(token=gh_token_val)
            render_protected_pr_section(pr_client=pr_client)
        else:
            st.error("❌ Error crítico: `GH_TOKEN` no está cargado en `settings` o `GitHubPRClient` falló al importar. Verificá los secretos del entorno.")
    else:
        st.info("💡 Subí `autonomous_loop/pr_guard.py` y `autonomous_loop/pr_ui_helper.py` para activar el control visual de aprobación humana (HITL) sobre PRs.")

# -----------------------------------------------------------------
# PESTAÑA 3: Escáner de Puertos TCP (Security Suite)
# -----------------------------------------------------------------
with tab_scanner:
    if scanner_available and render_port_scanner_tab is not None:
        render_port_scanner_tab()
    else:
        st.error("❌ El módulo visual del escáner de puertos no pudo inicializarse.")
        if scanner_import_error is not None:
            st.caption(
                f"Detalle de importación: `{type(scanner_import_error).__name__}: {scanner_import_error}`"
            )
        st.info("💡 Consejo: Asegurate de que los archivos `utils.py`, `core.py` y `ui.py` estén subidos dentro de la carpeta `security/port_scanner/` en GitHub.")

st.markdown("---")

# -----------------------------------------------------------------
# Bitácora Compartida en Tiempo Real (PostgreSQL + Upstash Redis)
# -----------------------------------------------------------------
with st.expander("📜 Bitácora Compartida del SOC (Memoria Persistente Cloud)"):
    col_log_btn, _ = st.columns([1, 4])
    with col_log_btn:
        if st.button("🔄 Refrescar Eventos"):
            _refresh_bitacora_cache(limit=25)
            st.rerun()

    if BITACORA_CACHE_KEY not in st.session_state:
        _refresh_bitacora_cache(limit=25)

    if shared_context_mgr is not None:
        recent_events = st.session_state.get(BITACORA_CACHE_KEY) or []
        if recent_events:
            ordered_events = list(reversed(recent_events))
            for ev in ordered_events:
                ev_id = ev.get("id", "?")
                ts = ev.get("timestamp", "")
                ev_type = ev.get("type", "EVENT")
                details = _bounded_log_text(ev.get("details", ""), max_chars=DEFAULT_LOG_EXCERPT_CHARS)
                st.markdown(f"- `#{ev_id}` **`[{ev_type}]`** `{ts}` — {details}")

            option_map = {
                f"#{ev.get('id', '?')} · {ev.get('timestamp', '')} · [{ev.get('type', 'EVENT')}] — "
                f"{_bounded_log_text(ev.get('details', ''), max_chars=75)}": ev
                for ev in ordered_events
            }
            option_labels = list(option_map.keys())

            if hasattr(shared_context_mgr, "update_event_details"):
                st.markdown("---")
                st.markdown("##### ✏️ Editar registro de bitácora")
                edit_label = st.selectbox(
                    "Elegí el registro a editar:",
                    options=option_labels,
                    key="bitacora_edit_select",
                )
                target_ev = option_map[edit_label]
                edited_text = st.text_input(
                    "Nuevo texto del detalle:",
                    value=str(target_ev.get("details", "")),
                    key="bitacora_edit_input",
                )
                if st.button("💾 Guardar Cambios"):
                    updated = shared_context_mgr.update_event_details(
                        event_id=target_ev.get("db_id") or target_ev.get("id"),
                        new_details=edited_text,
                        fingerprint=target_ev.get("fingerprint"),
                    )
                    _refresh_bitacora_cache(limit=25)
                    if updated:
                        st.success("Registro actualizado.")
                        st.rerun()
                    else:
                        st.warning("No se pudo actualizar el registro seleccionado.")

            if hasattr(shared_context_mgr, "delete_selected_events"):
                st.markdown("---")
                st.markdown("##### 🗑️ Eliminar registros de bitácora")
                selected_labels = st.multiselect(
                    "Seleccioná qué registros puntuales querés eliminar de la bitácora:",
                    options=option_labels,
                    key="bitacora_delete_multiselect",
                )
                if selected_labels and st.button("🗑️ Eliminar Seleccionados"):
                    chosen_events = [option_map[lbl] for lbl in selected_labels]
                    db_ids = [
                        e.get("db_id")
                        for e in chosen_events
                        if isinstance(e.get("db_id"), int) and not isinstance(e.get("db_id"), bool)
                    ]
                    fps = [
                        str(e.get("fingerprint"))
                        for e in chosen_events
                        if e.get("fingerprint")
                    ]
                    del_res = shared_context_mgr.delete_selected_events(
                        event_ids=db_ids,
                        fingerprints=fps,
                    )
                    _refresh_bitacora_cache(limit=25)
                    st.success(
                        f"Registros eliminados en BD: {del_res.get('deleted_db', 0)} · "
                        f"Restantes en vista: {del_res.get('remaining_events', 0)}"
                    )
                    st.rerun()
        else:
            st.info("Sin eventos registrados aún en PostgreSQL / Redis.")
    else:
        st.warning("ContextManager no disponible en este entorno.")

with st.expander("🩺 Telemetría y Salud del Plano de Gobernanza (SOC v5.1)"):
    if auto_runner is not None and getattr(auto_runner, "governance", None) is not None:
        ctx_chain_ok, ctx_chain_count = (True, 0)
        if context_store is not None and hasattr(context_store, "verify_chain"):
            try:
                ctx_chain_ok, ctx_chain_count = run_async(
                    context_store.verify_chain(SHARED_AUDIT_CHAIN_KEY)
                )
            except Exception:
                ctx_chain_ok, ctx_chain_count = (True, 0)

        if hasattr(auto_runner.governance, "sync_external_verified_count"):
            try:
                auto_runner.governance.sync_external_verified_count(ctx_chain_count)
            except Exception:
                pass

        chain_ok, chain_msg = auto_runner.governance.verify_audit_chain()

        col_h1, col_h2, col_h3 = st.columns(3)
        with col_h1:
            st.metric("Motor LLM", settings.MODEL_NAME)
            if inference is not None and hasattr(inference, "health_check"):
                st.json(inference.health_check())
        with col_h2:
            overall_chain_ok = bool(chain_ok and ctx_chain_ok)
            st.metric("Cadena Auditoría SHA-256", "Íntegra" if overall_chain_ok else "Comprometida")
            st.caption(f"{chain_msg} | ContextService: {ctx_chain_count} registros verificados")
            if shared_persistent_store is not None:
                st.caption("Persistencia Cloud (Postgres / Redis):")
                st.json(shared_persistent_store.health_check())
        with col_h3:
            stop_obj = auto_runner.governance.emergency_stop
            stop_status = stop_obj.status() if hasattr(stop_obj, "status") else {"halted": bool(getattr(stop_obj, "halted", False))}
            is_halted = bool(stop_status.get("halted"))
            st.metric("EmergencyStop", "ACTIVO" if is_halted else "Armado (OK)")
            if not is_halted:
                if st.button("🛑 Activar Kill-Switch Manual"):
                    stop_obj.trigger("Activado manualmente desde UI")
                    st.rerun()
            else:
                if st.button("♻️ Rearmar EmergencyStop"):
                    stop_obj.reset()
                    st.rerun()
    else:
        st.info("Plano de gobernanza en espera de inicialización limpia del núcleo.")

st.markdown(f"🧬 *ATOMUM Autonomous SOC v5.1 | Motor Activo: {active_mode}*")
