import {
  formatDuration,
  formatTimestamp,
  formatTokens,
  roleLabel,
  statusLabel,
  stepStatusSymbol,
} from "../format.js";
import { isSafeHttpUrl, safeText } from "../security.js";
import { isBlockedStatus } from "../state.js";
import type { AgentNode, NormalizedEvent } from "../types.js";

interface DetailDrawerProps {
  agent: AgentNode | null;
  subagents: AgentNode[];
  timeline: NormalizedEvent[];
  nowMs: number;
  loadingTimeline: boolean;
  onClose: () => void;
  onInspectSubagent: (subagent: AgentNode) => void;
  onRequestStop: (agent: AgentNode) => void;
  onOpenExternal: (url: string) => void;
}

function formatEventSummary(ev: NormalizedEvent): string {
  switch (ev.kind.type) {
    case "agent_upserted":
      return `Estado actualizado: ${statusLabel(ev.kind.node.status)}`;
    case "steps_updated":
      return `Checklist actualizada (${ev.kind.steps.length} pasos)`;
    case "tool_started":
      return `${ev.kind.activity.tool_name}: ${ev.kind.activity.summary}`;
    case "token_usage_updated":
      return `Tokens acumulados: ${formatTokens(ev.kind.usage.total_tokens)}`;
    case "quota_updated":
      return `Cuota actualizada (${ev.kind.buckets.length} buckets)`;
    case "alert_raised":
      return `Alerta [${ev.kind.alert.severity}]: ${ev.kind.alert.title}`;
    case "alert_resolved":
      return `Resuelto [${ev.kind.rule_id}]: ${ev.kind.reason}`;
    case "status_changed":
      return `Transición -> ${statusLabel(ev.kind.status)}${ev.kind.reason ? ` (${ev.kind.reason})` : ""}`;
    case "log_line":
      return ev.kind.message;
  }
}

export function DetailDrawer({
  agent,
  subagents,
  timeline,
  nowMs,
  loadingTimeline,
  onClose,
  onInspectSubagent,
  onRequestStop,
  onOpenExternal,
}: DetailDrawerProps) {
  if (!agent) {
    return null;
  }

  const blocked = isBlockedStatus(agent.status);
  const elapsed = Math.max(0, (agent.completed_at_ms ?? nowMs) - agent.started_at_ms);
  const safeCurrentUrl = isSafeHttpUrl(agent.current_url) ? agent.current_url : null;
  const safeToolUrl = isSafeHttpUrl(agent.current_tool?.target_url)
    ? agent.current_tool?.target_url
    : null;

  return (
    <aside class="detail-drawer" aria-label="Detalle del agente">
      <div class="drawer-head">
        <div>
          <div class="drawer-kicker">
            {roleLabel(agent.role)} · {statusLabel(agent.status)}
          </div>
          <h2>{agent.name}</h2>
          <div class="mono muted">{agent.id}</div>
        </div>
        <button type="button" class="btn btn-ghost btn-xs" onClick={onClose}>
          Cerrar
        </button>
      </div>

      {blocked && (
        <div class="resolve-box" role="region" aria-label="Cómo resolver">
          <h3>Cómo resolver fuera del panel</h3>
          <p>
            {agent.blocked_reason ??
              "Este agente requiere intervención manual (autenticación, CAPTCHA o respuesta directa)."}
          </p>
          <p class="muted">
            Por seguridad, nunca ingreses contraseñas, tokens ni API keys en el panel. Abre la
            sesión o navegador correspondiente en Antigravity para completar el paso manualmente.
          </p>
          {safeCurrentUrl && (
            <button
              type="button"
              class="btn btn-warn btn-xs"
              onClick={() => onOpenExternal(safeCurrentUrl)}
            >
              Abrir URL reportada
            </button>
          )}
        </div>
      )}

      <div class="drawer-section">
        <h3>Resumen y Proceso</h3>
        <dl class="detail-grid">
          <dt>Tarea actual</dt>
          <dd>{safeText(agent.current_task)}</dd>
          <dt>Archivo activo</dt>
          <dd class="mono">{safeText(agent.current_file)}</dd>
          <dt>Duración</dt>
          <dd>{formatDuration(elapsed)}</dd>
          <dt>Tokens propios</dt>
          <dd class="mono">
            {formatTokens(agent.token_usage.total_tokens)} (in{" "}
            {formatTokens(agent.token_usage.input_tokens)} / out{" "}
            {formatTokens(agent.token_usage.output_tokens)})
          </dd>
          <dt>PID / Ejecutable</dt>
          <dd class="mono">
            {agent.process
              ? `${agent.process.pid} · ${agent.process.executable_path}`
              : "Sin proceso monitoreado"}
          </dd>
          {agent.process && (
            <>
              <dt>CPU / RAM</dt>
              <dd class="mono">
                {agent.process.cpu_percent != null
                  ? `${agent.process.cpu_percent.toFixed(1)}%`
                  : "-"}{" "}
                /{" "}
                {agent.process.memory_bytes != null
                  ? `${(agent.process.memory_bytes / (1024 * 1024)).toFixed(1)} MiB`
                  : "-"}
              </dd>
            </>
          )}
        </dl>
      </div>

      {agent.current_tool && (
        <div class="drawer-section">
          <h3>Herramienta Actual</h3>
          <div class="tool-box">
            <strong class="mono">{agent.current_tool.tool_name}</strong>
            <p>{agent.current_tool.summary}</p>
            {agent.current_tool.target_path && (
              <div class="mono muted">{agent.current_tool.target_path}</div>
            )}
            {safeToolUrl && (
              <a
                href={safeToolUrl}
                target="_blank"
                rel="noopener noreferrer"
                class="row-link mono"
                onClick={(e) => {
                  e.preventDefault();
                  onOpenExternal(safeToolUrl);
                }}
              >
                {safeToolUrl}
              </a>
            )}
          </div>
        </div>
      )}

      <div class="drawer-section">
        <h3>
          Tareas actuales y realizadas (
          {agent.task_history && agent.task_history.length > 0
            ? agent.task_history.length
            : agent.current_task
              ? 1
              : 0}
          )
        </h3>
        {agent.task_history && agent.task_history.length > 0 ? (
          <ul class="task-history-list">
            {agent.task_history
              .slice()
              .reverse()
              .map((task, idx) => (
                <li key={`${idx}-${task.started_at_ms}`} class={`step-item step-${task.status}`}>
                  <span class="mono">{stepStatusSymbol(task.status)}</span>
                  <div class="task-history-body">
                    <span>{task.summary}</span>
                    <span class="mono muted task-history-ts">
                      {formatTimestamp(task.started_at_ms)}
                      {task.completed_at_ms ? ` -> ${formatTimestamp(task.completed_at_ms)}` : " · en curso"}
                    </span>
                  </div>
                </li>
              ))}
          </ul>
        ) : agent.current_task ? (
          <ul class="task-history-list">
            <li class="step-item step-in_progress">
              <span class="mono">{stepStatusSymbol(agent.status === "completed" ? "done" : "in_progress")}</span>
              <span>{agent.current_task}</span>
            </li>
          </ul>
        ) : (
          <p class="muted">Sin tareas registradas todavía.</p>
        )}
      </div>

      {(!agent.parent_id || subagents.length > 0) && (
        <div class="drawer-section">
          <h3>Subagentes ({subagents.length})</h3>
          {subagents.length === 0 ? (
            <p class="muted">Sin subagentes asociados.</p>
          ) : (
            <ul class="drawer-subagents-list">
              {subagents.map((sub) => (
                <li key={sub.id} class="drawer-subagent-item">
                  <div class="sidebar-item-info">
                    <span class={`status-dot dot-${sub.status}`} aria-hidden="true" />
                    <div class="sidebar-item-text">
                      <span class="sidebar-name">{sub.name}</span>
                      <span class="sidebar-sub">
                        {roleLabel(sub.role)} · {statusLabel(sub.status)}
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    onClick={() => onInspectSubagent(sub)}
                  >
                    Inspeccionar
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div class="drawer-section">
        <h3>Pasos ({agent.steps.length})</h3>
        {agent.steps.length === 0 ? (
          <p class="muted">
            Sin checklist `update_steps`. Progreso real observado: {agent.action_count} acciones.
          </p>
        ) : (
          <ul class="steps-list">
            {agent.steps.map((step, idx) => (
              <li key={`${idx}-${step.title}`} class={`step-item step-${step.status}`}>
                <span class="mono">{stepStatusSymbol(step.status)}</span>
                <span>{step.title}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div class="drawer-section">
        <h3>Eventos Recientes Saneados {loadingTimeline ? "(cargando...)" : ""}</h3>
        {timeline.length === 0 ? (
          <p class="muted">Sin eventos recientes en búfer.</p>
        ) : (
          <ul class="timeline-list">
            {timeline
              .slice()
              .reverse()
              .map((ev) => (
                <li key={ev.seq} class="timeline-item">
                  <span class="mono muted">{formatTimestamp(ev.timestamp_ms)}</span>
                  <span>{formatEventSummary(ev)}</span>
                </li>
              ))}
          </ul>
        )}
      </div>

      {agent.process && agent.status !== "completed" && agent.status !== "stopped" && (
        <div class="drawer-foot">
          <button type="button" class="btn btn-danger" onClick={() => onRequestStop(agent)}>
            Interrumpir proceso (HITL)
          </button>
        </div>
      )}
    </aside>
  );
}
