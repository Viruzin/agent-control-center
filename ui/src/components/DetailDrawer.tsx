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
  timeline: NormalizedEvent[];
  nowMs: number;
  loadingTimeline: boolean;
  onClose: () => void;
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
    case "status_changed":
      return `Transición -> ${statusLabel(ev.kind.status)}${ev.kind.reason ? ` (${ev.kind.reason})` : ""}`;
    case "log_line":
      return ev.kind.message;
  }
}

export function DetailDrawer({
  agent,
  timeline,
  nowMs,
  loadingTimeline,
  onClose,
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
