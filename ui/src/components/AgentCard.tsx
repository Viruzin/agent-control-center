import { formatDuration, formatTokens, roleLabel, statusLabel } from "../format.js";
import { isSafeHttpUrl, safeText } from "../security.js";
import { isBlockedStatus, isTerminalStatus } from "../state.js";
import type { AgentNode, Alert } from "../types.js";

interface AgentCardProps {
  agent: AgentNode;
  alerts: Alert[];
  pinned: boolean;
  nowMs: number;
  selected: boolean;
  compact?: boolean;
  depth?: number;
  position?: { x: number; y: number };
  onDragStart?: (agentId: string, clientX: number, clientY: number) => void;
  onInspect: (agent: AgentNode) => void;
  onRequestStop: (agent: AgentNode) => void;
  onTogglePin: (agentId: string) => void;
  onOpenExternal: (url: string) => void;
}

export function AgentCard({
  agent,
  alerts,
  pinned,
  nowMs,
  selected,
  compact = false,
  depth = 0,
  position,
  onDragStart,
  onInspect,
  onRequestStop,
  onTogglePin,
  onOpenExternal,
}: AgentCardProps) {
  const endMs = agent.completed_at_ms ?? nowMs;
  const elapsedMs = Math.max(0, endMs - agent.started_at_ms);
  const blocked = isBlockedStatus(agent.status);
  const terminal = isTerminalStatus(agent.status);
  const unackedCount = alerts.filter((a) => a.agent_id === agent.id && !a.acknowledged).length;

  const hasSteps = agent.steps.length > 0;
  const doneSteps = hasSteps
    ? agent.steps.filter((s) => s.status === "done" || s.status === "skipped").length
    : 0;
  const progressRatio = hasSteps
    ? doneSteps / agent.steps.length
    : terminal
      ? 1
      : agent.action_count > 0
        ? Math.min(0.95, 0.2 + agent.action_count * 0.05)
        : 0.08;

  const radius = 15;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - progressRatio);

  const safeUrl = isSafeHttpUrl(agent.current_url) ? agent.current_url : null;
  const canStop = agent.process !== null && !terminal;

  const style = compact
    ? { marginLeft: `${Math.min(depth, 4) * 16}px` }
    : position
      ? { transform: `translate(${position.x}px, ${position.y}px)` }
      : undefined;

  return (
    <article
      class={`agent-card status-${agent.status} ${selected ? "is-selected" : ""} ${compact ? "agent-card-compact" : ""}`}
      style={style}
      data-agent-id={agent.id}
    >
      <div
        class="card-header"
        onMouseDown={(e) => {
          if (!compact && onDragStart && e.button === 0) {
            e.stopPropagation();
            onDragStart(agent.id, e.clientX, e.clientY);
          }
        }}
      >
        <div class="card-title-group">
          <span class={`status-dot dot-${agent.status}`} aria-hidden="true" />
          <div>
            <div class="card-name">{agent.name}</div>
            <div class="card-meta">
              <span class="role-badge">{roleLabel(agent.role)}</span>
              <span class="status-text">{statusLabel(agent.status)}</span>
              {unackedCount > 0 && <span class="alert-chip">{unackedCount} alerta(s)</span>}
            </div>
          </div>
        </div>
        <span class="timer-chip" title="Tiempo activo">
          {formatDuration(elapsedMs)}
        </span>
      </div>

      <div class="card-body">
        <div class="card-row">
          <span class="row-label">Tarea</span>
          <span class="row-value" title={agent.current_task ?? ""}>
            {safeText(agent.current_task, "Sin tarea reportada")}
          </span>
        </div>

        <div class="card-row">
          <span class="row-label">Archivo</span>
          <span class="row-value mono" title={agent.current_file ?? ""}>
            {safeText(agent.current_file)}
          </span>
        </div>

        <div class="card-row">
          <span class="row-label">Web</span>
          {safeUrl ? (
            <a
              class="row-link mono"
              href={safeUrl}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(e) => {
                e.preventDefault();
                onOpenExternal(safeUrl);
              }}
            >
              {safeUrl}
            </a>
          ) : (
            <span class="row-value muted">
              {agent.current_url ? "URL bloqueada por política" : "-"}
            </span>
          )}
        </div>

        {blocked && agent.blocked_reason && (
          <div class="blocked-banner" role="status">
            {agent.blocked_reason}
          </div>
        )}
      </div>

      <div class="card-metrics">
        <div class="ring-cluster">
          <svg class="progress-ring" width="38" height="38" viewBox="0 0 38 38" aria-hidden="true">
            <circle class="ring-track" cx="19" cy="19" r={radius} />
            <circle
              class="ring-fill"
              cx="19"
              cy="19"
              r={radius}
              stroke-dasharray={circumference}
              stroke-dashoffset={dashOffset}
            />
          </svg>
          <div class="ring-text">
            {hasSteps ? (
              <>
                <strong>
                  {doneSteps} / {agent.steps.length} pasos
                </strong>
                <span>checklist reportada</span>
              </>
            ) : (
              <>
                <strong>{agent.action_count} acciones</strong>
                <span>{formatDuration(elapsedMs)}</span>
              </>
            )}
          </div>
        </div>

        <div class="token-box">
          <span class="token-label">Tokens</span>
          <strong class="mono">{formatTokens(agent.token_usage.total_tokens)}</strong>
        </div>
      </div>

      <div class="card-actions">
        <button
          type="button"
          class={`btn ${blocked ? "btn-warn" : "btn-secondary"}`}
          onClick={() => onInspect(agent)}
        >
          {blocked ? "Cómo resolver" : "Inspeccionar"}
        </button>
        <button
          type="button"
          class={`btn btn-ghost ${pinned ? "is-pinned" : ""}`}
          onClick={() => onTogglePin(agent.id)}
          title="Fijar en lienzo (sobrevive higiene de 2h)"
        >
          {pinned ? "Fijado" : "Fijar en lienzo"}
        </button>
        <button
          type="button"
          class="btn btn-danger"
          disabled={!canStop}
          onClick={() => onRequestStop(agent)}
          title={
            canStop
              ? "Interrumpir proceso monitoreado (requiere confirmación HITL)"
              : "Sin proceso activo monitoreado"
          }
        >
          Interrumpir
        </button>
      </div>
    </article>
  );
}
