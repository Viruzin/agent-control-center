import { formatTokens } from "../format.js";
import { isOpenAlert, isTerminalStatus } from "../state.js";
import type {
  AgentNode,
  Alert,
  ConnectionStatus,
  QuotaBucket,
  TabId,
  TransportMode,
  VerifierStatus,
} from "../types.js";

interface TopBarProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  agents: AgentNode[];
  alerts: Alert[];
  quotas: QuotaBucket[];
  verifier: VerifierStatus | null;
  transportMode: TransportMode;
  connectionStatus: ConnectionStatus;
  compact: boolean;
}

export function TopBar({
  activeTab,
  onSelectTab,
  agents,
  alerts,
  quotas,
  verifier,
  transportMode,
  connectionStatus,
  compact,
}: TopBarProps) {
  const liveAgents = agents.filter((a) => !isTerminalStatus(a.status));
  const total = liveAgents.length;
  const activeCount = liveAgents.filter((a) => a.status === "active").length;
  const idleCount = liveAgents.filter((a) => a.status === "idle").length;
  const blockedAuthCount = liveAgents.filter((a) => a.status === "blocked_auth").length;
  const openQuestionCount = liveAgents.filter((a) => a.status === "open_question").length;
  const unackedAlerts = alerts.filter(isOpenAlert).length;
  const aggregateTokens = liveAgents.reduce((acc, a) => acc + a.token_usage.total_tokens, 0);

  const gemini5h = quotas.find((q) => q.name === "gemini-5h");
  const geminiWeekly = quotas.find((q) => q.name === "gemini-weekly");

  const connLabel =
    connectionStatus === "connected"
      ? transportMode === "mcp-app"
        ? "MCP App"
        : "WS Vivo"
      : connectionStatus === "locked"
        ? "Bloqueado"
        : connectionStatus === "reconnecting"
          ? "Reconectando"
          : "Conectando";

  return (
    <header class={`topbar ${compact ? "topbar-compact" : ""}`}>
      <div class="topbar-row topbar-primary">
        <div class="brand-cluster">
          <span class="brand-dot" aria-hidden="true" />
          <h1 class="brand-title">Agent Control Center</h1>
          <span class={`conn-pill conn-${connectionStatus}`}>{connLabel}</span>
        </div>

        <nav class="tab-nav" aria-label="Secciones principales">
          <button
            type="button"
            class={`tab-btn ${activeTab === "canvas" ? "is-active" : ""}`}
            onClick={() => onSelectTab("canvas")}
          >
            Cuadrícula
          </button>
          <button
            type="button"
            class={`tab-btn ${activeTab === "history" ? "is-active" : ""}`}
            onClick={() => onSelectTab("history")}
          >
            Historial
          </button>
          <button
            type="button"
            class={`tab-btn ${activeTab === "tasks" ? "is-active" : ""}`}
            onClick={() => onSelectTab("tasks")}
          >
            Tareas y Alertas
            {unackedAlerts > 0 && <span class="badge-count">{unackedAlerts}</span>}
          </button>
        </nav>

        <div class="verifier-widget" title="Verificador determinista local (Capa A, 0 tokens)">
          <span
            class={`verifier-led ${verifier?.active ? "is-on" : "is-off"}`}
            aria-hidden="true"
          />
          <div class="verifier-meta">
            <span class="verifier-title">
              VERIFICADOR: {verifier?.active ? "ACTIVO" : "EN ESPERA"}
            </span>
            <span class="verifier-sub">
              {verifier
                ? `${verifier.active_rules_count} reglas · ${verifier.active_alerts_count} alertas`
                : "Capa A (0 tokens)"}
              {verifier?.current_target ? ` · ${verifier.current_target}` : ""}
            </span>
          </div>
        </div>
      </div>

      <div class="topbar-row topbar-metrics">
        <div class="metric-strip" aria-label="Contadores globales de agentes">
          <span class="metric-pill">
            <strong>{total}</strong> En curso
          </span>
          <span class="metric-pill metric-active">
            <strong>{activeCount}</strong> Activos
          </span>
          <span class="metric-pill">
            <strong>{idleCount}</strong> Inactivos
          </span>
          <span class={`metric-pill ${blockedAuthCount > 0 ? "metric-warn" : ""}`}>
            <strong>{blockedAuthCount}</strong> Trancados Auth
          </span>
          <span class={`metric-pill ${openQuestionCount > 0 ? "metric-warn" : ""}`}>
            <strong>{openQuestionCount}</strong> Preguntas Abiertas
          </span>
        </div>

        <div class="quota-strip" aria-label="Cuota global de la cuenta">
          <span class="quota-pill">
            gemini-5h:{" "}
            <strong>
              {gemini5h?.remaining_percent != null
                ? `${gemini5h.remaining_percent.toFixed(1)}%`
                : "N/D"}
            </strong>
          </span>
          <span class="quota-pill">
            gemini-weekly:{" "}
            <strong>
              {geminiWeekly?.remaining_percent != null
                ? `${geminiWeekly.remaining_percent.toFixed(1)}%`
                : "N/D"}
            </strong>
          </span>
          <span class="quota-pill">
            Tokens totales: <strong>{formatTokens(aggregateTokens)}</strong>
          </span>
        </div>
      </div>
    </header>
  );
}
