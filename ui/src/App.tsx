import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { CanvasView } from "./components/CanvasView.js";
import { DetailDrawer } from "./components/DetailDrawer.js";
import { HistoryTab } from "./components/HistoryTab.js";
import { StopModal } from "./components/StopModal.js";
import { TasksAlertsTab } from "./components/TasksAlertsTab.js";
import { TopBar } from "./components/TopBar.js";
import { UnlockScreen } from "./components/UnlockScreen.js";
import {
  applyIncrementalEvent,
  applySnapshot,
  createInitialDashboardState,
} from "./state.js";
import { createDualTransport, type ControlTransport } from "./transport.js";
import type {
  AgentNode,
  CanvasNodeState,
  ConnectionStatus,
  TabId,
  TransportMode,
} from "./types.js";

interface ToastMessage {
  kind: "info" | "error";
  text: string;
}

export function App() {
  const [state, setState] = useState(createInitialDashboardState);
  const [activeTab, setActiveTab] = useState<TabId>("canvas");
  const [transportMode, setTransportMode] = useState<TransportMode>("detecting");
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>("connecting");
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [hasSnapshot, setHasSnapshot] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [stopTarget, setStopTarget] = useState<AgentNode | null>(null);
  const [submittingStop, setSubmittingStop] = useState(false);
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);
  const [busyAlertId, setBusyAlertId] = useState<string | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [expandedParents, setExpandedParents] = useState<Record<string, boolean>>({});
  const [loadingSubagentsFor, setLoadingSubagentsFor] = useState<string | null>(null);
  const [pendingFocusTarget, setPendingFocusTarget] = useState<{
    agentId: string;
    seq: number;
  } | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [compact, setCompact] = useState(
    () => typeof window !== "undefined" && window.innerWidth <= 560,
  );

  const transportRef = useRef<ControlTransport | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);

  function showToast(kind: ToastMessage["kind"], text: string): void {
    setToast({ kind, text });
  }

  useEffect(() => {
    if (!toast) {
      return;
    }
    const timer = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return;
    }
    const observer = new ResizeObserver((entries) => {
      const width = entries[0]?.contentRect.width ?? window.innerWidth;
      setCompact(width <= 560);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const transport = createDualTransport({
      onModeChange: (mode, status, err) => {
        setTransportMode(mode);
        setConnectionStatus(status);
        if (status === "connected") {
          setConnectionError(null);
        } else if (err) {
          setConnectionError(err);
          if (status === "error") {
            showToast("error", err);
          }
        }
      },
      onSnapshot: (snap) => {
        setHasSnapshot(true);
        setState((prev) => applySnapshot(prev, snap));
      },
      onEvent: (ev) => {
        setState((prev) => applyIncrementalEvent(prev, ev));
      },
      onHostDirective: ({ tab, focusAgentId }) => {
        if (tab) {
          setActiveTab(tab);
        }
        if (focusAgentId) {
          setSelectedAgentId(focusAgentId);
        }
      },
    });
    transportRef.current = transport;
    void transport.start();
    return () => {
      transport.stop();
      transportRef.current = null;
    };
  }, []);

  async function refreshHistory(): Promise<void> {
    const transport = transportRef.current;
    if (!transport) return;
    setLoadingHistory(true);
    try {
      const history = await transport.fetchHistory(100);
      setState((prev) => ({ ...prev, history }));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "No se pudo cargar historial");
    } finally {
      setLoadingHistory(false);
    }
  }

  async function refreshAudit(): Promise<void> {
    const transport = transportRef.current;
    if (!transport) return;
    try {
      const auditLog = await transport.fetchAuditLog(100);
      setState((prev) => ({ ...prev, auditLog }));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "No se pudo cargar auditoría");
    }
  }

  useEffect(() => {
    if (connectionStatus !== "connected") return;
    if (activeTab === "history") {
      void refreshHistory();
    } else if (activeTab === "tasks") {
      void refreshAudit();
    }
  }, [activeTab, connectionStatus]);

  const selectedAgent = useMemo(() => {
    if (!selectedAgentId) return null;
    const fromSubagents = Object.values(state.subagentsByParent).flat();
    return (
      state.agents.find((a) => a.id === selectedAgentId) ??
      fromSubagents.find((a) => a.id === selectedAgentId) ??
      state.history.find((a) => a.id === selectedAgentId) ??
      null
    );
  }, [selectedAgentId, state.agents, state.history, state.subagentsByParent]);

  const selectedSubagents = useMemo(() => {
    if (!selectedAgent) return [];
    const byId = new Map<string, AgentNode>();
    for (const child of state.subagentsByParent[selectedAgent.id] ?? []) {
      byId.set(child.id, child);
    }
    for (const agent of state.agents) {
      if (agent.parent_id === selectedAgent.id) {
        byId.set(agent.id, agent);
      }
    }
    return Array.from(byId.values()).sort(
      (a, b) => b.updated_at_ms - a.updated_at_ms || a.id.localeCompare(b.id),
    );
  }, [selectedAgent, state.agents, state.subagentsByParent]);

  async function fetchAndCacheSubagents(parentId: string): Promise<void> {
    const transport = transportRef.current;
    if (!transport) return;
    setLoadingSubagentsFor(parentId);
    try {
      const items = await transport.fetchSubagents(parentId);
      setState((prev) => ({
        ...prev,
        subagentsByParent: { ...prev.subagentsByParent, [parentId]: items },
      }));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "No se pudieron cargar subagentes");
    } finally {
      setLoadingSubagentsFor((cur) => (cur === parentId ? null : cur));
    }
  }

  async function handleToggleSubagents(parentId: string): Promise<void> {
    const nextExpanded = !expandedParents[parentId];
    setExpandedParents((prev) => ({ ...prev, [parentId]: nextExpanded }));
    if (nextExpanded) {
      await fetchAndCacheSubagents(parentId);
    }
  }

  async function handleInspect(agent: AgentNode): Promise<void> {
    setSelectedAgentId(agent.id);
    const transport = transportRef.current;
    if (!transport) return;
    setLoadingTimeline(true);
    try {
      const events = await transport.fetchTimeline(agent.id, 50);
      setState((prev) => ({
        ...prev,
        timelines: { ...prev.timelines, [agent.id]: events },
      }));
    } catch {
      // Keep buffered events if timeline fetch fails
    } finally {
      setLoadingTimeline(false);
    }
    if (!agent.parent_id) {
      void fetchAndCacheSubagents(agent.id);
    }
  }

  async function handleUpdateLayout(nodes: CanvasNodeState[]): Promise<void> {
    setState((prev) => {
      const next = { ...prev.canvasNodes };
      for (const n of nodes) {
        next[n.agent_id] = n;
      }
      return { ...prev, canvasNodes: next };
    });
    try {
      await transportRef.current?.updateCanvasLayout(nodes);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "Error guardando layout");
    }
  }

  async function handleConfirmStop(agentId: string, reason: string): Promise<void> {
    if (!transportRef.current) return;
    setSubmittingStop(true);
    try {
      await transportRef.current.stopAgent(agentId, reason);
      setStopTarget(null);
      showToast("info", `Proceso de ${agentId} detenido y auditado.`);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "No se pudo detener el agente");
    } finally {
      setSubmittingStop(false);
    }
  }

  async function handleLaunchTask(taskId: string): Promise<void> {
    if (!transportRef.current) return;
    setBusyTaskId(taskId);
    try {
      await transportRef.current.launchAllowedTask(taskId);
      showToast("info", `Tarea autorizada '${taskId}' iniciada.`);
      void refreshAudit();
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "Error lanzando tarea");
    } finally {
      setBusyTaskId(null);
    }
  }

  async function handleAckAlert(alertId: string): Promise<void> {
    if (!transportRef.current) return;
    setBusyAlertId(alertId);
    try {
      await transportRef.current.ackAlert(alertId);
      showToast("info", "Alerta reconocida.");
      void refreshAudit();
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : "Error reconociendo alerta");
    } finally {
      setBusyAlertId(null);
    }
  }

  function handleAddToCanvas(agent: AgentNode): void {
    setState((prev) =>
      prev.agents.some((a) => a.id === agent.id)
        ? prev
        : { ...prev, agents: [...prev.agents, agent] },
    );
    void handleUpdateLayout([
      {
        agent_id: agent.id,
        x: 0,
        y: 0,
        pinned: true,
        hidden: false,
        updated_at_ms: Date.now(),
      },
    ]);
    setPendingFocusTarget((prev) => ({ agentId: agent.id, seq: (prev?.seq ?? 0) + 1 }));
    setActiveTab("canvas");
  }

  if (connectionStatus === "locked") {
    return (
      <div ref={rootRef} class="app-shell">
        <UnlockScreen onRetry={() => void transportRef.current?.start()} />
      </div>
    );
  }

  return (
    <div ref={rootRef} class={`app-shell ${compact ? "is-compact" : ""}`}>
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        agents={state.agents}
        alerts={state.alerts}
        quotas={state.quotas}
        verifier={state.verifier}
        transportMode={transportMode}
        connectionStatus={connectionStatus}
        compact={compact}
      />

      {toast && (
        <div class={`toast toast-${toast.kind}`} role="status">
          <span>{toast.text}</span>
          <button type="button" class="btn btn-ghost btn-xs" onClick={() => setToast(null)}>
            ×
          </button>
        </div>
      )}

      {hasSnapshot && connectionStatus === "error" && (
        <div class="error-strip" role="alert">
          <span>
            Error de conexión con el daemon: {connectionError ?? "No se pudo sincronizar estado."}
          </span>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            onClick={() => void transportRef.current?.start()}
          >
            Reintentar conexión
          </button>
        </div>
      )}

      <main class="app-main">
        {!hasSnapshot && connectionStatus === "connecting" && (
          <div class="state-fallback" role="status">
            <div class="unlock-card">
              <h1>Conectando con daemon...</h1>
              <p class="muted">
                Sincronizando agentes, alertas y métricas en tiempo real de Agent Control Center.
              </p>
            </div>
          </div>
        )}

        {!hasSnapshot && connectionStatus === "error" && (
          <div class="state-fallback" role="alert">
            <div class="unlock-card">
              <h1>No se pudo conectar con el daemon</h1>
              <p class="muted">
                {connectionError ?? "Verifica que agent-control-center.exe esté activo."}
              </p>
              <div class="unlock-foot">
                <button
                  type="button"
                  class="btn btn-primary"
                  onClick={() => void transportRef.current?.start()}
                >
                  Reintentar conexión
                </button>
              </div>
            </div>
          </div>
        )}

        {(hasSnapshot || (connectionStatus !== "connecting" && connectionStatus !== "error")) &&
          activeTab === "canvas" && (
            <CanvasView
              agents={state.agents}
              subagentCounts={state.subagentCounts}
              subagentsByParent={state.subagentsByParent}
              expandedParents={expandedParents}
              loadingSubagentsFor={loadingSubagentsFor}
              alerts={state.alerts}
              canvasNodes={state.canvasNodes}
              nowMs={nowMs}
              selectedAgentId={selectedAgentId}
              compact={compact}
              onInspect={(agent) => void handleInspect(agent)}
              onRequestStop={(agent) => setStopTarget(agent)}
              onUpdateLayout={(nodes) => void handleUpdateLayout(nodes)}
              onToggleSubagents={(parentId) => void handleToggleSubagents(parentId)}
              pendingFocusTarget={pendingFocusTarget}
              onOpenHistory={() => setActiveTab("history")}
            />
          )}

        {(hasSnapshot || (connectionStatus !== "connecting" && connectionStatus !== "error")) &&
          activeTab === "history" && (
            <HistoryTab
              history={state.history}
              loading={loadingHistory}
              onRefresh={() => void refreshHistory()}
              onAddToCanvas={handleAddToCanvas}
              onInspect={(agent) => void handleInspect(agent)}
            />
          )}

        {(hasSnapshot || (connectionStatus !== "connecting" && connectionStatus !== "error")) &&
          activeTab === "tasks" && (
            <TasksAlertsTab
              tasks={state.allowedTasks}
              alerts={state.alerts}
              auditLog={state.auditLog}
              busyTaskId={busyTaskId}
              busyAlertId={busyAlertId}
              onLaunchTask={(taskId) => void handleLaunchTask(taskId)}
              onAckAlert={(alertId) => void handleAckAlert(alertId)}
              onRefreshAudit={() => void refreshAudit()}
            />
          )}
      </main>

      <DetailDrawer
        agent={selectedAgent}
        subagents={selectedSubagents}
        timeline={selectedAgent ? (state.timelines[selectedAgent.id] ?? []) : []}
        nowMs={nowMs}
        loadingTimeline={loadingTimeline}
        onClose={() => setSelectedAgentId(null)}
        onInspectSubagent={(sub) => void handleInspect(sub)}
        onRequestStop={(agent) => setStopTarget(agent)}
        onOpenExternal={(url) => void transportRef.current?.openExternalUrl(url)}
      />

      <StopModal
        agent={stopTarget}
        submitting={submittingStop}
        onCancel={() => setStopTarget(null)}
        onConfirm={(agentId, reason) => void handleConfirmStop(agentId, reason)}
      />
    </div>
  );
}
