import { useMemo, useState } from "preact/hooks";
import { formatDuration, formatTimestamp, formatTokens, roleLabel, statusLabel } from "../format.js";
import type { AgentNode } from "../types.js";

interface HistoryTabProps {
  history: AgentNode[];
  loading: boolean;
  onRefresh: () => void;
  onAddToCanvas: (agent: AgentNode) => void;
  onInspect: (agent: AgentNode) => void;
}

export function HistoryTab({
  history,
  loading,
  onRefresh,
  onAddToCanvas,
  onInspect,
}: HistoryTabProps) {
  const [filter, setFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return history.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        (item.current_task ?? "").toLowerCase().includes(q)
      );
    });
  }, [history, filter, statusFilter]);

  return (
    <section class="panel-page" aria-label="Historial de sesiones">
      <div class="panel-toolbar">
        <div class="toolbar-left">
          <h2>Historial ({filtered.length})</h2>
          <input
            type="search"
            class="search-input"
            placeholder="Filtrar por nombre, ID o tarea..."
            value={filter}
            onInput={(e) => setFilter((e.currentTarget as HTMLInputElement).value)}
          />
          <select
            class="select-input"
            value={statusFilter}
            onChange={(e) => setStatusFilter((e.currentTarget as HTMLSelectElement).value)}
            aria-label="Filtrar por estado"
          >
            <option value="all">Todos los estados</option>
            <option value="active">Activos</option>
            <option value="completed">Completados</option>
            <option value="stopped">Detenidos</option>
            <option value="error">Error</option>
            <option value="blocked_auth">Trancados Auth</option>
          </select>
        </div>
        <button type="button" class="btn btn-secondary" onClick={onRefresh} disabled={loading}>
          {loading ? "Cargando..." : "Actualizar"}
        </button>
      </div>

      {filtered.length === 0 ? (
        <div class="empty-state">No hay sesiones registradas que coincidan con el filtro.</div>
      ) : (
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Agente</th>
                <th>Rol / Estado</th>
                <th>Tarea</th>
                <th>Progreso</th>
                <th>Tokens</th>
                <th>Actualizado</th>
                <th>Acciones</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((agent) => {
                const dur = Math.max(
                  0,
                  (agent.completed_at_ms ?? agent.updated_at_ms) - agent.started_at_ms,
                );
                return (
                  <tr key={agent.id}>
                    <td>
                      <div class="cell-strong">{agent.name}</div>
                      <div class="cell-sub mono">{agent.id}</div>
                    </td>
                    <td>
                      <span class="role-badge">{agent.parent_id ? "Subagente" : "Principal"}</span>{" "}
                      <span class="role-badge">{roleLabel(agent.role)}</span>{" "}
                      <span class={`status-pill status-${agent.status}`}>
                        {statusLabel(agent.status)}
                      </span>
                    </td>
                    <td class="cell-wrap">{agent.current_task ?? "-"}</td>
                    <td>
                      {agent.steps.length > 0
                        ? `${agent.steps.filter((s) => s.status === "done").length}/${agent.steps.length} pasos`
                        : `${agent.action_count} acciones · ${formatDuration(dur)}`}
                    </td>
                    <td class="mono">{formatTokens(agent.token_usage.total_tokens)}</td>
                    <td class="mono">{formatTimestamp(agent.updated_at_ms)}</td>
                    <td class="cell-actions">
                      <button
                        type="button"
                        class="btn btn-secondary btn-xs"
                        onClick={() => onInspect(agent)}
                      >
                        Inspeccionar
                      </button>
                      <button
                        type="button"
                        class="btn btn-primary btn-xs"
                        onClick={() => onAddToCanvas(agent)}
                      >
                        + Añadir al lienzo
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
