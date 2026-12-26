import { useState } from "preact/hooks";
import { formatTimestamp, severityLabel } from "../format.js";
import { isOpenAlert } from "../state.js";
import type { Alert, AllowedTaskSummary, AuditEntry } from "../types.js";

interface TasksAlertsTabProps {
  tasks: AllowedTaskSummary[];
  alerts: Alert[];
  auditLog: AuditEntry[];
  busyTaskId: string | null;
  busyAlertId: string | null;
  onLaunchTask: (taskId: string) => void;
  onAckAlert: (alertId: string) => void;
  onRefreshAudit: () => void;
}

export function TasksAlertsTab({
  tasks,
  alerts,
  auditLog,
  busyTaskId,
  busyAlertId,
  onLaunchTask,
  onAckAlert,
  onRefreshAudit,
}: TasksAlertsTabProps) {
  const [alertView, setAlertView] = useState<"pending" | "resolved">("pending");
  const pendingAlerts = alerts.filter(isOpenAlert);
  const resolvedAlerts = alerts.filter((a) => !isOpenAlert(a));
  const displayedAlerts = alertView === "pending" ? pendingAlerts : resolvedAlerts;

  return (
    <section class="panel-page tasks-grid" aria-label="Tareas autorizadas, alertas y auditoría">
      <div class="panel-section">
        <div class="panel-toolbar">
          <h2>Tareas Autorizadas (allowlist.json)</h2>
          <span class="muted">Cero shell libre · IDs inmutables</span>
        </div>
        {tasks.length === 0 ? (
          <div class="empty-state">No hay tareas configuradas en `allowlist.json`.</div>
        ) : (
          <div class="task-cards">
            {tasks.map((task) => (
              <article key={task.id} class="task-card">
                <div class="task-card-head">
                  <strong>{task.label}</strong>
                  <span class="mono muted">{task.id}</span>
                </div>
                <p class="task-desc">{task.description}</p>
                <div class="task-meta">
                  <span>Timeout: {task.timeout_seconds}s</span>
                  <span>Máx. simultáneas: {task.max_concurrent}</span>
                  <span>Cooldown: {task.cooldown_seconds}s</span>
                </div>
                <button
                  type="button"
                  class="btn btn-primary"
                  disabled={busyTaskId === task.id}
                  onClick={() => onLaunchTask(task.id)}
                >
                  {busyTaskId === task.id ? "Lanzando..." : "Lanzar tarea"}
                </button>
              </article>
            ))}
          </div>
        )}
      </div>

      <div class="panel-section">
        <div class="panel-toolbar">
          <h2>Bandeja de Alertas</h2>
          <div class="alert-filter-tabs" role="tablist" aria-label="Filtrar alertas">
            <button
              type="button"
              role="tab"
              aria-selected={alertView === "pending"}
              class={`btn btn-xs ${alertView === "pending" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setAlertView("pending")}
            >
              Pendientes ({pendingAlerts.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={alertView === "resolved"}
              class={`btn btn-xs ${alertView === "resolved" ? "btn-secondary" : "btn-ghost"}`}
              onClick={() => setAlertView("resolved")}
            >
              Resueltas / Reconocidas ({resolvedAlerts.length})
            </button>
          </div>
        </div>
        {displayedAlerts.length === 0 ? (
          <div class="empty-state">
            {alertView === "pending"
              ? "Sin alertas pendientes."
              : "Todavía no hay alertas resueltas o reconocidas."}
          </div>
        ) : (
          <div class="alert-list">
            {displayedAlerts.map((alert) => (
              <article
                key={alert.id}
                class={`alert-item sev-${alert.severity} ${!isOpenAlert(alert) ? "is-acked" : ""}`}
              >
                <div class="alert-item-head">
                  <span class={`sev-pill sev-${alert.severity}`}>
                    {severityLabel(alert.severity)}
                  </span>
                  <strong>{alert.title}</strong>
                  <span class="mono muted">{formatTimestamp(alert.created_at_ms)}</span>
                </div>
                <p class="alert-detail">{alert.detail}</p>
                {alert.resolved && alert.resolution_reason && (
                  <p class="alert-resolution-note">
                    {alert.resolution_reason}
                    {alert.resolved_at_ms ? ` · ${formatTimestamp(alert.resolved_at_ms)}` : ""}
                  </p>
                )}
                <div class="alert-item-foot">
                  <span class="mono muted">
                    Regla: {alert.rule_id}
                    {alert.agent_id ? ` · Agente: ${alert.agent_id}` : ""}
                  </span>
                  {alert.resolved ? (
                    <span class="resolved-label">Resuelto automáticamente</span>
                  ) : alert.acknowledged ? (
                    <span class="acked-label">
                      Reconocida manualmente
                      {alert.acknowledged_at_ms
                        ? ` · ${formatTimestamp(alert.acknowledged_at_ms)}`
                        : ""}
                    </span>
                  ) : (
                    <button
                      type="button"
                      class="btn btn-secondary btn-xs"
                      disabled={busyAlertId === alert.id}
                      onClick={() => onAckAlert(alert.id)}
                    >
                      {busyAlertId === alert.id ? "Guardando..." : "Reconocer"}
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}
      </div>

      <div class="panel-section panel-span-2">
        <div class="panel-toolbar">
          <h2>Auditoría Append-Only</h2>
          <button type="button" class="btn btn-secondary btn-xs" onClick={onRefreshAudit}>
            Actualizar auditoría
          </button>
        </div>
        {auditLog.length === 0 ? (
          <div class="empty-state">Sin registros de auditoría todavía.</div>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Hora</th>
                  <th>Actor</th>
                  <th>Acción</th>
                  <th>Objetivo</th>
                  <th>Motivo</th>
                  <th>Resultado</th>
                </tr>
              </thead>
              <tbody>
                {auditLog.map((entry) => (
                  <tr key={entry.seq}>
                    <td class="mono">{entry.seq}</td>
                    <td class="mono">{formatTimestamp(entry.timestamp_ms)}</td>
                    <td class="mono">{entry.actor}</td>
                    <td class="mono">{entry.action}</td>
                    <td class="mono">{entry.target}</td>
                    <td class="cell-wrap">{entry.reason}</td>
                    <td>
                      <span class={`outcome-pill outcome-${entry.outcome}`}>{entry.outcome}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
