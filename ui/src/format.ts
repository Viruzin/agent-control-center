import type { AgentRole, AgentStatus, AlertSeverity, StepStatus } from "./types.js";

export function formatDuration(ms: number): string {
  const safe = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(safe / 3600);
  const mins = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  if (hours > 0) {
    return `${hours}h ${String(mins).padStart(2, "0")}m`;
  }
  if (mins > 0) {
    return `${mins}m ${String(secs).padStart(2, "0")}s`;
  }
  return `${secs}s`;
}

export function formatTokens(count: number): string {
  if (count >= 1_000_000) {
    return `${(count / 1_000_000).toFixed(2)}M`;
  }
  if (count >= 1_000) {
    return `${(count / 1_000).toFixed(1)}k`;
  }
  return String(count);
}

export function formatTimestamp(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return "-";
  }
  const d = new Date(ms);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function statusLabel(status: AgentStatus): string {
  switch (status) {
    case "active":
      return "Activo";
    case "idle":
      return "Inactivo";
    case "blocked_auth":
      return "Trancado Auth";
    case "open_question":
      return "Pregunta Abierta";
    case "error":
      return "Error";
    case "completed":
      return "Completado";
    case "stopped":
      return "Detenido";
  }
}

export function roleLabel(role: AgentRole): string {
  switch (role) {
    case "coordinator":
      return "Coordinador";
    case "subagent":
      return "Subagente";
    case "scout":
      return "Scout";
    case "verifier":
      return "Verificador";
    case "writer":
      return "Redactor";
    case "worker":
      return "Worker";
    case "unknown":
      return "Agente";
  }
}

export function severityLabel(severity: AlertSeverity): string {
  switch (severity) {
    case "advisory":
      return "Aviso";
    case "warning":
      return "Alerta";
    case "critical":
      return "Crítico";
  }
}

export function stepStatusSymbol(status: StepStatus): string {
  switch (status) {
    case "done":
      return "[ok]";
    case "in_progress":
      return "[..]";
    case "failed":
      return "[!!]";
    case "skipped":
      return "[--]";
    case "pending":
      return "[ ]";
  }
}
