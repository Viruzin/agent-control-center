import { useEffect, useState } from "preact/hooks";
import type { AgentNode } from "../types.js";

const DEFAULT_STOP_REASON = "Interrupción manual confirmada por operador (HITL)";

interface StopModalProps {
  agent: AgentNode | null;
  submitting: boolean;
  onCancel: () => void;
  onConfirm: (agentId: string, reason: string) => void;
}

export function StopModal({ agent, submitting, onCancel, onConfirm }: StopModalProps) {
  const [reason, setReason] = useState(DEFAULT_STOP_REASON);

  useEffect(() => {
    setReason(DEFAULT_STOP_REASON);
  }, [agent?.id]);

  if (!agent) {
    return null;
  }

  const trimmed = reason.trim();

  return (
    <div class="modal-backdrop" role="presentation">
      <div
        class="modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="stop-modal-title"
      >
        <h2 id="stop-modal-title">Confirmar Interrupción (HITL)</h2>
        <p>
          Vas a terminar el proceso monitoreado de <strong>{agent.name}</strong> (
          <span class="mono">{agent.id}</span>). El daemon re-verificará la tupla{" "}
          <span class="mono">(PID + start_time + ruta canónica)</span> antes de actuar.
        </p>

        {agent.process && (
          <div class="modal-proc-box mono">
            <div>PID: {agent.process.pid}</div>
            <div>Inicio: {agent.process.start_time_secs}</div>
            <div>Ruta: {agent.process.executable_path}</div>
          </div>
        )}

        <label class="modal-label" for="hitl-stop-reason">
          Motivo para auditoría append-only
        </label>
        <input
          id="hitl-stop-reason"
          type="text"
          class="text-input"
          value={reason}
          onInput={(e) => setReason((e.currentTarget as HTMLInputElement).value)}
          disabled={submitting}
        />

        <div class="modal-actions">
          <button type="button" class="btn btn-secondary" onClick={onCancel} disabled={submitting}>
            Cancelar
          </button>
          <button
            type="button"
            class="btn btn-danger"
            disabled={submitting || trimmed.length === 0}
            onClick={() => onConfirm(agent.id, trimmed)}
          >
            {submitting ? "Deteniendo..." : "Confirmar e Interrumpir"}
          </button>
        </div>
      </div>
    </div>
  );
}
