import { useState } from "preact/hooks";

interface UnlockScreenProps {
  onRetry: () => void;
}

export function UnlockScreen({ onRetry }: UnlockScreenProps) {
  const [nonce, setNonce] = useState("");

  return (
    <main class="unlock-screen">
      <div class="unlock-card">
        <h1>Sesión local requerida</h1>
        <p>
          El servidor standalone requiere una cookie <code>HttpOnly; SameSite=Strict</code> emitida
          mediante un nonce efímero de un solo uso (30s).
        </p>
        <pre class="unlock-cmd">agent-control-center.exe --open</pre>

        <form class="unlock-form" method="get" action="/auth">
          <label class="modal-label" for="auth-nonce-input">
            ¿Ya tienes un nonce válido?
          </label>
          <div class="unlock-row">
            <input
              id="auth-nonce-input"
              name="nonce"
              type="text"
              class="text-input mono"
              placeholder="Pega el nonce de 64 hex..."
              value={nonce}
              onInput={(e) => setNonce((e.currentTarget as HTMLInputElement).value)}
              autocomplete="off"
            />
            <button type="submit" class="btn btn-primary" disabled={nonce.trim().length === 0}>
              Desbloquear
            </button>
          </div>
        </form>

        <div class="unlock-foot">
          <button type="button" class="btn btn-secondary" onClick={onRetry}>
            Reintentar conexión
          </button>
        </div>
      </div>
    </main>
  );
}
