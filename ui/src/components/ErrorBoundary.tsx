import { Component, type ComponentChildren } from "preact";

interface ErrorBoundaryProps {
  children: ComponentChildren;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: "",
  };

  static override getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    const message = error instanceof Error ? error.message : "Error inesperado de renderizado";
    return { hasError: true, errorMessage: message };
  }

  override componentDidCatch(error: unknown): void {
    console.error("Agent Control Center UI ErrorBoundary caught:", error);
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: "" });
  };

  override render() {
    if (this.state.hasError) {
      return (
        <main class="state-fallback">
          <div class="unlock-card" role="alert">
            <h1>Se produjo un error en la interfaz</h1>
            <p class="muted">{this.state.errorMessage}</p>
            <div class="unlock-foot">
              <button type="button" class="btn btn-primary" onClick={this.handleReset}>
                Reintentar
              </button>
            </div>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
