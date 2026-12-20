# DOC_STANDARDS.md — Estándares de Documentación AI-Ready

> Guía bajo demanda (*on-demand*) para mantener la documentación del proyecto precisa, liviana en tokens y libre de deriva (*drift*). No duplica reglas de `AGENTS.md`, `SECURITY_STANDARDS.md` ni `GEMINI.md`.

## Principios

1. **Progressive disclosure y control de *context rot*:** mantener `AGENTS.md` compacto (30–45 líneas) como índice ejecutable que se carga en cada sesión; mover guías detalladas a `docs/` para lectura bajo demanda.
2. **Fuente Única de Verdad (SSOT):** cada regla, estado o decisión vive en un solo archivo. Enlazar por ruta en lugar de copiar bloques entre documentos.
3. **Documentar solo lo no inferible del código:** priorizar comandos con flags exactos (verificación determinista pass/fail), quirks del entorno, límites claros (*siempre / preguntar / nunca*) e invariantes críticos. Evitar árboles manuales de carpetas o índices que caducan rápido; preferir exploración *just-in-time* sobre el repositorio.
4. **Ejemplos breves sobre prosa abstracta:** para convenciones de código o contratos, mostrar un snippet mínimo real en lugar de párrafos extensos.
5. **ADRs cortos e inmutables para el "por qué":** registrar decisiones arquitectónicas difíciles de revertir en `docs/adr/NNNN-slug.md` (crear la carpeta solo al escribir el primer ADR, sin *ghost scaffolding*). Un ADR aceptado nunca se edita; si cambia la decisión, crear uno nuevo con `Supersedes: NNNN`.
6. **Anti-drift en el mismo cambio:** actualizar la documentación afectada en la misma rama y commit que el código. Respaldar las reglas críticas con checks deterministas (`clippy`, `deny.toml`, tests) y no depender únicamente de texto.
7. **Higiene de sesión:** en tareas complejas, investigar y planificar antes de editar; delegar exploraciones amplias a subagentes; compactar o iniciar sesión nueva apoyándose en `BITACORA.md` para preservar continuidad sin ruido.

## Mapa SSOT del Proyecto

| Archivo / Ruta | Qué va | Qué NO va |
| :--- | :--- | :--- |
| `AGENTS.md` | Reglas operativas, prohibiciones, comandos de verificación, enlaces SSOT y skills clave (30–45 líneas) | Explicaciones extensas, historial de sesiones, guías paso a paso |
| `plan.md` | Arquitectura objetivo, alcance V1 y plan maestro por fases | Log diario de commits ni duplicado de reglas |
| `BITACORA.md` | Estado verificado del entorno, checklist de tareas hechas/pendientes, catálogo de skills e historial por `Conversation ID` | Reglas técnicas detalladas ni copias de `DOC_STANDARDS.md` |
| `docs/DOC_STANDARDS.md` | Principios de documentación AI-ready, mapa SSOT y plantilla ADR | Reglas de seguridad (`SECURITY_STANDARDS.md`) ni estilo de JSDoc (`GEMINI.md`) |
| `docs/adr/NNNN-slug.md` *(bajo demanda)* | Contexto, decisión, alternativas y consecuencias de cambios irreversibles | Tareas pendientes o guías operativas mutables |
| Código y tests | Contratos reales, tipos, docstrings y comportamiento verificable | Prosa redundante que repita nombres autoexplicativos |

## Plantilla Mínima de ADR

```markdown
# ADR-NNNN: Título corto en imperativo

- **Estado:** Propuesto | Aceptado | Reemplazado por NNNN
- **Fecha:** YYYY-MM-DD
- **Supersedes:** (opcional) NNNN

## Contexto
Problema o restricción técnica que obliga a decidir.

## Decisión
Opción elegida en 1–3 frases concretas.

## Alternativas descartadas
- Opción A: motivo breve de descarte.

## Consecuencias
Impacto positivo, trade-offs y riesgos asumidos.
```

## Checklist Pre-Commit de Documentación

- [ ] ¿Se evitó duplicar reglas o estados que ya existen en otro archivo?
- [ ] ¿`AGENTS.md` sigue entre 30 y 45 líneas?
- [ ] ¿No quedaron carpetas vacías (*ghost scaffolding*), secretos ni rutas personales hardcodeadas?
- [ ] ¿Los comandos documentados coinciden con los verificados realmente?
- [ ] ¿Se actualizó `BITACORA.md` si la sesión cerró un hito o cambió el estado del proyecto?

## Fuentes de Referencia

- **Anthropic Engineering:** guías de *Claude Code Best Practices* (`CLAUDE.md` conciso, verificación determinista, higiene de sesión) y *Effective Context Engineering for AI Agents* (recuperación *just-in-time*, *progressive disclosure*).
- **Martin Fowler / Thoughtworks:** *Context Engineering for Coding Agents* y *Agentic Engineering* (curación de contexto, separación guía humana vs. máquina, *harness* verificable).
- **Agentic AI Foundation (estándar abierto `AGENTS.md` / OpenAI & GitHub Docs):** comandos ejecutables con flags, límites claros, ejemplos concisos y *routing* modular de documentación.
