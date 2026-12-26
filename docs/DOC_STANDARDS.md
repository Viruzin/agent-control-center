---
title: Estándares de Documentación AI-Ready
type: reference
status: active
parent: "[[index]]"
updated: 2026-12-26
tags:
  - referencia
  - estandares
---

# DOC_STANDARDS.md — Estándares de Documentación AI-Ready

Padre: [[index|Índice]]

> Guía bajo demanda (*on-demand*) para mantener la documentación del proyecto precisa, liviana en tokens y libre de deriva (*drift*). No duplica reglas de `AGENTS.md`, `SECURITY_STANDARDS.md` ni `GEMINI.md`.

## Principios

1. **Progressive disclosure y control de *context rot*:** mantener `AGENTS.md` compacto (30–45 líneas) como índice ejecutable que se carga en cada sesión; mover guías detalladas a `docs/` para lectura bajo demanda.
2. **Fuente Única de Verdad (SSOT):** cada regla, estado o decisión vive en un solo archivo. Enlazar con `[[wikilinks]]` dentro de `docs/` (y por ruta fuera de él) en lugar de copiar bloques entre documentos.
3. **Documentar solo lo no inferible del código:** priorizar comandos con flags exactos (verificación determinista pass/fail), quirks del entorno, límites claros (*siempre / preguntar / nunca*) e invariantes críticos. Evitar árboles manuales de carpetas o índices que caducan rápido; preferir exploración *just-in-time* sobre el repositorio.
4. **Ejemplos breves sobre prosa abstracta:** para convenciones de código o contratos, mostrar un snippet mínimo real en lugar de párrafos extensos.
5. **ADRs cortos e inmutables para el "por qué":** registrar decisiones arquitectónicas difíciles de revertir en `docs/adr/NNNN-slug.md` (crear la carpeta solo al escribir el primer ADR, sin *ghost scaffolding*). Un ADR aceptado nunca se edita; si cambia la decisión, crear uno nuevo con `Supersedes: NNNN`.
6. **Anti-drift en el mismo cambio:** actualizar la documentación afectada en la misma rama y commit que el código. Respaldar las reglas críticas con checks deterministas (`clippy`, `deny.toml`, tests) y no depender únicamente de texto.
7. **Higiene de sesión:** en tareas complejas, investigar y planificar antes de editar; delegar exploraciones amplias a subagentes; compactar o iniciar sesión nueva apoyándose en `docs/index.md` y los nodos de `docs/sesiones/` para preservar continuidad sin ruido.

## Protocolo de Lectura Selectiva (Ahorro de Tokens)

1. Entrar siempre por `docs/index.md` (~40 líneas) antes de abrir cualquier otro archivo de `docs/`.
2. Abrir únicamente el nodo de la fase activa (`docs/fases/...`) o la última sesión (`docs/sesiones/...`) según el objetivo.
3. Para buscar decisiones o historial en múltiples notas, filtrar primero por frontmatter YAML / `Select-String` (o `obsidian search` si Obsidian está abierto) y leer solo el archivo o rango de líneas relevante.
4. Para explorar código, símbolos, dependencias, impacto o memoria del repo, consultar **Graphify** antes de leer múltiples archivos completos.

## Topología de Nodos y Enlaces (Vista Gráfica y Agentes)

- **Principio anti-maraña (*no hairball*):** el vault se organiza como un **árbol jerárquico + cadenas de hermanos** para que tanto humanos (en la Vista Gráfica) como agentes (leyendo frontmatter) sepan exactamente qué pertenece a dónde. Prohibido enlazar desde nodos hijos a `index`, `tablero.base`, `DOC_STANDARDS` o `skills-catalogo` si no son su `parent` directo; menciones históricas o informativas a archivos de otra rama van en backticks planos (p. ej. `` `docs/tablero.base` ``).
- **Propiedades YAML de relación (crean aristas en el Grafo) vs. escalares (filtran en `tablero.base` sin crear aristas):**
  - **Escalares:** `type` (`index` | `phase` | `feature` | `bug` | `session` | `adr` | `reference` | `research`), `phase` (número), `status` (`planned` | `in-progress` | `blocked` | `done` | `active`).
  - **Relaciones (`"[[archivo]]"` entre comillas en YAML):**
    - `parent`: **1 único nodo padre** al que pertenece el archivo (todo nodo hijo; ausente en `index.md` y en hermanos encadenados que entran vía `prev`).
    - `prev` / `next`: encadenamiento de **nodos hermanos secuenciales** (`FeatureY` → `FeatureZ` → `FeatureG`, o `fase-1` → `fase-2`).
    - `supersedes`: (solo ADRs) apunta al ADR reemplazado (`"[[0001-slug]]"`).
    - `related`: uso excepcional para dependencias cruzadas reales entre ramas distintas (evitar por defecto).
- **Patrones concretos por relación:**
  - **Raíz → Nivel 1 (`index.md`):** enlaza solo a vistas (`tablero.base`), referencias raíz (`DOC_STANDARDS`, `skills-catalogo`) y al inicio de la cadena de fases (`fase-1`).
  - **Padre → Hijo (pertenencia):** `FeatureX` → `BugX` (`bug-x.md` en `docs/bugs/` declara `parent: "[[feature-x]]"` y `type: bug`; `feature-x.md` lista sus hijos bajo `## Hijos`). Lo mismo aplica a `Fase → Sesión` (`docs/sesiones/`), `Fase → Feature` (`docs/features/`) y `Fase/Feature → ADR` (`docs/adr/`). Crear subcarpetas solo al escribir el primer archivo (cero *ghost scaffolding*).
  - **Hermano → Hermano (secuencial):** `FeatureY` (`parent: "[[fase-2]]"`, `next: "[[feature-z]]"`) → `FeatureZ` (`prev: "[[feature-y]]"`, `next: "[[feature-g]]"`, `phase: 2`) → `FeatureG` (`prev: "[[feature-z]]"`, `phase: 2`). Solo el primer hermano de la cadena cuelga del padre; los siguientes heredan el contexto con el escalar `phase` sin volver a enlazar al padre/abuelo.
  - **Hermanos paralelos (independientes):** si dos features no tienen orden entre sí, cada una declara `parent: "[[fase-2]]"` sin enlazarse entre ellas.
- **Lectura para agentes:** iniciar por `docs/index.md`, seguir `parent`/`prev`/`next` o la sección `## Hijos`, o filtrar por propiedades escalares (`type`, `phase`, `status`) y `docs/tablero.base`.

## Mapa SSOT del Proyecto

| Archivo / Ruta | Qué va | Qué NO va |
| :--- | :--- | :--- |
| `AGENTS.md` | Reglas operativas, prohibiciones, comandos de verificación, enlaces SSOT y skills clave (30–45 líneas) | Explicaciones extensas, historial de sesiones, guías paso a paso |
| `plan.md` | Arquitectura objetivo, alcance V1 y plan maestro por fases | Log diario de commits ni duplicado de reglas |
| `docs/index.md` | MOC compacto del vault Obsidian: estado del entorno, enlaces a fases, sesiones y vistas | Historial extenso de sesiones ni checklists largos |
| `docs/fases/*.md` | Checklists, decisiones y progreso propio de cada fase/feature | Duplicado de sesiones completas |
| `docs/sesiones/*.md` | Registro atómico por sesión con `conversation_id`, commits y verificaciones | Reglas técnicas detalladas |
| `docs/skills-catalogo.md` | Catálogo de plugins activos, skills globales, built-ins y opcionales | Reglas operativas de `AGENTS.md` |
| `docs/tablero.base` | Vistas de Obsidian Bases sobre frontmatter (`Fases`, `Sesiones`, `Investigación Técnica`, `Referencias y ADRs`) | Contenido duplicado |
| `docs/DOC_STANDARDS.md` | Principios AI-ready, lectura selectiva, mapa SSOT y plantilla ADR | Reglas de seguridad (`SECURITY_STANDARDS.md`) ni estilo de JSDoc (`GEMINI.md`) |
| `docs/scout-log.md` | Índice anti-duplicados de bloqueantes técnicos investigados por el Scout diario | Notas extensas o resúmenes de sesiones de código |
| `docs/research/*.md` *(bajo demanda)* | Notas técnicas cortas (`<= 350` palabras, `parent: "[[scout-log]]"`) sobre bloqueantes reales de la fase activa | Tutoriales básicos o archivos de código |
| `docs/features/*.md` *(bajo demanda)* | Features y rodajas verticales (`parent` o `prev`/`next`, lista `## Hijos`) | Checklists globales de fase |
| `docs/bugs/*.md` *(bajo demanda)* | Bugs asociados a su feature/fase (`parent: "[[feature-x]]"`) | Registros de sesión |
| `docs/adr/NNNN-slug.md` *(bajo demanda)* | Contexto, decisión, alternativas y consecuencias de cambios irreversibles | Tareas pendientes o guías operativas mutables |
| Código y tests | Contratos reales, tipos, docstrings y comportamiento verificable | Prosa redundante que repita nombres autoexplicativos |

## Plantilla Mínima de ADR

```markdown
---
title: ADR-NNNN Título corto en imperativo
type: adr
status: proposed
parent: "[[fase-N-slug]]"
supersedes:
date: YYYY-MM-DD
tags:
  - adr
---

# ADR-NNNN: Título corto en imperativo

Padre: [[fase-N-slug]]

- **Estado:** Propuesto | Aceptado | Reemplazado por NNNN
- **Fecha:** YYYY-MM-DD
- **Supersedes:** (opcional) [[NNNN-slug]]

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
- [ ] ¿Se actualizaron `docs/index.md`, el nodo de fase y `docs/sesiones/` si la sesión cerró un hito o cambió el estado del proyecto?
- [ ] ¿Cada nota nueva/modificada declara su relación estructural en frontmatter (`parent` o `prev`/`next`) sin nodos huérfanos ni enlaces cruzados que ensucien la vista gráfica?

## Fuentes de Referencia

- **Anthropic Engineering:** guías de *Claude Code Best Practices* (`CLAUDE.md` conciso, verificación determinista, higiene de sesión) y *Effective Context Engineering for AI Agents* (recuperación *just-in-time*, *progressive disclosure*).
- **Martin Fowler / Thoughtworks:** *Context Engineering for Coding Agents* y *Agentic Engineering* (curación de contexto, separación guía humana vs. máquina, *harness* verificable).
- **Agentic AI Foundation (estándar abierto `AGENTS.md` / OpenAI & GitHub Docs):** comandos ejecutables con flags, límites claros, ejemplos concisos y *routing* modular de documentación.
