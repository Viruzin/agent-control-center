---
title: Fase 4 — Streaming en Vivo (Godot Runner)
type: phase
phase: 4
status: done
prev: "[[fase-3-frontend-ui]]"
next: "[[roadmap-pendiente]]"
updated: 2026-12-26
tags:
  - fase
  - godot
  - streaming
---

# Fase 4 — Streaming en Vivo (Godot Runner)

Anterior (hermano): [[fase-3-frontend-ui|Fase 3 — Frontend Autocontenido (ui/) y Plugin Antigravity]] · Siguiente (hermano): [[roadmap-pendiente|Roadmap Pendiente (Release v0.1.0 y Fase 5)]]

## Hijos

- Sesión: [[2026-12-26-130e1f1d|2026-12-26 — Fase 4 Streaming Godot, Release Check y Fase 5]]
- Sesión: [[2026-12-26-130e1f1d-fix|2026-12-26 — Higiene de Telemetría, Filtro de Procesos y Panel Activo]]
- Sesión: [[2026-12-26-130e1f1d-hierarchy|2026-12-26 — Agentes Reales, Subagentes en Grilla, Inspeccionar y Alertas Resueltas]]

## Tareas de Fase 4 (`juegoDeMierda/tools/daily-godot-research/run-daily-godot-research.ps1`)

- [x] **4.1** Actualizado `run-daily-godot-research.ps1` reemplazando la captura en memoria (`$output = & $AgyExe ...`) por escritura en streaming línea a línea hacia `$EventsLogFile` con `System.Text.UTF8Encoding($false)` (sin BOM, para no romper `serde_json` en la línea 1 `init`), `FileShare::ReadWrite | Delete` (compatible con `HeadlessNdjsonAdapter`), `NewLine = "\n"`, `AutoFlush = $true`, restauración de `$ErrorActionPreference` (temporalmente `"Continue"` para evitar abortos por `NativeCommandError` en PS 5.1) y separación de `ErrorRecord` (stderr) hacia `$LogFile` vía `Write-Log`, preservando 100% ASCII puro y la auditoría post-ejecución de archivos no-`.md`.
- [x] **4.2** Validado `Bytes=10911`, `NonAscii=0`, `ParseErrors=0` (`Parser::ParseFile`), `-DryRun` (`DRY-RUN OK | FinalPromptLength=9851 | PlaceholderMatched=True`) y prueba aislada de streaming concurrente (`ExitCode=0`, `SeenBeforeExit=True`, `HasBom=False`, `NdjsonLines=2`, `LogContent=warning-line`).

## Nota de auditoría

- En `run-daily-godot-research.ps1`, `$ResearchDir` apunta a `juegoDeMierda\godotNieveDocs\investigacion-godot`, mientras que la plantilla `config/allowlist.example.json` menciona `juegoDeMierda\Investigacion godot` en `bitacora_file` y `allowed_write_dir`. Tenerlo presente al crear/revisar el `config/allowlist.json` local (ignorado en Git).
