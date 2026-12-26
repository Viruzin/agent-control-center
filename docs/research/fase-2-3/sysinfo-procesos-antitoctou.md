---
title: Investigación Fase 2.3 — sysinfo y Verificación Anti-TOCTOU de Procesos
type: research
status: active
parent: "[[docs/research/fase-2-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-3
  - sysinfo
  - anti-toctou
---

# `sysinfo` y Monitoreo de Procesos Anti-TOCTOU (`process_monitor.rs`)

Padre: [[docs/research/fase-2-3/INDICE|Índice — Investigación Fase 2.3]]

**Actualizado:** 2026-12-26

## 1. Crate, Features y Licencia

- **`sysinfo = { version = "0.38", default-features = false, features = ["system"] }`**
- **Licencia:** `MIT` (ya permitida en `deny.toml`).
- **MSRV:** `1.80` (compatible con `rust-version = "1.89"` del workspace).
- **`default-features = false` + `["system"]`:** evita arrastrar módulos innecesarios (discos, sensores, redes, usuarios, `rayon`).

## 2. Actualización Selectiva y Quirks en Windows

- Inicializar con `System::new()` (sin escaneo pesado inicial).
- Refresco periódico de monitoreo (bajo overhead):
  ```rust
  system.refresh_processes_specifics(
      ProcessesToUpdate::All,
      true,
      ProcessRefreshKind::nothing()
          .with_cpu()
          .with_memory()
          .with_exe(UpdateKind::OnlyIfNotSet),
  );
  ```
- **Regla de CPU diferencial en Windows:** la primera lectura de `cpu_usage()` siempre devuelve `0.0%`; requiere dos muestras separadas al menos por `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` (~200ms).
- **Aislamiento de bloqueo:** envolver `sysinfo::System` en `std::sync::Mutex` y ejecutar siempre los refrescos dentro de `tokio::task::spawn_blocking` (nunca retener el mutex a través de `.await`).

## 3. Integración con `acc_core::policy::ProcessInspector` (Anti-TOCTOU)

- Para inspecciones puntuales antes de `stop_agent`, usar:
  ```rust
  system.refresh_processes_specifics(
      ProcessesToUpdate::Some(&[Pid::from_u32(pid)]),
      true,
      ProcessRefreshKind::nothing()
          .with_cpu()
          .with_memory()
          .with_exe(UpdateKind::Always),
  );
  ```
- Normalizar `executable_path` con `acc_core::policy::strip_verbatim_disk_prefix` para que la comparación de `(pid + start_time_secs + ruta canónica)` sea consistente con `verify_process_identity`.
- El monitor filtra por `process_names` configurados (case-insensitive en Windows, p. ej. `agy.exe`) y propaga sus subprocesos descendientes vía mapa `parent_pid → children`.

## Fuentes

- Docs.rs: `sysinfo` (`System::refresh_processes_specifics`, `ProcessesToUpdate`, `ProcessRefreshKind`, `UpdateKind`, `MINIMUM_CPU_UPDATE_INTERVAL`).
- Crates.io: `sysinfo` `0.38` (`MIT`, MSRV `1.80`).
