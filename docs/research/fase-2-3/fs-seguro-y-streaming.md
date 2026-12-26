---
title: Investigación Fase 2.3 — FS Seguro (CWE-59) y Lector Streaming Acotado
type: research
status: active
parent: "[[docs/research/fase-2-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-3
  - seguridad
  - windows
---

# FS Seguro (CWE-59) y Lector Streaming Acotado (`fs_safe.rs`)

Padre: [[docs/research/fase-2-3/INDICE|Índice — Investigación Fase 2.3]]

**Actualizado:** 2026-12-26

## 1. Mitigación CWE-59 en Windows con `#![forbid(unsafe_code)]`

- **Detección de symlinks y junctions sin seguirlos:** usar `std::fs::symlink_metadata` (nunca `fs::metadata`) e inspeccionar `std::os::windows::fs::MetadataExt::file_attributes()` comprobando la bandera `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0000_0400`).
- **Validación de toda la cadena de ancestros:** validar primero componentes NTFS seguros (`acc_core::policy::has_safe_windows_components`: bloquea `..`, ADS `:`, nombres reservados `CON`/`NUL`/`PRN`/`COM1..9`/`LPT1..9`, puntos/espacios finales y prefijos `\\.\` / `\\?\UNC\`), comprobar ausencia de reparse points en cada directorio intermedio y archivo objetivo dentro de la raíz permitida, canonicalizar y verificar contención componente a componente con `acc_core::policy::is_path_within_dir` (normalizando `\\?\`).

## 2. Apertura Segura Anti-TOCTOU y Sin Bloqueo de Escritores

En Windows, un proceso lector que abre un `.ndjson` o `.jsonl` en modo exclusivo puede bloquear el flush del proceso `agy.exe` o de Antigravity. Mitigación usando `std::os::windows::fs::OpenOptionsExt` (sin `unsafe` ni crates extra):

```rust
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;

const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

let file = OpenOptions::new()
    .read(true)
    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    .open(&canonical)?;
let meta = file.metadata()?; // verificar !is_dir(), !is_symlink(), sin REPARSE_POINT en el handle abierto
```

- Verificar `file.metadata()` **sobre el handle ya abierto** reduce la ventana TOCTOU entre validación y lectura.

## 3. Lector Streaming Acotado por Línea (Anti Log-Bomb / OOM)

- **Prohibido `BufRead::read_line` y `BufRead::read_until`:** no imponen cota de bytes y permiten OOM si falta `\n`.
- **Patrón seguro con `fill_buf()` + `consume()`:**
  - Si `meta.len() < cursor.offset`: hubo truncado o rotación → reiniciar `cursor.offset = 0` y `cursor.discarding_oversized = false`.
  - Buscar `b'\n'` sobre el slice disponible de `fill_buf()`.
  - **Línea completa `<= max_line_bytes`:** avanzar `cursor.offset` exactamente por los bytes consumidos (incluyendo `\n`), recortar `\r\n`, convertir con `String::from_utf8_lossy` y devolver `ReadLineResult::Line`.
  - **Línea parcial al EOF (sin `\n` y `<= max_line_bytes`):** **NO avanzar `cursor.offset`**; reintentar cuando el escritor complete el flush.
  - **Línea `> max_line_bytes`:** nunca acumular más de `max_line_bytes` en RAM; activar `discarding_oversized = true` y drenar bytes avanzando `cursor.offset` hasta hallar `\n` (emitiendo `OversizedDiscarded { bytes_skipped }`) o EOF (manteniendo el estado para seguir drenando en el próximo rescan con memoria O(1)).
- **Timestamps RFC 3339 sin dependencias:** convertir con fórmula civil→epoch (Howard Hinnant), soportando `Z`, `±HH:MM`, fracción de segundos y validación de años bisiestos (evita añadir `chrono`/`time`).

## Fuentes

- Rust stdlib: `std::fs::symlink_metadata`, `std::os::windows::fs::{MetadataExt, OpenOptionsExt}`.
- Microsoft Docs: `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`), `FILE_FLAG_OPEN_REPARSE_POINT` (`0x00200000`).
- CWE-59 (*Improper Link Resolution Before File Access*).
