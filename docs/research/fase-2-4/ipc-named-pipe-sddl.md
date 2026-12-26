---
title: Investigación Fase 2.4 — Named Pipe DACL SDDL y Instancia Única
type: research
status: active
parent: "[[docs/research/fase-2-4/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-4
  - windows
  - ipc
---

# Named Pipe DACL SDDL (`crates/server/src/ipc.rs`)

Padre: [[docs/research/fase-2-4/INDICE|Índice — Investigación Fase 2.4]]

**Actualizado:** 2026-12-26

## 1. Crate y Features Reutilizadas

- `windows-sys = { version = "0.61", features = ["Win32_Foundation", "Win32_Security", "Win32_Security_Authorization", "Win32_System_Threading", "Win32_System_Memory", "Win32_Storage_FileSystem"] }` — reutiliza `windows-sys 0.61.2` ya resuelto en `Cargo.lock` (licencia MIT/Apache-2.0).
- `ipc.rs` concentra el **único bloque `unsafe`** del workspace, aislado y documentado con `// SAFETY:`.

## 2. SID del Usuario Actual y Ruta del Pipe

1. `OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)` (liberar con guard RAII `CloseHandle`).
2. `GetTokenInformation(token, TokenUser, ...)` en dos pasadas (tamaño requerido → buffer asignado).
3. `ConvertSidToStringSidW(sid, &mut ptr)` (liberar con guard RAII `LocalFree`).
4. Ruta de instancia aislada por sesión de usuario: `\\.\pipe\agent-control-center-<SID>`.

## 3. Creación Segura con `tokio::net::windows::named_pipe::ServerOptions`

- **Instancia única:** `.first_pipe_instance(true)` impide secuestro por segundo daemon del mismo usuario.
- **Cero acceso remoto SMB:** `.reject_remote_clients(true)` (mitiga `RUSTSEC-2023-0001`).
- **DACL estricta SDDL:** convertir `"D:P(A;;GA;;;<SID>)"` (herencia protegida `P`, acceso total solo al SID actual) mediante `ConvertStringSecurityDescriptorToSecurityDescriptorW(..., SDDL_REVISION_1, &mut sd, null_mut())`.
- Pasar `SECURITY_ATTRIBUTES { nLength, lpSecurityDescriptor: sd, bInheritHandle: 0 }` a `ServerOptions::create_with_security_attributes_raw(pipe_name, ...)`.
- Liberar `sd` con `LocalFree` inmediatamente después de crear el pipe (el kernel copia el descriptor).

## Fuentes

- Docs.rs: `tokio::net::windows::named_pipe::ServerOptions`, `RUSTSEC-2023-0001`.
- Microsoft Win32: `OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
