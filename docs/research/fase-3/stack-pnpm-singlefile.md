---
title: Investigación Fase 3 — Stack Preact + Vite + Singlefile bajo pnpm 10.33
type: research
status: active
parent: "[[docs/research/fase-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-3
  - pnpm
  - vite
---

# Stack Preact + Vite + `vite-plugin-singlefile` bajo `pnpm 10.33`

Padre: [[docs/research/fase-3/INDICE|Índice — Investigación Fase 3]]

**Actualizado:** 2026-12-26

## 1. Versiones Verificadas y Configuración

- **`@preact/preset-vite`:** `2.10.6` (npmjs.com).
- **`@modelcontextprotocol/ext-apps`:** `2.0.4` (línea `2.x`, npmjs.com).
- **`vite-plugin-singlefile`:** empaqueta JS/CSS inline en un único `dist/index.html` con `useRecommendedBuildConfig: true` (por defecto) y `removeViteModuleLoader: true` (opcional para eliminar loader async innecesario).
- **`tsconfig.json`:** `"jsx": "react-jsx"`, `"jsxImportSource": "preact"`, `"moduleResolution": "Bundler"`, `"strict": true`, `"isolatedModules": true`, `"noEmit": true`.

## 2. Interacción con `ui/.npmrc` (`ignore-scripts=true` + `minimum-release-age=1440`)

- `ui/.npmrc` ya fija `ignore-scripts=true`, `save-exact=true`, `engine-strict=true` y `minimum-release-age=1440` (cooldown de 24h en pnpm >= 10.16).
- **Trampa `esbuild`:** Vite usa `esbuild`, que históricamente ejecutaba `postinstall` para verificar/descargar el binario nativo; en pnpm v10+ los scripts están bloqueados por defecto. En Fase 3.1 comprobar primero si el paquete opcional `@esbuild/win32-x64` permite compilar sin postinstall manteniendo `ignore-scripts=true`. Si fallara, no desactivar `ignore-scripts` globalmente: evaluar únicamente una whitelist explícita (`allowBuilds: { esbuild: true }`) en `pnpm-workspace.yaml` previa confirmación del usuario.
- **Tope de tamaño:** objetivo `< 300 KB`, límite duro `< 1 MiB` (verificado sobre `ui/dist/index.html` sin dependencias externas en runtime).

## Fuentes

- npmjs.com: `@preact/preset-vite`, `@modelcontextprotocol/ext-apps`, `vite-plugin-singlefile`.
- pnpm.io: `minimumReleaseAge`, `allowBuilds` / `approve-builds` en pnpm 10+.
