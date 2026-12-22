# ordonnanz desktop UI

React 19 + TypeScript + Vite webview for `apps/ordonnanz-desktop`. Scripts: `npm run dev`
(port 4180, matching the Tauri devUrl), `npm run build`, `npm run typecheck`,
`npm test`, `npm run lint`. The webview talks only through the typed Tauri bridge; it has no
direct daemon socket, filesystem or network permissions of its own.
