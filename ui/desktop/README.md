# ordonnanz desktop UI

React 19 + TypeScript + Vite webview for `apps/ordonnanz-desktop`. Scripts: `npm run dev`
(port 4180, matching the Tauri devUrl), `npm run build`, `npm run typecheck`,
`npm test`, `npm run lint`. The webview talks only through the typed Tauri bridge; it has no
direct daemon socket, filesystem or network permissions of its own.

## Desktop layout previews

With Node.js 22.18 or later, run `npm run build` once from this directory,
then run `npm run preview:layouts`.
Open [Detailed](http://127.0.0.1:4182/) and [Compact](http://127.0.0.1:4183/) side by side.

One local process serves the same static build at both addresses. Each address
starts in its named layout and keeps separate browser storage. The previews use
synthetic profiles and an in-browser bridge for display and interaction. Simulated
connection and settings changes reset when you reload. Rebuild to preview source
changes and restart the preview process to load the new build.
