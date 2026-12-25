import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import type { DesktopLayout } from "../src/desktopLayout";

const dist = new URL("../dist/", import.meta.url);
const fixture = new URL("./demo.ts", import.meta.url);
const [index, demoSource] = await Promise.all([
  readFile(new URL("index.html", dist), "utf8"),
  readFile(fixture, "utf8"),
]).catch(() => {
  console.error("Desktop preview files are unavailable. Run npm run build in the desktop directory first.");
  process.exit(1);
});
const demo = stripTypeScriptTypes(demoSource);
const host = "127.0.0.1";
const types: Readonly<Record<string, string>> = {
  css: "text/css",
  js: "text/javascript",
  png: "image/png",
  svg: "image/svg+xml",
  webp: "image/webp",
  woff2: "font/woff2",
};

function serve(layout: DesktopLayout, port: number): Promise<void> {
  const html = index
    .replace("<title>ordonnanz</title>", `<title>Ordonnanz • ${layout} preview</title>`)
    .replace("</head>", `<script src="/demo.js" data-layout="${layout}"></script></head>`);
  const server = createServer(async (request, response) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    // Keep the preview in the browser, including when a screen offers a network action.
    response.setHeader("Content-Security-Policy",
      "default-src 'self'; connect-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'");
    const url = request.url?.split("?")[0];
    if (request.headers.host !== `${host}:${port}` || request.method !== "GET") {
      response.writeHead(400).end();
    } else if (url === "/") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }).end(html);
    } else if (url === "/demo.js") {
      response.writeHead(200, { "Content-Type": "text/javascript", "Cache-Control": "no-store" }).end(demo);
    } else {
      const asset = url?.match(/^\/assets\/([\w.-]+\.([a-z0-9]+))$/);
      if (asset && Object.hasOwn(types, asset[2])) {
        const file = new URL(`assets/${asset[1]}`, dist);
        const info = await stat(file).catch(() => null);
        if (info?.isFile()) {
          response.writeHead(200, {
            "Content-Type": types[asset[2]],
            "Content-Length": info.size,
            "Cache-Control": "public, max-age=31536000, immutable",
          });
          const stream = createReadStream(file);
          stream.on("error", () => response.destroy());
          response.on("close", () => stream.destroy());
          stream.pipe(response);
          return;
        }
      }
      response.writeHead(404).end();
    }
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
}

await Promise.all([serve("detailed", 4182), serve("compact", 4183)]).catch((error: NodeJS.ErrnoException) => {
  console.error(`Desktop preview could not start (${error.code ?? "listen error"}).`);
  process.exit(1);
});
console.log("Detailed  http://127.0.0.1:4182/");
console.log("Compact   http://127.0.0.1:4183/");
