//! Panel end-to-end: starts ordonnanz-server with a seeded database and the built panel,
//! then drives the real screens in headless Chromium.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const here = path.dirname(fileURLToPath(import.meta.url));
const panelDir = path.resolve(here, "..");
const rootDir = path.resolve(panelDir, "..", "..");

const freePort = () =>
  new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const waitForHttp = async (url, timeoutMs = 20000) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) {
        return;
      }
    } catch {
      // not up yet
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${url}`);
};

const waitForPort = async (port, timeoutMs = 20000) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const open = await new Promise((resolve) => {
      const socket = net.connect(port, "127.0.0.1");
      socket.once("connect", () => {
        socket.destroy();
        resolve(true);
      });
      socket.once("error", () => resolve(false));
    });
    if (open) {
      return;
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for port ${port}`);
};

const findChromium = () => {
  if (process.env.CHROMIUM_PATH && existsSync(process.env.CHROMIUM_PATH)) {
    return process.env.CHROMIUM_PATH;
  }
  const caches = [
    path.join(os.homedir(), "Library", "Caches", "ms-playwright"),
    path.join(os.homedir(), ".cache", "ms-playwright"),
  ];
  for (const cache of caches) {
    if (!existsSync(cache)) {
      continue;
    }
    const entries = readdirSync(cache)
      .filter((entry) => entry.startsWith("chromium_headless_shell-") || entry.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const entry of entries) {
      const base = path.join(cache, entry);
      const stack = [base];
      while (stack.length > 0) {
        const current = stack.pop();
        for (const name of readdirSync(current)) {
          const candidate = path.join(current, name);
          if (statSync(candidate).isDirectory()) {
            stack.push(candidate);
          } else if (name === "chrome-headless-shell" || name === "chrome" || name === "headless_shell") {
            return candidate;
          }
        }
      }
    }
  }
  return undefined;
};

const startServer = (binary, database, port, logs) => {
  const child = spawn(
    binary,
    ["serve", "--database", database, "--listen", `127.0.0.1:${port}`],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  child.stdout.on("data", (chunk) => logs.push(chunk.toString()));
  child.stderr.on("data", (chunk) => logs.push(chunk.toString()));
  return child;
};

const stop = async (child) => {
  if (!child || child.exitCode !== null) {
    return;
  }
  child.kill("SIGTERM");
  await Promise.race([
    new Promise((resolve) => child.once("exit", resolve)),
    sleep(3000).then(() => child.kill("SIGKILL")),
  ]);
};

const trojanRelay = (port, password, targetPort, payload) => {
  const passwordHash = createHash("sha224").update(password).digest("hex");
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => {
      const targetPortBytes = Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]);
      socket.write(
        Buffer.concat([
          Buffer.from(passwordHash + "\r\n", "ascii"),
          Buffer.from([0x01, 0x01, 127, 0, 0, 1]),
          targetPortBytes,
          Buffer.from("\r\n"),
        ]),
      );
    });
    let stage = "accept";
    let buffer = Buffer.alloc(0);
    socket.once("error", reject);
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (stage === "accept") {
        if (buffer.length < 2) {
          return;
        }
        if (buffer[0] !== 0x0d || buffer[1] !== 0x0a) {
          reject(new Error(`trojan accept expected CRLF, got ${buffer.toString("hex")}`));
          socket.destroy();
          return;
        }
        buffer = buffer.subarray(2);
        stage = "echo";
        socket.write(payload);
      }
      if (stage === "echo" && buffer.length >= payload.length) {
        const echoed = buffer.subarray(0, payload.length).toString("utf8");
        socket.end();
        resolve(echoed);
      }
    });
  });
};

const startEcho = () =>
  new Promise((resolve) => {
    const server = net.createServer((socket) => {
      socket.pipe(socket);
    });
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve({ server, port: typeof address === "object" && address ? address.port : 0 });
    });
  });

const run = async () => {
  const serverBuild = spawnSync("cargo", ["build", "-q", "-p", "ordonnanz-server"], {
    cwd: rootDir,
    stdio: "inherit",
  });
  if (serverBuild.status !== 0) {
    throw new Error("cargo build -p ordonnanz-server failed");
  }
  const binary = path.join(rootDir, "target", "debug", "ordonnanz-server");

  const directory = mkdtempSync(path.join(os.tmpdir(), "ordonnanz-panel-"));
  const database = path.join(directory, "control.db");
  const apiPort = await freePort();
  const inboundPort = await freePort();
  const echo = await startEcho();
  const uiInboundPort = await freePort();
  const panelPort = await freePort();
  const logs = [];
  let server;
  let preview;
  let browser;

  try {
    const tokenRun = spawnSync(
      binary,
      ["token", "create", "--database", database, "--name", "panel", "--scopes", "read,write"],
      { encoding: "utf8" },
    );
    if (tokenRun.status !== 0) {
      throw new Error(`token create failed: ${tokenRun.stderr}`);
    }
    const secretMatch = /secret: ([0-9a-f]+)/.exec(tokenRun.stdout);
    if (!secretMatch) {
      throw new Error(`no secret in token output: ${tokenRun.stdout}`);
    }
    const token = secretMatch[1];

    // Seed an inbound through the API, then restart so the engine loads it on start.
    server = startServer(binary, database, apiPort, logs);
    await waitForHttp(`http://127.0.0.1:${apiPort}/healthz`);
    const seeded = await fetch(`http://127.0.0.1:${apiPort}/api/v1/inbounds`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        tag: "seeded-in",
        protocol: "trojan",
        listen: "127.0.0.1",
        port: inboundPort,
        secret: "inbound-secret",
      }),
    });
    if (seeded.status !== 201) {
      throw new Error(`seeding inbound failed: ${seeded.status} ${await seeded.text()}`);
    }
    const seededInbound = await seeded.json();
    const seededClient = await fetch(`http://127.0.0.1:${apiPort}/api/v1/clients`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: "seeded-client@example.com",
        inbound_id: seededInbound.id,
        secret: "client-password",
      }),
    });
    if (seededClient.status !== 201) {
      throw new Error(`seeding client failed: ${seededClient.status} ${await seededClient.text()}`);
    }
    await stop(server);
    server = startServer(binary, database, apiPort, logs);
    await waitForHttp(`http://127.0.0.1:${apiPort}/healthz`);
    await waitForPort(inboundPort);

    // One real Trojan flow attributed to the seeded client, so per-client counters have data.
    const payload = Buffer.from("panel e2e traffic");
    const echoed = await trojanRelay(inboundPort, "client-password", echo.port, payload);
    if (echoed !== payload.toString("utf8")) {
      throw new Error(`trojan relay mismatch: ${echoed}`);
    }

    const build = spawnSync("npm", ["run", "build"], { cwd: panelDir, stdio: "inherit" });
    if (build.status !== 0) {
      throw new Error("panel build failed");
    }
    preview = spawn("npx", ["vite", "preview", "--port", String(panelPort), "--strictPort"], {
      cwd: panelDir,
      env: { ...process.env, ORDONNANZ_API_TARGET: `http://127.0.0.1:${apiPort}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    preview.stderr.on("data", (chunk) => logs.push(chunk.toString()));
    const panelUrl = `http://127.0.0.1:${panelPort}/`;
    await waitForHttp(panelUrl);

    const executablePath = findChromium();
    browser = await chromium.launch({ headless: true, executablePath });
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);

    await page.goto(panelUrl);
    await page.getByLabel("API token").fill("wrong-token");
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").waitFor();
    const failure = await page.getByRole("alert").textContent();
    if (!failure || !failure.includes("unauthorized")) {
      throw new Error(`expected an unauthorized message, got: ${failure}`);
    }

    await page.getByLabel("API token").fill(token);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("heading", { name: "Inbounds", exact: true }).waitFor();
    await page.getByRole("row", { name: /seeded-in/ }).waitFor();

    await page.getByLabel("Tag").fill("trojan-ui");
    await page.getByLabel("Protocol").selectOption("trojan");
    await page.getByLabel("Listen address").fill("127.0.0.1");
    await page.getByLabel("Port").fill(String(uiInboundPort));
    await page.getByLabel("Shared credential").fill("ui-secret");
    await page.getByRole("button", { name: "Create inbound" }).click();
    await page.getByRole("row", { name: /trojan-ui/ }).waitFor();

    await page.getByRole("button", { name: "Clients" }).click();
    await page.getByRole("heading", { name: "Clients", exact: true }).waitFor();
    await page.getByLabel("Email").fill("alice@example.com");
    await page.getByLabel("Inbound").selectOption({ label: "seeded-in (trojan)" });
    await page.getByLabel("Credential").fill("client-password");
    await page.getByLabel("Traffic limit (bytes)").fill("1000");
    await page.getByRole("button", { name: "Create client" }).click();
    const clientRow = page.getByRole("row", { name: /alice@example\.com/ });
    await clientRow.waitFor();
    const clientRowText = await clientRow.textContent();
    if (!clientRowText || !clientRowText.includes("0 B / 1000 B") || !clientRowText.includes("never")) {
      throw new Error(`unexpected client limits: ${clientRowText}`);
    }
    const seededClientRow = page.getByRole("row", { name: /seeded-client@example\.com/ });
    const seededClientText = await seededClientRow.textContent();
    if (!seededClientText || !seededClientText.includes("34 B / unlimited")) {
      throw new Error(`usage is not shown for the seeded client: ${seededClientText}`);
    }
    const feed = clientRow.getByRole("link", { name: "Open feed" });
    const href = await feed.getAttribute("href");
    if (!href || !href.includes(`/sub/`)) {
      throw new Error(`unexpected subscription link: ${href}`);
    }
    const feedResponse = await fetch(href);
    if (feedResponse.status !== 200) {
      throw new Error(`subscription feed returned ${feedResponse.status}`);
    }
    const feedText = Buffer.from(await feedResponse.text(), "base64").toString("utf8");
    if (!feedText.includes("trojan://client-password@127.0.0.1")) {
      throw new Error(`unexpected feed body: ${feedText}`);
    }

    await page.getByRole("button", { name: "Stats" }).click();
    await page.getByRole("heading", { name: "Stats", exact: true }).waitFor();
    await page.getByRole("row", { name: /^seeded-in / }).waitFor();
    const clientStatRow = page.getByRole("row", { name: /seeded-client@example\.com/ });
    await clientStatRow.waitFor();
    const clientStatText = await clientStatRow.textContent();
    if (!clientStatText || !clientStatText.includes("17 B") || !clientStatText.includes("1")) {
      throw new Error(`unexpected client counters: ${clientStatText}`);
    }

    await page.getByRole("button", { name: "Use dark theme" }).click();
    const theme = await page.evaluate(() => document.documentElement.dataset.theme);
    if (theme !== "dark") {
      throw new Error(`theme toggle did not apply: ${theme}`);
    }

    if (process.env.PANEL_SCREENSHOT) {
      await page.screenshot({ path: process.env.PANEL_SCREENSHOT, fullPage: true });
    }

    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("button", { name: "Sign in" }).waitFor();

    console.log("panel e2e: ok");
  } catch (error) {
    if (logs.length > 0) {
      console.error("--- server and preview logs ---");
      console.error(logs.join(""));
    }
    throw error;
  } finally {
    await browser?.close();
    await stop(preview);
    await stop(server);
    echo.server.close();
    rmSync(directory, { recursive: true, force: true });
  }
};

await run();