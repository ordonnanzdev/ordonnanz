#!/usr/bin/env node
// Verify the official Wintun DLL against packaging/windows/wintun.json and stage it beside
// the Windows payload. The script never downloads binaries and never prints local paths
// outside the repository.

import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const manifestPath = path.join(repoRoot, "packaging/windows/wintun.json");

const args = new Map();
for (let index = 2; index < process.argv.length; index += 1) {
  const argument = process.argv[index];
  if (!argument.startsWith("--")) {
    throw new Error(`unexpected argument ${argument}`);
  }
  const key = argument.slice(2);
  const value = process.argv[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`missing value for --${key}`);
  }
  args.set(key, value);
  index += 1;
}

const archAliases = {
  x64: "amd64",
  amd64: "amd64",
  arm64: "arm64",
  aarch64: "arm64",
};
const requestedArch = args.get("arch") ?? process.arch;
const arch = archAliases[requestedArch];
if (!arch) {
  throw new Error(`unsupported Windows architecture ${requestedArch}; expected x64 or arm64`);
}

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const entry = manifest.architectures?.[arch];
if (!entry || typeof entry.dll !== "string" || typeof entry.sha256 !== "string") {
  throw new Error(`wintun.json has no entry for ${arch}`);
}

const candidateSources = [
  args.get("source"),
  process.env.ORDONNANZ_WINTUN_DLL,
  path.join(repoRoot, "packaging/windows/cache", `wintun-${manifest.version}`, entry.dll),
  path.join(repoRoot, "packaging/windows/cache/wintun", entry.dll),
  path.join(repoRoot, "packaging/windows/cache", arch, manifest.dll_name),
].filter(Boolean);

const source = candidateSources.find((candidate) => existsSync(candidate));
if (!source) {
  throw new Error(
    `cannot find the Wintun ${manifest.version} ${arch} DLL; extract the official ` +
      `${manifest.source} archive and set ORDONNANZ_WINTUN_DLL or pass --source <path>`,
  );
}

const bytes = readFileSync(source);
const actual = createHash("sha256").update(bytes).digest("hex");
if (actual !== entry.sha256) {
  throw new Error(
    `Wintun ${manifest.version} ${arch} hash mismatch: expected ${entry.sha256}, got ${actual}`,
  );
}

const output = path.resolve(args.get("output") ?? path.join(repoRoot, "target/release", manifest.dll_name));
mkdirSync(path.dirname(output), { recursive: true });
copyFileSync(source, output);

const relative = path.relative(repoRoot, output);
const displayOutput = relative.startsWith("..") || path.isAbsolute(relative) ? path.basename(output) : relative;
console.log(`staged Wintun ${manifest.version} ${arch} sha256=${actual} -> ${displayOutput}`);
