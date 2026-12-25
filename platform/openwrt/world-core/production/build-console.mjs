import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const parentHash = "786b017f9da6caaf83e6704573f9b74f484d3a1ff63e17364900c1c7daa00de0";
const archiveHash = "ea67c370d09d355dade84f85298b5ba6f76b0516e0bd4cdb0781ab698e45e79b";
const receiptHash = "ec8baf61457612a5bae37cd5bd61b6813d4bdf524955d7862f34f3266cf810b9";
const digest = bytes => createHash("sha256").update(bytes).digest("hex");

function run(command, args, cwd) {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr);
}

async function compile(build, root, out) {
  const app = path.join(root, "apps/console");
  const contracts = path.join(root, "packages/contracts/src");
  await build({
    root: app, configFile: path.join(app, "vite.config.ts"), logLevel: "warn",
    resolve: { alias: [
      { find: "@elysium/os-contracts/qq-faces.json", replacement: path.join(contracts, "qq-faces.json") },
      { find: "@elysium/os-contracts", replacement: path.join(contracts, "index.ts") },
    ] },
    build: { outDir: out, emptyOutDir: false },
  });
  const hashes = {};
  for (const entry of await fs.readdir(out, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    assert(entry.isFile());
    const file = path.join(entry.parentPath, entry.name);
    hashes[path.relative(out, file).split(path.sep).join("/")] = digest(await fs.readFile(file));
  }
  return hashes;
}

async function buildConsole(work, receipt, keepLegacyGlassShader) {
  const raw = await fs.readFile(receipt);
  assert.equal(digest(raw), receiptHash, "unexpected r1224 release receipt");
  const published = JSON.parse(raw);
  assert.equal(published.bundle.sha256, parentHash);
  const require = createRequire(path.join(work, "package.json"));
  const { build } = await import(pathToFileURL(require.resolve("vite")).href);
  const source = await fs.mkdtemp(path.join(work, "front-"));
  assert.deepEqual(await compile(build, work, path.join(source, "baseline")), published.packagedConsoleAssets);
  for (const folder of ["apps", "packages"]) {
    await fs.cp(path.join(work, folder), path.join(source, folder), {
      recursive: true, filter: name => !["node_modules", "dist"].includes(path.basename(name)),
    });
  }
  run("git", ["init", "--quiet"], source);
  run("git", ["apply", "--no-index", "--unidiff-zero", path.join(here, "console.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-probe.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-layout.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-group-flow.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-diagnostics.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-path-events.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-retire-desktop.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-scroll-shadow.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-static-glass.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-probe-glass.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-node-contrast.patch")], source);
  run("git", ["apply", "--no-index", path.join(here, "console-file-pickers.patch")], source);
  if (!keepLegacyGlassShader) {
    run("git", ["apply", "--no-index", path.join(here, "console-retire-glass-shader.patch")], source);
    await fs.unlink(path.join(source, "apps/console/src/integrations/elysium-ui/glassDisplacement.ts"));
  }
  const out = await fs.mkdtemp(path.join(work, "assets-"));
  const assets = await compile(build, source, out);
  for (const name of Object.keys(assets).filter(name => name.endsWith(".js"))) {
    const script = await fs.readFile(path.join(out, name), "utf8");
    assert(!script.toLowerCase().includes("mihomo"));
    if (!keepLegacyGlassShader) {
      assert(!script.includes("float roundedRectDistance("), "early glass shader in console assets");
    }
  }
  await fs.writeFile(path.join(work, "console.json"),
    JSON.stringify({ parent: parentHash, dir: path.basename(out), assets }, null, 2), { flag: "wx" });
  console.log("Verified all r1224 console assets and built the native console.");
}

const [mode, directory, receipt, ...extra] = process.argv.slice(2);
if (mode === "--prepare" && directory && !receipt) {
  const work = path.resolve(directory);
  const archive = path.join(here, "console-r1224-source.tar.gz");
  assert.equal(digest(await fs.readFile(archive)), archiveHash, "unexpected console source archive");
  await fs.mkdir(work);
  run("tar", ["-xzf", archive, "-C", work], here);
  run("git", ["apply", "--no-index", path.join(here, "console-deps.patch")], work);
} else if (mode === "--build" && directory && receipt &&
  (extra.length === 0 || (extra.length === 1 && extra[0] === "--keep-legacy-glass-shader"))) {
  await buildConsole(path.resolve(directory), path.resolve(receipt), extra.length === 1);
} else {
  throw new Error("usage: build-console.mjs --prepare NEW_WORK | --build WORK R1224_RECEIPT [--keep-legacy-glass-shader]");
}
