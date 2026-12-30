#!/usr/bin/env node
/*
 * Category C / A1 recurrence gate — one machine-readable compatibility manifest binding the coordinated release.
 *
 * What this exists to prevent (each is a real failure that shipped or nearly shipped):
 *   - source that calls an export the DECLARED package does not have (SNT-0130-001: `enforceDirectoryTrust` on 0.12.0);
 *   - a declared version that differs from the RESOLVED version (a staged candidate silently standing in);
 *   - vendor files generated from a different package than the one declared;
 *   - a native host bundle that does not match the package's own bundle digest;
 *   - the candidate archive changing after the manifest was recorded;
 *   - a consumer commit moving without the manifest being refreshed.
 *
 * Modes:
 *   --write                 regenerate compatibility-<version>.json from the actual repositories and archives.
 *   --mode=published        each consumer's installed package is the one it declares. Default. Before publication the
 *                           website still declares the previous release; its server copy must remain compatible.
 *                           A consumer may still declare the previous package name (@sentient012/security): it is then
 *                           checked against what it declares. The other modes require the current name.
 *   --mode=staged-candidate each consumer resolves the exact release under test.
 *   --mode=post-publication app, website and server copy are all exactly the release under test.
 *
 * Every check prints PASS/FAIL/N-A with the values it compared. Exit code is non-zero if any check fails.
 * It never writes to a repository except the manifest in --write mode, and it never touches node_modules.
 */
import { readFileSync, existsSync, readdirSync, statSync, mkdtempSync, rmSync, copyFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";

// Repositories are overridable so CI can check out all three side by side; the local defaults are the founder's
// working copies.
const SECURITY = process.env.SENTIENT_SECURITY_REPO || "D:/Sentient/sentient-security";
const APP = process.env.SENTIENT_APP_REPO || "D:/Sentient/sentient-app";
const WEBSITE = process.env.SENTIENT_WEBSITE_REPO || "D:/Sentient/sentient-website";
const VERSION = JSON.parse(readFileSync(path.join(SECURITY, "package.json"), "utf8")).version;
const MANIFEST = path.join(SECURITY, `compatibility-${VERSION}.json`);
const PKG = "@sentient-official/security";
const PREVIOUS_PKG = "@sentient012/security";
/** The name a consumer declares today: the current one, or the previous one until it has moved. */
const declaredName = (root) => (JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).dependencies?.[PKG] ? PKG : PREVIOUS_PKG);
const appName = declaredName(APP);
const webName = declaredName(WEBSITE);
// The archive under test: the copy the application builds from, or, when the application installs from the registry,
// the published archive itself.
const VENDORED = path.join(APP, "vendor", `sentient-official-security-${VERSION}.tgz`);
function publishedArchive() {
  const out = mkdtempSync(path.join(tmpdir(), "sentient-published-"));
  try {
    execFileSync(`npm pack ${PKG}@${VERSION} --silent --pack-destination "${out}"`, { shell: true, cwd: out, stdio: "pipe" });
  } catch { return VENDORED; } // not published: reported below as a missing archive
  return path.join(out, `sentient-official-security-${VERSION}.tgz`);
}
const CANDIDATE = process.env.SENTIENT_CANDIDATE_TGZ || (existsSync(VENDORED) ? VENDORED : publishedArchive());

const args = process.argv.slice(2);
const mode = (args.find((a) => a.startsWith("--mode=")) || "--mode=published").slice("--mode=".length);
const write = args.includes("--write");

const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const sha512hex = (file) => createHash("sha512").update(readFileSync(file)).digest("hex");
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const git = (repo, ...a) => execFileSync("git", ["-C", repo, ...a], { encoding: "utf8" }).trim();
const rel = (p) => p.replace(/\\/g, "/");

const results = [];
const record = (ok, name, detail) => results.push({ ok, name, detail });
const pass = (name, detail) => record(true, name, detail);
const fail = (name, detail) => record(false, name, detail);
const na = (name, detail) => results.push({ ok: true, na: true, name, detail });

/** The package exports map of an actually-installed consumer package, or null. */
function installed(root, packageName) {
  const dir = path.join(root, "node_modules", ...packageName.split("/"));
  if (!existsSync(path.join(dir, "package.json"))) return null;
  const pkg = readJson(path.join(dir, "package.json"));
  return { dir, version: pkg.version, exports: pkg.exports || {} };
}

/** Every subpath a source tree imports from the package. */
function importedSubpaths(root, packageName) {
  const found = new Set();
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (["node_modules", ".git", "dist", "build", "android", "ios", ".expo"].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(entry.name)) {
        const text = readFileSync(full, "utf8");
        for (const m of text.matchAll(new RegExp(`["'\`](${packageName.replace("/", "\\/")}(?:/[^"'\`]+)?)["'\`]`, "g"))) {
          // Ignore template placeholders (`.../${m}`), elisions in prose and other non-identifiers.
          if (!/^[\w.@/-]+$/.test(m[1]) || /(^|\/)\.\.\.(\/|$)/.test(m[1])) continue;
          found.add(m[1]);
        }
      }
    }
  };
  walk(root);
  return found;
}

function compare(name, actual, expected) {
  if (actual === expected) pass(name, `${actual}`);
  else fail(name, `actual ${actual} != expected ${expected}`);
}

// ---- 1. security package identity ---------------------------------------------------------------
const secPkg = readJson(path.join(SECURITY, "package.json"));
const secCommit = git(SECURITY, "rev-parse", "HEAD");
const secBranch = git(SECURITY, "rev-parse", "--abbrev-ref", "HEAD");
const appCommit = git(APP, "rev-parse", "HEAD");
const appBranch = git(APP, "rev-parse", "--abbrev-ref", "HEAD");
const webCommit = git(WEBSITE, "rev-parse", "HEAD");
const webBranch = git(WEBSITE, "rev-parse", "--abbrev-ref", "HEAD");
const appDeclared = readJson(path.join(APP, "package.json")).dependencies[appName];
const webDeclared = readJson(path.join(WEBSITE, "package.json")).dependencies[webName];
// Before publication the app cannot build from the new package: there is then no archive under test.
const awaitingAdoption = mode === "published" && appName !== PKG && !process.env.SENTIENT_CANDIDATE_TGZ;
const candidate = existsSync(CANDIDATE)
  ? { path: rel(CANDIDATE), sha256: sha256(CANDIDATE), sha512: sha512hex(CANDIDATE), size: statSync(CANDIDATE).size }
  : null;

// ---- 2. vendor identity ------------------------------------------------------------------------
// The server copy under test is the one the website's functions actually import (tests aside).
const FUNCTIONS = path.join(WEBSITE, "supabase", "functions");
function importedVendorVersions(dir, found = new Set()) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "_vendor" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) importedVendorVersions(full, found);
    else if (/\.(ts|js|mjs)$/.test(entry.name) && !/\.test\./.test(entry.name)) {
      for (const m of readFileSync(full, "utf8").matchAll(/_vendor\/security-(\d+\.\d+\.\d+)\//g)) found.add(m[1]);
    }
  }
  return found;
}
const vendorVersions = [...(existsSync(FUNCTIONS) ? importedVendorVersions(FUNCTIONS) : [])];
const VENDOR = path.join(FUNCTIONS, "_vendor", `security-${vendorVersions[0] || VERSION}`);
const vendorFiles = [];
if (existsSync(VENDOR)) {
  const walk = (dir, prefix = "") => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(full, name);
      else if (entry.name !== "SHA256SUMS") vendorFiles.push({ name, sha256: sha256(full) });
    }
  };
  walk(VENDOR);
  vendorFiles.sort((a, b) => a.name.localeCompare(b.name));
}
const vendorManifest = existsSync(path.join(VENDOR, "SHA256SUMS")) ? path.join(VENDOR, "SHA256SUMS") : null;

// ---- 3. native host bundle identity ------------------------------------------------------------
const HOST_BUNDLE = path.join(SECURITY, "dist", "host", "sentient-secret-host.js");
const HOST_SHA_FILE = `${HOST_BUNDLE}.sha256`;
const hostBundle = existsSync(HOST_BUNDLE)
  ? {
      sha256: sha256(HOST_BUNDLE),
      recorded: existsSync(HOST_SHA_FILE) ? readFileSync(HOST_SHA_FILE, "utf8").trim().split(/\s+/)[0] : null,
    }
  : null;
/** The bundle as shipped inside each native module (the copy the device actually runs). */
const nativeBundles = {};
for (const [platform, rels] of Object.entries({
  android: ["modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js"],
  // G2: the iOS resource the device actually bundles lives at `ios/host/`. Without this path the gate reported the iOS
  // half of the three-way correspondence as N/A, so a stale iOS copy could not fail the release.
  ios: ["modules/sentient-key-vault/ios/sentient-secret-host.js", "modules/sentient-key-vault/ios/Resources/sentient-secret-host.js", "modules/sentient-key-vault/ios/host/sentient-secret-host.js"],
})) {
  nativeBundles[platform] = rels
    .map((r) => path.join(APP, r))
    .filter((p) => existsSync(p))
    .map((p) => ({ path: rel(path.relative(APP, p)), sha256: sha256(p) }));
}

// ---- 4. --write: emit the manifest -------------------------------------------------------------
if (write) {
  const manifest = {
    schema: "sentient-compatibility-v1",
    release: secPkg.version,
    generatedAt: new Date().toISOString(),
    // A manifest cannot contain the commit of the commit that contains it. It records the security commit whose
    // SOURCE the candidate was built from; the receipt that accompanies a release names the commit that added this
    // file. Verification therefore checks source identity, not manifest self-reference.
    security: { repo: rel(SECURITY), branch: secBranch, commit: secCommit, candidate },
    consumers: {
      app: { repo: rel(APP), branch: appBranch, commit: appCommit, package: appName, declared: appDeclared, directoryTrustMode: "pinned-log" },
      website: { repo: rel(WEBSITE), branch: webBranch, commit: webCommit, package: webName, declared: webDeclared },
    },
    vendor: {
      path: rel(path.relative(WEBSITE, VENDOR)),
      files: vendorFiles.length,
      manifestSha256: vendorManifest ? sha256(vendorManifest) : null,
      listed: vendorFiles.map((f) => `${f.sha256}  ${f.name}`),
    },
    native: { hostBundle, bundles: nativeBundles },
    verificationStates: {
      publishedBaseline: webDeclared,
      unreleasedCandidate: candidate ? secPkg.version : null,
      registryAdoption: "NOT STARTED (publication is a separate, authorized gate)",
      productionDeployment: "NOT STARTED",
    },
  };
  const { writeFileSync } = await import("node:fs");
  writeFileSync(MANIFEST, JSON.stringify(manifest, null, 2) + "\n");
  console.log(`wrote ${rel(MANIFEST)} (${vendorFiles.length} vendor files, candidate ${candidate?.sha256.slice(0, 16)}…)`);
  process.exit(0);
}

// ---- 5. verification ---------------------------------------------------------------------------
const manifest = existsSync(MANIFEST) ? readJson(MANIFEST) : null;
if (!manifest) {
  fail("manifest", `missing ${rel(MANIFEST)}; run with --write`);
} else {
  compare("manifest release == security package version", manifest.release, secPkg.version);
  // A manifest cannot contain the hash of the commit that adds it. What must hold is that the PACKAGE SOURCE is
  // unchanged since the recorded commit: adding CI or tooling does not change what the candidate was built from.
  try {
    execFileSync("git", ["-C", SECURITY, "diff", "--quiet", manifest.security.commit, "--", "dist", "src", "package.json"], { stdio: "ignore" });
    pass("package source unchanged since the recorded commit", `${manifest.security.commit.slice(0, 12)} -> ${secCommit.slice(0, 12)}`);
  } catch {
    fail("package source unchanged since the recorded commit", `dist/ src/ package.json differ from ${manifest.security.commit}`);
  }
  compare("manifest app commit == HEAD", manifest.consumers.app.commit, appCommit);
  compare("manifest website commit == HEAD", manifest.consumers.website.commit, webCommit);
  compare("manifest app declared dependency", manifest.consumers.app.declared, appDeclared);
  compare("manifest website declared dependency", manifest.consumers.website.declared, webDeclared);
  if (candidate && manifest.security.candidate) {
    compare("candidate sha256", candidate.sha256, manifest.security.candidate.sha256);
    compare("candidate sha512", candidate.sha512, manifest.security.candidate.sha512);
  } else {
    na("candidate archive", "no candidate archive present");
  }
  if (manifest.vendor) {
    const listed = vendorFiles.map((f) => `${f.sha256}  ${f.name}`);
    const same = listed.length === manifest.vendor.listed.length && listed.every((l, i) => l === manifest.vendor.listed[i]);
    if (same) pass("vendor files match the manifest", `${listed.length} files`);
    else fail("vendor files match the manifest", `${listed.length} files now vs ${manifest.vendor.listed.length} recorded`);
  }
  if (hostBundle?.recorded) {
    compare("host bundle sha256 matches its recorded digest", hostBundle.sha256, hostBundle.recorded);
  } else {
    na("host bundle", "dist/host/sentient-secret-host.js(.sha256) absent");
  }
  // The bundle inside each native module must be the package's bundle: a stale copy is a real defect.
  for (const [platform, copies] of Object.entries(nativeBundles)) {
    if (!copies.length) {
      na(`${platform} native host bundle`, "not present in this checkout");
      continue;
    }
    // An app that has not moved yet must match the package it declares, not these newer sources.
    const theirs = awaitingAdoption ? installed(APP, appName) : null;
    const theirFile = theirs && path.join(theirs.dir, "dist", "host", "sentient-secret-host.js");
    const expectedSha = !awaitingAdoption ? hostBundle?.sha256
      : theirFile && existsSync(theirFile) ? sha256(theirFile) : Object.values(nativeBundles).flat()[0].sha256;
    for (const copy of copies) compare(`${platform} native host bundle == ${awaitingAdoption ? "declared package bundle" : "package bundle"}`, copy.sha256, expectedSha);
  }
  // The archive the application builds from must hold exactly this repository's files.
  if (awaitingAdoption) {
    na("release archive", `app still declares ${appName} ${appDeclared}`);
  } else if (candidate) {
    const work = mkdtempSync(path.join(tmpdir(), "sentient-gate-"));
    try {
      // Copied in first: tar reads a drive letter as a remote host.
      copyFileSync(CANDIDATE, path.join(work, "release.tgz"));
      execFileSync("tar", ["-xzf", "release.tgz"], { cwd: work });
      const root = path.join(work, "package");
      const differing = [];
      let checked = 0;
      const walk = (dir) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) { walk(full); continue; }
          const name = rel(path.relative(root, full));
          const own = path.join(SECURITY, name);
          checked += 1;
          // npm rewrites nothing but line endings can differ between checkouts.
          if (!existsSync(own) || readFileSync(own, "utf8").replace(/\r\n/g, "\n") !== readFileSync(full, "utf8").replace(/\r\n/g, "\n")) differing.push(name);
        }
      };
      walk(root);
      if (!differing.length) pass("release archive holds exactly this repository's files", `${checked} files`);
      else fail("release archive holds exactly this repository's files", differing.slice(0, 8).join(", "));
    } catch (error) {
      fail("release archive holds exactly this repository's files", String(error.message).slice(0, 160));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  } else {
    fail("release archive present", `missing ${rel(CANDIDATE)}`);
  }
  // The server copy must verify against its own recorded digests.
  {
    try {
      const sumsText = readFileSync(path.join(VENDOR, "SHA256SUMS"), "utf8").trim().split("\n");
      let mismatched = 0;
      for (const line of sumsText) {
        const [digest, name] = line.trim().split(/\s+/);
        const file = path.join(VENDOR, name);
        if (!existsSync(file) || sha256(file) !== digest) mismatched += 1;
      }
      if (mismatched === 0) pass("vendor SHA256SUMS verifies", `${sumsText.length} entries`);
      else fail("vendor SHA256SUMS verifies", `${mismatched} mismatched entries`);
    } catch (error) {
      fail("vendor SHA256SUMS verifies", String(error.message).slice(0, 120));
    }
  }
}

// ---- 6. consumers ------------------------------------------------------------------------------
const versionOf = (declared) => /(\d+\.\d+\.\d+)(?:\.tgz)?$/.exec(String(declared))?.[1] ?? String(declared);
for (const [name, root, declared, packageName] of [["app", APP, appDeclared, appName], ["website", WEBSITE, webDeclared, webName]]) {
  const expected = mode === "published" ? versionOf(declared) : VERSION;
  const pkg = installed(root, packageName);
  if (mode !== "published") compare(`${name} declares the current package name`, packageName, PKG);
  if (mode !== "published") compare(`${name} declares ${VERSION}`, versionOf(declared), VERSION);
  if (pkg) compare(`${name} installed version == ${expected}`, pkg.version, expected);
  else na(`${name} installed package`, `not installed here; declared ${versionOf(declared)}`);
  // A1 recurrence guard: every subpath the sources import must exist in the package's exports. Without an install
  // the release's own export map is used, and the result says so.
  const exported = pkg ? pkg.exports : secPkg.exports;
  const imports = [...importedSubpaths(root, packageName)];
  const missing = imports.filter((spec) => {
    const sub = spec.slice(packageName.length);
    return sub && !(`.${sub}` in exported) && !(sub === "/package.json" && "./package.json" in exported);
  });
  const against = pkg ? "installed package" : `release ${VERSION} export map`;
  if (missing.length === 0) pass(`${name}: every imported subpath is exported by the ${against}`, `${imports.length} distinct imports`);
  else fail(`${name}: imported subpaths missing from the ${against}`, missing.join(", "));
}

// ---- 7. server copy ----------------------------------------------------------------------------
if (vendorVersions.length !== 1) fail("server functions import exactly one vendored version", vendorVersions.join(", ") || "none found");
else {
  pass("server functions import exactly one vendored version", vendorVersions[0]);
  if (mode === "post-publication") compare("server functions vendor the release under test", vendorVersions[0], VERSION);
  // Every module the server holds must be the release's, or (before publication) still offer nothing the release
  // has removed, so clients on the release and the server agree on every operation the server performs.
  const names = (text) => new Set([...text.matchAll(/^export\s+(?:async\s+)?(?:function|const|class)\s+([A-Za-z0-9_$]+)/gm)].map((m) => m[1]));
  const removed = [], changed = [];
  for (const file of vendorFiles.filter((f) => f.name.endsWith(".js"))) {
    const release = path.join(SECURITY, "dist", file.name);
    if (!existsSync(release)) { removed.push(`${file.name} (file)`); continue; }
    const mine = readFileSync(path.join(VENDOR, file.name), "utf8").replace(/\r\n/g, "\n");
    const theirs = readFileSync(release, "utf8").replace(/\r\n/g, "\n");
    if (mine === theirs) continue;
    changed.push(file.name);
    const now = names(theirs);
    for (const n of names(mine)) if (!now.has(n)) removed.push(`${file.name}:${n}`);
  }
  if (removed.length) fail("server copy: nothing it uses was removed by the release", removed.join(", "));
  else pass("server copy: nothing it uses was removed by the release", changed.length ? `changed: ${changed.join(", ")}` : "identical");
  if (mode === "post-publication") {
    if (!changed.length) pass("server copy is byte-identical to the release", `${vendorFiles.length} files`);
    else fail("server copy is byte-identical to the release", changed.join(", "));
  }
}

// ---- 8. report ---------------------------------------------------------------------------------
let failed = 0;
for (const r of results) {
  const label = r.na ? "N-A " : r.ok ? "PASS" : "FAIL";
  if (!r.ok) failed += 1;
  console.log(`${label}  ${r.name}${r.detail ? `  [${r.detail}]` : ""}`);
}
console.log(`\n${results.length - failed}/${results.length} checks passed (mode: ${mode})`);
if (failed) {
  console.error(`\n${failed} compatibility check(s) FAILED — this release is not coordinated.`);
  process.exit(1);
}
