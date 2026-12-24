#!/usr/bin/env node
/**
 * Generate and cryptographically verify a Tauri v2 static updater `latest.json`.
 *
 * Fail-closed: refuses to emit `latest.json` if any required platform artifact
 * or `.sig` is missing or fails minisign verification against `tauri.conf.json`.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { readPubkeyFromTauriConfig, verifyMinisignSignature } from "./tauri-updater-sign.mjs";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z._-]+)?$/;
const REPO_RE = /^[A-Za-z0-9_-][A-Za-z0-9._-]*\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/;

export function expectedArtifacts(version) {
  if (!SEMVER_RE.test(version)) {
    throw new Error(`Invalid release version: ${JSON.stringify(version)}`);
  }
  return {
    "darwin-aarch64": `JustFixIt-${version}-macos-arm64.app.tar.gz`,
    "windows-x86_64": `JustFixIt_${version}_x64-setup.exe`,
  };
}

export async function generateLatestJson({ version, tag, repo, distDir, pubkey, pubDate }) {
  if (!SEMVER_RE.test(version)) {
    throw new Error(`Invalid version: ${JSON.stringify(version)}`);
  }
  if (!/^v/.test(tag) || tag.slice(1) !== version) {
    throw new Error(`Tag '${tag}' must match version 'v${version}'`);
  }
  if (!REPO_RE.test(repo)) {
    throw new Error(`Invalid repository slug: ${JSON.stringify(repo)}`);
  }

  const artifacts = expectedArtifacts(version);
  const platforms = {};

  for (const [platform, filename] of Object.entries(artifacts)) {
    const filePath = join(distDir, filename);
    const sigPath = `${filePath}.sig`;
    if (!existsSync(filePath)) {
      throw new Error(`Missing required artifact for ${platform}: ${filePath}`);
    }
    if (!existsSync(sigPath)) {
      throw new Error(`Missing required signature for ${platform}: ${sigPath}`);
    }
    const signature = readFileSync(sigPath, "utf8").trim();
    if (!signature) {
      throw new Error(`Empty signature file for ${platform}: ${sigPath}`);
    }
    await verifyMinisignSignature(filePath, signature, pubkey, filename);
    platforms[platform] = {
      signature,
      url: `https://github.com/${repo}/releases/download/${tag}/${filename}`,
    };
  }

  return {
    version,
    notes: `JustFixIt ${tag} — https://github.com/${repo}/releases/tag/${tag}`,
    pub_date: pubDate ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    platforms,
  };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      throw new Error(`Unexpected argument: ${token}`);
    }
    const key = token.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`Missing value for --${key}`);
    }
    args[key] = val;
    i++;
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const { version, tag, repo, out } = args;
  const distDir = args["dist-dir"];
  const pubkeyFrom = args["pubkey-from"];
  if (!version || !tag || !repo || !distDir || !pubkeyFrom || !out) {
    throw new Error(
      "Usage: generate-latest-json.mjs --version <ver> --tag <tag> --repo <owner/repo> --dist-dir <dir> --pubkey-from <tauri.conf.json> --out <path>",
    );
  }
  const pubkey = readPubkeyFromTauriConfig(pubkeyFrom);
  const manifest = await generateLatestJson({ version, tag, repo, distDir, pubkey });
  writeFileSync(out, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  console.log(
    `Generated and verified ${out}: version=${manifest.version}, platforms=${Object.keys(manifest.platforms).sort().join(",")}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
