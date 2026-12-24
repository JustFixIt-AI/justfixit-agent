import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, scryptSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { generateLatestJson } from "./generate-latest-json.mjs";
import {
  blake2b256,
  parseMinisignPublicKey,
  parseMinisignSecretKey,
  signFileMinisign,
  verifyMinisignSignature,
} from "./tauri-updater-sign.mjs";

const PKCS8_ED25519_PREFIX_LEN = 16;
const SPKI_ED25519_PREFIX_LEN = 12;

function makeTestKeypair({ encrypted = true, password = "", keyId = Buffer.from("1122334455667788", "hex") } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  const spki = publicKey.export({ format: "der", type: "spki" });
  const seed = pkcs8.subarray(PKCS8_ED25519_PREFIX_LEN);
  const pubBytes = spki.subarray(SPKI_ED25519_PREFIX_LEN);
  const sk = Buffer.concat([seed, pubBytes]);

  const sigAlg = Buffer.from("Ed", "ascii");
  const chk = blake2b256(Buffer.concat([sigAlg, keyId, sk]));
  const plainPayload = Buffer.concat([keyId, sk, chk]);

  let secretBox;
  if (encrypted) {
    const salt = randomBytes(32);
    const N = 1024;
    const r = 8;
    const p = 1;
    const opslimit = BigInt(N * r * 8);
    const memlimit = BigInt(128 * r * N);
    const stream = scryptSync(password, salt, plainPayload.length, { N, r, p });
    const enc = Buffer.alloc(plainPayload.length);
    for (let i = 0; i < plainPayload.length; i++) {
      enc[i] = plainPayload[i] ^ stream[i];
    }
    const limits = Buffer.alloc(16);
    limits.writeBigUInt64LE(opslimit, 0);
    limits.writeBigUInt64LE(memlimit, 8);
    secretBox = Buffer.concat([sigAlg, Buffer.from("Sc", "ascii"), Buffer.from("B2", "ascii"), salt, limits, enc]);
  } else {
    secretBox = Buffer.concat([
      sigAlg,
      Buffer.from("\0\0", "ascii"),
      Buffer.from("B2", "ascii"),
      Buffer.alloc(48),
      plainPayload,
    ]);
  }

  const pubBox = Buffer.concat([sigAlg, keyId, pubBytes]);
  const secretKey = Buffer.from(
    `untrusted comment: minisign secret key\n${secretBox.toString("base64")}\n`,
    "utf8",
  ).toString("base64");
  const publicKeyStr = Buffer.from(
    `untrusted comment: minisign public key: ${keyId.toString("hex").toUpperCase()}\n${pubBox.toString("base64")}\n`,
    "utf8",
  ).toString("base64");

  return { secretKey, publicKey: publicKeyStr, keyIdHex: keyId.toString("hex").toUpperCase() };
}

describe("blake2b256 (RFC 7693)", () => {
  it("matches official RFC 7693 / BLAKE2b-256 vectors", () => {
    assert.equal(
      blake2b256(Buffer.alloc(0)).toString("hex"),
      "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
    );
    assert.equal(
      blake2b256(Buffer.from("abc", "utf8")).toString("hex"),
      "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    );
    // Multi-block input (>128 bytes)
    const multi = Buffer.alloc(200);
    for (let i = 0; i < multi.length; i++) multi[i] = i & 0xff;
    assert.equal(
      blake2b256(multi).toString("hex"),
      "63c3d97a9f8894d5e043a707b0fee7f7ec4c049a23bbf1079df20b4165f9e22d",
    );
  });
});

describe("minisign key parsing", () => {
  it("parses unencrypted and Scrypt-encrypted keys (empty and non-empty password)", () => {
    const plain = makeTestKeypair({ encrypted: false });
    assert.equal(parseMinisignSecretKey(plain.secretKey, "").keyIdHex, plain.keyIdHex);
    assert.equal(parseMinisignPublicKey(plain.publicKey).keyIdHex, plain.keyIdHex);

    const encEmpty = makeTestKeypair({ encrypted: true, password: "" });
    assert.equal(parseMinisignSecretKey(encEmpty.secretKey, "").keyIdHex, encEmpty.keyIdHex);

    const encPw = makeTestKeypair({ encrypted: true, password: "correct-horse-battery-staple" });
    assert.equal(
      parseMinisignSecretKey(encPw.secretKey, "correct-horse-battery-staple").keyIdHex,
      encPw.keyIdHex,
    );
    assert.throws(
      () => parseMinisignSecretKey(encPw.secretKey, "wrong-password"),
      /checksum mismatch/i,
    );
  });

  it("rejects corrupted secret key checksum", () => {
    const kp = makeTestKeypair({ encrypted: false });
    const raw = Buffer.from(kp.secretKey, "base64").toString("utf8").split("\n");
    const box = Buffer.from(raw[1], "base64");
    box[box.length - 1] ^= 0xff;
    const corrupted = Buffer.from(`${raw[0]}\n${box.toString("base64")}\n`, "utf8").toString("base64");
    assert.throws(() => parseMinisignSecretKey(corrupted, ""), /checksum mismatch/i);
  });
});

describe("signFileMinisign & verifyMinisignSignature", () => {
  it("round-trips macOS .app.tar.gz and Windows -setup.exe signatures and rejects tampering", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jfi-updater-test-"));
    try {
      const kp = makeTestKeypair({ encrypted: true, password: "" });
      const otherKp = makeTestKeypair({ encrypted: false, keyId: Buffer.from("9988776655443322", "hex") });

      const macFile = join(dir, "JustFixIt-0.3.3-beta-macos-arm64.app.tar.gz");
      const winFile = join(dir, "JustFixIt_0.3.3-beta_x64-setup.exe");
      writeFileSync(macFile, Buffer.from("fake-mac-tarball-payload"));
      writeFileSync(winFile, Buffer.from("fake-win-nsis-payload"));

      const macSig = await signFileMinisign(macFile, kp.secretKey, "", { timestamp: 1700000000 });
      const winSig = await signFileMinisign(winFile, kp.secretKey, "", { timestamp: 1700000001 });

      const macV = await verifyMinisignSignature(macFile, macSig, kp.publicKey);
      assert.equal(macV.algorithm, "ED");
      assert.equal(macV.keyIdHex, kp.keyIdHex);
      assert.equal(macV.fileName, "JustFixIt-0.3.3-beta-macos-arm64.app.tar.gz");

      const winV = await verifyMinisignSignature(winFile, winSig, kp.publicKey);
      assert.equal(winV.fileName, "JustFixIt_0.3.3-beta_x64-setup.exe");

      // Exact 4-line minisign structure wrapped in base64
      const decodedLines = Buffer.from(macSig, "base64").toString("utf8").trim().split("\n");
      assert.equal(decodedLines.length, 4);
      assert.match(decodedLines[0], /^untrusted comment: /);
      assert.equal(decodedLines[2], "trusted comment: timestamp:1700000000\tfile:JustFixIt-0.3.3-beta-macos-arm64.app.tar.gz");

      // Wrong pubkey rejected
      await assert.rejects(() => verifyMinisignSignature(macFile, macSig, otherKp.publicKey), /key ID/i);

      // Wrong expected basename rejected
      await assert.rejects(
        () => verifyMinisignSignature(macFile, macSig, kp.publicKey, "other.app.tar.gz"),
        /does not match expected/i,
      );

      // Tampered trusted comment rejected
      const tamperedLines = decodedLines.slice();
      tamperedLines[2] = "trusted comment: timestamp:1700000099\tfile:JustFixIt-0.3.3-beta-macos-arm64.app.tar.gz";
      const tamperedSig = Buffer.from(tamperedLines.join("\n") + "\n", "utf8").toString("base64");
      await assert.rejects(
        () => verifyMinisignSignature(macFile, tamperedSig, kp.publicKey),
        /global \(trusted comment\) signature verification failed/i,
      );

      // Tampered payload rejected
      writeFileSync(macFile, Buffer.from("TAMPERED-mac-tarball-payload"));
      await assert.rejects(
        () => verifyMinisignSignature(macFile, macSig, kp.publicKey),
        /payload signature verification failed/i,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("generateLatestJson", () => {
  it("emits valid Tauri v2 latest.json when both platforms verify, and fails closed otherwise", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jfi-latest-test-"));
    try {
      const kp = makeTestKeypair({ encrypted: true, password: "" });
      const version = "0.3.3-beta";
      const tag = "v0.3.3-beta";
      const macPath = join(dir, `JustFixIt-${version}-macos-arm64.app.tar.gz`);
      const winPath = join(dir, `JustFixIt_${version}_x64-setup.exe`);
      writeFileSync(macPath, "mac-bytes");
      writeFileSync(winPath, "win-bytes");
      writeFileSync(`${macPath}.sig`, (await signFileMinisign(macPath, kp.secretKey, "")) + "\n");
      writeFileSync(`${winPath}.sig`, (await signFileMinisign(winPath, kp.secretKey, "")) + "\n");

      const manifest = await generateLatestJson({
        version,
        tag,
        repo: "JustFixIt-AI/justfixit-agent",
        distDir: dir,
        pubkey: kp.publicKey,
        pubDate: "2026-12-23T21:00:00Z",
      });

      assert.equal(manifest.version, version);
      assert.equal(manifest.pub_date, "2026-12-23T21:00:00Z");
      assert.deepEqual(Object.keys(manifest.platforms).sort(), ["darwin-aarch64", "windows-x86_64"]);
      assert.equal(
        manifest.platforms["darwin-aarch64"].url,
        `https://github.com/JustFixIt-AI/justfixit-agent/releases/download/${tag}/JustFixIt-${version}-macos-arm64.app.tar.gz`,
      );
      assert.equal(
        manifest.platforms["windows-x86_64"].url,
        `https://github.com/JustFixIt-AI/justfixit-agent/releases/download/${tag}/JustFixIt_${version}_x64-setup.exe`,
      );
      assert.equal(manifest.platforms["darwin-aarch64"].signature, readFileSync(`${macPath}.sig`, "utf8").trim());

      // Tampering a binary causes fail-closed rejection
      writeFileSync(winPath, "tampered-win-bytes");
      await assert.rejects(
        () =>
          generateLatestJson({
            version,
            tag,
            repo: "JustFixIt-AI/justfixit-agent",
            distDir: dir,
            pubkey: kp.publicKey,
          }),
        /payload signature verification failed/i,
      );

      // Missing signature file causes fail-closed rejection
      rmSync(`${winPath}.sig`);
      await assert.rejects(
        () =>
          generateLatestJson({
            version,
            tag,
            repo: "JustFixIt-AI/justfixit-agent",
            distDir: dir,
            pubkey: kp.publicKey,
          }),
        /Missing required signature for windows-x86_64/i,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

const SIGN_CLI = fileURLToPath(new URL("./tauri-updater-sign.mjs", import.meta.url));

function withTmp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "jfi-updater-extra-"));
  return Promise.resolve(fn(dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [SIGN_CLI, ...args], { env: { PATH: process.env.PATH, ...env }, encoding: "utf8" });
}

describe("secret-key scrypt bounds", () => {
  it("rejects memlimit/opslimit outside the accepted bounds before running scrypt", () => {
    const kp = makeTestKeypair({ encrypted: true });
    const lines = Buffer.from(kp.secretKey, "base64").toString("utf8").split("\n");
    const mutate = (offset, value) => {
      const box = Buffer.from(lines[1], "base64");
      box.writeBigUInt64LE(value, offset);
      return Buffer.from(`${lines[0]}\n${box.toString("base64")}\n`, "utf8").toString("base64");
    };
    assert.throws(() => parseMinisignSecretKey(mutate(46, 1n << 40n), ""), /outside the accepted bounds/);
    assert.throws(() => parseMinisignSecretKey(mutate(38, 1n << 63n), ""), /outside the accepted bounds/);
    assert.throws(() => parseMinisignSecretKey(mutate(38, 0n), ""), /outside the accepted bounds/);
  });
});

describe("legacy non-prehashed Ed signatures", () => {
  it("are rejected by default and accepted only with allowLegacy", async () => {
    await withTmp(async (dir) => {
      const kp = makeTestKeypair({ encrypted: false });
      const parsed = parseMinisignSecretKey(kp.secretKey, "");
      const file = join(dir, "a.bin");
      writeFileSync(file, "payload");
      const sig = sign(null, readFileSync(file), parsed.privateKey);
      const comment = "timestamp:1\tfile:a.bin";
      const global = sign(null, Buffer.concat([sig, Buffer.from(comment)]), parsed.privateKey);
      const sigBox = Buffer.concat([Buffer.from("Ed"), parsed.keyId, sig]);
      const text = `untrusted comment: x\n${sigBox.toString("base64")}\ntrusted comment: ${comment}\n${global.toString("base64")}\n`;
      const legacy = Buffer.from(text).toString("base64");
      await assert.rejects(() => verifyMinisignSignature(file, legacy, kp.publicKey), /only prehashed ED is accepted/);
      const ok = await verifyMinisignSignature(file, legacy, kp.publicKey, undefined, { allowLegacy: true });
      assert.equal(ok.algorithm, "Ed");
    });
  });
});

describe("sign/verify command line", () => {
  it("signs, verifies, writes no .sig when verification fails, and refuses an empty key", async () => {
    await withTmp(async (dir) => {
      const kp = makeTestKeypair({ encrypted: true });
      const other = makeTestKeypair({ encrypted: false, keyId: Buffer.from("9988776655443322", "hex") });
      const file = join(dir, "JustFixIt_0.3.3-beta_x64-setup.exe");
      writeFileSync(file, "installer");
      const conf = join(dir, "tauri.conf.json");
      const wrongConf = join(dir, "wrong.conf.json");
      writeFileSync(conf, JSON.stringify({ plugins: { updater: { pubkey: kp.publicKey } } }));
      writeFileSync(wrongConf, JSON.stringify({ plugins: { updater: { pubkey: other.publicKey } } }));

      const bad = runCli(["sign", "--file", file, "--pubkey-from", wrongConf], { TAURI_SIGNING_PRIVATE_KEY: kp.secretKey });
      assert.notEqual(bad.status, 0);
      assert.equal(existsSync(`${file}.sig`), false, "no .sig may exist after a failed self-verification");

      const empty = runCli(["sign", "--file", file, "--pubkey-from", conf], { TAURI_SIGNING_PRIVATE_KEY: "" });
      assert.notEqual(empty.status, 0);
      assert.match(empty.stderr, /TAURI_SIGNING_PRIVATE_KEY is required/);

      const good = runCli(["sign", "--file", file, "--pubkey-from", conf], { TAURI_SIGNING_PRIVATE_KEY: kp.secretKey });
      assert.equal(good.status, 0, good.stderr);
      assert.equal(runCli(["verify", "--file", file, "--sig", `${file}.sig`, "--pubkey-from", conf]).status, 0);
      writeFileSync(file, "tampered");
      assert.notEqual(runCli(["verify", "--file", file, "--sig", `${file}.sig`, "--pubkey-from", conf]).status, 0);
    });
  });
});

describe("generateLatestJson input checks", () => {
  it("rejects a tag mismatch, dot-segment repo slugs, a missing artifact and an empty signature", async () => {
    await withTmp(async (dir) => {
      const kp = makeTestKeypair({ encrypted: true });
      const version = "0.3.3-beta";
      const base = { version, tag: `v${version}`, repo: "JustFixIt-AI/justfixit-agent", distDir: dir, pubkey: kp.publicKey };
      await assert.rejects(() => generateLatestJson({ ...base, tag: "v9.9.9" }), /must match version/);
      for (const repo of ["../justfixit-agent", "JustFixIt-AI/..", "./x/y", "a/b/c"]) {
        await assert.rejects(() => generateLatestJson({ ...base, repo }), /Invalid repository slug/);
      }
      await assert.rejects(() => generateLatestJson(base), /Missing required artifact/);
      const mac = join(dir, `JustFixIt-${version}-macos-arm64.app.tar.gz`);
      const win = join(dir, `JustFixIt_${version}_x64-setup.exe`);
      writeFileSync(mac, "m");
      writeFileSync(win, "w");
      writeFileSync(`${mac}.sig`, "   \n");
      writeFileSync(`${win}.sig`, (await signFileMinisign(win, kp.secretKey, "")) + "\n");
      await assert.rejects(() => generateLatestJson(base), /Empty signature file/);
    });
  });
});
