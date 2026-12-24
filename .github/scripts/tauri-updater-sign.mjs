#!/usr/bin/env node
/**
 * Zero-dependency Tauri v2 / minisign signer and verifier (Node.js 24+ built-in `node:crypto`).
 *
 * Intentionally uses zero npm dependencies so CI signing jobs (`sign-macos`,
 * `sign-windows`) preserve their invariant of running no project build code.
 */

import { createHash, createPrivateKey, createPublicKey, scryptSync, sign, timingSafeEqual, verify } from "node:crypto";
import { createReadStream, readFileSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const MASK64 = 0xffffffffffffffffn;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const BLAKE2B_IV = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];

const BLAKE2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

function blake2bCompress(h, m, tLow, tHigh, last) {
  const v = new Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2B_IV[i];
  }
  v[12] ^= tLow;
  v[13] ^= tHigh;
  if (last) v[14] ^= MASK64;

  const mix = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24n);
    v[a] = (v[a] + v[b] + y) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63n);
  };

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r];
    mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
    mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
    mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
    mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
    mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
    mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
    mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
    mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }

  for (let i = 0; i < 8; i++) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

/**
 * Pure-JS RFC 7693 BLAKE2b-256 (32-byte digest).
 * Node.js OpenSSL `blake2b512` rejects `outputLength: 32`, so minisign's `B2`
 * secret-key checksum is computed directly via RFC 7693.
 */
export function blake2b256(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const h = BLAKE2B_IV.slice();
  h[0] ^= 0x01010020n; // fanout=1, depth=1, digest_length=32

  const block = Buffer.alloc(128);
  const m = new Array(16);
  const loadBlock = (src, srcOffset) => {
    for (let i = 0; i < 16; i++) {
      m[i] = src.readBigUInt64LE(srcOffset + i * 8);
    }
  };

  let offset = 0;
  let tLow = 0n;
  let tHigh = 0n;
  const addCounter = (n) => {
    tLow += BigInt(n);
    if (tLow > MASK64) {
      tHigh = (tHigh + (tLow >> 64n)) & MASK64;
      tLow &= MASK64;
    }
  };

  while (data.length - offset > 128) {
    loadBlock(data, offset);
    offset += 128;
    addCounter(128);
    blake2bCompress(h, m, tLow, tHigh, false);
  }

  block.fill(0);
  const remaining = data.length - offset;
  if (remaining > 0) {
    data.copy(block, 0, offset);
  }
  loadBlock(block, 0);
  addCounter(remaining);
  blake2bCompress(h, m, tLow, tHigh, true);

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(h[i], i * 8);
  }
  return out;
}

function unwrapOuterBase64Text(input, label) {
  if (typeof input !== "string" || !input.trim()) {
    throw new Error(`${label} is empty`);
  }
  const trimmed = input.trim();
  if (trimmed.startsWith("untrusted comment:")) {
    return trimmed;
  }
  const decoded = Buffer.from(trimmed, "base64").toString("utf8").trim();
  if (!decoded.startsWith("untrusted comment:")) {
    throw new Error(`${label} is not a valid minisign or base64-wrapped Tauri key/signature`);
  }
  return decoded;
}

export function readPubkeyFromTauriConfig(configPath) {
  const conf = JSON.parse(readFileSync(configPath, "utf8"));
  const pubkey = conf?.plugins?.updater?.pubkey;
  if (typeof pubkey !== "string" || !pubkey.trim()) {
    throw new Error(`plugins.updater.pubkey missing in ${configPath}`);
  }
  return pubkey.trim();
}

export function parseMinisignPublicKey(input) {
  const text = unwrapOuterBase64Text(input, "Minisign public key");
  const lines = text.split(/\r?\n/);
  if (lines.length < 2) {
    throw new Error("Minisign public key must have at least 2 lines");
  }
  const box = Buffer.from(lines[1].trim(), "base64");
  if (box.length !== 42) {
    throw new Error(`Invalid minisign public key box length: ${box.length} (expected 42)`);
  }
  const sigAlg = box.subarray(0, 2).toString("ascii");
  if (sigAlg !== "Ed") {
    throw new Error(`Unsupported minisign public key algorithm: ${JSON.stringify(sigAlg)}`);
  }
  const keyId = Buffer.from(box.subarray(2, 10));
  const publicKeyBytes = Buffer.from(box.subarray(10, 42));
  const publicKey = createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, publicKeyBytes]),
    format: "der",
    type: "spki",
  });
  return {
    sigAlg,
    keyId,
    keyIdHex: keyId.toString("hex").toUpperCase(),
    publicKeyBytes,
    publicKey,
  };
}

const MAX_SCRYPT_MEMLIMIT = 1n << 30n;
const MAX_SCRYPT_OPSLIMIT = 1n << 40n;

export function parseMinisignSecretKey(input, password = "") {
  const text = unwrapOuterBase64Text(input, "Minisign secret key");
  const lines = text.split(/\r?\n/);
  if (lines.length < 2) {
    throw new Error("Minisign secret key must have at least 2 lines");
  }
  const box = Buffer.from(lines[1].trim(), "base64");
  if (box.length !== 158 && box.length !== 110) {
    throw new Error(`Invalid minisign secret key box length: ${box.length} (expected 158 or 110)`);
  }
  const sigAlg = box.subarray(0, 2);
  const sigAlgStr = sigAlg.toString("ascii");
  const kdfAlg = box.subarray(2, 4).toString("ascii");
  const chkAlg = box.subarray(4, 6).toString("ascii");

  if (sigAlgStr !== "Ed") {
    throw new Error(`Unsupported minisign secret key algorithm: ${JSON.stringify(sigAlgStr)}`);
  }
  if (chkAlg !== "B2") {
    throw new Error(`Unsupported minisign checksum algorithm: ${JSON.stringify(chkAlg)}`);
  }

  let keynumSkChk;
  if (kdfAlg === "\0\0") {
    keynumSkChk = Buffer.from(box.length === 158 ? box.subarray(54) : box.subarray(6));
  } else if (kdfAlg === "Sc") {
    if (box.length !== 158) {
      throw new Error(`Encrypted minisign secret key must be 158 bytes (got ${box.length})`);
    }
    const salt = box.subarray(6, 38);
    const opslimitBig = box.readBigUInt64LE(38);
    const memlimitBig = box.readBigUInt64LE(46);
    if (opslimitBig === 0n || opslimitBig > MAX_SCRYPT_OPSLIMIT || memlimitBig > MAX_SCRYPT_MEMLIMIT) {
      throw new Error("Minisign secret key scrypt limits are outside the accepted bounds");
    }
    const opslimit = Number(opslimitBig);
    const memlimit = Number(memlimitBig);
    const encrypted = box.subarray(54);
    const r = 8;
    const p = 1;
    const N = memlimit / (128 * r);
    if (!Number.isInteger(N) || N < 2 || (N & (N - 1)) !== 0 || !Number.isFinite(opslimit) || opslimit <= 0) {
      throw new Error("Invalid scrypt parameters in minisign secret key");
    }
    const stream = scryptSync(password, salt, encrypted.length, {
      N,
      r,
      p,
      maxmem: memlimit * 2 + 1024 * 1024,
    });
    keynumSkChk = Buffer.alloc(encrypted.length);
    for (let i = 0; i < encrypted.length; i++) {
      keynumSkChk[i] = encrypted[i] ^ stream[i];
    }
  } else {
    throw new Error(`Unsupported minisign KDF algorithm: ${JSON.stringify(kdfAlg)}`);
  }

  if (keynumSkChk.length !== 104) {
    throw new Error(`Unexpected decrypted secret key payload length: ${keynumSkChk.length}`);
  }
  const keyId = Buffer.from(keynumSkChk.subarray(0, 8));
  const sk = keynumSkChk.subarray(8, 72);
  const storedChecksum = keynumSkChk.subarray(72, 104);
  const expectedChecksum = blake2b256(Buffer.concat([sigAlg, keynumSkChk.subarray(0, 72)]));
  if (!timingSafeEqual(expectedChecksum, storedChecksum)) {
    throw new Error("Minisign secret key checksum mismatch (wrong password or corrupted key)");
  }

  const seed = sk.subarray(0, 32);
  const publicKeyBytes = Buffer.from(sk.subarray(32, 64));
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const derivedPubSpki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const derivedPubBytes = derivedPubSpki.subarray(SPKI_ED25519_PREFIX.length);
  if (!timingSafeEqual(derivedPubBytes, publicKeyBytes)) {
    throw new Error("Minisign secret key seed does not match embedded public key");
  }

  return {
    sigAlg: sigAlgStr,
    kdfAlg,
    keyId,
    keyIdHex: keyId.toString("hex").toUpperCase(),
    publicKeyBytes,
    privateKey,
  };
}

async function blake2b512File(filePath) {
  const hash = createHash("blake2b512");
  await new Promise((ok, fail) => {
    const stream = createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", fail);
    stream.on("end", ok);
  });
  return hash.digest();
}

export async function signFileMinisign(filePath, secretKeyInput, password = "", options = {}) {
  const parsed = parseMinisignSecretKey(secretKeyInput, password);
  const fileName = options.fileName ?? basename(filePath);
  if (!fileName || /[\s\r\n\t]/.test(fileName)) {
    throw new Error(`Invalid artifact filename for trusted comment: ${JSON.stringify(fileName)}`);
  }
  const timestamp = Number.isInteger(options.timestamp) ? options.timestamp : Math.floor(Date.now() / 1000);
  const digest = await blake2b512File(filePath);
  const signature = sign(null, digest, parsed.privateKey);
  const sigBox = Buffer.concat([Buffer.from("ED", "ascii"), parsed.keyId, signature]);
  const trustedCommentBody = `timestamp:${timestamp}\tfile:${fileName}`;
  const globalSignature = sign(
    null,
    Buffer.concat([signature, Buffer.from(trustedCommentBody, "utf8")]),
    parsed.privateKey,
  );
  const sigText =
    `untrusted comment: signature from tauri secret key\n` +
    `${sigBox.toString("base64")}\n` +
    `trusted comment: ${trustedCommentBody}\n` +
    `${globalSignature.toString("base64")}\n`;
  return Buffer.from(sigText, "utf8").toString("base64");
}

export async function verifyMinisignSignature(filePath, sigInput, pubkeyInput, expectedBasename, { allowLegacy = false } = {}) {
  const pub = parseMinisignPublicKey(pubkeyInput);
  const sigText = unwrapOuterBase64Text(sigInput, "Minisign signature");
  const lines = sigText.split(/\r?\n/);
  if (lines.length < 4) {
    throw new Error(`Minisign signature must have 4 lines (got ${lines.length})`);
  }
  const sigBox = Buffer.from(lines[1].trim(), "base64");
  if (sigBox.length !== 74) {
    throw new Error(`Invalid minisign signature box length: ${sigBox.length} (expected 74)`);
  }
  const algorithm = sigBox.subarray(0, 2).toString("ascii");
  if (algorithm !== "ED" && !(allowLegacy && algorithm === "Ed")) {
    throw new Error(`Unsupported minisign signature algorithm: ${JSON.stringify(algorithm)} (only prehashed ED is accepted)`);
  }
  const keyId = sigBox.subarray(2, 10);
  if (!timingSafeEqual(keyId, pub.keyId)) {
    throw new Error(
      `Signature key ID ${keyId.toString("hex").toUpperCase()} does not match pubkey ${pub.keyIdHex}`,
    );
  }
  const signature = sigBox.subarray(10, 74);

  if (!lines[2].startsWith("trusted comment: ")) {
    throw new Error("Minisign signature line 3 must start with 'trusted comment: '");
  }
  const trustedCommentBody = lines[2].slice("trusted comment: ".length);
  const fileMatch = trustedCommentBody.match(/(?:^|\t|\s)file:([^\t\s]+)/);
  if (!fileMatch) {
    throw new Error("Minisign trusted comment is missing file: field");
  }
  const fileName = fileMatch[1];
  const wantFile = expectedBasename ?? basename(filePath);
  if (fileName !== wantFile) {
    throw new Error(`Signature file: field '${fileName}' does not match expected '${wantFile}'`);
  }

  const globalSignature = Buffer.from(lines[3].trim(), "base64");
  if (globalSignature.length !== 64) {
    throw new Error(`Invalid minisign global signature length: ${globalSignature.length} (expected 64)`);
  }

  const payload = algorithm === "ED" ? await blake2b512File(filePath) : readFileSync(filePath); // legacy Ed only with allowLegacy
  if (!verify(null, payload, pub.publicKey, signature)) {
    throw new Error("Minisign payload signature verification failed");
  }
  const globalPayload = Buffer.concat([signature, Buffer.from(trustedCommentBody, "utf8")]);
  if (!verify(null, globalPayload, pub.publicKey, globalSignature)) {
    throw new Error("Minisign global (trusted comment) signature verification failed");
  }

  return { keyIdHex: pub.keyIdHex, fileName, algorithm };
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const val = argv[i + 1];
      if (val === undefined || val.startsWith("--")) {
        throw new Error(`Missing value for --${key}`);
      }
      args[key] = val;
      i++;
    } else {
      args._.push(token);
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  if (cmd === "sign") {
    const filePath = args.file;
    const pubkeyFrom = args["pubkey-from"];
    const outPath = args.out ?? `${filePath}.sig`;
    if (!filePath || !pubkeyFrom) {
      throw new Error("Usage: tauri-updater-sign.mjs sign --file <path> --pubkey-from <tauri.conf.json> [--out <path.sig>]");
    }
    const secretKey = process.env.TAURI_SIGNING_PRIVATE_KEY ?? "";
    const password = process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ?? "";
    if (!secretKey.trim()) {
      throw new Error("TAURI_SIGNING_PRIVATE_KEY is required and must not be empty");
    }
    const pubkey = readPubkeyFromTauriConfig(pubkeyFrom);
    const sigBase64 = await signFileMinisign(filePath, secretKey, password);
    const verified = await verifyMinisignSignature(filePath, sigBase64, pubkey, basename(filePath));
    writeFileSync(outPath, sigBase64 + "\n", "utf8");
    console.log(`Signed and verified ${verified.fileName} (key ${verified.keyIdHex}, alg ${verified.algorithm}) -> ${outPath}`);
    return;
  }

  if (cmd === "verify") {
    const filePath = args.file;
    const sigPath = args.sig;
    const pubkeyFrom = args["pubkey-from"];
    if (!filePath || !sigPath || !pubkeyFrom) {
      throw new Error("Usage: tauri-updater-sign.mjs verify --file <path> --sig <path.sig> --pubkey-from <tauri.conf.json>");
    }
    const pubkey = readPubkeyFromTauriConfig(pubkeyFrom);
    const sigBase64 = readFileSync(sigPath, "utf8").trim();
    const verified = await verifyMinisignSignature(filePath, sigBase64, pubkey, basename(filePath));
    console.log(`Verified ${verified.fileName} (key ${verified.keyIdHex}, alg ${verified.algorithm})`);
    return;
  }

  throw new Error("Usage: tauri-updater-sign.mjs <sign|verify> ...");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
