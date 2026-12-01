// SPDX-License-Identifier: AGPL-3.0-or-later
// One call into the PINNED browser module, through postern-wallet's own
// pinned loader (browser/slh-core.js), for run-e2e.py.
//
//   node vault-module.mjs <postern-wallet checkout>   (request JSON on stdin, reply JSON on stdout)
//
// The loader is run unmodified in its own realm, as postern-wallet's tests
// run it, and instantiates bloch_slh_wallet_wasm.wasm only if the bytes hash
// to the pin it carries. Nothing here builds, prices or signs: the request is
// handed to the loader's typed entry points and the reply is passed back.
//
// Requests:
//   {"cmd":"info"}                                  version, pin, platform
//   {"cmd":"new"}                                   a fresh throwaway account (with its phrase)
//   {"cmd":"account","mnemonic":"..."}              the account of a phrase
//   {"cmd":"transfer","mnemonic":"...","args":{…}}  transfer_review, then transfer_sign
import { readFileSync } from "node:fs";
import { createHash, webcrypto } from "node:crypto";
import { join } from "node:path";
import vm from "node:vm";

const wallet = process.argv[2];
if (!wallet) throw new Error("usage: vault-module.mjs <postern-wallet checkout>");
const wasm = readFileSync(join(wallet, "bloch_slh_wallet_wasm.wasm"));
const source = readFileSync(join(wallet, "browser", "slh-core.js"), "utf8");

const realm = { crypto: webcrypto, TextEncoder, TextDecoder, WebAssembly, BigInt, Uint8Array, DataView, Error, JSON, Promise, Number, Object };
realm.globalThis = realm;
vm.runInContext(source, vm.createContext(realm), { filename: "browser/slh-core.js" });
const core = realm.PosternSlhCore;
// Fails here, loading nothing, unless the file is the pinned artefact.
await core.instantiateBytes(new Uint8Array(wasm));

const plain = (value) => JSON.parse(JSON.stringify(value));
const account = (mnemonic) => plain(core.call("account_from_mnemonic", { mnemonic, index: 0, testnet: false }));

const request = JSON.parse(readFileSync(0, "utf8"));
let reply;
if (request.cmd === "info") {
  const info = plain(core.call("suite_info", {}));
  reply = {
    version: core.call("core_version", {}),
    pin: core.WASM_SHA256,
    wasmSha256: createHash("sha256").update(wasm).digest("hex"),
    pinVerified: core.ready() === true && core.WASM_SHA256 === createHash("sha256").update(wasm).digest("hex"),
    signingPlatform: info.signingPlatform,
    networkDomainHex: info.networkDomainHex,
  };
} else if (request.cmd === "new") {
  const mnemonic = plain(core.call("new_mnemonic", {})).mnemonic;
  reply = { mnemonic, ...account(mnemonic) };
} else if (request.cmd === "account") {
  reply = account(request.mnemonic);
} else if (request.cmd === "transfer") {
  const review = plain(core.transferReview(request.args));
  const signed = plain(core.transferSign({ ...request.args, reviewId: review.reviewId, mnemonic: request.mnemonic }));
  reply = { review, signed };
} else {
  throw new Error("unknown request");
}
process.stdout.write(JSON.stringify(reply));
