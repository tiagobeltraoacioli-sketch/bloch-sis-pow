#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Throwaway loopback Bloch Genesis-4 devnet for the wallet SLH vault end-to-end test.

REHEARSAL ONLY. It runs the REHEARSAL build of `bloch-pos` (gates rescheduled
to small epochs, see slh-vault-gates.conf and build-rehearsal-node.sh), so
that on a network that starts at epoch 0:

  * every flag day mainnet has already crossed is active within the first
    epochs,
  * signature suite 0x0003 (SLH-DSA-SHAKE-128s + Falcon-1024, HF3) activates
    at epoch H (8 in the delivered build),
  * the three gates of the epoch-10400 flag day (ANCESTRY_SEED,
    STAKING_TX_METERING, STATIC_KEY_NETWORK_BINDING) activate at epoch F
    (16 in the delivered build).

What it does:

  1. generates fresh plaintext throwaway validator keys under --work,
  2. builds a new genesis manifest (`--bind-genesis`) whose opening balances
     are the repeatable `--alloc SCRIPT_HASH_HEX64:SAT` flags,
  3. starts one node per validator on 127.0.0.1 (devnet TCP mesh, JSON-RPC),
  4. once blocks are being produced writes the status file (JSON): RPC
     endpoints, genesis path and digest, slot length, H and F, node PIDs, log
     paths, the allocation outpoints. `state` is `running` while the network
     is up and `stopped` afterwards (also when the start failed: read
     `stop_reason`). The `live` section is refreshed on every progress line
     (atomic replace),
  5. prints one progress line per interval: wall/head epoch, finality, whether
     0x0003 is active, whether the flag-day gates are crossed,
  6. runs until the stop file appears, --run-seconds passes, --stop-epoch is
     reached or it receives SIGINT/SIGTERM, then stops every node (SIGTERM,
     then SIGKILL after a grace period) and marks the status file `stopped`.

Everything binds 127.0.0.1. Nothing is read or written outside --work, except
the node binary and the arming report, which are only read. The node's signer
anchor (default $HOME/.bloch-signer) is redirected to <work>/signer-anchor.

    slh_vault_devnet.py --work DIR --alloc HASH:SAT [--alloc ...]
    touch DIR/STOP                         # ask a running driver to stop
    slh_vault_devnet.py --work DIR --kill  # stop nodes a dead driver left behind

Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
E2E = HERE.parent
# Defaults for a build directory that sits beside this file's parent; run-e2e.py
# passes --node-bin and --arming explicitly (the OUT_DIR of build-rehearsal-node.sh).
DEFAULT_NODE_BIN = E2E / "bin" / "bloch-pos-REHEARSAL-ONLY"
DEFAULT_ARMING = E2E / "build" / "arming.json"
SLOTS_PER_EPOCH = 32
MARKER = ".slh-vault-devnet"
ALLOC_RE = re.compile(r"allocation (\d+): txid=([0-9a-f]{64}) vout=(\d+) value_sat=(\d+) script_hash=([0-9a-f]{64})")
ALLOC_ARG_RE = re.compile(r"[0-9a-f]{64}:[1-9][0-9]*")
REHEARSAL_FEATURE = "flag-day-e10400-rehearsal"


class DriverError(RuntimeError):
    pass


class RpcError(DriverError):
    def __init__(self, method, code, message, data=None):
        super().__init__(f"{method}: rpc error {code}: {message}")
        self.method, self.code, self.message, self.data = method, code, message, data


def rpc(port: int, method: str, params=None, timeout: float = 3.0):
    """JSON-RPC 2.0 over HTTP POST to a node on 127.0.0.1."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body, method="POST",
                                     headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
    except (urllib.error.URLError, OSError) as e:
        raise DriverError(f"{method} on :{port}: {e}") from None
    try:
        doc = json.loads(raw)
    except ValueError:
        raise DriverError(f"{method} on :{port}: non-JSON reply {raw[:200]!r}") from None
    if not isinstance(doc, dict):
        raise DriverError(f"{method} on :{port}: reply is not an object")
    if doc.get("error") is not None:
        err = doc["error"] if isinstance(doc["error"], dict) else {"message": doc["error"]}
        raise RpcError(method, err.get("code"), err.get("message"), err.get("data"))
    return doc.get("result")


def now_ms() -> int:
    return int(time.time() * 1000)


def stamp() -> str:
    return time.strftime("%H:%M:%S")


def say(message: str) -> None:
    print(f"[{stamp()}] {message}", flush=True)


def write_json_atomic(path: Path, value) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, sort_keys=False) + "\n")
    os.replace(tmp, path)


def manifest_clock(path: Path):
    """(genesis_time_ms, slot_ms) from the fixed offsets behind the BPOSMAN magic."""
    head = path.read_bytes()[:24]
    if len(head) < 24 or not head.startswith(b"BPOSMAN"):
        raise DriverError(f"{path} does not start with the BPOSMAN manifest magic")
    genesis_ms, slot_ms = struct.unpack_from("<QQ", head, 8)
    if slot_ms == 0:
        raise DriverError(f"{path} declares slot_ms = 0")
    return genesis_ms, slot_ms


def pid_command(pid: int) -> str:
    """The command line of a live process, or '' when it does not exist."""
    out = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "command="], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    return out.stdout.strip()


def port_free(port: int) -> bool:
    """Can a listener be bound on 127.0.0.1:port right now? SO_REUSEADDR as a
    listener sets it: connections of a node stopped seconds ago may still be
    in TIME_WAIT, which does not stop the next node from binding."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def load_gates(args) -> dict:
    """H (HF3 suite 0x0003) and F (the epoch-10400 flag-day gates) of the build.

    The gates are compile-time constants of the node. H is also reported by
    the node (`getchaininfo.hard_forks.hf3_slh`) and is cross-checked once the
    network runs. F is NOT reported by any RPC method: it comes from the
    arming report written when the source copy was rescheduled
    (`FLAG_DAY_E10400_REHEARSAL`), or from --flag-day-epoch."""
    gates = {"source": "command line"}
    literals = {}
    if args.arming and args.arming.exists():
        report = json.loads(args.arming.read_text())
        literals = report.get("literal_overrides") or {}
        gates["source"] = str(args.arming)
        gates["past_flag_days_epoch"] = report.get("past_gate")
        for key, name in (("hf1_claim_finality_epoch", "HF1_CLAIM_FINALITY_EPOCH"),
                          ("hf1_own_target_votes_epoch", "HF1_OWN_TARGET_VOTES_EPOCH"),
                          ("hf2_epoch", "SIG_CANONICAL_ACTIVATION_EPOCH"),
                          ("kes_registration_epoch", "HF3_KES_EPOCH"),
                          ("kes_enforce_epoch", "HF3_KES_ENFORCE_EPOCH"),
                          ("vote_slot_epoch_binding_epoch", "ATTESTATION_SLOT_EPOCH_BINDING_ACTIVATION_EPOCH")):
            if name in literals:
                gates[key] = literals[name]
    h = args.hf3_epoch if args.hf3_epoch is not None else literals.get("HF3_SLH_SUITE_EPOCH")
    f = args.flag_day_epoch if args.flag_day_epoch is not None else literals.get("FLAG_DAY_E10400_REHEARSAL")
    if h is None or f is None:
        raise DriverError("H and F are unknown: give --arming <arming.json> or --hf3-epoch and --flag-day-epoch")
    gates["hf3_slh_suite_epoch"] = int(h)
    gates["flag_day_e10400_epoch"] = int(f)
    gates["flag_day_e10400_gates"] = ["ANCESTRY_SEED_ACTIVATION_EPOCH", "STAKING_TX_METERING_ACTIVATION_EPOCH",
                                      "STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH"]
    return gates


class Devnet:
    def __init__(self, args):
        self.a = args
        self.work = args.work.resolve()
        self.bin = args.node_bin.resolve()
        self.genesis = self.work / "genesis.bin"
        self.status_path = (args.status_file or self.work / "status.json").resolve()
        self.stop_path = (args.stop_file or self.work / "STOP").resolve()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("BLOCH_")}
        # Throwaway plaintext keystores: this network holds nothing of value.
        self.env["BLOCH_KEYSTORE_ALLOW_PLAINTEXT"] = "1"
        # The node keeps a per-key signer anchor (slashing protection) that
        # defaults to $HOME/.bloch-signer. Keep it inside --work: a throwaway
        # network must leave nothing in the home directory.
        self.signer_anchor = self.work / "signer-anchor"
        self.env["BLOCH_SIGNER_ANCHOR_DIR"] = str(self.signer_anchor)
        self.nodes = []
        self.observer = None
        self.status = {}
        self.stop_reason = None
        self.gates = load_gates(args)
        self.H = self.gates["hf3_slh_suite_epoch"]
        self.F = self.gates["flag_day_e10400_epoch"]

    # ── ports ────────────────────────────────────────────────────────────
    def rpc_port(self, i): return self.a.port_base + i
    def metrics_port(self, i): return self.a.port_base + 100 + i
    def mesh_port(self, i): return self.a.port_base + 200 + i

    def run_bin(self, argv, timeout=600):
        cmd = [str(self.bin), *argv]
        with open(self.work / "commands.log", "a") as fh:
            fh.write(" ".join(cmd) + "\n")
        proc = subprocess.run(cmd, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout)
        if proc.returncode != 0:
            raise DriverError(f"`bloch-pos {' '.join(argv[:2])}` exited {proc.returncode}: "
                              f"{(proc.stderr or proc.stdout)[-1500:]}")
        return proc

    # ── setup ────────────────────────────────────────────────────────────
    def preflight(self) -> None:
        a = self.a
        if not self.bin.is_file() or not os.access(self.bin, os.X_OK):
            raise DriverError(f"node binary {self.bin} not found (run build/build.sh)")
        if not 1 <= a.validators <= 16:
            raise DriverError("--validators must be between 1 and 16")
        if a.slot_ms < 500:
            raise DriverError("--slot-ms below 500 is not supported by this driver")
        a.alloc = [spec.strip().lower() for spec in a.alloc]
        if len(a.alloc) > 64:
            raise DriverError("a manifest carries at most 64 allocations")
        for spec in a.alloc:
            if not ALLOC_ARG_RE.fullmatch(spec):
                raise DriverError(f"--alloc {spec!r}: expected <64 hex digits>:<satoshi>")
        if self.work.exists() and any(self.work.iterdir()):
            if not (self.work / MARKER).exists():
                raise DriverError(f"{self.work} is not empty and was not created by this driver; pick another --work")
            if not a.clean:
                raise DriverError(f"{self.work} holds an earlier run; pass --clean to delete it and start over")
            old = self.work / "status.json"
            if old.exists():
                kill_from_status(old, quiet=True)
            shutil.rmtree(self.work)
        self.work.mkdir(parents=True, exist_ok=True)
        (self.work / MARKER).write_text("created by slh_vault_devnet.py; safe to delete with --clean\n")
        if self.stop_path.exists():
            self.stop_path.unlink()
        if a.observer_bin and not (a.observer_bin.is_file() and os.access(a.observer_bin, os.X_OK)):
            raise DriverError(f"observer binary {a.observer_bin} not found")
        slots = a.validators + (1 if a.observer_bin else 0)
        busy = [p for i in range(slots) for p in (self.rpc_port(i), self.metrics_port(i), self.mesh_port(i))
                if not port_free(p)]
        if busy:
            raise DriverError(f"ports {busy} are busy on 127.0.0.1; pick another --port-base")
        self.version = self.run_bin(["--version"], timeout=30).stdout.strip()
        if REHEARSAL_FEATURE not in self.version:
            raise DriverError(f"{self.bin} is not the rehearsal build (its version lacks +{REHEARSAL_FEATURE}): "
                              f"{self.version!r}. A shipped build never reaches the gates on a fresh devnet.")
        say(f"node binary: {self.version}")
        say(f"gates of this build (epochs): HF3 suite 0x0003 H = {self.H}, flag-day e10400 group F = {self.F} "
            f"(source: {self.gates['source']})")

    def keys_and_genesis(self) -> None:
        a = self.a
        keydirs = []
        for i in range(a.validators):
            d = self.work / "keys" / f"v{i}"
            d.mkdir(parents=True, exist_ok=True)
            self.run_bin(["keygen", "--dir", str(d), "--index", str(i)])
            keydirs.append(d)
        say(f"generated {len(keydirs)} throwaway validator keys under {self.work / 'keys'}")
        argv = ["genesis", "--keys", ",".join(map(str, keydirs)), "--out", str(self.genesis),
                "--slot-ms", str(a.slot_ms), "--start-in", str(a.start_in), "--bind-genesis"]
        for spec in a.alloc:
            argv += ["--alloc", spec]
        out = self.run_bin(argv)
        text = out.stdout + "\n" + out.stderr
        (self.work / "genesis.out").write_text(text)
        found = ALLOC_RE.findall(text)
        if len(found) != len(a.alloc):
            raise DriverError(f"genesis reported {len(found)} allocations for {len(a.alloc)} --alloc flags:\n{text[-1500:]}")
        self.allocations = [{"n": int(n), "txid": txid, "vout": int(vout), "value_sat": int(sat), "script_hash": sh}
                            for n, txid, vout, sat, sh in found]
        self.genesis_ms, slot_ms = manifest_clock(self.genesis)
        if slot_ms != a.slot_ms:
            raise DriverError(f"manifest slot_ms {slot_ms} differs from --slot-ms {a.slot_ms}")
        self.keydirs = keydirs
        self.manifest_digest = hashlib.sha3_256(self.genesis.read_bytes()).hexdigest()
        say(f"genesis {self.genesis} (sha3-256 {self.manifest_digest}), slot {a.slot_ms} ms, "
            f"slot 0 at {time.strftime('%H:%M:%S', time.localtime(self.genesis_ms / 1000))}, "
            f"{len(self.allocations)} allocation(s)")
        for row in self.allocations:
            say(f"  allocation {row['n']}: {row['txid']}:{row['vout']} {row['value_sat']} sat -> {row['script_hash']}")

    def launch(self) -> None:
        a = self.a
        self.signer_anchor.mkdir(parents=True, exist_ok=True)
        # Node index a.validators, when present, is the keyless observer.
        total = a.validators + (1 if a.observer_bin else 0)
        for i in range(total):
            observer = i >= a.validators
            d = self.work / (f"node{i}" if not observer else "observer")
            d.mkdir(parents=True, exist_ok=True)
            if not observer:
                shutil.copy2(self.keydirs[i] / "validator.key", d / "validator.key")
            peers = [f"127.0.0.1:{self.mesh_port(j)}" for j in range(total) if j != i]
            binary = self.bin if not observer else a.observer_bin.resolve()
            cmd = [str(binary), "run", "--data-dir", str(d), "--genesis", str(self.genesis),
                   "--transport", "devnet", "--no-doppelganger-check",
                   "--signer-anchor-dir", str(self.signer_anchor),
                   "--listen", str(self.mesh_port(i)), "--listen-addr", "127.0.0.1",
                   "--rpc-bind", "127.0.0.1", "--rpc-port", str(self.rpc_port(i)),
                   "--metrics-bind", "127.0.0.1", "--metrics-port", str(self.metrics_port(i))]
            if peers:
                cmd += ["--peers", ",".join(peers)]
            if a.mesh_security != "plain":
                cmd += ["--mesh-security", a.mesh_security]
            log_path = d / "run.log"
            fh = open(log_path, "ab")
            proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, env=self.env, start_new_session=True)
            (d / "pid").write_text(f"{proc.pid}\n")
            row = {"name": d.name, "validator_index": None if observer else i, "proc": proc, "fh": fh,
                   "pid": proc.pid, "rpc_port": self.rpc_port(i), "mesh_port": self.mesh_port(i),
                   "metrics_port": self.metrics_port(i), "data_dir": str(d), "log": str(log_path),
                   "binary": str(binary)}
            if observer:
                self.observer = row
            else:
                self.nodes.append(row)
            time.sleep(0.2)
        say(f"started {len(self.nodes)} node(s): pids {[n['pid'] for n in self.nodes]}, "
            f"rpc ports {[n['rpc_port'] for n in self.nodes]}")
        if self.observer:
            say(f"started the keyless observer ({self.observer['binary']}): pid {self.observer['pid']}, "
                f"rpc port {self.observer['rpc_port']}")

    # ── observation ──────────────────────────────────────────────────────
    def wall_slot(self) -> int:
        return max(now_ms() - self.genesis_ms, 0) // self.a.slot_ms

    def epoch_start_unix(self, epoch: int) -> float:
        return (self.genesis_ms + epoch * SLOTS_PER_EPOCH * self.a.slot_ms) / 1000

    def processes(self):
        return self.nodes + ([self.observer] if self.observer else [])

    def dead_nodes(self):
        return [n for n in self.nodes if n["proc"].poll() is not None]

    def chaininfo(self, node):
        try:
            return rpc(node["rpc_port"], "getchaininfo", timeout=3.0)
        except DriverError:
            return None

    def wait_for_blocks(self) -> None:
        """Every validator node answers RPC and has applied at least two blocks."""
        deadline = time.time() + self.a.start_in + 40 * self.a.slot_ms / 1000 + 60
        while time.time() < deadline:
            dead = self.dead_nodes()
            if dead:
                raise DriverError(f"{dead[0]['name']} exited at start (rc {dead[0]['proc'].returncode}); see {dead[0]['log']}")
            infos = [self.chaininfo(n) for n in self.nodes]
            if all(infos) and all(i.get("height", 0) >= 2 for i in infos):
                return
            if self.stop_requested():
                raise DriverError(f"stopped before the first blocks ({self.stop_reason})")
            time.sleep(0.5)
        raise DriverError("the network did not produce blocks in time; see the node logs under " + str(self.work))

    def sample(self):
        infos = [(n, self.chaininfo(n)) for n in self.nodes]
        live = [(n, i) for n, i in infos if i]
        if not live:
            return None, infos
        info = live[0][1]
        suite3 = next((s for s in info.get("signature_suites", []) if s.get("suite") == "0x0003"), {})
        hf3 = (info.get("hard_forks") or {}).get("hf3_slh") or {}
        wall = self.wall_slot()
        head_epoch = info["epoch"]
        row = {
            "updated_unix": round(time.time(), 3),
            "wall_slot": wall, "wall_epoch": wall // SLOTS_PER_EPOCH, "wall_slot_in_epoch": wall % SLOTS_PER_EPOCH,
            "head_slot": info["slot"], "head_epoch": head_epoch, "height": info["height"],
            "justified_epoch": info["justified"]["epoch"],
            "finalized_epoch": info["finalized"]["epoch"], "finalized_height": info.get("finalized_height"),
            "suite_0x0003_activation_epoch": suite3.get("activation_epoch"),
            "suite_0x0003_active": suite3.get("active"),
            "suite_0x0003_spend_allowed": suite3.get("spend_allowed"),
            "hf3_slh_activation_epoch_reported": hf3.get("activation_epoch"),
            # The three flag-day gates are judged on the epoch of the block
            # (the head's epoch for the next block), not on a clock.
            "flag_day_gates_crossed": head_epoch >= self.F,
            "flag_day_gates_crossed_by_wall_clock": wall // SLOTS_PER_EPOCH >= self.F,
            "next_base_fee_millisat_per_gas": info.get("next_base_fee_millisat_per_gas"),
            "mempool": info.get("mempool"),
            "nodes_answering": len(live), "nodes_total": len(self.nodes),
            "per_node": [{"name": n["name"], "head_slot": i["slot"], "height": i["height"], "block_id": i["block_id"],
                          "finalized_epoch": i["finalized"]["epoch"], "finalized_height": i.get("finalized_height")}
                         if i else {"name": n["name"], "answering": False} for n, i in infos],
        }
        if self.observer:
            o = self.chaininfo(self.observer) if self.observer["proc"].poll() is None else None
            row["observer"] = ({"answering": True, "head_slot": o["slot"], "head_epoch": o["epoch"],
                                "height": o["height"], "block_id": o["block_id"],
                                "finalized_epoch": o["finalized"]["epoch"],
                                "behind_validators_by_slots": info["slot"] - o["slot"]}
                               if o else {"answering": False,
                                          "exit_code": self.observer["proc"].poll()})
        return row, infos

    def progress_line(self, row) -> str:
        def eta(epoch):
            secs = self.epoch_start_unix(epoch) - time.time()
            return f"in {int(secs)}s" if secs > 0 else "passed"
        fins = sorted({p.get("finalized_epoch") for p in row["per_node"] if "finalized_epoch" in p})
        return (f"wall e{row['wall_epoch']} s{row['wall_slot_in_epoch']:02d}/32 | head e{row['head_epoch']} "
                f"slot {row['head_slot']} h {row['height']} | finalized e{row['finalized_epoch']} "
                f"(h {row['finalized_height']}; all nodes {fins}) justified e{row['justified_epoch']} | "
                f"0x0003 active={row['suite_0x0003_active']} spend_allowed={row['suite_0x0003_spend_allowed']} "
                f"(H=e{self.H} {eta(self.H)}) | flag-day gates crossed={row['flag_day_gates_crossed']} "
                f"(F=e{self.F} {eta(self.F)}) | base fee {row['next_base_fee_millisat_per_gas']} "
                f"mempool {row['mempool']} | nodes {row['nodes_answering']}/{row['nodes_total']}"
                + (f" | observer head e{row['observer']['head_epoch']} slot {row['observer']['head_slot']} "
                   f"({row['observer']['behind_validators_by_slots']} behind)"
                   if row.get("observer", {}).get("answering") else
                   (" | observer not answering" if "observer" in row else "")))

    def build_status(self, state: str, live=None) -> dict:
        a = self.a
        status = {
            "state": state,
            "note": "REHEARSAL ONLY: throwaway loopback network, gates rescheduled, plaintext throwaway keys",
            "driver_pid": os.getpid(),
            "started_unix": self.started,
            "work": str(self.work),
            "node_bin": str(self.bin),
            "node_version": self.version,
            "rpc": [f"http://127.0.0.1:{n['rpc_port']}/" for n in self.nodes],
            "genesis": {
                "path": str(self.genesis),
                "manifest_sha3_256": self.manifest_digest,
                "manifest_format": "BPOSMAN2 (--bind-genesis)",
                "genesis_time_ms": self.genesis_ms,
                "genesis_block_id": getattr(self, "genesis_block_id", None),
            },
            "slot_ms": a.slot_ms,
            "slots_per_epoch": SLOTS_PER_EPOCH,
            "epoch_seconds": a.slot_ms * SLOTS_PER_EPOCH / 1000,
            "gates": dict(self.gates, hf3_slh_suite_epoch_start_unix=self.epoch_start_unix(self.H),
                          flag_day_e10400_epoch_start_unix=self.epoch_start_unix(self.F)),
            "validators": a.validators,
            "mesh_security": a.mesh_security,
            "nodes": [{k: n[k] for k in ("name", "validator_index", "pid", "rpc_port", "mesh_port", "metrics_port",
                                         "data_dir", "log")} for n in self.nodes],
            "observer": ({k: self.observer[k] for k in ("name", "pid", "rpc_port", "mesh_port", "metrics_port",
                                                        "data_dir", "log", "binary")} if self.observer else None),
            "allocations": self.allocations,
            "stop_file": str(self.stop_path),
            "run_seconds": a.run_seconds,
            "stop_epoch": a.stop_epoch,
            "finality_log": str(self.work / "finality.jsonl"),
            "live": live,
        }
        if self.stop_reason:
            status["stop_reason"] = self.stop_reason
        return status

    def stop_requested(self) -> bool:
        if self.stop_reason:
            return True
        if self.stop_path.exists():
            self.stop_reason = f"stop file {self.stop_path}"
        elif self.a.run_seconds and time.time() - self.started >= self.a.run_seconds:
            self.stop_reason = f"--run-seconds {self.a.run_seconds} passed"
        elif self.a.stop_epoch is not None and hasattr(self, "genesis_ms") \
                and self.wall_slot() // SLOTS_PER_EPOCH >= self.a.stop_epoch:
            self.stop_reason = f"--stop-epoch {self.a.stop_epoch} reached"
        return bool(self.stop_reason)

    # ── shutdown ─────────────────────────────────────────────────────────
    def shutdown(self) -> list:
        outcomes = []
        signalled = set()
        for n in self.processes():
            if n["proc"].poll() is None:
                n["proc"].send_signal(signal.SIGTERM)
                signalled.add(n["pid"])
        deadline = time.time() + self.a.term_grace
        for n in self.processes():
            proc = n["proc"]
            if n["pid"] not in signalled:
                outcomes.append((n["name"], n["pid"], f"had already exited (rc {proc.returncode})"))
            else:
                try:
                    proc.wait(timeout=max(deadline - time.time(), 0.1))
                    outcomes.append((n["name"], n["pid"], f"stopped by SIGTERM (rc {proc.returncode})"))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
                    outcomes.append((n["name"], n["pid"], "killed (SIGKILL after the grace period)"))
            n["fh"].close()
        return outcomes

    # ── main loop ────────────────────────────────────────────────────────
    def run(self) -> int:
        self.started = round(time.time(), 3)
        rc = 0

        def on_signal(signum, _frame):
            self.stop_reason = self.stop_reason or f"signal {signal.Signals(signum).name}"

        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGTERM, on_signal)
        try:
            self.preflight()
            self.keys_and_genesis()
            self.launch()
            say("waiting for the first blocks ...")
            self.wait_for_blocks()
            try:
                block0 = rpc(self.rpc_port(0), "getblockbyslot", [0])
                self.genesis_block_id = (block0 or {}).get("block_id")
            except DriverError:
                self.genesis_block_id = None
            row, _ = self.sample()
            reported = row and row.get("hf3_slh_activation_epoch_reported")
            if row and reported != self.H:
                raise DriverError(f"the node reports HF3 suite 0x0003 at epoch {reported}, the driver expects {self.H}: "
                                  "the arming report does not belong to this binary")
            write_json_atomic(self.status_path, self.build_status("running", row))
            say(f"network is producing blocks; status file: {self.status_path}")
            say("RPC: " + " ".join("http://127.0.0.1:%d/" % n["rpc_port"] for n in self.nodes))
            say(f"stop with: touch {self.stop_path}")
            next_line = 0.0
            with open(self.work / "finality.jsonl", "a") as flog:
                while not self.stop_requested():
                    dead = self.dead_nodes()
                    if dead:
                        tail = Path(dead[0]["log"]).read_text(errors="replace")[-1500:]
                        raise DriverError(f"{dead[0]['name']} exited unexpectedly (rc {dead[0]['proc'].returncode}); "
                                          f"log {dead[0]['log']} ends:\n{tail}")
                    if time.time() >= next_line:
                        next_line = time.time() + self.a.progress_seconds
                        row, _ = self.sample()
                        if row:
                            say(self.progress_line(row))
                            flog.write(json.dumps(row) + "\n")
                            flog.flush()
                            write_json_atomic(self.status_path, self.build_status("running", row))
                        else:
                            say("no node answered getchaininfo")
                    time.sleep(0.5)
            say(f"stopping: {self.stop_reason}")
        except DriverError as e:
            say(f"ERROR: {e}")
            self.stop_reason = self.stop_reason or f"error: {str(e)[:300]}"
            rc = 1
        finally:
            last = None
            if self.nodes:
                try:
                    last, _ = self.sample()
                except Exception:  # noqa: BLE001 - shutdown must proceed whatever the last sample did
                    last = None
            outcomes = self.shutdown()
            for name, pid, outcome in outcomes:
                say(f"{name} (pid {pid}): {outcome}")
            alive = [pid for _, pid, _ in outcomes if pid_command(pid)]
            if hasattr(self, "manifest_digest") and self.nodes:
                status = self.build_status("stopped", last)
                status["shutdown"] = [{"name": n, "pid": p, "outcome": o} for n, p, o in outcomes]
                status["processes_left_running"] = alive
                write_json_atomic(self.status_path, status)
            if alive:
                say(f"WARNING: pids still alive after shutdown: {alive}")
                rc = 1
            elif outcomes:
                say("every node process has exited")
        return rc


def kill_from_status(status_path: Path, quiet: bool = False) -> int:
    """Stop the node processes an earlier driver recorded, if they are still
    the same processes (the command line must name the recorded data dir)."""
    if not status_path.exists():
        if not quiet:
            say(f"{status_path} not found: nothing to stop")
        return 0
    status = json.loads(status_path.read_text())
    left = 0
    for node in status.get("nodes", []) + ([status["observer"]] if status.get("observer") else []):
        pid, data_dir = int(node["pid"]), node["data_dir"]
        command = pid_command(pid)
        if not command:
            if not quiet:
                say(f"{node['name']} (pid {pid}): not running")
            continue
        if data_dir not in command:
            say(f"{node['name']} (pid {pid}): pid now belongs to another process, left alone")
            continue
        os.kill(pid, signal.SIGTERM)
        for _ in range(100):
            if not pid_command(pid):
                break
            time.sleep(0.1)
        if pid_command(pid):
            os.kill(pid, signal.SIGKILL)
            time.sleep(0.5)
        still = bool(pid_command(pid))
        left += still
        say(f"{node['name']} (pid {pid}): {'STILL RUNNING' if still else 'stopped'}")
    return 1 if left else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", type=Path, required=True, help="directory for keys, genesis, node data and logs")
    ap.add_argument("--alloc", action="append", default=[], metavar="SCRIPT_HASH_HEX64:SAT",
                    help="genesis opening balance (repeatable, at most 64). The owner is SHA3-256 of the enveloped "
                         "public key, or its address form: the first 20 bytes followed by twelve zero bytes")
    ap.add_argument("--node-bin", type=Path, default=DEFAULT_NODE_BIN, help=f"default {DEFAULT_NODE_BIN}")
    ap.add_argument("--arming", type=Path, default=DEFAULT_ARMING,
                    help=f"arm.py report of the build, the source of H and F (default {DEFAULT_ARMING})")
    ap.add_argument("--hf3-epoch", type=int, help="H, overrides the arming report (must match the binary)")
    ap.add_argument("--flag-day-epoch", type=int, help="F, overrides the arming report (must match the binary)")
    ap.add_argument("--validators", type=int, default=4, help="validators = nodes (default 4)")
    ap.add_argument("--slot-ms", type=int, default=2000,
                    help="slot length (default 2000: epoch = 64 s, H = e8 after 8.5 min, F = e16 after 17 min)")
    ap.add_argument("--start-in", type=int, default=15, help="seconds from genesis creation to slot 0 (default 15)")
    ap.add_argument("--port-base", type=int, default=28600,
                    help="RPC = base+i, metrics = base+100+i, mesh = base+200+i (default 28600)")
    ap.add_argument("--mesh-security", default="plain", choices=["plain", "offer", "require"])
    ap.add_argument("--observer-bin", type=Path,
                    help="optional: add ONE keyless node running this other build of bloch-pos (it only follows "
                         "the chain; used by the self-check with a build whose flag-day gates are not rescheduled)")
    ap.add_argument("--status-file", type=Path, help="default <work>/status.json")
    ap.add_argument("--stop-file", type=Path, help="default <work>/STOP")
    ap.add_argument("--run-seconds", type=int, default=1800,
                    help="stop after this many seconds (default 1800; 0 = no limit)")
    ap.add_argument("--stop-epoch", type=int, help="stop when the wall clock reaches this epoch")
    ap.add_argument("--progress-seconds", type=float, default=10.0, help="interval between progress lines")
    ap.add_argument("--term-grace", type=float, default=15.0, help="seconds between SIGTERM and SIGKILL at shutdown")
    ap.add_argument("--clean", action="store_true", help="delete an earlier run in --work (only one this driver made)")
    ap.add_argument("--kill", action="store_true",
                    help="stop the node processes recorded in <work>/status.json and exit")
    args = ap.parse_args()
    if args.kill:
        return kill_from_status((args.status_file or args.work / "status.json").resolve())
    try:
        net = Devnet(args)
    except DriverError as e:
        say(f"ERROR: {e}")
        return 2
    return net.run()


if __name__ == "__main__":
    sys.exit(main())
