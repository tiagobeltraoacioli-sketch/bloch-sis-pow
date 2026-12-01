#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PTY regression harness for `postern-wallet new --suite slh-dsa-falcon`.

The command prompts on the terminal (the recovery-phrase check and the
keystore password), so it can only be driven end to end through a real PTY.
Throwaway keys in a temporary directory; the "node" is a loopback HTTP server
in this process that answers getchaininfo. Nothing leaves this machine.

Usage: test-wallet-new-slh-tty.py <path to postern-wallet>

Run by crates/bloch-crypto/tests/wallet_cli_new.rs.
"""
import http.server
import json
import os
import pty
import re
import select
import stat
import sys
import tempfile
import threading
import time

PASSWORD = "correct-horse-battery-9!"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CLEAR = "\x1b[2J\x1b[3J\x1b[H"


class Node:
    """Loopback JSON-RPC server answering every request with one result."""

    def __init__(self, result):
        self.methods = []
        node = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                node.methods.append(json.loads(body)["method"])
                reply = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.endpoint = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


def chain_info(active=True, spend_allowed=True, activation=7360, epoch=9888):
    return {
        "epoch": epoch,
        "signature_suites": [
            {"suite": "0x0001", "name": "ML-DSA-65+Falcon-1024", "activation_epoch": 0,
             "active": True, "spend_allowed": True},
            {"suite": "0x0003", "name": "SLH-DSA-SHAKE-128s+Falcon-1024",
             "activation_epoch": activation, "active": active, "spend_allowed": spend_allowed},
        ],
    }


def drive(argv, answer, timeout=300):
    """Run argv on a PTY. `answer(transcript_so_far)` returns text to type, or
    None. Returns (exit code, raw transcript)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(argv[0], argv)
    transcript = ""
    deadline = time.time() + timeout
    status = None
    while time.time() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.2)
        if readable:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                break
            transcript += data.decode("utf-8", "replace")
            typed = answer(transcript)
            if typed is not None:
                os.write(fd, typed.encode())
        else:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                break
            status = None
    if status is None:
        _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1, transcript


class Prompts:
    """Answers each prompt once, in the order the command asks them."""

    def __init__(self, wrong_word=False):
        self.seen = 0
        self.words = None
        self.asked = []
        self.wrong_word = wrong_word

    def __call__(self, transcript):
        tail = ANSI.sub("", transcript[self.seen:])
        if "press Enter when all 24 words are on paper" in tail:
            self.words = dict(
                (int(n), w) for n, w in re.findall(r"(\d{1,2})\. ([a-z]+)", ANSI.sub("", transcript)))
            assert sorted(self.words) == list(range(1, 25)), self.words
            self.seen = len(transcript)
            return "\n"
        asked = re.search(r"word #(\d+):", tail)
        if asked:
            self.seen = len(transcript)
            self.asked.append(int(asked.group(1)))
            if self.wrong_word and len(self.asked) == 1:
                return "definitely-not-the-word\n"
            return self.words[int(asked.group(1))] + "\n"
        if "new password:" in tail or "confirm:" in tail or re.search(r"(?<!new )password:", tail):
            self.seen = len(transcript)
            return PASSWORD + "\n"
        return None


def check(condition, message, transcript=""):
    if not condition:
        sys.stderr.write("FAIL: %s\n%s\n" % (message, ANSI.sub("", transcript)))
        sys.exit(1)


def main():
    wallet = os.path.abspath(sys.argv[1])
    node = Node(chain_info())
    with tempfile.TemporaryDirectory() as directory:
        keystore = os.path.join(directory, "vault.json")

        # 1. A wrong word: nothing is saved.
        prompts = Prompts(wrong_word=True)
        code, text = drive([wallet, "--rpc", node.endpoint, "new", "--suite", "slh-dsa-falcon",
                            "--output", keystore], prompts)
        check(code == 1, "a wrong word must abort", text)
        check("do not match the recovery phrase" in text, "the abort must say why", text)
        check(not os.path.exists(keystore) and os.listdir(directory) == [], "nothing may be saved", text)

        # 2. The complete creation.
        prompts = Prompts()
        code, text = drive([wallet, "--rpc", node.endpoint, "new", "--suite", "slh-dsa-falcon",
                            "--output", keystore], prompts)
        plain = ANSI.sub("", text)
        check(code == 0, "creation must succeed", text)
        check(node.methods and set(node.methods) == {"getchaininfo"}, "only getchaininfo may be asked: %r" % node.methods)
        for needed in ["suite 0x0003 is accepted on the network", "active since epoch 7360",
                       "what differs from a standard", "9322 bytes instead of 4775", "about 14.7 times",
                       "cannot spend on the live network", "Postern wallet",
                       "SLH-DSA-SHAKE-128s + Falcon-1024 (suite 0x0003)", "recovery phrase confirmed",
                       "Keystore saved"]:
            check(needed in plain, "missing %r" % needed, text)
        order = [plain.index(s) for s in ["suite 0x0003 is accepted", "what differs from a standard",
                                          "cannot spend on the live network", "Generating SLH-DSA",
                                          "shown ONCE", "recovery phrase confirmed", "Keystore saved"]]
        check(order == sorted(order), "the confirmation, the differences and the spend path must precede generation", text)
        check(len(prompts.asked) == 3 and len(set(prompts.asked)) == 3, "three distinct words are asked: %r" % prompts.asked)
        # After the screen is cleared the phrase is never printed again.
        check(CLEAR in text, "the screen must be cleared before the check", text)
        after_clear = ANSI.sub("", text[text.index(CLEAR):])
        check(not re.search(r"\d{1,2}\. [a-z]+ +\d{1,2}\. [a-z]+", after_clear), "the phrase reappeared", text)
        address = re.search(r"address\s+(bloch1q[0-9a-z]+)", plain).group(1)
        check(stat.S_IMODE(os.stat(keystore).st_mode) == 0o600, "keystore must be 0600")
        saved = json.load(open(keystore))
        check(saved["address"] == address, "the keystore holds the address shown")
        check("suite 0x0003" in saved["description"], "the keystore names its suite")
        raw = open(keystore).read()
        check(not any((" %s " % w) in raw for w in prompts.words.values()), "the phrase is not in the keystore")
        before = open(keystore, "rb").read()

        # 3. A second `new` on the same destination is refused before anything else.
        code, text = drive([wallet, "--rpc", node.endpoint, "new", "--suite", "slh-dsa-falcon",
                            "--output", keystore], Prompts())
        check(code == 1 and "already exists" in text and "Generating" not in text, "second new must refuse", text)
        check(open(keystore, "rb").read() == before, "the first keystore must be untouched")

        # 4. address: the address and the suite.
        code, text = drive([wallet, "address", keystore], Prompts())
        plain = ANSI.sub("", text)
        check(code == 0 and address in plain and "suite 0x0003" in plain, "address must name the suite", text)

        # 5. sign: a suite 0x0003 signature (fixed 7,856-byte SLH-DSA half plus Falcon).
        code, text = drive([wallet, "sign", keystore, "a message"], Prompts())
        size = re.search(r"Signature \((\d+) bytes\)", ANSI.sub("", text))
        check(code == 0 and size and 7902 <= int(size.group(1)) <= 9322, "sign must produce a 0x0003 signature", text)

        # 6. send: a clean refusal, with no request to any node.
        asked_before = len(node.methods)
        code, text = drive([wallet, "--rpc", node.endpoint, "send", keystore, address, "1"], Prompts())
        plain = " ".join(ANSI.sub("", text).split())
        check(code == 1 and "Nothing was built and nothing was sent" in plain and "Vault" in plain,
              "send must refuse a 0x0003 keystore", text)
        check(len(node.methods) == asked_before, "send must not contact the node: %r" % node.methods[asked_before:])
    node.close()
    print("ok")


if __name__ == "__main__":
    main()
