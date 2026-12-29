#!/usr/bin/env python3
"""End-to-end interop matrix: Rust hub <-> Go agent and Go hub <-> Rust agent.

Verifies WebSocket and SSH transports in both directions, plus migrating a
Go-created data directory with the Rust hub. Requires Go and Cargo builds; the
wrapper `rust/interop.sh` builds missing binaries.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RUST_HUB = os.environ.get("RUST_HUB", os.path.join(ROOT, "rust/app/target/release/hub"))
RUST_AGENT = os.environ.get("RUST_AGENT", os.path.join(ROOT, "rust/agent/target/release/beszel-agent"))
GO_HUB = os.environ.get("GO_HUB", os.path.join(ROOT, "build/beszel"))
GO_AGENT = os.environ.get("GO_AGENT", os.path.join(ROOT, "build/beszel-agent"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Hub:
    def __init__(self, binary, name):
        self.dir = tempfile.mkdtemp(prefix=f"beszel-{name}-")
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log = open(os.path.join(self.dir, "hub.log"), "w")
        self.proc = subprocess.Popen(
            [binary, "--dir", self.dir, "serve", "--http", f"127.0.0.1:{self.port}"],
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        self.wait_health()

    def wait_health(self):
        for _ in range(150):
            try:
                if self.req("GET", "/api/health")[0] == 200:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"hub did not become healthy at {self.base}")

    def req(self, method, path, data=None, token=None):
        body = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(self.base + path, data=body, method=method)
        if body is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", token)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode()

    def setup_system(self, name, host, port):
        status, _ = self.req(
            "POST",
            "/api/beszel/create-user",
            {"email": "admin@example.com", "password": "password123"},
        )
        if status != 200:
            raise RuntimeError("create-user failed")
        status, body = self.req(
            "POST",
            "/api/collections/_superusers/auth-with-password",
            {"identity": "admin@example.com", "password": "password123"},
        )
        assert status == 200, body
        token = json.loads(body)["token"]
        status, body = self.req(
            "GET", "/api/collections/users/records?perPage=10", token=token
        )
        assert status == 200, body
        user_id = json.loads(body)["items"][0]["id"]
        status, body = self.req(
            "POST",
            "/api/collections/systems/records",
            {"name": name, "host": host, "port": str(port), "users": [user_id]},
            token=token,
        )
        assert status == 200, body
        system_id = json.loads(body)["id"]
        agent_token = f"interop-{name}-{int(time.time() * 1000)}"
        status, body = self.req(
            "POST",
            "/api/collections/fingerprints/records",
            {"system": system_id, "token": agent_token},
            token=token,
        )
        assert status == 200, body
        return token, system_id, agent_token

    def hub_pubkey(self):
        return subprocess.check_output(
            ["ssh-keygen", "-y", "-f", os.path.join(self.dir, "id_ed25519")],
            text=True,
        ).strip()

    def wait_status(self, token, system_id, wanted="up", timeout=35):
        last = ""
        for _ in range(timeout):
            status, body = self.req(
                "GET", f"/api/collections/systems/records/{system_id}", token=token
            )
            if status == 200:
                last = json.loads(body).get("status", "")
                if last == wanted:
                    return
            time.sleep(1)
        raise RuntimeError(f"system did not reach {wanted!r} (last {last!r})")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


def start_agent(binary, data_dir, key, token, hub_url, listen, log_path, expect_ws=True):
    env = os.environ.copy()
    env["KEY"] = key
    env["LISTEN"] = f"127.0.0.1:{listen}"
    env["BESZEL_AGENT_DATA_DIR"] = data_dir
    if expect_ws:
        env["HUB_URL"] = hub_url
        env["TOKEN"] = token
    else:
        env.pop("HUB_URL", None)
        env.pop("TOKEN", None)
    log = open(log_path, "w")
    proc = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)
    return proc, log


def stop_proc(proc, log):
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
    log.close()


def check_case(label, hub_binary, agent_binary, transport):
    hub = Hub(hub_binary, label.replace(" ", "-"))
    agent_proc = None
    agent_log = None
    try:
        agent_port = free_port()
        token, system_id, agent_token = hub.setup_system(label, "127.0.0.1", agent_port)
        key = hub.hub_pubkey()
        expect_ws = transport == "ws"
        agent_proc, agent_log = start_agent(
            agent_binary,
            os.path.join(hub.dir, "agent"),
            key,
            agent_token,
            hub.base,
            agent_port,
            os.path.join(hub.dir, "agent.log"),
            expect_ws=expect_ws,
        )
        hub.wait_status(token, system_id, "up", timeout=35)
        print(f"PASS {label} ({transport})")
        return hub.dir if hub_binary == GO_HUB else None
    finally:
        if agent_proc:
            stop_proc(agent_proc, agent_log)
        hub.stop()


def main():
    for binary in (RUST_HUB, RUST_AGENT, GO_HUB, GO_AGENT):
        if not os.path.exists(binary):
            raise SystemExit(f"missing binary: {binary}")

    check_case("rust-hub + go-agent", RUST_HUB, GO_AGENT, "ws")
    check_case("rust-hub + go-agent", RUST_HUB, GO_AGENT, "ssh")
    go_data_dir = check_case("go-hub + rust-agent", GO_HUB, RUST_AGENT, "ws")
    check_case("go-hub + rust-agent", GO_HUB, RUST_AGENT, "ssh")

    if go_data_dir:
        # Go-created data directory must migrate cleanly when served by Rust.
        migrated = tempfile.mkdtemp(prefix="beszel-migrated-")
        shutil.copytree(go_data_dir, migrated, dirs_exist_ok=True)
        # Start the Rust hub on the migrated directory and verify preserved auth.
        port = free_port()
        log = open(os.path.join(migrated, "migrated.log"), "w")
        proc = subprocess.Popen(
            [RUST_HUB, "--dir", migrated, "serve", "--http", f"127.0.0.1:{port}"],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try:
                    if urllib.request.urlopen(base + "/api/health", timeout=2).status == 200:
                        break
                except Exception:
                    time.sleep(0.1)
            request = urllib.request.Request(
                base + "/api/collections/_superusers/auth-with-password",
                data=json.dumps(
                    {"identity": "admin@example.com", "password": "password123"}
                ).encode(),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                assert response.status == 200
            print("PASS go-data -> rust-hub migration")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()
            shutil.rmtree(migrated, ignore_errors=True)


if __name__ == "__main__":
    main()
