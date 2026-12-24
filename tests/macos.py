"""Short local hardware check with a trusted protocol-7 guest. No daemon or SDK."""

import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import select
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def receive(stream):
    line = stream.readline(1 << 20)
    assert line.endswith(b"\n"), "missing or oversized frame"
    return json.loads(line)


def send(stream, **message):
    stream.write(json.dumps(message).encode() + b"\n")
    stream.flush()


def connect(path, process):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(5)
    end = time.monotonic() + 5
    try:
        while True:
            try:
                sock.connect(str(path))
                # Darwin sys/un.h, SOL_LOCAL / LOCAL_PEERPID.
                assert sock.getsockopt(0, 0x002) == process.pid, "wrong socket owner"
                return sock
            except (ConnectionRefusedError, FileNotFoundError):
                assert process.poll() is None, (
                    f"VMM exited {process.returncode}: {process.stderr.read(2048)}"
                )
                assert time.monotonic() < end, "missing socket"
                time.sleep(0.002)
    except BaseException:
        sock.close()
        raise


class Monitor:
    def __init__(self, file):
        self.file = file
        assert "QMP" in receive(file)
        self.call("qmp_capabilities")
        status = self.call("query-status")
        assert status["running"] is False and status["status"] == "prelaunch"

    def call(self, command, **args):
        tag = secrets.token_hex(8)
        send(self.file, execute=command, arguments=args, id=tag)
        while True:
            msg = receive(self.file)
            if "event" in msg:
                continue
            assert msg["id"] == tag and "error" not in msg, (command, msg)
            return msg["return"]

    def job(self, command, **args):
        job = "test-job"
        self.call(command, **{"job-id": job}, **args)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            (item,) = self.call("query-jobs")
            assert item["id"] == job
            if item["status"] == "concluded":
                assert "error" not in item, item
                self.call("job-dismiss", id=job)
                return
            time.sleep(0.002)
        raise TimeoutError(command)

    def snapshot(self, save, path):
        if save:
            path.touch(mode=0o600, exist_ok=False)
            self.call("blockdev-add", **{"node-name": "scratch"}, driver="file", filename=path.name)
            self.job("blockdev-create", options=dict(driver="qcow2", file="scratch", size=16 << 20))
            self.call("blockdev-del", **{"node-name": "scratch"})
            self.call(
                "blockdev-add",
                **{"node-name": "state"},
                driver="qcow2",
                file=dict(driver="file", filename=path.name),
            )
        self.job(
            "snapshot-save" if save else "snapshot-load",
            tag="clean",
            vmstate="state",
            devices=["state"],
        )
        self.call("blockdev-del", **{"node-name": "state"})
        assert self.call("query-status")["running"] is False

    def inventory(self, layered):
        nodes = self.call("query-named-block-nodes", flat=True)
        if layered:
            (node,) = nodes
            assert node["node-name"] == "runtime" and node["ro"] and not node["children"]
        else:
            assert not nodes


def verify(stream):
    nonce = secrets.token_hex(16)
    send(stream, op="probe", nonce=nonce)
    assert receive(stream) == dict(event="online", nonce=nonce)
    challenge = secrets.token_hex(16)
    send(
        stream,
        op="verify",
        nonce=nonce,
        challenge=challenge,
        seed=base64.b64encode(os.urandom(64)).decode(),
    )
    reply = receive(stream)
    assert reply["event"] == "verified" and reply["nonce"] == nonce
    assert reply["challenge"] == challenge and reply["fresh"] and reply["clean"]
    return reply["identity"], reply["sample"]


def run(exe, request, image, mode, baseline, negative=False):
    with tempfile.TemporaryDirectory(dir="/private/tmp") as name:
        slot = Path(name)
        slot.chmod(0o700)
        directory = slot / "vmm"
        directory.mkdir(mode=0o700)
        layer = image / "runtime.sqfs"
        if layer.exists():
            shutil.copyfile(layer, slot / "runtime.sqfs")
            (slot / "runtime.sqfs").chmod(0o400)
        req = dict(request, mode=mode)
        state = directory / "state.qcow2"
        if mode == "restore":
            req["state_sha256"] = digest(baseline)
            shutil.copyfile(baseline, state)
            state.chmod(0o600)
        lock = slot / "guarded.lock"
        lock.touch(mode=0o600, exist_ok=False)
        with lock.open("rb") as fd:
            if negative != "unlock":
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if negative == "restore":
                req["state_sha256"] = "0" * 64
            p = subprocess.Popen(
                [exe, "launch-v1", json.dumps(req)],
                stdin=fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={},
                cwd=directory,
            )
        try:
            if negative:
                out, err = p.communicate(timeout=5)
                assert p.returncode != 0 and not out and err
                assert list(directory.iterdir()) == ([state] if mode == "restore" else [])
                return
            assert select.select([p.stdout], [], [], 5)[0], "admission timed out"
            ack = p.stdout.readline(256)
            if not ack:
                raise RuntimeError(p.communicate(timeout=2)[1].decode())
            assert (
                ack.decode()
                == f"guarded-hvf/1 {p.pid} {req['policy_sha256']} {req['runtime_sha256']}\n"
            )
            with contextlib.ExitStack() as stack:
                guest = stack.enter_context(connect(directory / "guest.sock", p))
                qmp = stack.enter_context(connect(directory / "qmp.sock", p))
                with lock.open("rb") as fd:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        pass
                    else:
                        raise AssertionError("lifetime lock lost")
                monitor = Monitor(stack.enter_context(qmp.makefile("rwb", buffering=0)))
                channel = stack.enter_context(guest.makefile("rwb", buffering=0))
                if mode == "restore":
                    monitor.snapshot(False, state)
                    state.unlink()
                monitor.inventory(layer.exists())
                monitor.call("cont")
                if mode != "restore":
                    assert receive(channel) == dict(
                        event="ready", version=7, reconnect=True, runtime_layer=layer.exists()
                    )
                    send(channel, op="prepare", version=7)
                    assert receive(channel) == dict(event="prepared", version=7)
                if mode == "capture":
                    assert not select.select([guest], [], [], 0.05)[0]
                    monitor.call("stop")
                    monitor.snapshot(True, state)
                    monitor.inventory(layer.exists())
                    shutil.copyfile(state, baseline)
                    baseline.chmod(0o400)
                    state.unlink()
                    monitor.call("cont")
                identity = verify(channel)
                monitor.call("quit")
                assert p.wait(timeout=5) == 0
            with lock.open("rb") as fd:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(mode, "ok")
            return identity
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=5)
            p.stdout.close()
            p.stderr.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--backend", default=Path("target/release/guarded-hvf"), type=Path)
    parser.add_argument("--qemu", default=shutil.which("qemu-system-aarch64"), type=Path)
    args = parser.parse_args()
    if not __debug__ or not args.qemu:
        parser.error("enable assertions and supply --qemu")
    exe, qemu, image = args.backend.resolve(), args.qemu.resolve(), args.image.resolve()
    report = json.loads(subprocess.check_output([exe, "check-v1", qemu], timeout=10, env={}))
    assert report["protocol"] == 1 and report["probes_passed"] is True
    assert report["qemu_sha256"] == digest(qemu)
    req = {k: report[k] for k in ("qemu_sha256", "runtime_sha256", "policy_sha256")}
    req.update(
        qemu=str(qemu),
        guest=str(image),
        kernel_sha256=digest(image / "kernel"),
        initrd_sha256=digest(image / "initrd.gz"),
        vcpus=1,
        memory_mib=512,
    )
    if (image / "runtime.sqfs").exists():
        req["layer_sha256"] = digest(image / "runtime.sqfs")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        baseline = Path(tmp) / "baseline.qcow2"
        for key in [k for k in req if k.endswith("_sha256")]:
            run(exe, dict(req, **{key: "0" * 64}), image, "fresh", baseline, True)
        run(exe, req, image, "fresh", baseline, "unlock")
        print("pin and lock rejection ok")
        fresh = run(exe, req, image, "fresh", baseline)
        before = run(exe, req, image, "capture", baseline)
        seal = digest(baseline)
        run(exe, req, image, "restore", baseline, "restore")
        after = run(exe, req, image, "restore", baseline)
        assert digest(baseline) == seal
        assert all(len(set(field)) == 3 for field in zip(fresh, before, after, strict=True))
        print("snapshot identity and entropy rotation ok")


if __name__ == "__main__":
    main()
