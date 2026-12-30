#!/usr/bin/env python3
"""
Host driver for Signet's 4-gate machine-code constant-time audit:
  1. AArch64 (`aarch64-unknown-linux-gnu`) zero-`udiv`/`sdiv` disassembly gate
  2. x86-64 (`x86_64-unknown-linux-gnu`) zero-`div`/`idiv` disassembly gate
  3. BINSEC/Rel 0.11.2 (`binsec -sse -checkct` + Bitwuzla + `check secret erasure`)
  4. Valgrind 3.22 Memcheck (`ctgrind` dynamic secret-taint tracking)

Environment overrides:
  BLOOD             Blood 0.0.26 compiler binary (default: `blood` on PATH)
  DOCKER            Docker CLI binary (default: `docker` on PATH)
  CLANG             Clang compiler with x86-64 & AArch64 targets (default: `clang` on PATH)
  OBJDUMP           Disassembler supporting ELF x86-64 & AArch64 (default: `objdump` on PATH)
  SIGNET_CT_IMAGE   Verification container tag (default: `signet-ct-verify:amd64`)
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parent
ROOT = AUDIT_DIR.parents[1]

SECRET_NAMESPACE_RE = re.compile(
    r"signet[$.](ct|secret|Wipe|SecretBox|Tag|cipher|aead|mac|drbg|curve|rsa|pqc|hpke|kdf|hash|xof|encoding[$.](hex|base64|b64))"
)
ARM64_DIV_RE = re.compile(r"^\s*[0-9a-f]+:\s+(udiv|sdiv)\b")
X86_DIV_RE = re.compile(r"^\s*[0-9a-f]+:\s+(div|idiv|divb|divw|divl|divq|idivb|idivw|idivl|idivq)\b")
SYM_HEADER_RE = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:$")


def resolve_tool(env_key: str, default_name: str) -> str:
    configured = os.environ.get(env_key)
    if configured:
        return configured
    found = shutil.which(default_name)
    if not found:
        sys.exit(f"missing required tool '{default_name}' (set ${env_key} or add it to PATH)")
    return found


def run_checked(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, passthrough: bool = False) -> str:
    if passthrough:
        res = subprocess.run(cmd, check=False, cwd=cwd, env=env)
        if res.returncode != 0:
            sys.exit(res.returncode)
        return ""
    res = subprocess.run(cmd, check=False, cwd=cwd, env=env, text=True, capture_output=True)
    if res.returncode != 0:
        sys.stderr.write(f"command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}{res.stderr}")
        sys.exit(1)
    return res.stdout


def parse_manifest_cflags(manifest: Path) -> list[str]:
    for line in manifest.read_text().splitlines():
        if line.startswith("cflags: "):
            return [f for f in line[len("cflags: ") :].split() if not f.startswith("-Werror=frame-larger-than")]
    raise RuntimeError(f"missing cflags in {manifest}")


def compile_ir_shards(clang: str, ir_dir: Path, obj_dir: Path, extra_flags: list[str] | None = None) -> list[Path]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    cflags = parse_manifest_cflags(ir_dir / "MANIFEST.txt") + (extra_flags or [])
    objs: list[Path] = []
    for ll in sorted(ir_dir.glob("*.ll")):
        out_o = obj_dir / f"{ll.stem}.o"
        run_checked([clang, *cflags, "-c", str(ll), "-o", str(out_o)])
        objs.append(out_o)
    return objs


def verify_zero_div_disassembly(arch: str, disasm_text: str) -> None:
    div_re = ARM64_DIV_RE if arch == "arm64" else X86_DIV_RE
    in_secret_fn = False
    current_sym = ""
    scanned_fns = 0
    scanned_insns = 0
    violations: list[str] = []

    for line in disasm_text.splitlines():
        m = SYM_HEADER_RE.match(line.strip())
        if m:
            current_sym = m.group(1)
            in_secret_fn = bool(SECRET_NAMESPACE_RE.search(current_sym)) or current_sym.startswith("ct_signet_")
            if in_secret_fn:
                scanned_fns += 1
            continue
        if in_secret_fn:
            if ":" in line:
                scanned_insns += 1
            if div_re.match(line):
                violations.append(f"{current_sym}: {line.strip()}")

    if scanned_fns == 0 or scanned_insns == 0:
        raise RuntimeError(f"[{arch} div-gate] fail-closed: 0 secret functions scanned")
    if violations:
        for v in violations[:20]:
            sys.stderr.write(f"[{arch} div-gate VIOLATION] {v}\n")
        sys.exit(1)
    print(f"[PASS] Gate ({arch} zero-div disassembly): {scanned_fns} secret functions, {scanned_insns} instructions, 0 integer divs")


def ensure_docker_image(docker: str, image: str) -> None:
    probe = subprocess.run([docker, "image", "inspect", image], check=False, capture_output=True)
    if probe.returncode != 0:
        print(f"==> Building verification container {image} from tools/ct_audit/Dockerfile...")
        run_checked([docker, "build", "--platform", "linux/amd64", "-t", image, str(AUDIT_DIR)], passthrough=True)


def docker_exec(docker: str, image: str, work_dir: Path, subcommand: str, offline: bool = True) -> None:
    net_args = ["--network", "none"] if offline else []
    run_checked(
        [
            docker, "run", "--rm", *net_args, "--platform", "linux/amd64",
            "-v", f"{work_dir}:/work:rw",
            image,
            "python3", "/work/container_driver.py", subcommand,
        ],
        passthrough=True,
    )


def main() -> None:
    blood = resolve_tool("BLOOD", "blood")
    docker = resolve_tool("DOCKER", "docker")
    clang = resolve_tool("CLANG", "clang")
    objdump = resolve_tool("OBJDUMP", "objdump")
    image = os.environ.get("SIGNET_CT_IMAGE", "signet-ct-verify:amd64")
    default_tmp = "/tmp" if Path("/tmp").is_dir() else None
    tmp_root = os.environ.get("SIGNET_AUDIT_TMP") or default_tmp

    ensure_docker_image(docker, image)

    with tempfile.TemporaryDirectory(prefix="signet-ct-audit-", dir=tmp_root) as tmp:
        ws = Path(tmp)
        shutil.copytree(ROOT / "pkg", ws / "pkg")
        shutil.copytree(AUDIT_DIR / "binsec_harness", ws / "binsec_harness")
        shutil.copytree(AUDIT_DIR / "ctgrind_harness", ws / "ctgrind_harness")
        shutil.copy2(AUDIT_DIR / "ctgrind_shim.c", ws / "ctgrind_harness" / "ctgrind_shim.c")
        shutil.copy2(AUDIT_DIR / "targets.json", ws / "targets.json")
        shutil.copy2(AUDIT_DIR / "container_driver.py", ws / "container_driver.py")
        (ws / "workspace.blood").write_text(
            'Workspace {\n    members: ["pkg/signet", "binsec_harness", "ctgrind_harness"]\n    toolchain: "0.0.26"\n}\n'
        )

        print("==> [1/4] Emitting & compiling AArch64 release IR for udiv/sdiv gate...")
        run_checked(
            [blood, "build", "--release", "--target", "aarch64-unknown-linux-gnu", "--emit", "ir", "-o", str(ws / "ir-arm64"), "binsec_harness.main"],
            cwd=ws,
        )
        arm64_objs = compile_ir_shards(clang, ws / "ir-arm64", ws / "obj-arm64")
        arm64_disasm = run_checked([objdump, "-d", "--no-show-raw-insn", *[str(o) for o in arm64_objs]])
        verify_zero_div_disassembly("arm64", arm64_disasm)

        print("==> [2/4] Emitting & linking x86-64 release ELFs (binsec_harness & ctgrind_harness)...")
        run_checked(
            [blood, "build", "--release", "--target", "x86_64-unknown-linux-gnu", "--emit", "ir", "-o", str(ws / "ir-binsec"), "binsec_harness.main"],
            cwd=ws,
            env=dict(os.environ, BLOOD_CPU="x86-64", BLOOD_LTO="off"),
        )
        compile_ir_shards(clang, ws / "ir-binsec", ws / "obj-binsec", extra_flags=["-fno-plt"])

        run_checked(
            [blood, "build", "--release", "--target", "x86_64-unknown-linux-gnu", "--emit", "ir", "-o", str(ws / "ir-ctgrind"), "ctgrind_harness.main"],
            cwd=ws,
            env=dict(os.environ, BLOOD_CPU="x86-64-v3", BLOOD_LTO="off"),
        )
        compile_ir_shards(clang, ws / "ir-ctgrind", ws / "obj-ctgrind")

        docker_exec(docker, image, ws, "link")
        verify_zero_div_disassembly("x86_64", (ws / "x86_disasm.txt").read_text())

        print("==> [3/4] Running BINSEC/Rel 0.11.2 symbolic constant-time & secret-erasure checks...")
        docker_exec(docker, image, ws, "binsec")

        print("==> [4/4] Running Valgrind 3.22 Memcheck ctgrind dynamic taint checks...")
        docker_exec(docker, image, ws, "ctgrind")

        print("\nALL 4 CONSTANT-TIME GATES PASSED.")


if __name__ == "__main__":
    main()
