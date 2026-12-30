#!/usr/bin/env python3
"""Container-side helper for linking x86-64 ELFs and running BINSEC/Rel and Valgrind ctgrind."""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
from pathlib import Path

WORK = Path("/work")
BINSEC_ELF = WORK / "binsec_harness.elf"
CTGRIND_ELF = WORK / "ctgrind_harness.elf"
FS_BASE = 0x20000000


def run_cmd(cmd: list[str]) -> str:
    res = subprocess.run(cmd, check=False, text=True, capture_output=True)
    if res.returncode != 0:
        sys.stderr.write(f"command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}{res.stderr}")
        sys.exit(1)
    return res.stdout


def link_binaries() -> None:
    binsec_objs = sorted(glob.glob(str(WORK / "obj-binsec" / "*.o")))
    run_cmd(["gcc", "-pie", "-Wl,--export-dynamic", *binsec_objs, "-lm", "-lpthread", "-ldl", "-o", str(BINSEC_ELF)])

    shim_c = WORK / "ctgrind_harness" / "ctgrind_shim.c"
    shim_o = WORK / "obj-ctgrind" / "ctgrind_shim.o"
    run_cmd(["gcc", "-O2", "-Wall", "-Wextra", "-c", str(shim_c), "-o", str(shim_o)])

    ctgrind_objs = sorted(glob.glob(str(WORK / "obj-ctgrind" / "*.o")))
    run_cmd(["gcc", "-pie", *ctgrind_objs, "-lm", "-lpthread", "-ldl", "-o", str(CTGRIND_ELF)])

    # Smoke-run the BINSEC harness and dump x86-64 disassembly for the host zero-div gate.
    run_cmd([str(BINSEC_ELF)])
    disasm = run_cmd(["objdump", "-d", "--no-show-raw-insn", str(CTGRIND_ELF)])
    (WORK / "x86_disasm.txt").write_text(disasm)


def plt_stub_dba(addr: str, sym: str) -> str | None:
    if sym == "memcpy":
        return (
            f"replace 0x{addr} (dst, src, n) by\n"
            "  i<64> := 0\n"
            "  while i < n do\n"
            "    @[dst + i] := @[src + i]\n"
            "    i := i + 1\n"
            "  end\n"
            "  return dst\n"
            "end"
        )
    if sym == "memset":
        return (
            f"replace 0x{addr} (dst, val, n) by\n"
            "  i<64> := 0\n"
            "  while i < n do\n"
            "    @[dst + i] := val{7..0}\n"
            "    i := i + 1\n"
            "  end\n"
            "  return dst\n"
            "end"
        )
    if sym == "memmove":
        return (
            f"replace 0x{addr} (dst, src, n) by\n"
            "  if dst >u src then\n"
            "    i<64> := n\n"
            "    while i >u 0 do\n"
            "      i := i - 1\n"
            "      @[dst + i] := @[src + i]\n"
            "    end\n"
            "  else\n"
            "    i<64> := 0\n"
            "    while i <u n do\n"
            "      @[dst + i] := @[src + i]\n"
            "      i := i + 1\n"
            "    end\n"
            "  end\n"
            "  return dst\n"
            "end"
        )
    return None


def build_elf_preamble(elf: Path) -> str:
    phdrs = run_cmd(["readelf", "-lW", str(elf)])
    shdrs = run_cmd(["readelf", "-SW", str(elf)])
    nms = run_cmd(["nm", "-nS", str(elf)])
    nm = run_cmd(["nm", "-n", str(elf)])
    plt = run_cmd(["objdump", "-d", "-j", ".plt", str(elf)]) if ".plt " in shdrs else ""

    lines = [
        "with concrete stack pointer",
        f"fs_base := 0x{FS_BASE:x}",
        f"@[0x{FS_BASE:x}, 8] := 0x{FS_BASE:x}",
    ]

    zero_span = 8192
    for line in phdrs.splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[0] == "TLS":
            vaddr, filesz, memsz = int(cols[2], 16), int(cols[4], 16), int(cols[5], 16)
            align = max(1, int(cols[7], 16))
            span = (memsz + align - 1) & ~(align - 1)
            zero_span = max(8192, (span + 4095) & ~4095)
            if filesz > 0:
                lines.append("load sections .tdata from file")
            lines.append(f"@[0x{FS_BASE - zero_span:x}, {zero_span}] := 0")
            if filesz > 0:
                lines.append(f"@[0x{FS_BASE - span:x}, {filesz}] := @[0x{vaddr:x}, {filesz}]")
            break
    else:
        lines.append(f"@[0x{FS_BASE - zero_span:x}, {zero_span}] := 0")

    if " .rodata " in shdrs:
        lines.append("load sections .rodata from file")

    # Latch runtime CPUID probes onto portable software paths for baseline x86-64 SSE2 analysis.
    for line in nms.splitlines():
        cols = line.split()
        if len(cols) == 4 and cols[3].startswith("__blood_cpuid_"):
            lines.append(f"@[0x{cols[0]}, 1] := 1")

    aborts: set[int] = set()
    trap_prefixes = ("__blood_trap_", "__blood_panic", "__blood_abort", "__blood_arena_alloc")
    for line in nm.splitlines():
        cols = line.split()
        if len(cols) == 3 and cols[1] in ("T", "t", "W", "w") and cols[2].startswith(trap_prefixes):
            aborts.add(int(cols[0], 16))

    for line in plt.splitlines():
        m = re.match(r"^\s*([0-9a-f]+)\s+<([^>@]+)(?:@[^>]*)?@plt>:$", line)
        if not m:
            continue
        addr, sym = m.group(1), m.group(2)
        stub = plt_stub_dba(addr, sym)
        if stub is not None:
            lines.append(stub)
        else:
            aborts.add(int(addr, 16))

    for addr_int in sorted(aborts):
        lines.append(f"abort at 0x{addr_int:x}")
    return "\n".join(lines)


def render_target_ini(preamble: str, target: dict) -> str:
    sym = target["symbol"]
    body = [preamble, f"starting from <{sym}>"]
    for reg, val in target["regs"].items():
        body.append(f"{reg} := {val}")
    for addr, size, expr in target["mem"]:
        body.append(f"@[{addr}, {size}] := {expr}")
    body.append(f"hook <{sym}> return with")
    if target.get("assert_rax_one"):
        body.append("  assert rax = 1")
    if target.get("check_erasure"):
        body.append("  check secret erasure")
    body.extend(["  halt", "end", "explore all", ""])
    return "\n".join(body)


def run_binsec() -> None:
    targets = json.loads((WORK / "targets.json").read_text())
    preamble = build_elf_preamble(BINSEC_ELF)
    ini_dir = WORK / "inis"
    ini_dir.mkdir(exist_ok=True)

    passed = 0
    for t in targets:
        name = t["name"]
        expected = t["expected"]
        ini_path = ini_dir / f"{name}.ini"
        toml_path = ini_dir / f"{name}.toml"
        ini_path.write_text(render_target_ini(preamble, t))

        cmd = [
            "binsec", "-sse", "-checkct",
            "-checkct-features", "control-flow,memory-access,dividend,divisor",
            "-sse-no-screen",
            "-smt-solver", "bitwuzla:native",
            "-smt-timeout", "60",
            "-sse-depth", "200000",
            "-sse-timeout", "90",
            "-sse-script", str(ini_path),
            "-checkct-stats-file", str(toml_path),
            str(BINSEC_ELF),
        ]
        res = subprocess.run(cmd, check=False, text=True, capture_output=True)
        combined = res.stdout + res.stderr
        if f"Program status is : {expected}" not in combined:
            sys.stderr.write(f"  [BINSEC FAIL] {name} (expected {expected})\n{combined}\n")
            sys.exit(1)
        print(f"  [BINSEC PASS] {name:<32} expected={expected:<8} verdict={expected}")
        passed += 1

    print(f"[PASS] Gate (BINSEC/Rel 0.11.2): {passed}/{len(targets)} targets matched expected verdicts")


def run_ctgrind() -> None:
    env = dict(os.environ, BLOOD_RT_NOCACHE="1", BLOOD_RT_SCRUB="1")
    vg_base = [
        "valgrind", "--command-line-only=yes", "--tool=memcheck",
        "--track-origins=yes", "--error-exitcode=42", str(CTGRIND_ELF),
    ]

    for neg in ("--selftest-branch", "--selftest-mem"):
        res = subprocess.run([*vg_base, neg], check=False, env=env, text=True, capture_output=True)
        if res.returncode != 42:
            sys.stderr.write(f"[CTGRIND FAIL] negative control {neg} exited {res.returncode} (expected 42)\n")
            sys.stderr.write(res.stdout + res.stderr)
            sys.exit(1)
        print(f"  [CTGRIND PASS] negative control {neg} caught taint (exit 42)")

    res = subprocess.run([*vg_base, "--all"], check=False, env=env, text=True, capture_output=True)
    combined = res.stdout + res.stderr
    if res.returncode != 0 or "ERROR SUMMARY: 0 errors from 0 contexts" not in combined:
        sys.stderr.write(combined)
        sys.exit(1)
    print("  ctgrind: PASS (all suites 0 Memcheck taint errors)")
    print("[PASS] Gate (Valgrind 3.22 ctgrind): 0 secret-taint errors across all Signet suites")


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "link":
        link_binaries()
    elif mode == "binsec":
        run_binsec()
    elif mode == "ctgrind":
        run_ctgrind()
    else:
        sys.exit(f"unknown container_driver mode: {mode}")


if __name__ == "__main__":
    main()
