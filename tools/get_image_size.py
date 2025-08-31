# -*- coding: utf-8 -*-
import argparse, os, pathlib, sys
import pefile

MACHINE_X86  = 0x014c
MACHINE_X64  = 0x8664
MACHINE_ARM64= 0xaa64

def align_up(x, a): return (x + a - 1) // a * a

def system_dir(arch: str) -> str:
    windir = os.environ.get("WINDIR", r"C:\Windows")
    if arch.lower() == "x86" and os.path.isdir(os.path.join(windir, "SysWOW64")):
        return os.path.join(windir, "SysWOW64")
    return os.path.join(windir, "System32")

def find_dll(dll_name: str, arch: str) -> str:
    p = pathlib.Path(dll_name)
    if p.is_file():
        return str(p.resolve())
    cand = pathlib.Path(system_dir(arch), dll_name)
    if cand.is_file():
        return str(cand)
    raise FileNotFoundError(f"Não encontrei: {dll_name}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll")
    ap.add_argument("--arch", choices=["x86","x64","arm64"], required=True)
    ap.add_argument("--align", type=int, default=0)  # 0 => usa SectionAlignment do PE (mín. 0x1000)
    args = ap.parse_args()

    path = find_dll(args.dll, args.arch)
    pe = pefile.PE(path)
    size_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
    sec_align  = int(pe.OPTIONAL_HEADER.SectionAlignment) if pe.OPTIONAL_HEADER.SectionAlignment else 0x1000
    align = max(0x1000, args.align or sec_align)

    out = align_up(size_image, align)
    # imprime em hexa (C literal)
    print(f"0x{out:X}")

if __name__ == "__main__":
    sys.exit(main())
