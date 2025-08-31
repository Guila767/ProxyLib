import argparse
import json
import os
from io import StringIO
from pathlib import Path
from typing import NamedTuple, Optional, List

import pefile

# ---------------------------
# Modelos
# ---------------------------

class ExportEntry(NamedTuple):
    name: Optional[str]     # None => export somente por ordinal
    ordinal: int
    rva: Optional[int]      # None se for forwarder
    forwarder: Optional[str]
    is_code: bool           # heurística (seção não-executável)

# ---------------------------
# Utilidades PE
# ---------------------------

MACHINE_X86  = 0x014c
MACHINE_X64  = 0x8664
MACHINE_ARM64= 0xaa64

def get_machine(pe: pefile.PE) -> str:
    m = pe.FILE_HEADER.Machine
    if m == MACHINE_X64: return "x64"
    if m == MACHINE_X86: return "x86"
    if m == MACHINE_ARM64: return "arm64"
    return f"unknown(0x{m:04x})"

def get_known_dll(dll_name: str) -> Optional[Path]:
    system32 = Path(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"))
    dll_path = system32 / dll_name
    if dll_path.exists():
        return dll_path
    return None

def rva_is_exec(pe: pefile.PE, rva: int) -> bool:
    sec = pe.get_section_by_rva(rva)
    if not sec:
        return False
    chars = sec.Characteristics
    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    return (chars & IMAGE_SCN_MEM_EXECUTE) != 0

def read_exports(pe: pefile.PE) -> List[ExportEntry]:
    out: List[ExportEntry] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return out
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        name = sym.name.decode("utf-8", errors="replace") if sym.name else None
        ordv = int(sym.ordinal)
        if getattr(sym, "forwarder", None):
            fwd = sym.forwarder.decode("utf-8", errors="replace")
            out.append(ExportEntry(name, ordv, None, fwd, False))
        else:
            rva = int(sym.address)
            execflag = rva_is_exec(pe, rva)
            out.append(ExportEntry(name, ordv, rva, None, execflag))
    return out

# ---------------------------
# CodeWriter simples
# ---------------------------

class CodeWriter:
    def __init__(self, indent_unit="\t", newline="\n", strip_trailing_ws=True):
        self._buf = StringIO()
        self._indent_unit = indent_unit
        self._newline = newline
        self._strip_ws = strip_trailing_ws
        self._level = 0

    def _indent_str(self, extra=0) -> str:
        return self._indent_unit * max(0, self._level + extra)

    def write(self, s: str):
        self._buf.write(s)

    def write_line(self, s: str = ""):
        if self._strip_ws:
            s = s.rstrip()
        self._buf.write(self._indent_str())
        self._buf.write(s)
        self._buf.write(self._newline)

    # alias com o nome que você pediu
    def write_line_ident(self, s: str = ""):
        return self.write_line_indent(s)

    def write_line_indent(self, s: str = ""):
        if self._strip_ws:
            s = s.rstrip()
        self._buf.write(self._indent_str(extra=1))
        self._buf.write(s)
        self._buf.write(self._newline)

    def blank_line(self):
        self._buf.write(self._newline)

    def indent(self, levels: int = 1):
        self._level += levels

    def dedent(self, levels: int = 1):
        self._level = max(0, self._level - levels)

    def __enter__(self):
        self.indent()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.dedent()

    def to_string(self) -> str:
        return self._buf.getvalue()

    def save(self, path: str | Path):
        text = self.to_string()
        lines = text.splitlines()
        text_nl = self._newline.join(lines) + self._newline
        Path(path).write_text(text_nl, encoding="utf-8")

# ---------------------------
# Emissão (.def e .asm)
# ---------------------------

def sanitize_internal(sym: str) -> str:
    out = []
    for ch in sym:
        if ch.isalnum() or ch == "_":
            out.append(ch)
        else:
            out.append("_")
    return "".join(out)

def masm_hex(v: int) -> str:
    s = f"{v:X}h"
    if s[0] in "ABCDEF":
        s = "0" + s
    return s

def emit_def(path: Path, libname: str, entries: List[ExportEntry], internal_sym_for: dict[tuple[Optional[str], int], str]) -> None:
    cw = CodeWriter(indent_unit="\t", newline="\n")
    cw.write_line(f"LIBRARY {libname}")
    cw.write_line("EXPORTS")
    for e in sorted(entries, key=lambda x: x.ordinal):
        if e.forwarder:
            # melhor: forwarder direto no .def (não precisa de thunk nem import lib)
            if e.name:
                cw.write_line(f"\t{e.name}={e.forwarder} @{int(e.ordinal)}")
            else:
                # NONAME + forwarder é raro; se quiser suportar, remova o nome
                cw.write_line(f"\t{internal_sym_for.get((e.name, e.ordinal), f'@{int(e.ordinal)}')}={e.forwarder} @{int(e.ordinal)}")
            continue

        if not e.is_code:
            # pula dados (sem exportar)
            continue

        key = (e.name, e.ordinal)
        sym = internal_sym_for[key]
        if e.name:
            cw.write_line(f"\t{e.name}={sym} @{int(e.ordinal)}")
        else:
            cw.write_line(f"\t{sym} @{int(e.ordinal)} NONAME")
    cw.save(path)

def emit_asm_thunks_x64(path: Path, blob_symbol: str,
                        new_rvas: dict[tuple[Optional[str], int], int],
                        internal_sym_for: dict[tuple[Optional[str], int], str]) -> None:
    cw = CodeWriter(indent_unit="\t", newline="\n")
    cw.write_line("OPTION PROLOGUE:NONE")
    cw.write_line("OPTION EPILOGUE:NONE")
    cw.blank_line()
    cw.write_line(f"EXTERN {blob_symbol}:BYTE")
    cw.blank_line()
    cw.write_line(".code")
    for key, rva in sorted(new_rvas.items(), key=lambda kv: kv[0][1]):
        label = internal_sym_for[key]
        cw.write_line(f"PUBLIC {label}")
        cw.write_line(f"{label} PROC")
        with cw:
            cw.write_line(f"lea     rax, {blob_symbol}")
            cw.write_line(f"add     rax, {masm_hex(rva)}")
            cw.write_line(f"jmp     rax")
        cw.write_line(f"{label} ENDP")
        cw.blank_line()
    cw.write_line("END")
    cw.save(path)

def emit_asm_thunks_x86(path: Path, blob_symbol: str,
                        new_rvas: dict[tuple[Optional[str], int], int],
                        internal_sym_for: dict[tuple[Optional[str], int], str]) -> None:
    cw = CodeWriter(indent_unit="\t", newline="\n")
    cw.write_line("OPTION PROLOGUE:NONE")
    cw.write_line("OPTION EPILOGUE:NONE")
    cw.write_line(".386")
    cw.write_line(".model flat, stdcall")
    cw.blank_line()
    cw.write_line(f"EXTERN {blob_symbol}:BYTE")
    cw.blank_line()
    cw.write_line(".code")
    for key, rva in sorted(new_rvas.items(), key=lambda kv: kv[0][1]):
        label = internal_sym_for[key]
        cw.write_line(f"PUBLIC {label}")
        cw.write_line(f"{label} PROC")
        with cw:
            cw.write_line(f"mov     eax, OFFSET {blob_symbol}")
            cw.write_line(f"add     eax, {hex(rva)}")
            cw.write_line(f"jmp     eax")
        cw.write_line(f"{label} ENDP")
        cw.blank_line()
    cw.write_line("END")
    cw.save(path)

# ---------------------------
# Pipeline
# ---------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Gera .def e stubs referenciando um símbolo de blob (sem stage-1).")
    ap.add_argument("--debug", action="store_true", help="Wait for debugger")
    ap.add_argument("source_dll", help="DLL de origem (ex: version.dll ou caminho absoluto).")
    ap.add_argument("out_def", help="Caminho do .def a ser gerado.")
    ap.add_argument("--out-asm", required=True, help="Caminho do .asm (stubs) a ser gerado.")
    ap.add_argument("--out-json", default=None, help="(Opcional) Dump JSON do mapa de RVAs.")
    ap.add_argument("--libname", default=None, help="Nome de biblioteca no .def (padrão: nome base do source_dll).")
    ap.add_argument("--blob-symbol", default="g_reflect_blob", help="Símbolo do blob na DLL proxy (default: g_reflect_blob).")
    args = ap.parse_args(argv)

    if args.debug:
        import debugpy
        debugpy.listen(5678)
        debugpy.wait_for_client()
        breakpoint()
    
    source_dll = Path(args.source_dll)
    if not source_dll.is_absolute() and source_dll.exists() is False:
        source_dll = get_known_dll(args.source_dll)
    if not source_dll or not source_dll.exists():
        raise FileNotFoundError(f"Não foi possível encontrar a DLL de origem: {args.source_dll}")
    src_pe = pefile.PE(source_dll)
    machine = get_machine(src_pe)
    exports = read_exports(src_pe)

    # Filtra e monta mapas
    final_exports: List[ExportEntry] = []
    new_rvas: dict[tuple[Optional[str], int], int] = {}
    internal_sym_for: dict[tuple[Optional[str], int], str] = {}

    for e in exports:
        # Forwarders serão emitidos direto no .def
        if e.forwarder:
            final_exports.append(e)
            continue
        if e.rva is None:
            continue
        if not e.is_code:
            # não gerar stub p/ dados
            continue

        final_exports.append(e)
        key = (e.name, e.ordinal)
        new_rvas[key] = e.rva                   # agora usamos RVA da imagem fonte, sem somar seção
        base = f"thunk_ord_{e.ordinal}"
        if e.name:
            base = f"thunk_{e.ordinal}"
        internal_sym_for[key] = sanitize_internal(base)

    # Nome da LIB no .def
    if args.libname:
        libname = args.libname
    else:
        libname = Path(args.source_dll).stem

    # Emitir arquivos
    out_def = Path(args.out_def)
    out_asm = Path(args.out_asm)

    emit_def(out_def, libname, final_exports, internal_sym_for)

    if machine == "x64":
        emit_asm_thunks_x64(out_asm, args.blob_symbol, new_rvas, internal_sym_for)
    elif machine == "x86":
        emit_asm_thunks_x86(out_asm, args.blob_symbol, new_rvas, internal_sym_for)
    else:
        raise SystemExit(f"Arquitetura {machine} ainda não suportada.")

    if args.out_json:
        j = {
            "machine": machine,
            "blob_symbol": args.blob_symbol,
            "source_dll": str(Path(args.source_dll).resolve()),
            "exports": [
                {
                    "name": e.name,
                    "ordinal": e.ordinal,
                    "is_forwarder": bool(e.forwarder),
                    "is_code": bool(e.is_code),
                    "src_rva": e.rva,
                    "internal": internal_sym_for.get((e.name, e.ordinal)),
                    "forwarder": e.forwarder,
                } for e in final_exports
            ]
        }
        Path(args.out_json).write_text(json.dumps(j, indent=2), encoding="utf-8")

    print(f"[gen_def] OK: {out_def} / {out_asm}")
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))