import argparse, os, pathlib, sys, pathlib, json
from collections.abc import Iterable
import pefile

MACHINE_X86  = 0x014c
MACHINE_X64  = 0x8664
MACHINE_ARM64= 0xaa64

# -----------------------
# Helper functions 
# -----------------------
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
    raise FileNotFoundError(f"Not found: {dll_name}")

def write_out(data: bytes, args: argparse.Namespace):
    if args.out is None:
        return
    is_file_like = hasattr(args.out, "write") and callable(args.out.write)
    if is_file_like:
        args.out.write(data.decode("utf-8"))
    else:
        with open(args.out, "wb") as f:
            f.write(data)

def write_c_hex(number_like: int|str, args: argparse.Namespace):
    if isinstance(number_like, str):
        number_like = int(number_like, 0)
    out = f"0x{number_like:X}"
    write_out(out.encode("utf-8"), args)

def write_serialized(obj, args: argparse.Namespace):
    format = args.format if args.format in ['kvp', 'json-pretty', 'json'] else None
    if format is None:
        raise ValueError(f"Invalid format: {args.format}")
    
    def sanitize_obj(o):
        if isinstance(o, pefile.Structure):
            return o.dump_dict()
        if isinstance(o, pefile.DataContainer):
            return sanitize_obj(o.__dict__)
        if isinstance(o, list):
            return [sanitize_obj(i) for i in o]
        if isinstance(o, dict):
            return {k: sanitize_obj(v) for k, v in o.items()}
        if isinstance(o, pefile.PE):
            return '<PE object: 0x%X>' % (o.__hash__())
        if isinstance(o, bytes):
            try:
                return o.decode("utf-8", errors='replace')
            except UnicodeDecodeError:
                return '<bytes: 0x%X>' % (o.__hash__())
        return o
    
    def format_kvp(o) -> str:
        kvp_obj = json.loads(json.dumps(sanitize_obj(o), default=str))
        if kvp_obj is None:
            raise ValueError("Cannot convert object to key-value pairs")
        return '\n'.join(f"{k}={v}" for k, v in kvp_obj.items())
    
    def format_json(o, pretty: bool = True) -> str:
        o = sanitize_obj(o)
        if pretty:
            return json.dumps(o, indent=2)
        return json.dumps(o)
    
    if format == 'kvp':
        out = format_kvp(obj)
    elif format == 'json-pretty':
        out = format_json(obj, pretty=True)
    else: # json
        out = format_json(obj, pretty=False)
    
    write_out(out.encode("utf-8"), args)

# -----------------------
# Commands
# -----------------------
def get_image_size(args: argparse.Namespace) -> int:
    path = find_dll(args.dll, args.arch)
    pe = pefile.PE(path)
    size_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
    sec_align  = int(pe.OPTIONAL_HEADER.SectionAlignment) if pe.OPTIONAL_HEADER.SectionAlignment else 0x1000
    align = max(0x1000, args.align or sec_align)
    out = align_up(size_image, align)
    write_c_hex(out, args)
    return 0

def get_data_dir_info(args: argparse.Namespace) -> int:
    path = find_dll(args.dll, args.arch)
    pe = pefile.PE(path)
    dir = args.dir.lower()
    is_index = True if hasattr(dir, "isdigit") and dir.isdigit() else False
    if not is_index:
        dir_index = pefile.DIRECTORY_ENTRY.get(dir.upper(), None)
        if dir_index is None:
            raise ValueError(f"Invalid directory name: {dir}")
    else:
        dir_index = int(dir)

    image_dir = pe.OPTIONAL_HEADER.DataDirectory[dir_index]
    fields = {
        'va': image_dir.VirtualAddress,
        'size': image_dir.Size,
    }
    value = fields.get(args.field.lower(), None)
    write_c_hex(value, args)
    return 0

def get_image_directory(args: argparse.Namespace) -> int:
    path = find_dll(args.dll, args.arch)
    pe = pefile.PE(path)

    dir = args.dir.upper().strip()
    is_index = True if hasattr(dir, "isdigit") and dir.isdigit() else False
    if not is_index:
        dir_index = pefile.DIRECTORY_ENTRY.get(dir, None)
        if dir_index is None:
            raise ValueError(f"Invalid directory name: {dir}")
    else:
        dir_index = int(dir)

    entry: pefile.Structure = pe.OPTIONAL_HEADER.DATA_DIRECTORY[dir_index]
    image_dir = getattr(pe, entry.name.removeprefix("IMAGE_"))
    write_serialized(image_dir, args)
    return 0

# Main entry point
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll", type=str, help="Path to the DLL or just its name (e.g. kernel32.dll)")
    ap.add_argument("--arch", choices=["x86", "x64", "arm64"], required=True)
    ap.add_argument(
        "-o", "--out",
        type=argparse.FileType("wb"),
        help="Output file path (default: stdout)",
        default=sys.stdout,
        metavar="FILE",
        required=False
    )

    subparser = ap.add_subparsers(dest="commands", required=True)
    
    sp_size = subparser.add_parser("size", help="Get aligned SizeOfImage of the DLL")
    sp_size.add_argument("--align", type=int, default=0)  # 0 => PE SectionAlignment (min. 0x1000)
    sp_size.set_defaults(handler=get_image_size)

    image_directories_choices = [key for key in pefile.DIRECTORY_ENTRY.keys() if isinstance(key, str)]
    image_directories_choices = image_directories_choices + [str(i) for i in range(len(image_directories_choices))]

    img_dir_info = subparser.add_parser("datadir", help="Get information about a specific IMAGE_DIRECTORY entry")
    img_dir_info.add_argument("--dir", type=str, help="Directory name or index", choices=image_directories_choices)
    img_dir_info.add_argument("--field", choices=["va", "size"], help="Field to retrieve")
    img_dir_info.set_defaults(handler=get_data_dir_info)

    img_dir = subparser.add_parser("imgdir", help="Get the IMAGE_DIRECTORY entry")
    img_dir.add_argument("--dir", type=str, help="Directory name or index", choices=image_directories_choices)
    img_dir.add_argument("--format", type=str, choices=["kvp", "json-pretty", "json"], default="json", help="Output format (default: json-pretty)")
    img_dir.set_defaults(handler=get_image_directory)

    args = ap.parse_args()

    return args.handler(args)

if __name__ == "__main__":
    sys.exit(main())
