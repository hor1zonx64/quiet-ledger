#!/usr/bin/env python3
"""
bof_loader_stomp.py - minimal COFF/BOF loader for badnuts.x64.o

Usage:
  python bof_loader_stomp.py badnuts.x64.o z:<cmd> [z:<str>] [i:<uint32>] ...

Argument packing (custom, matches badnuts_bof.c):
  z:<text>  -> byte 'z' + ASCII text + NUL
  i:<num>   -> byte 'i' + 4-byte little-endian unsigned int
"""

import ctypes
import os
import struct
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
k32.VirtualProtect.restype = ctypes.c_int
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
k32.VirtualFree.restype = ctypes.c_int
k32.LoadLibraryA.argtypes = [ctypes.c_char_p]
k32.LoadLibraryA.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
k32.GetProcAddress.restype = ctypes.c_void_p

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_READ = 0x20

# Image relocation types
IMAGE_REL_AMD64_ABSOLUTE = 0x0000
IMAGE_REL_AMD64_ADDR64 = 0x0001
IMAGE_REL_AMD64_ADDR32 = 0x0002
IMAGE_REL_AMD64_ADDR32NB = 0x0003
IMAGE_REL_AMD64_REL32 = 0x0004
IMAGE_REL_AMD64_REL32_1 = 0x0005
IMAGE_REL_AMD64_REL32_2 = 0x0006
IMAGE_REL_AMD64_REL32_3 = 0x0007
IMAGE_REL_AMD64_REL32_4 = 0x0008
IMAGE_REL_AMD64_REL32_5 = 0x0009
IMAGE_REL_AMD64_SECTION = 0x000A
IMAGE_REL_AMD64_SECREL = 0x000B

_loaded_dlls = {}
_loaded_handles = []


def load_dll(name):
    key = name.lower()
    if key in _loaded_dlls:
        return _loaded_dlls[key]
    h = k32.LoadLibraryA(name.encode("ascii"))
    if not h:
        # try with .dll suffix
        if not key.endswith(".dll"):
            h = k32.LoadLibraryA((name + ".dll").encode("ascii"))
    if not h:
        return None
    _loaded_handles.append(h)
    _loaded_dlls[key] = h
    return h


def resolve_api(dll_name, func_name):
    h = load_dll(dll_name)
    if not h:
        return None
    addr = k32.GetProcAddress(ctypes.c_void_p(h), func_name.encode("ascii"))
    if not addr:
        return None
    return addr


class CStringTable:
    def __init__(self, data, base):
        self.data = data
        self.base = base

    def get(self, offset):
        start = self.base + offset
        end = self.data.find(b"\x00", start)
        if end < 0:
            end = len(self.data)
        return self.data[start:end].decode("ascii", "replace")


def load_bof(path, extra_stub_cells=4):
    data = open(path, "rb").read()
    if len(data) < 20:
        raise ValueError("file too small")

    machine, nsec, ts, psym, nsym, optsz, characteristics = struct.unpack_from("<HHIIIHH", data, 0)
    if machine != 0x8664:
        raise ValueError(f"not an x64 COFF object (machine=0x{machine:04x})")

    sec_off = 20 + optsz
    sections = []
    for i in range(nsec):
        (name8, vsize, vaddr, rawsize, rawptr, relocptr, lineptr,
         nreloc, nline, chars) = struct.unpack_from("<8sIIIIIIHHI", data, sec_off)
        sec_off += 40
        name = name8.rstrip(b"\x00").decode("ascii", "replace")
        sections.append({
            "index": i + 1, "name": name, "vsize": vsize, "rawsize": rawsize,
            "rawptr": rawptr, "relocptr": relocptr, "nreloc": nreloc,
            "chars": chars, "base": None,
        })

    # symbols
    strtab_base = psym + nsym * 18
    strtab = CStringTable(data, strtab_base)
    symbols = {}
    symbols_by_name = {}
    i = 0
    while i < nsym:
        name8, value, secnum, typ, sclass, naux = struct.unpack_from("<8sIhHBB", data, psym + i * 18)
        if name8[:4] == b"\x00\x00\x00\x00":
            name = strtab.get(struct.unpack_from("<I", name8, 4)[0])
        else:
            name = name8.rstrip(b"\x00").decode("ascii", "replace")
        sym = {"name": name, "value": value, "sec": secnum, "type": typ,
               "class": sclass, "addr": None, "idx": i}
        symbols[i] = sym
        if name:
            symbols_by_name.setdefault(name, sym)
        i += 1 + naux

    # layout in one RWX allocation: each section aligned 16, plus stub cells at end
    offset = 0
    for s in sections:
        size = max(s["rawsize"], s["vsize"], 1)
        offset = (offset + 15) & ~15
        s["offset"] = offset
        offset += size
    stub_offset = (offset + 15) & ~15
    imp_names = sorted({s["name"] for s in symbols.values()
                        if s["sec"] == 0 and s["name"].startswith("__imp_")})
    imp_offset = stub_offset + 16 * extra_stub_cells
    total_size = imp_offset + 8 * len(imp_names)

    base = k32.VirtualAlloc(None, total_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not base:
        raise OSError(f"VirtualAlloc failed: {ctypes.get_last_error()}")

    for s in sections:
        s["base"] = base + s["offset"]
        if s["rawsize"] and s["rawptr"]:
            chunk = data[s["rawptr"]:s["rawptr"] + s["rawsize"]]
            ctypes.memmove(ctypes.c_void_p(s["base"]), chunk, len(chunk))

    # write a `ret` stub used for __chkstk
    chkstk_stub = base + stub_offset
    ctypes.memmove(ctypes.c_void_p(chkstk_stub), b"\xC3", 1)

    # pointer cells for __imp_<LIB>$<Func> symbols (indirect calls into DLLs)
    imp_cells = {}
    for idx, nm in enumerate(imp_names):
        imp_cells[nm] = base + imp_offset + idx * 8

    resolved_cache = {}

    def resolve_external(name):
        if name in resolved_cache:
            return resolved_cache[name]
        if "$" in name:
            lib, func = name.split("$", 1)
            addr = resolve_api(lib + ".dll", func)
            if addr is None:
                raise RuntimeError(f"cannot resolve {name}")
            resolved_cache[name] = addr
            return addr
        # plain CRT-ish symbols -> try ntdll, msvcrt, kernel32, advapi32
        for dll in ("ntdll.dll", "msvcrt.dll", "kernel32.dll", "advapi32.dll", "ucrtbase.dll"):
            addr = resolve_api(dll, name)
            if addr is not None:
                resolved_cache[name] = addr
                return addr
        raise RuntimeError(f"cannot resolve external symbol '{name}'")

    # defined symbols first
    defined_by_name = {}
    for sym in symbols.values():
        if sym["sec"] > 0:
            sec = sections[sym["sec"] - 1]
            sym["addr"] = sec["base"] + sym["value"]
            if sym["name"] and sym["name"] not in defined_by_name:
                defined_by_name[sym["name"]] = sym["addr"]
        elif sym["sec"] == -1:  # absolute
            sym["addr"] = sym["value"]
            if sym["name"]:
                defined_by_name.setdefault(sym["name"], sym["addr"])

    # undefined/external symbols
    for sym in symbols.values():
        if sym["sec"] != 0 or not sym["name"]:
            continue
        nm = sym["name"]
        if nm in ("__chkstk", "_chkstk"):
            sym["addr"] = chkstk_stub
        elif nm in defined_by_name:
            sym["addr"] = defined_by_name[nm]
        elif nm.startswith("__imp_"):
            cell = imp_cells[nm]
            addr = resolve_external(nm[6:])
            ctypes.memmove(ctypes.c_void_p(cell), struct.pack("<Q", addr), 8)
            sym["addr"] = cell
        else:
            sym["addr"] = resolve_external(nm)

    # apply relocations
    for s in sections:
        if not s["nreloc"]:
            continue
        for j in range(s["nreloc"]):
            va, symidx, rtype = struct.unpack_from("<IIH", data, s["relocptr"] + j * 10)
            loc = s["base"] + va
            sym = symbols[symidx]
            target = sym["addr"]
            if target is None:
                raise RuntimeError(f"unresolved relocation symbol '{sym['name']}'")
            if rtype == IMAGE_REL_AMD64_ABSOLUTE:
                continue
            elif rtype == IMAGE_REL_AMD64_REL32:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 4) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_REL32_1:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 5) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_REL32_2:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 6) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_REL32_3:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 7) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_REL32_4:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 8) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_REL32_5:
                old = struct.unpack("<i", ctypes.string_at(loc, 4))[0]
                new = (target - (loc + 9) + old) & 0xFFFFFFFF
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", new), 4)
            elif rtype == IMAGE_REL_AMD64_ADDR64:
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<Q", target), 8)
            elif rtype == IMAGE_REL_AMD64_ADDR32:
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", target & 0xFFFFFFFF), 4)
            elif rtype == IMAGE_REL_AMD64_ADDR32NB:
                ctypes.memmove(ctypes.c_void_p(loc), struct.pack("<I", (target - base) & 0xFFFFFFFF), 4)
            else:
                raise RuntimeError(f"unsupported relocation type 0x{rtype:x} in section {s['name']}")

    go_sym = symbols_by_name.get("go")
    if not go_sym or not go_sym["addr"]:
        raise RuntimeError("entry symbol 'go' not found in BOF")
    return base, total_size, go_sym["addr"], sections


def pack_args(tokens):
    out = bytearray()
    for t in tokens:
        if t.startswith("z:"):
            val = t[2:]
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            out += b"z" + val.encode("ascii", "replace") + b"\x00"
        elif t.startswith("i:"):
            v = int(t[2:], 10) & 0xFFFFFFFF
            out += b"i" + struct.pack("<I", v)
        else:
            raise ValueError(f"bad argument '{t}' (use z:... or i:...)")
    return bytes(out)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    bof_path = sys.argv[1]
    tokens = sys.argv[2:]

    base, total_size, go_addr, sections = load_bof(bof_path)
    packed = pack_args(tokens)

    args_buf = ctypes.create_string_buffer(packed, len(packed))
    out_buf = ctypes.create_string_buffer(16384)

    fn_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    fn = fn_type(go_addr)
    fn(ctypes.addressof(args_buf), len(packed), ctypes.addressof(out_buf), len(out_buf))

    text = out_buf.value.decode("ascii", "replace")
    sys.stdout.write(text)
    if text and not text.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()

    # keep RWX mapping alive until process exit
    return 0


if __name__ == "__main__":
    sys.exit(main())
