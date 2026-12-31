#!/usr/bin/env python3
"""Make the plain FalloutNV.exe that build_and_match.py compares against, from your own running copy of the game.

The Steam executable keeps its code section encrypted on disk. Once Steam has accepted your licence and the game is
running, the plain code is in the game's memory. This reads it from there and puts it into a copy of the file on disk;
every other section is stored plainly already and comes from the disk, since the running game changes its data.
It needs a licensed copy and a running Steam client. The result is for your own use: never share it.

usage (Python 3.10+, no packages):

  Windows, start the game, capture, close it:
    python tools/dump_image.py --exe "...\\Fallout New Vegas\\FalloutNV.exe" --out plain.exe
  Windows or Linux (Proton/Wine), from a game you started yourself:
    python3 tools/dump_image.py --exe .../FalloutNV.exe --out plain.exe --pid <process id>
  Any system, from a full memory dump (procdump -ma <pid>, or .dump /ma in WinDbg/cdb):
    python3 tools/dump_image.py --exe .../FalloutNV.exe --out plain.exe --dmp FalloutNV.dmp

--exe must be the same file the process was started from, unmodified, and the game must run without NVSE, which
patches the code in memory. On Linux, reading another process may need root or kernel.yama.ptrace_scope=0.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
APP_ID = '22380'
# FalloutNV.exe in Steam depot 22393, manifest 8227935753987096201 (the SHA-1 Steam's own manifest lists for it)
STEAM_SHA1 = 'd068f394521a67c6e74fe572f59bd1be71e855f3'
COOKIE = struct.pack('<I', 0xBB40E64E)      # default /GS cookie, named by __security_init_cookie


class Exe:
    """The few PE header fields needed here."""
    def __init__(self, data):
        self.data = data
        if data[:2] != b'MZ':
            raise SystemExit('--exe is not a Windows executable')
        self.pe = struct.unpack_from('<I', data, 0x3C)[0]
        if data[self.pe:self.pe + 4] != b'PE\0\0' or struct.unpack_from('<H', data, self.pe + 24)[0] != 0x10B:
            raise SystemExit('--exe is not a 32-bit Windows executable')
        self.count, self.stamp = struct.unpack_from('<HI', data, self.pe + 6)
        self.opt = self.pe + 24
        self.table = self.opt + struct.unpack_from('<H', data, self.pe + 20)[0]
        self.base, self.align = struct.unpack_from('<II', data, self.opt + 28)
        self.sections = []
        for i in range(self.count):
            at = self.table + 40 * i
            name = data[at:at + 8].rstrip(b'\0').decode('latin-1')
            self.sections.append((name, *struct.unpack_from('<IIII', data, at + 8)))   # vsize, rva, rawsize, raw

    def section(self, name):
        return next((s for s in self.sections if s[0] == name), None)


class WindowsProcess:
    def __init__(self, pid):
        import ctypes
        from ctypes import wintypes as w
        self.c, self.w = ctypes, w
        self.k = ctypes.WinDLL('kernel32', use_last_error=True)
        self.k.OpenProcess.restype = w.HANDLE
        self.k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.k.ReadProcessMemory.argtypes = [w.HANDLE, w.LPCVOID, w.LPVOID, ctypes.c_size_t,
                                             ctypes.POINTER(ctypes.c_size_t)]
        self.k.K32EnumProcessModulesEx.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, w.LPVOID, w.DWORD]
        self.k.K32GetModuleBaseNameW.argtypes = [w.HANDLE, w.HMODULE, w.LPWSTR, w.DWORD]
        self.h = self.k.OpenProcess(0x0410, False, pid)      # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        if not self.h:
            raise SystemExit('cannot open process %d: %s' % (pid, ctypes.WinError(ctypes.get_last_error())))

    def read(self, address, size):
        buf, got = self.c.create_string_buffer(size), self.c.c_size_t()
        if not self.k.ReadProcessMemory(self.h, address, buf, size, self.c.byref(got)) or got.value != size:
            return None
        return buf.raw

    def modules(self):
        handles, need = (self.w.HMODULE * 1024)(), self.w.DWORD()
        if not self.k.K32EnumProcessModulesEx(self.h, handles, self.c.sizeof(handles), self.c.byref(need), 3):
            return []
        names = []
        for h in handles[:min(1024, need.value // self.c.sizeof(self.w.HMODULE))]:
            buf = self.c.create_unicode_buffer(260)
            self.k.K32GetModuleBaseNameW(self.h, h, buf, 260)
            names.append(buf.value)
        return names


class LinuxProcess:
    def __init__(self, pid):
        self.root = Path('/proc/%d' % pid)
        try:
            self.mem = open(self.root / 'mem', 'rb', buffering=0)
        except OSError as e:
            raise SystemExit('cannot read process %d: %s (see --help about ptrace_scope)' % (pid, e))

    def read(self, address, size):
        out = b''
        try:
            while len(out) < size:
                part = os.pread(self.mem.fileno(), size - len(out), address + len(out))
                if not part:
                    return None
                out += part
        except OSError:
            return None
        return out

    def modules(self):
        lines = (self.root / 'maps').read_text(errors='replace').splitlines()
        return sorted({line.split(None, 5)[5].rsplit('/', 1)[-1] for line in lines if len(line.split(None, 5)) == 6})


class Minidump:
    def __init__(self, path):
        self.f = open(path, 'rb')
        magic, _, count, directory = struct.unpack('<4sIII', self.at(0, 16))
        if magic != b'MDMP':
            raise SystemExit('--dmp is not a Windows minidump')
        self.ranges, self.names = [], []
        for i in range(count):
            kind, _, rva = struct.unpack('<III', self.at(directory + 12 * i, 12))
            if kind == 9:                                   # Memory64ListStream
                n, where = struct.unpack('<QQ', self.at(rva, 16))
                for start, size in struct.iter_unpack('<QQ', self.at(rva + 16, 16 * n)):
                    self.ranges.append((start, size, where))
                    where += size
            elif kind == 4:                                 # ModuleListStream
                for j in range(struct.unpack('<I', self.at(rva, 4))[0]):
                    name = struct.unpack('<I', self.at(rva + 4 + 108 * j + 20, 4))[0]
                    length = struct.unpack('<I', self.at(name, 4))[0]
                    self.names.append(self.at(name + 4, length).decode('utf-16-le').rsplit('\\', 1)[-1])
        if not self.ranges:
            raise SystemExit('the dump holds no full memory; make it with procdump -ma or .dump /ma')

    def at(self, offset, size):
        self.f.seek(offset)
        data = self.f.read(size)
        if len(data) != size:
            raise SystemExit('the dump is truncated')
        return data

    def read(self, address, size):
        out = b''
        while len(out) < size:
            here = address + len(out)
            hit = next((r for r in self.ranges if r[0] <= here < r[0] + r[1]), None)
            if hit is None:
                return None
            start, length, where = hit
            out += self.at(where + here - start, min(size - len(out), start + length - here))
        return out

    def modules(self):
        return self.names


def probes_ok(code, start, probes):
    ok = 0
    for address, size, digest in probes:
        at = int(address, 16) - start
        ok += 0 <= at <= len(code) - size and hashlib.sha256(code[at:at + size]).hexdigest() == digest
    return ok


def entry_point(code, rva):
    """The C runtime's entry point is "call __security_init_cookie; jmp __tmainCRTStartup"."""
    found, at = [], code.find(b'\xE8')
    while at != -1 and at + 10 <= len(code):
        if code[at + 5] == 0xE9:
            init = at + 5 + struct.unpack_from('<i', code, at + 1)[0]
            main = at + 10 + struct.unpack_from('<i', code, at + 6)[0]
            if 0 <= init < len(code) and 0 <= main < len(code) and COOKIE in code[init:init + 0x40]:
                found.append(rva + at)
        at = code.find(b'\xE8', at + 1)
    if len(found) != 1:
        raise SystemExit('expected one entry point in the code, found %d' % len(found))
    return found[0]


def rebuild(exe, code):
    """The disk file with the plain code, the original entry point, and without the wrapper's last section."""
    _, _, rva, rawsize, raw = exe.section('.text')
    out = bytearray(exe.data)
    out[raw:raw + rawsize] = code
    struct.pack_into('<I', out, exe.opt + 16, entry_point(code, rva))
    if exe.sections[-1][0] == '.bind':
        _, _, bind_rva, _, bind_raw = exe.sections[-1]
        struct.pack_into('<H', out, exe.pe + 6, exe.count - 1)
        struct.pack_into('<I', out, exe.opt + 56, bind_rva)               # SizeOfImage
        header = exe.table + 40 * (exe.count - 1)
        out[header:header + 40] = bytes(40)
        del out[bind_raw:]                                               # and the signature behind it
    return bytes(out)


def capture(source, exe, probes, timeout, alive):
    """Wait until the code in memory is plain and has stopped changing."""
    _, _, rva, rawsize, _ = exe.section('.text')
    deadline, last, ok, seen = time.monotonic() + timeout, None, 0, False
    while True:
        head = source.read(exe.base, exe.pe + 12)
        if head and head[:2] == b'MZ' and struct.unpack_from('<I', head, exe.pe + 8)[0] == exe.stamp:
            seen = True
            code = source.read(exe.base + rva, rawsize)
            if code:
                ok = probes_ok(code, exe.base + rva, probes)
                if ok == len(probes) and (code == last or timeout == 0):
                    return code
                last = code
        if not alive():
            raise SystemExit('the game closed before its code was plain. Is Steam running and signed in? '
                             'Otherwise start the game from Steam and use --pid.')
        if time.monotonic() >= deadline:
            raise SystemExit('this executable is not at 0x%08x in there' % exe.base if not seen else
                             'the code is not the plain code of 1.4.0.525: %d of %d fingerprints match'
                             % (ok, len(probes)))
        time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--exe', required=True, type=Path, help='FalloutNV.exe as Steam installed it')
    ap.add_argument('--out', required=True, type=Path, help='where to write the plain executable')
    how = ap.add_mutually_exclusive_group()
    how.add_argument('--pid', type=int, help='read this running game')
    how.add_argument('--dmp', type=Path, help='read this full memory dump')
    ap.add_argument('--check', type=Path, default=ROOT / 'build/image_check.json',
                    help='fingerprints of the plain code (default build/image_check.json)')
    ap.add_argument('--timeout', type=float, default=60, help='seconds to wait for the plain code (default 60)')
    ap.add_argument('--other-exe', action='store_true', help="accept an --exe that is not Steam's known file")
    args = ap.parse_args()

    if args.out.exists():
        raise SystemExit('%s exists already' % args.out)
    if not args.check.is_file():
        raise SystemExit('%s not found; give --check' % args.check)
    probes = json.loads(args.check.read_text())['probes']
    exe = Exe(args.exe.read_bytes())
    text = exe.section('.text')
    if text is None:
        raise SystemExit('--exe has no .text section')
    if probes_ok(exe.data[text[4]:text[4] + text[3]], exe.base + text[2], probes) == len(probes):
        print('%s is plain already; use it as it is.' % args.exe)
        return

    if hashlib.sha1(exe.data).hexdigest() != STEAM_SHA1 and not args.other_exe:
        raise SystemExit('%s is not the file Steam distributes (the 4GB patch changes it, for one). Use the backup the '
                         'patch made, or "Verify integrity of game files" in Steam. If yours is another official '
                         'build, give --other-exe.' % args.exe)

    child = None
    try:
        if args.dmp:
            source, alive, args.timeout = Minidump(args.dmp), lambda: True, 0
        else:
            alive = lambda: True
            if args.pid is None:
                if sys.platform != 'win32':
                    raise SystemExit('start the game from Steam and give --pid, or give --dmp')
                env = dict(os.environ, SteamAppId=APP_ID, SteamGameId=APP_ID)
                child = subprocess.Popen([str(args.exe.resolve())], cwd=args.exe.resolve().parent, env=env)
                alive = lambda: child.poll() is None
            pid = args.pid if child is None else child.pid
            if sys.platform == 'win32':
                source = WindowsProcess(pid)
            elif sys.platform.startswith('linux'):
                source = LinuxProcess(pid)
            else:
                raise SystemExit('reading a running game works on Windows and Linux only; use --dmp')
        code = capture(source, exe, probes, args.timeout, alive)
        patched = [m for m in source.modules() if m.lower().startswith('nvse')]
        if patched:
            raise SystemExit('%s is loaded and patches the code; start the game without NVSE' % patched[0])
    finally:
        if child is not None and child.poll() is None:
            child.kill()
    data = rebuild(exe, code)
    args.out.write_bytes(data)
    print('%s: all %d fingerprints match\nSHA-256 %s' % (args.out, len(probes), hashlib.sha256(data).hexdigest()))


if __name__ == '__main__':
    main()
