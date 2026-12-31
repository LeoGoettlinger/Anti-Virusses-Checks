#!/usr/bin/env python3
"""
Runde 7: Kuros eigenen Bytecode ausfuehren statt nur zu lesen.

Enthaelt (a) die JDK-Ersatzschicht (Shims) fuer java.util.jar/zip, Collections,
Streams, JCE und (b) den Treiber, der Kuros Methoden im Mini-Interpreter
(analyse/mini_jvm.py) ausfuehrt.

Beispiele:
    python3 analyse/run7_execute.py --key        # Schluesselableitung vs. Python
    python3 analyse/run7_execute.py --pool       # AES-GCM-Stringpool entschluesseln
    python3 analyse/run7_execute.py --inventory  # Inventar-Digest berechnen
"""
import sys, os, zipfile, hashlib, struct, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mini_jvm as jvm
from mini_jvm import JObj, JArray

# ---------------------------------------------------------------- Shims
class JFunc:
    """Aufrufbares Lambda (LambdaMetafactory)."""
    def __init__(self, vm, cls, name, desc):
        self.vm, self.cls, self.name, self.desc = vm, cls, name, desc
    def __call__(self, *a):
        return self.vm.call(self.cls, self.name, self.desc, list(a), 'static')

class JComparator:
    def __init__(self, keyfn): self.keyfn = keyfn
    def sort(self, items): return sorted(items, key=self.keyfn)

class JStream:
    def __init__(self, items): self.items = list(items)
    def sorted(self, cmp=None):
        return JStream(cmp.sort(self.items) if cmp else sorted(self.items))
    def toList(self): return list(self.items)

class JarEntryObj:
    def __init__(self, name, size, isdir):
        self.fields = {'name': name, 'size': size, 'isdir': isdir}

_orig = jvm.shim
JAR = {}

def shim(vm, cls, name, desc):
    if cls == 'java/util/jar/JarFile':
        def _ensure(this):
            if 'entries' not in this.fields:
                z = JAR[this.fields['path']]
                this.fields['zip'] = z
                this.fields['entries'] = [JarEntryObj(i.filename, i.file_size, i.is_dir())
                                          for i in z.infolist()]
            return this.fields['entries']
        if name == '<init>':
            def f(this, file, verify):
                this.fields['path'] = file.fields['path']; return None
            return f
        if name == 'size': return lambda this: len(_ensure(this))
        if name == 'stream': return lambda this: JStream(_ensure(this))
        if name == 'version': return lambda this: 0
        if name == 'close': return lambda this: None
        if name == 'getInputStream':
            def f(this, entry):
                _ensure(this)
                o = JObj('java/io/InputStream')
                o.fields['data'] = this.fields['zip'].read(entry.fields['name'])
                o.fields['pos'] = 0
                return o
            return f
    if cls in ('java/util/jar/JarEntry', 'java/util/zip/ZipEntry'):
        if name == 'getName': return lambda e: e.fields['name']
        if name == 'isDirectory': return lambda e: e.fields['isdir']
        if name == 'getSize': return lambda e: e.fields['size']
    if cls == 'java/io/File':
        if name == '<init>':
            def f(this, path):
                this.fields['path'] = path; return None
            return f
    if cls == 'java/util/HashSet':
        if name == '<init>':
            def f(this):
                this.fields['set'] = set(); return None
            return f
        if name == 'add':
            def f(this, v):
                s = this.fields['set']
                if v in s:
                    return 0
                s.add(v); return 1
            return f
    if cls == 'java/util/Comparator' and name == 'comparing':
        return lambda fn: JComparator(fn)
    if cls == 'java/util/stream/Stream':
        def _it(x):
            return x.items if isinstance(x, JStream) else list(x)
        if name == 'sorted':
            return lambda this, cmp=None: JStream(cmp.sort(_it(this)) if cmp else sorted(_it(this)))
        if name == 'toList': return lambda this: _it(this)
        if name == 'anyMatch': return lambda this, p: any(p(x) for x in _it(this))
        if name == 'count': return lambda this: len(_it(this))
    if cls == 'java/lang/Math' and name == 'min':
        return lambda a, b: min(a, b)
    if cls == 'java/util/Objects' and name == 'requireNonNull':
        return lambda o: o
    return _orig(vm, cls, name, desc)

jvm.shim = shim

# ---------------------------------------------------------------- Treiber
KURO_JAR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'Kuro-26.3-1.0.1.jar')
UNPACK   = '/tmp/scan/kuro'

def new_vm():
    vm = jvm.VM()
    vm.cp_root = UNPACK
    return vm

def digest_jar(path):
    JAR.clear(); JAR[path] = zipfile.ZipFile(path)
    vm = new_vm()
    vm.load(os.path.join(UNPACK, 'kb/a/k8be82c14ddbe077d.class'))
    jf = JObj('java/util/jar/JarFile'); jf.fields['path'] = path
    r = vm.invoke('kb/a/k8be82c14ddbe077d', 'k397de2573f2674d3',
                  '(Ljava/util/jar/JarFile;)Ljava/lang/String;', jf)
    return r, vm.calls

def digest_python(path, skip='META-INF/kuroplus-bootstrap-integrity.json'):
    z = zipfile.ZipFile(path)
    names = sorted(n for n in z.namelist() if not n.endswith('/') and n != skip)
    md = hashlib.sha256()
    for n in names:
        md.update(n.encode('ascii')); md.update(b'\x00')
        md.update(hashlib.sha256(z.read(n)).digest())
    return md.hexdigest(), len(names)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jar', default=KURO_JAR)
    ap.add_argument('--key', action='store_true')
    ap.add_argument('--pool', action='store_true')
    ap.add_argument('--inventory', action='store_true')
    a = ap.parse_args()

    SALT = "5eac78035ec7294f7874e84f3f48fb9a2b6938ba2114c0dab48c05b8a885773a"

    if a.key:
        caller = "kb.a.k6de1c80457b3a640:" + hashlib.sha256(
            open(os.path.join(UNPACK, 'kb/a/k6de1c80457b3a640.class'), 'rb').read()).hexdigest()
        tag = f"stripe/0/{caller}"
        vm = new_vm(); vm.load(os.path.join(UNPACK, 'kb/k60a3d3c50898dd99.class'))
        got = bytes(vm.invoke('kb/k60a3d3c50898dd99', 'kf12a79bada5f0806',
                              '(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[B',
                              'key', SALT, tag).data)
        exp = hashlib.sha256(("key\0" + SALT + "\0" + tag).encode()).digest()
        print("Schluessel (Kuro-Bytecode):", got.hex())
        print("Schluessel (Python)       :", exp.hex())
        print("IDENTISCH:", got == exp, f"| {vm.calls} Interpreter-Aufrufe")

    if a.pool:
        caller = "kb.a.k6de1c80457b3a640:" + hashlib.sha256(
            open(os.path.join(UNPACK, 'kb/a/k6de1c80457b3a640.class'), 'rb').read()).hexdigest()
        fn = hashlib.sha256(("path\0" + SALT + "\0" + caller).encode()).hexdigest() + ".bin"
        data = open(os.path.join(UNPACK, 'META-INF/kuroplus/bootstrap-strings', fn), 'rb').read()
        vm = new_vm(); vm.load(os.path.join(UNPACK, 'kb/k60a3d3c50898dd99.class'))
        plain = bytes(vm.invoke('kb/k60a3d3c50898dd99', 'kce73a6512895fa0c',
                                '(Ljava/lang/String;Ljava/lang/String;[B)[B',
                                SALT, caller, JArray('[B', list(data))).data)
        cnt = struct.unpack('>H', plain[:2])[0]
        print(f"{fn[:16]}… : {len(data)} B Chiffrat -> {len(plain)} B Klartext, {cnt} Strings,"
              f" {vm.calls} Aufrufe")

    if a.inventory:
        d, calls = digest_jar(a.jar)
        p, n = digest_python(a.jar)
        print(f"JAR          : {a.jar}")
        print(f"Kuro-Bytecode: {d}  ({calls} Aufrufe)")
        print(f"Python-Nachbau: {p}  ({n} Eintraege)")
        print("IDENTISCH:", d == p)

if __name__ == '__main__':
    main()
