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
    # --- kleine Ergaenzungen und Stubs fuer Drittbibliotheken (nur fuer den Audit
    #     der Klassen-Initialisierer; sie liefern keine echte Funktionalitaet)
    if cls == 'java/lang/Math' and name == 'toIntExact':
        return lambda v: jvm._i32(int(v))
    if cls == 'java/lang/String' and name == 'repeat':
        return lambda s, n: s * n
    if cls == 'java/security/SecureRandom':
        if name == '<init>': return lambda this: None
        if name == 'nextBytes':
            def _nb(this, arr):
                import os as _os
                arr.data[:] = list(_os.urandom(len(arr.data)))
                return None
            return _nb
    if cls == 'org/slf4j/LoggerFactory' and name == 'getLogger':
        def _gl(*a):
            o = JObj('org/slf4j/Logger')
            for m in ('info', 'warn', 'error', 'debug', 'trace'):
                o.fields[m] = (lambda *x: None)
            return o
        return _gl
    if cls == 'org/slf4j/Logger':
        if name == 'isDebugEnabled': return lambda this: False
        if name == 'isInfoEnabled': return lambda this: True
        if name in ('info', 'warn', 'error', 'debug', 'trace'): return lambda this, *a: None
    if cls == 'com/google/gson/Gson':
        if name == '<init>': return lambda this: None
        if name == 'toJson': return lambda this, o: 'null'
        if name == 'fromJson': return lambda this, *a: None
    if cls == 'com/google/gson/GsonBuilder':
        if name == '<init>': return lambda this: None
        if name == 'create':
            def _cr(this):
                o = JObj('com/google/gson/Gson'); o.fields['gson'] = True; return o
            return _cr
        if name in ('setPrettyPrinting', 'disableHtmlEscaping', 'serializeNulls'): return lambda this, *a: this
    if cls == 'com/sun/jna/NativeLibrary':
        if name == 'getInstance':
            def _gi(*a):
                o = JObj('com/sun/jna/NativeLibrary'); o.fields['fn'] = {}
                return o
            return _gi
        if name == 'getFunction':
            def _gf(this, nm):
                o = JObj('com/sun/jna/Function'); o.fields['name'] = nm
                return o
            return _gf
    if cls == 'com/sun/jna/Function':
        if name == 'invoke': return lambda this, *a: 0
    if cls == 'java/lang/Enum':
        if name == '<init>':
            def _ei(this, nm, ordv):
                this.fields['name'] = nm; this.fields['ordinal'] = ordv; return None
            return _ei
        if name == 'name': return lambda this: this.fields['name']
        if name == 'ordinal': return lambda this: this.fields['ordinal']
        if name == 'toString': return lambda this: this.fields['name']
    if cls == 'java/util/List' and name == 'of':
        return lambda *a: list(a)
    if cls == 'java/util/Set' and name == 'of':
        return lambda *a: list(a)
    if cls == 'java/util/Map' and name == 'of':
        return lambda *a: {a[i]: a[i+1] for i in range(0, len(a), 2)}
    if cls == 'java/lang/Record':
        if name == '<init>': return lambda this: None
    if cls == 'java/util/regex/Pattern':
        if name == 'compile':
            def _c(regex, *a):
                import re as _re
                o = JObj('java/util/regex/Pattern')
                o.fields['re'] = _re.compile(regex)
                return o
            return _c
        if name == 'matcher':
            def _m(this, s):
                o = JObj('java/util/regex/Matcher'); o.fields['m'] = this.fields['re'].search(s)
                return o
            return _m
        if name == 'asPredicate':
            def _ap(this):
                rx = this.fields['re']
                return JFunc(vm, '', '', '')  # Platzhalter, siehe unten
            return _ap
    if cls == 'java/util/regex/Matcher':
        if name == 'matches': return lambda this: this.fields['m'] is not None
        if name == 'find': return lambda this: this.fields['m'] is not None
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

def audit_initializers():
    """Fuehrt alle <clinit>-Bloecke aus und protokolliert die JDK-Aufrufe."""
    import glob, collections
    global _orig
    native = []
    old = jvm.shim

    def spy(vm, cls, name, desc):
        f = old(vm, cls, name, desc)
        if cls == 'com/sun/jna/NativeLibrary' and name == 'getInstance' and f:
            def g(*a):
                native.append((vm.log[-1].split('.')[0], a[0] if a else None))
                return f(*a)
            return g
        return f

    jvm.shim = spy
    stats = collections.Counter()
    calls = collections.Counter()
    net = ('java/net/', 'javax/net/', 'java/rmi/', 'ProcessBuilder', 'Runtime.exec',
           'java/io/File', 'java/nio/file/Files', 'System.exit', 'Runtime.halt')
    files = sorted(glob.glob(os.path.join(UNPACK, 'kb/**/*.class'), recursive=True))
    for path in files:
        cls = 'kb/' + path.split('/kb/')[-1][:-6]
        vm = new_vm()
        try:
            k = vm.load(path)
        except Exception:
            stats['nicht lesbar'] += 1
            continue
        m = k.methods.get(('<clinit>', '()V'))
        if m is None or m.code is None:
            stats['ohne <clinit>'] += 1
            continue
        try:
            vm.run_method(k, m, [], None)
            stats['ok'] += 1
            for c in vm.log:
                calls[c] += 1
        except Exception as e:
            stats['blockiert'] += 1
            print(f"  blockiert: {cls} — {type(e).__name__}: {str(e)[:70]}")
    jvm.shim = old
    print(dict(stats))
    print("distinkte JDK-Aufrufe:", len({c for c in calls if not c.startswith('kb')}))
    side = [c for c in calls if any(x in c for x in net)]
    print("Datei-/Netz-/Prozess-Spuren:", side if side else "keine")
    print("native Bibliotheken im <clinit>:")
    for c, lib in native:
        print(f"  {c:42s} {lib}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jar', default=KURO_JAR)
    ap.add_argument('--key', action='store_true')
    ap.add_argument('--pool', action='store_true')
    ap.add_argument('--inventory', action='store_true')
    ap.add_argument('--init', action='store_true', help='alle <clinit> ausfuehren und auditieren')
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

    if a.init:
        audit_initializers()

    if a.inventory:
        d, calls = digest_jar(a.jar)
        p, n = digest_python(a.jar)
        print(f"JAR          : {a.jar}")
        print(f"Kuro-Bytecode: {d}  ({calls} Aufrufe)")
        print(f"Python-Nachbau: {p}  ({n} Eintraege)")
        print("IDENTISCH:", d == p)

if __name__ == '__main__':
    main()
