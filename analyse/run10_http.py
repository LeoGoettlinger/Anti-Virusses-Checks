#!/usr/bin/env python3
"""
Runde 10 — Kuros lokaler HTTP-Server und der Prozessaufruf.

Es wird nichts ausgeführt, was das System verändert: ProcessBuilder wird durch
einen Stub ersetzt, der das Kommando nur protokolliert. Damit lässt sich zeigen,
welche externen Programme Kuro für welche Plattform startet, ohne dass eines
davon wirklich läuft.

Aufruf:
    python3 analyse/run10_http.py --procs     # Prozessaufrufe je os.name
    python3 analyse/run10_http.py --handlers  # HTTP-Handler-Pfade
"""
import sys, os, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mini_jvm as jvm
from mini_jvm import JObj, JArray, Klass

CP_ROOT = '/tmp/scan/kuro'
HANDLER = 'kb/a/ka0cdcad4cbc1b477'      # HttpHandler-Klasse
SERVER = 'kb/a/k8be82c14ddbe077d'       # Hilfsklasse mit JarFile/Digest

# ---------------------------------------------------------------- Stubs
def install_stubs(vm, os_name='windows 10'):
    """ProcessBuilder/Process stubben und os.name steuerbar machen."""
    orig = jvm.shim
    seen = []

    class _Proc(JObj):
        pass

    def fake_shim(v, cls, name, desc):
        if cls == 'java/util/Locale':
            return None  # faellt auf getstatic-Default zurueck
        if cls == 'java/lang/String' and name == 'toLowerCase':
            return lambda *a: a[-2].lower() if len(a) > 1 else str(a[-1]).lower()
        if cls == 'java/lang/System' and name == 'getProperty':
            def _gp(*a):
                key = a[-1] if a else ''
                if key == 'os.name':
                    return os_name
                return vm.props.get(key, '')
            return _gp
        if cls == 'java/lang/ProcessBuilder':
            if name == '<init>':
                def _init(this, arr):
                    this.fields['cmd'] = list(arr.data) if isinstance(arr, JArray) else [arr]
                    return None
                return _init
            if name in ('redirectOutput', 'redirectError', 'redirectInput'):
                return lambda this, *a: this
            if name == 'start':
                def _start(this, *a):
                    seen.append(list(this.fields.get('cmd', [])))
                    return JObj('java/lang/Process')
                return _start
        if cls == 'java/lang/Process':
            if name == 'waitFor':
                return lambda this, *a: True
            if name == 'exitValue':
                return lambda this, *a: 0
            if name == 'destroy':
                return lambda this, *a: None
        return orig(v, cls, name, desc)

    jvm.shim = fake_shim
    vm.props = {}
    return seen


def extract_strings(vm, cls_name):
    """Alle ConstantDynamic-Strings einer Klasse auflösen."""
    k = vm.load(os.path.join(CP_ROOT, cls_name + '.class'))
    out = {}
    for i, e in enumerate(k.cp):
        if e and e[0] == 'dyn':
            try:
                v = vm.eval_dyn(k, i)
                if isinstance(v, str):
                    out[i] = v
            except Exception as ex:
                out[i] = f'<Fehler: {ex}>'
    return out


def fake_uri(s):
    """Minimales URI-Objekt (nur toASCIIString)."""
    o = JObj('java/net/URI')
    o.fields['s'] = s
    return o


def probe_procs():
    print("### Prozessaufrufe von Kuro je Plattform\n")
    for os_name in ('windows 11', 'mac os x', 'linux'):
        vm = jvm.VM()
        seen = install_stubs(vm, os_name)
        vm.props = {'java.io.tmpdir': '/tmp'}
        # Original-shim für URI.toASCIIString nachziehen
        orig = jvm.shim

        def shim2(v, cls, name, desc, _orig=orig):
            if cls == 'java/net/URI' and name == 'toASCIIString':
                return lambda this, *a: this.fields.get('s', '')
            return _orig(v, cls, name, desc)
        jvm.shim = shim2

        vm.statics[('java/util/Locale', 'ROOT', 'Ljava/util/Locale;')] = JObj('java/util/Locale')
        for nm in ('DISCARD', 'INHERIT', 'PIPE'):
            vm.statics[('java/lang/ProcessBuilder$Redirect', nm,
                        'Ljava/lang/ProcessBuilder$Redirect;')] = nm
        try:
            vm.load(os.path.join(CP_ROOT, HANDLER + '.class'))
            obj = JObj(HANDLER)
            obj.fields['kdfd0639663f66842'] = fake_uri(
                'https://kuroplus.dev/activate?code=ABCD-1234')
            ok = vm.call(HANDLER, 'k74a8e4e8ec4ebe69', '()Z', [], 'virtual', obj)
        except Exception as e:
            ok = f'Fehler: {e}'
        print(f'**os.name = `{os_name}`** → Rückgabe `{ok}`')
        for cmd in seen:
            print(f'    Kommando: {cmd}')
        if not seen:
            print('    (kein Prozess gestartet)')
        print()


def probe_handlers():
    print("### HTTP-Handler-Pfade\n")
    vm = jvm.VM()
    install_stubs(vm, 'linux')
    try:
        strs = extract_strings(vm, HANDLER)
    except Exception as e:
        print('Fehler beim Auflösen:', e)
        return
    cand = {k: v for k, v in strs.items() if v.startswith(('/', 'http'))
            or ':' in v or 'kuro' in v.lower()}
    for k, v in sorted(cand.items(), key=lambda x: x[1])[:40]:
        print(f'  CP#{k:3d}  {v[:100]!r}')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--procs', action='store_true')
    ap.add_argument('--handlers', action='store_true')
    a = ap.parse_args()
    if not (a.procs or a.handlers):
        a.procs = a.handlers = True
    if a.procs:
        probe_procs()
    if a.handlers:
        probe_handlers()
