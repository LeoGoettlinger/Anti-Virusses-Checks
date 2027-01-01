#!/usr/bin/env python3
"""
Runde 11 — Kuros String-Pool vollständig lesbar machen.

Abschnitt 15/20 hatten den Pool nur entschlüsselt und gezählt ("43 Strings"),
aber nie ausgegeben. Das Format ist:

    2 Bytes   Anzahl der Einträge (big endian)
    danach    Strings als UTF-16BE ohne Längenfeld

Manche Einträge sind selbst wieder Chiffrat (Base64 bzw. 4-Byte-Schlüssel) —
sie werden als <binär> markiert, nicht geraten.

Aufruf:
    python3 analyse/run11_pool.py
"""
import sys, os, re, hashlib, struct
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run7_execute as r7
from mini_jvm import JArray

SALT = "5eac78035ec7294f7874e84f3f48fb9a2b6938ba2114c0dab48c05b8a885773a"
UNPACK = r7.UNPACK
CALLER_CLASS = 'kb/a/k6de1c80457b3a640'
POOL = 'META-INF/kuroplus/bootstrap-strings'


def load_plain():
    caller = "kb.a.k6de1c80457b3a640:" + hashlib.sha256(
        open(os.path.join(UNPACK, CALLER_CLASS + '.class'), 'rb').read()).hexdigest()
    fn = hashlib.sha256(("path\0" + SALT + "\0" + caller).encode()).hexdigest() + ".bin"
    data = open(os.path.join(UNPACK, POOL, fn), 'rb').read()
    vm = r7.new_vm()
    vm.load(os.path.join(UNPACK, 'kb/k60a3d3c50898dd99.class'))
    plain = bytes(vm.invoke('kb/k60a3d3c50898dd99', 'kce73a6512895fa0c',
                            '(Ljava/lang/String;Ljava/lang/String;[B)[B',
                            SALT, caller, JArray('[B', list(data))).data)
    return plain, len(data), vm.calls


def entries(plain):
    """UTF-16BE-Sequenzen druckbarer Zeichen."""
    return [(m.start(), m.group(0).decode('utf-16-be'))
            for m in re.finditer(rb'(?:\x00[\x20-\x7e]){4,}', plain)]


def main():
    plain, clen, calls = load_plain()
    cnt = struct.unpack('>H', plain[:2])[0]
    print(f"Chiffrat {clen} B → Klartext {len(plain)} B, {cnt} Einträge, {calls} Interpreter-Aufrufe\n")

    word = re.compile(r'[A-Za-z]{4,}')
    readable, opaque = [], []
    for off, s in entries(plain):
        (readable if word.search(s) else opaque).append((off, s))

    print(f"### Lesbare Meldungen ({len(readable)})\n")
    for off, s in readable:
        print(f"  @{off:5d}  {s}")

    print(f"\n### Ohne Klartext ({len(opaque)})\n")
    for off, s in opaque:
        kind = 'Base64-Chiffrat' if re.fullmatch(r'[A-Za-z0-9+/=]{40,}', s) else 'kurz/Hex'
        print(f"  @{off:5d}  [{kind}, {len(s)} Zeichen]")

    urls = [s for _, s in readable if 'http' in s or '/' in s]
    print(f"\n### URLs im Pool: {len(urls)}\n")
    for s in urls:
        print("  ", s)
    if not urls:
        print("   keine — die Basis-URL steht nicht in der JAR "
              "(sie kommt aus der Aktivierungsdatei, siehe Bericht 21.1)")
    return 0


if __name__ == '__main__':
    sys.exit(main())
