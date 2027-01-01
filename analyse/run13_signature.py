#!/usr/bin/env python3
"""
Runde 13 — Kuros Signatur-Routine ausführen.

`kb/a/k3f77ca7cbbbd76af` erzeugt ein Schlüsselpaar, signiert damit und gibt
Base64-URL-kodierte Werte zurück. Ohne Stubs bricht der Interpreter bei
`java/security/KeyPairGenerator` ab. Hier werden die JDK-Klassen nachgebildet
und **jeder Aufruf protokolliert** — es wird nichts kryptografisch Echtes
erzeugt, nur beobachtet, welche Parameter der Bytecode verlangt.

Aufruf:
    python3 analyse/run13_signature.py
"""
import sys, os, base64, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mini_jvm as jvm
from mini_jvm import JObj, JArray

CP_ROOT = '/tmp/scan/kuro'
WATCH = []


class _Enc:
    """Minimales Schlüssel-/Signatur-Objekt mit Protokollierung."""
    def __init__(self, kind, algo, data=b''):
        self.kind = kind
        self.algo = algo
        self.data = data


def install(vm):
    orig = jvm.shim

    def s(v, cls, name, desc):
        if cls == 'java/security/KeyPairGenerator':
            if name == 'getInstance':
                def _get(*a):
                    algo = a[-1]
                    WATCH.append(('KeyPairGenerator.getInstance', algo))
                    return _Enc('kpg', algo)
                return _get
            if name in ('initialize', 'genKeyPair', 'generateKeyPair'):
                if name == 'generateKeyPair' or name == 'genKeyPair':
                    def _gen(*a):
                        this = a[0]
                        pub = _Enc('pub', this.algo, b'\x04' + b'\x11' * 32)
                        priv = _Enc('priv', this.algo, b'\x22' * 32)
                        kp = JObj('java/security/KeyPair')
                        kp.fields['pub'] = pub
                        kp.fields['priv'] = priv
                        return kp
                    return _gen
                return lambda *a: (WATCH.append(('KeyPairGenerator.' + name, a[1:])), None)[1]
        if cls == 'java/security/KeyPair':
            if name == 'getPublic':
                return lambda *a: a[0].fields['pub']
            if name == 'getPrivate':
                return lambda *a: a[0].fields['priv']
        if cls in ('java/security/PublicKey', 'java/security/Key', 'java/security/interfaces/ECPublicKey',
                   'java/security/interfaces/EdECPublicKey'):
            if name == 'getEncoded':
                def _enc(*a):
                    this = a[0]
                    WATCH.append(('PublicKey.getEncoded', this.algo, len(this.data)))
                    return JArray('[B', list(this.data))
                return _enc
            if name == 'getAlgorithm':
                return lambda *a: a[0].algo
        if cls == 'java/security/Signature':
            if name == 'getInstance':
                def _get(*a):
                    WATCH.append(('Signature.getInstance', a[-1]))
                    return _Enc('sig', a[-1])
                return _get
            if name == 'initSign':
                def _is(*a):
                    this, key = a[0], a[1]
                    this.fields['key'] = key
                    WATCH.append(('Signature.initSign', this.algo, getattr(key, 'algo', '?')))
                    return None
                return _is
            if name == 'update':
                def _up(*a):
                    this = a[0]
                    this.fields['buf'] = this.fields.get('buf', b'') + _bytes(a[-1])
                    return None
                return _up
            if name == 'sign':
                def _sign(*a):
                    this = a[0]
                    data = this.fields.get('buf', b'')
                    WATCH.append(('Signature.sign', this.algo, len(data)))
                    return JArray('[B', list(hashlib.sha256(data + b'|sig').digest()))
                return _sign
        if cls == 'java/util/Base64$Encoder':
            if name == 'encodeToString':
                def _enc(*a):
                    b = a[1]
                    raw = bytes(b.data) if isinstance(b, JArray) else b''
                    return base64.urlsafe_b64encode(raw).decode().rstrip('=')
                return _enc
        return orig(v, cls, name, desc)

    jvm.shim = s


def _bytes(x):
    if isinstance(x, JArray):
        return bytes([b & 0xff for b in x.data])
    if isinstance(x, str):
        return x.encode()
    return b''

def main():
    vm = jvm.VM()
    vm.cp_root = CP_ROOT
    install(vm)
    print("Hinweis: Methoden, die der Bytecode über invokedynamic startet, kann der")
    print("Interpreter nicht mit einem Empfängerobjekt aufrufen — beobachtet wird, was")
    print("durchkommt. Die Algorithmus-Namen sind das Ergebnis.\n")
    for nm, desc, args in [
        ('publicKey', '()Ljava/lang/String;', []),
        ('kc15ef963fda98155',
         '(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;',
         ['sha256', 'nonce-123', 'payload']),
    ]:
        print(f'\n=== {nm}{desc} ===')
        try:
            r = vm.invoke('kb/a/k3f77ca7cbbbd76af', nm, desc, *args)
            print('  Rückgabe:', repr(r)[:120])
        except Exception as e:
            print('  (nicht ausführbar:', type(e).__name__, '- siehe Hinweis oben)')
        for w in WATCH:
            print('   ', w)
        WATCH.clear()
    print(f'\n{vm.calls} Interpreter-Aufrufe')
    return 0


if __name__ == '__main__':
    sys.exit(main())
