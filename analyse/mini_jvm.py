"""Minimaler JVM-Interpreter (Subset) – führt echten Bytecode aus, ohne JDK.

Ziel: Kuros eigene Methoden (Schlüsselableitung, Entschlüsselung, Inventar)
tatsächlich ausführen und die Ergebnisse mit unabhängigen Python-Rechnungen
vergleichen.
"""
import os
import struct
import hashlib
import base64

# ---------------------------------------------------------------- Objekte

class JObj:
    __slots__ = ('cls', 'fields')
    def __init__(self, cls):
        self.cls = cls
        self.fields = {}
    def __repr__(self):
        return f"<{self.cls}>"

class JArray:
    __slots__ = ('kind', 'data')
    def __init__(self, kind, data):
        self.kind = kind
        self.data = data
    def __len__(self):
        return len(self.data)
    def __iter__(self):
        return iter(self.data)
    def __getitem__(self, i):
        return self.data[i]

class JFunc:
    """Aufrufbares Lambda-Objekt (fuer LambdaMetafactory)."""
    __slots__ = ('vm', 'cls', 'name', 'desc')
    def __init__(self, vm, cls, name, desc):
        self.vm = vm; self.cls = cls; self.name = name; self.desc = desc
    def __call__(self, *a):
        return self.vm.call(self.cls, self.name, self.desc, list(a), 'static')
    def __repr__(self):
        return f"<lambda {self.cls}.{self.name}>"

class JavaThrow(Exception):
    def __init__(self, cls, msg=''):
        self.cls = cls
        self.msg = msg
        super().__init__(f"{cls}: {msg}")

# ---------------------------------------------------------------- Classfile

class Code:
    __slots__ = ('max_stack', 'max_locals', 'code', 'exceptions')


class Method:
    __slots__ = ('access', 'name', 'desc', 'code')


class Klass:
    def __init__(self, data):
        self.data = data
        self.cp = []
        self.bootstrap = []       # list of (ref_idx, [arg_idx...])
        self._parse()

    # ---- parsing helpers
    def _u1(self):
        v = self.data[self.p]; self.p += 1; return v
    def _u2(self):
        v = struct.unpack('>H', self.data[self.p:self.p+2])[0]; self.p += 2; return v
    def _u4(self):
        v = struct.unpack('>I', self.data[self.p:self.p+4])[0]; self.p += 4; return v

    def _parse(self):
        d = self.data
        assert d[:4] == b'\xca\xfe\xba\xbe'
        self.p = 8
        n = self._u2()
        cp = [None]*n
        self.cp = cp
        i = 1
        while i < n:
            tag = self._u1()
            if tag == 1:
                l = self._u2()
                raw = d[self.p:self.p+l].replace(b'\xc0\x80', b'\x00')   # Modified UTF-8: NUL
                cp[i] = ('utf8', raw.decode('utf-8', 'replace')); self.p += l
            elif tag == 3:
                cp[i] = ('int', struct.unpack('>i', d[self.p:self.p+4])[0]); self.p += 4
            elif tag == 4:
                cp[i] = ('float', struct.unpack('>f', d[self.p:self.p+4])[0]); self.p += 4
            elif tag == 5:
                cp[i] = ('long', struct.unpack('>q', d[self.p:self.p+8])[0]); self.p += 8; i += 1
            elif tag == 6:
                cp[i] = ('double', struct.unpack('>d', d[self.p:self.p+8])[0]); self.p += 8; i += 1
            elif tag == 7:
                cp[i] = ('class', self._u2())
            elif tag == 8:
                cp[i] = ('string', self._u2())
            elif tag in (16, 19, 20):
                cp[i] = ('ref', self._u2())
            elif tag == 15:
                cp[i] = ('mh', self._u1(), self._u2())
            elif tag in (9, 10, 11):
                cp[i] = ('member', tag, self._u2(), self._u2())
            elif tag == 12:
                cp[i] = ('nat', self._u2(), self._u2())
            elif tag == 17:
                cp[i] = ('dyn', self._u2(), self._u2())
            elif tag == 18:
                cp[i] = ('indy', self._u2(), self._u2())
            else:
                raise ValueError(f"cp tag {tag}")
            i += 1
        self.access = self._u2()
        self.this_idx = self._u2()
        self.super_idx = self._u2()
        self.name = self.utf(self.cp[self.this_idx][1])
        # interfaces
        for _ in range(self._u2()):
            self._u2()
        # fields: skip access/name/desc + attributes
        for _ in range(self._u2()):
            self._u2(); self._u2(); self._u2()
            for _ in range(self._u2()):
                self._u2(); ln = self._u4(); self.p += ln
        self.methods = {}
        for _ in range(self._u2()):
            acc = self._u2(); nm = self.utf(self._u2()); ds = self.utf(self._u2())
            m = Method(); m.access = acc; m.name = nm; m.desc = ds; m.code = None
            for _ in range(self._u2()):
                an = self.utf(self._u2()); ln = self._u4()
                body = d[self.p:self.p+ln]; self.p += ln
                if an == 'Code':
                    c = Code()
                    c.max_stack = struct.unpack('>H', body[0:2])[0]
                    c.max_locals = struct.unpack('>H', body[2:4])[0]
                    clen = struct.unpack('>I', body[4:8])[0]
                    c.code = body[8:8+clen]
                    c.exceptions = []
                    m.code = c
            self.methods[(nm, ds)] = m
        # class attributes -> BootstrapMethods
        for _ in range(self._u2()):
            an = self.utf(self._u2()); ln = self._u4()
            body = d[self.p:self.p+ln]; self.p += ln
            if an == 'BootstrapMethods':
                cnt = struct.unpack('>H', body[0:2])[0]
                q = 2
                for _ in range(cnt):
                    ref = struct.unpack('>H', body[q:q+2])[0]; q += 2
                    nargs = struct.unpack('>H', body[q:q+2])[0]; q += 2
                    args = []
                    for _ in range(nargs):
                        args.append(struct.unpack('>H', body[q:q+2])[0]); q += 2
                    self.bootstrap.append((ref, args))

    # ---- resolution
    def utf(self, i):
        e = self.cp[i]
        return e[1]

    def resolve_class(self, i):
        e = self.cp[i]
        if e[0] == 'class':
            return self.utf(e[1])
        return None

    def const_value(self, i):
        e = self.cp[i]
        t = e[0]
        if t == 'string':
            return self.utf(e[1])
        if t == 'int': return e[1]
        if t == 'float': return e[1]
        if t == 'long': return e[1]
        if t == 'double': return e[1]
        if t == 'class':
            return ('classref', self.utf(e[1]))
        raise ValueError(f"const {t}")

    def resolve_member(self, i):
        e = self.cp[i]
        if e[0] == 'mh':            # MethodHandle -> Ziel aufloesen
            e = self.cp[e[2]]
        if len(e) == 3:             # (tag, class_idx, nat_idx)
            _, ci, nti = e
            kind = 'ref'
        else:
            _, kind, ci, nti = e
        cls = self.utf(self.cp[ci][1])
        nat = self.cp[nti]
        return cls, self.utf(nat[1]), self.utf(nat[2]), kind


# ---------------------------------------------------------------- Shims

def _i32(v):
    """Java-int-Semantik (32 Bit, Zweierkomplement)."""
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


CHARSETS = {'UTF-8': 'utf-8', 'US-ASCII': 'ascii', 'UTF_8': 'utf-8', 'US_ASCII': 'ascii'}


def _jstr(x):
    if x is None: return 'null'
    if isinstance(x, bool): return 'true' if x else 'false'
    if isinstance(x, (bytes, bytearray)): return x.decode('latin-1')
    if isinstance(x, JArray):
        return '[' + ', '.join(_jstr(v) for v in x.data) + ']'
    if isinstance(x, JObj):
        if 's' in x.fields and x.cls == 'java/lang/String':
            return x.fields['s']
        return f"<{x.cls}>"
    return str(x)


def shim(vm, cls, name, desc):
    """Liefert eine Python-Funktion fuer native JDK-Methoden (oder None)."""
    key = f"{cls}.{name}{desc}"

    # --- String
    if cls == 'java/lang/String':
        if name == '<init>':
            def _si(this, *a):
                v = a[0]
                if isinstance(v, JArray):
                    if v.kind == '[C' or (v.data and isinstance(v.data[0], str)):
                        s = ''.join(c if isinstance(c, str) else chr(c) for c in v.data)
                    elif v.kind == '[B' or (v.data and isinstance(v.data[0], int)):
                        s = bytes(v.data).decode('utf-8', 'replace')
                    else:
                        s = ''
                else:
                    s = v
                this.fields['s'] = s
                return None
            return _si
        if name == 'intern': return lambda s: s
        if name == 'length': return lambda s: len(s)
        if name == 'isEmpty': return lambda s: len(s) == 0
        if name == 'isBlank': return lambda s: s.strip() == ''
        if name == 'hashCode': return lambda s: hash(s) & 0x7fffffff
        if name == 'charAt': return lambda s, i: s[i]
        if name == 'substring':
            return lambda s, *a: s[a[0]:a[1]] if len(a) > 1 else s[a[0]:]
        if name == 'startsWith': return lambda s, p: s.startswith(p)
        if name == 'endsWith': return lambda s, p: s.endswith(p)
        if name == 'indexOf': return lambda s, p, *a: s.find(p, *(a or [0]))
        if name == 'equals': return lambda s, o: isinstance(o, str) and s == o
        if name == 'equalsIgnoreCase': return lambda s, o: isinstance(o, str) and s.lower() == o.lower()
        if name == 'trim': return lambda s: s.strip()
        if name == 'strip': return lambda s: s.strip()
        if name == 'toLowerCase': return lambda s, *a: s.lower()
        if name == 'toUpperCase': return lambda s, *a: s.upper()
        if name == 'replace':
            if desc.startswith('(CC)'):
                return lambda s, a, b: s.replace(chr(a), chr(b))
            return lambda s, a, b: s.replace(a, b)
        if name == 'replaceAll': return lambda s, a, b: __import__('re').sub(a, b, s)
        if name == 'matches': return lambda s, p: __import__('re').fullmatch(p, s) is not None
        if name == 'split':
            def _split(s, pat, *a):
                import re
                parts = re.split(pat, s, maxsplit=(a[0] if a else 0))
                return JArray('[Ljava/lang/String;', parts)
            return _split
        if name == 'getBytes':
            def _gb(s, *a):
                cs = a[0] if a else 'UTF-8'
                enc = CHARSETS.get(cs, 'utf-8') if isinstance(cs, str) else 'utf-8'
                return JArray('[B', list(s.encode(enc)))
            return _gb
        if name == 'toString': return lambda s: s
        if name == 'concat': return lambda s, o: s + o
        if name == 'valueOf': return lambda *a: _jstr(a[0])
    if cls == 'java/lang/Object':
        if name == 'toString': return lambda o, *a: _jstr(o)
        if name == 'equals': return lambda a, b: a is b or a == b
        if name == 'hashCode': return lambda o: id(o) & 0x7fffffff
    if cls == 'java/lang/StringBuilder':
        if name == '<init>':
            def _sbinit(this, *a):
                this.fields['buf'] = a[0] if a else ''
                return None
            return _sbinit
        if name == 'append':
            def _app(this, v, *a):
                this.fields['buf'] = this.fields.get('buf', '') + _jstr(v)
                return this
            return _app
        if name == 'toString': return lambda this: this.fields.get('buf', '')
        if name == 'length': return lambda this: len(this.fields.get('buf', ''))

    # --- Zahlen
    if cls == 'java/lang/Integer':
        if name == 'parseUnsignedInt': return lambda s, r=10: _i32(int(s, r))
        if name == 'parseInt': return lambda s, *a: _i32(int(s, a[0] if a else 10))
        if name == 'toHexString': return lambda v: format(v & 0xFFFFFFFF, 'x')
        if name == 'toString': return lambda v, *a: str(v)
        if name == 'valueOf': return lambda v: v
        if name == 'intValue': return lambda o: o if isinstance(o, int) else o.fields.get('v')
    if cls == 'java/lang/Long':
        if name == 'parseLong': return lambda s, *a: int(s, a[0] if a else 10)
        if name == 'toString': return lambda v, *a: str(v)
        if name == 'valueOf': return lambda v: v
        if name == 'longValue': return lambda o: o
    if cls == 'java/lang/Math':
        if name == 'min': return lambda a, b: min(a, b)
        if name == 'max': return lambda a, b: max(a, b)
        if name == 'abs': return lambda a: abs(a)
    if cls == 'java/lang/System':
        if name == 'arraycopy':
            def _ac(src, sp, dst, dp, ln):
                dst.data[dp:dp+ln] = src.data[sp:sp+ln]
            return _ac
        if name == 'currentTimeMillis': return lambda: 0
        if name == 'nanoTime': return lambda: 0
        if name == 'identityHashCode': return lambda o: id(o)

    # --- Arrays
    if cls == 'java/util/Arrays':
        if name == 'copyOf': return lambda arr, n: JArray(arr.kind, arr.data[:n] + [0]*(n-len(arr.data)))
        if name == 'equals': return lambda a, b: a.data == b.data
        if name == 'toString': return lambda a: _jstr(a)
        if name == 'stream': return lambda a, *x: JArray('stream', list(a.data))

    # --- Base64
    if cls == 'java/util/Base64':
        if name == 'getEncoder': return lambda: JObj('Encoder')
        if name == 'getUrlEncoder': return lambda: JObj('UrlEncoder')
        if name == 'getDecoder': return lambda: JObj('Decoder')
        if name == 'getUrlDecoder': return lambda: JObj('UrlDecoder')
    if cls == 'java/util/Base64$Encoder':
        if name == 'withoutPadding': return lambda e: e
        if name == 'encodeToString':
            def _enc(e, b, *a):
                raw = bytes(b.data)
                s = base64.b64encode(raw).decode()
                if e.cls == 'UrlEncoder':
                    s = s.replace('+', '-').replace('/', '_')
                if e.fields.get('nopad'):
                    s = s.rstrip('=')
                return s
            return _enc
    if cls == 'java/util/Base64$Decoder':
        if name == 'decode':
            def _dec(d, s):
                s2 = s.replace('-', '+').replace('_', '/')
                s2 += '=' * (-len(s2) % 4)
                return JArray('[B', list(base64.b64decode(s2)))
            return _dec

    # --- MessageDigest
    if cls == 'java/security/MessageDigest':
        if name == 'getInstance':
            def _gi(alg):
                o = JObj('MessageDigest')
                o.fields['alg'] = alg
                o.fields['data'] = b''
                return o
            return _gi
        if name == 'update':
            def _up(this, *a):
                if len(a) == 1:
                    v = a[0]
                    if isinstance(v, JArray):
                        this.fields['data'] += bytes(v.data)
                    else:
                        this.fields['data'] += bytes([v & 0xFF])
                else:  # (byte[], off, len)
                    arr, off, ln = a
                    this.fields['data'] += bytes(arr.data[off:off+ln])
                return None
            return _up
        if name == 'digest':
            def _dg(this, *a):
                alg = {'SHA-256': 'sha256', 'SHA-1': 'sha1'}.get(this.fields['alg'], 'sha256')
                if a:
                    data = bytes(a[0].data) if isinstance(a[0], JArray) else bytes([a[0]])
                    return JArray('[B', list(hashlib.new(alg, data).digest()))
                d = hashlib.new(alg, this.fields['data']).digest()
                this.fields['data'] = b''
                return JArray('[B', list(d))
            return _dg
        if name == 'reset':
            return lambda this: this.fields.__setitem__('data', b'')
        if name == 'isEqual':
            return lambda a, b: bytes(a.data) == bytes(b.data)

    # --- Charsets
    if cls == 'java/nio/charset/StandardCharsets':
        raise ValueError('static field should be handled in getstatic')

    # --- HexFormat
    if cls == 'java/util/HexFormat':
        if name == 'of': return lambda: JObj('HexFormat')
        if name == 'formatHex': return lambda this, b: bytes(b.data).hex()
        if name == 'parseHex': return lambda this, s: JArray('[B', list(bytes.fromhex(s)))

    # --- java.util.stream (funktional auf Python-Listen)
    if cls == 'java/util/stream/Stream':
        if name == 'anyMatch': return lambda this, p: any(p(x) for x in this)
        if name == 'allMatch': return lambda this, p: all(p(x) for x in this)
        if name == 'noneMatch': return lambda this, p: not any(p(x) for x in this)
        if name == 'filter': return lambda this, p: [x for x in this if p(x)]
        if name == 'map': return lambda this, f: [f(x) for x in this]
        if name == 'count': return lambda this: len(this)
        if name == 'toList': return lambda this: list(this)
        if name == 'forEach': return lambda this, c: [c(x) for x in this] and None
        if name == 'sorted':
            def _srt(this, cmp=None):
                if cmp is None:
                    return sorted(this)
                return sorted(this, key=lambda x: cmp(x))
            return _srt
    if cls == 'java/util/function/Predicate':
        if name == 'test':
            def _t(this, x):
                return this(x)
            return _t

    # --- Collections/Iterator (generisch ueber Python-Listen)
    if cls in ('java/util/List', 'java/util/Collection', 'java/util/Set', 'java/lang/Iterable'):
        if name == 'iterator':
            def _iter(this):
                it = iter(this)
                buf = []
                def has_next(_o):
                    if not buf:
                        try:
                            buf.append(next(it))
                        except StopIteration:
                            return False
                    return True
                def nxt(_o):
                    if buf:
                        return buf.pop()
                    return next(it)
                o = JObj('java/util/Iterator')
                o.fields['hasNext'] = has_next
                o.fields['next'] = nxt
                return o
            return _iter
        if name == 'size': return lambda this: len(this)
        if name == 'isEmpty': return lambda this: len(this) == 0
        if name == 'get': return lambda this, i: this[i]
        if name == 'contains': return lambda this, v: v in this
    if cls == 'java/util/Iterator':
        if name == 'hasNext': return lambda this: this.fields['hasNext'](this)
        if name == 'next': return lambda this: this.fields['next'](this)

    # --- Exceptions (Message merken, JavaThrow erst bei athrow)
    if cls in ('java/io/IOException', 'java/lang/IllegalAccessError', 'java/lang/IllegalArgumentException',
               'java/lang/IllegalStateException', 'java/lang/RuntimeException', 'java/lang/Exception',
               'java/lang/Error', 'java/lang/Throwable', 'java/io/UncheckedIOException',
               'java/util/zip/ZipException', 'java/security/NoSuchAlgorithmException',
               'javax/crypto/GeneralSecurityError', 'java/security/GeneralSecurityException'):
        if name == '<init>':
            def _ei(this, *a):
                this.fields['msg'] = a[0] if a else ''
                return None
            return _ei
        if name == 'getMessage': return lambda this: this.fields.get('msg')
        if name == 'addSuppressed': return lambda this, o: None

    # --- JCE (AES-GCM), damit Kuros eigener Entschluesselungscode laeuft
    if cls == 'javax/crypto/spec/SecretKeySpec':
        if name == '<init>':
            def _sks(this, key, alg):
                this.fields['key'] = bytes(key.data); this.fields['alg'] = alg
                return None
            return _sks
        if name == 'getAlgorithm': return lambda this: this.fields['alg']
        if name == 'getEncoded': return lambda this: JArray('[B', list(this.fields['key']))
    if cls == 'javax/crypto/spec/GCMParameterSpec':
        if name == '<init>':
            def _gps(this, tlen, iv):
                this.fields['tlen'] = tlen; this.fields['iv'] = bytes(iv.data)
                return None
            return _gps
        if name == 'getIV': return lambda this: JArray('[B', list(this.fields['iv']))
        if name == 'getTLen': return lambda this: this.fields['tlen']
    if cls == 'javax/crypto/Cipher':
        if name == 'getInstance':
            def _gi(alg):
                o = JObj('javax/crypto/Cipher'); o.fields['alg'] = alg
                o.fields['mode'] = 0; o.fields['aad'] = b''
                return o
            return _gi
        if name == 'init':
            def _in(this, mode, key, spec):
                this.fields['mode'] = mode
                this.fields['key'] = key.fields['key']
                this.fields['iv'] = spec.fields['iv']
                return None
            return _in
        if name == 'updateAAD':
            def _aad(this, aad):
                this.fields['aad'] += bytes(aad.data); return None
            return _aad
        if name == 'doFinal':
            def _df(this, data, *rest):
                from Crypto.Cipher import AES
                if rest:
                    off, ln = rest
                    ct = bytes(data.data[off:off+ln])
                else:
                    ct = bytes(data.data)
                c = AES.new(this.fields['key'], AES.MODE_GCM, nonce=this.fields['iv'])
                if this.fields['aad']:
                    c.update(this.fields['aad'])
                if this.fields['mode'] == 2:
                    out = c.decrypt_and_verify(ct[:-16], ct[-16:])
                else:
                    out = c.encrypt_and_digest(ct)[0] + c.digest()
                return JArray('[B', list(out))
            return _df

    # --- DataInputStream / ByteArrayInputStream
    if cls == 'java/io/ByteArrayInputStream':
        if name == '<init>':
            def _bai(this, b):
                this.fields['data'] = bytes(b.data)
                this.fields['pos'] = 0
                return None
            return _bai
        if name == 'available': return lambda this: len(this.fields['data']) - this.fields['pos']
        if name == 'close': return lambda this: None
    if cls == 'java/io/InputStream':
        if name == 'close': return lambda this: None
        if name == 'available': return lambda this: len(this.fields['data']) - this.fields['pos']
        if name == 'read':
            def _r(this, *a):
                if not a:
                    d = this.fields['data']; p = this.fields['pos']
                    if p >= len(d): return -1
                    this.fields['pos'] = p + 1; return d[p]
                arr, off, ln = a
                d = this.fields['data'][this.fields['pos']:this.fields['pos']+ln]
                arr.data[off:off+len(d)] = list(d); this.fields['pos'] += len(d)
                return len(d) if d else -1
            return _r
        if name == 'readAllBytes': return lambda this: JArray('[B', list(this.fields['data'][this.fields['pos']:]))
        if name == 'readNBytes':
            def _rn(this, *a):
                n = a[0]
                if len(a) == 1:
                    d = this.fields['data'][this.fields['pos']:this.fields['pos']+n]
                    this.fields['pos'] += len(d)
                    return JArray('[B', list(d))
                arr, off, ln = a
                d = this.fields['data'][this.fields['pos']:this.fields['pos']+ln]
                arr.data[off:off+len(d)] = list(d)
                this.fields['pos'] += len(d)
                return len(d)
            return _rn
    if cls == 'java/io/DataInputStream':
        if name == '<init>':
            def _di(this, src):
                this.fields['data'] = src.fields['data']
                this.fields['pos'] = src.fields.get('pos', 0)
                return None
            return _di
        def _rd(fmt, size):
            def f(this):
                p = this.fields['pos']
                v = struct.unpack(fmt, this.fields['data'][p:p+size])[0]
                this.fields['pos'] = p + size
                return v
            return f
        if name == 'readInt': return _rd('>i', 4)
        if name == 'readUnsignedShort': return _rd('>H', 2)
        if name == 'readUnsignedByte': return _rd('>B', 1)
        if name == 'readLong': return _rd('>q', 8)
        def _readchar(this):
            p = this.fields['pos']
            v = struct.unpack('>H', this.fields['data'][p:p+2])[0]
            this.fields['pos'] = p + 2
            return chr(v)
        if name == 'readChar': return _readchar
        if name == 'read':
            def _r(this):
                p = this.fields['pos']
                if p >= len(this.fields['data']): return -1
                this.fields['pos'] = p + 1
                return this.fields['data'][p]
            return _r
        if name == 'available': return lambda this: len(this.fields['data']) - this.fields['pos']
        if name == 'close': return lambda this: None
        if name == 'readAllBytes':
            def _rab(this):
                d = this.fields['data'][this.fields['pos']:]
                this.fields['pos'] = len(this.fields['data'])
                return JArray('[B', list(d))
            return _rab
        if name == 'readNBytes':
            def _rn2(this, n):
                p = this.fields['pos']
                d = this.fields['data'][p:p+n]
                this.fields['pos'] = p + len(d)
                return JArray('[B', list(d))
            return _rn2

    if cls == 'java/lang/Class':
        if name == 'getName':
            def _gn(this):
                nm = this.fields.get('name', '') if isinstance(this, JObj) else this[1]
                return nm.replace('/', '.')
            return _gn
        if name == 'getResourceAsStream':
            def _gra(this, path):
                nm = this.fields.get('name', '') if isinstance(this, JObj) else this[1]
                p = os.path.join(vm.cp_root, path.lstrip('/'))
                if not os.path.exists(p):
                    return None
                o = JObj('java/io/InputStream'); o.fields['data'] = open(p, 'rb').read(); o.fields['pos'] = 0
                return o
            return _gra
        if name == 'getClassLoader': return lambda this: None
        if name == 'getSimpleName':
            def _gsn(this):
                nm = this.fields.get('name', '') if isinstance(this, JObj) else this[1]
                return nm.split('/')[-1]
            return _gsn

    if cls == 'java/util/concurrent/ConcurrentHashMap':
        if name == '<init>':
            def _ci(this):
                this.fields['map'] = {}; return None
            return _ci
        if name == 'computeIfAbsent':
            def _cia(this, key, fn):
                m = this.fields['map']
                kk = key.fields.get('name') if isinstance(key, JObj) else key
                if kk not in m:
                    m[kk] = fn(key)
                return m[kk]
            return _cia
        if name == 'get':
            def _g(this, key):
                kk = key.fields.get('name') if isinstance(key, JObj) else key
                return this.fields['map'].get(kk)
            return _g
        if name == 'put':
            def _p(this, key, val):
                kk = key.fields.get('name') if isinstance(key, JObj) else key
                this.fields['map'][kk] = val; return None
            return _p

    if cls == 'java/lang/invoke/MethodHandles$Lookup':
        if name == 'lookupModes': return lambda this: 79
        if name == 'hasPrivateAccess': return lambda this: True
        if name == 'lookupClass': return lambda this: this.fields.get('lookup_class') or JObj('java/lang/Class')
        if name == 'in': return lambda this, c: this
        if name == 'findStatic':
            def _fs(this, c, nm, mt):
                return JFunc(vm, c, nm, mt)
            return _fs

    if cls in ('java/util/function/Function', 'java/util/function/ToIntFunction'):
        if name == 'apply' or name == 'applyAsInt':
            def _ap(this, x):
                return this(x)
            return _ap

    return None


# ---------------------------------------------------------------- Interpreter

class VM:
    def __init__(self):
        self.classes = {}
        self.statics = {}
        self.calls = 0
        self.log = []
        self.cp_root = '/tmp/scan/kuro'
        self.inited = set()
        self.dyn_cache = {}

    def load(self, path=None, data=None, name=None):
        if data is None:
            data = open(path, 'rb').read()
        k = Klass(data)
        self.classes[k.name] = k
        return k

    # ---- helpers
    def getstatic(self, cls, name, desc):
        key = (cls, name, desc)
        if key in self.statics:
            return self.statics[key]
        if cls == 'java/nio/charset/StandardCharsets':
            return name.replace('Ljava/nio/charset/Charset;', '') or name
        if cls == 'java/util/concurrent/TimeUnit':
            return name
        if cls == 'java/lang/Boolean':
            return name == 'TRUE'
        # Klasseninitialisierung nachziehen (<clinit> einmal ausfuehren)
        if cls not in self.inited:
            self.inited.add(cls)
            kk = self.classes.get(cls)
            if kk is None and getattr(self, 'cp_root', None):
                p = os.path.join(self.cp_root, cls + '.class')
                if os.path.exists(p):
                    kk = self.load(p)
            if kk is not None:
                m = kk.methods.get(('<clinit>', '()V'))
                if m is not None and m.code is not None:
                    self.run_method(kk, m, [], None)
                    if key in self.statics:
                        return self.statics[key]
        raise KeyError(f"getstatic {cls}.{name}{desc}")

    def putstatic(self, cls, name, desc, val):
        self.statics[(cls, name, desc)] = val

    def call(self, cls, name, desc, args, kind, this=None):
        self.calls += 1
        self.log.append(f"{cls}.{name}{desc}")
        if isinstance(this, JObj) and 's' in this.fields and this.cls == 'java/lang/String':
            this = this.fields['s']
        args = [a.fields['s'] if isinstance(a, JObj) and a.cls == 'java/lang/String' and 's' in a.fields else a for a in args]
        sh = shim(self, cls, name, desc)
        if sh is not None:
            if this is not None:
                return sh(this, *args)
            return sh(*args)
        k = self.classes.get(cls)
        if k is None and getattr(self, 'cp_root', None):
            p = os.path.join(self.cp_root, cls + '.class')
            if os.path.exists(p):
                k = self.load(p)
        if k is None:
            raise KeyError(f"unbekannte Klasse {cls} fuer {name}{desc}")
        m = k.methods.get((name, desc))
        if m is None:
            raise KeyError(f"Methode fehlt {cls}.{name}{desc}")
        return self.run_method(k, m, args, this)

    def eval_dyn(self, k, i):
        """ConstantDynamic: Bootstrap-Methode echt ausfuehren (Kuros eigener Decoder)."""
        key = (k.name, i)
        if key in self.dyn_cache:
            return self.dyn_cache[key]
        _, bsm, nti = k.cp[i]
        nat = k.cp[nti]
        name, desc = k.utf(nat[1]), k.utf(nat[2])
        ref, aargs = k.bootstrap[bsm]
        cname, mname, mdesc, _ = k.resolve_member(ref)
        vals = [k.const_value(a) for a in aargs]
        look = JObj('java/lang/invoke/MethodHandles$Lookup')
        lc = JObj('java/lang/Class'); lc.fields['name'] = k.name
        look.fields['lookup_class'] = lc
        res = self.call(cname, mname, mdesc, [look, name, ('classref', desc)] + vals, 'static')
        self.dyn_cache[key] = res
        return res

    def run_method(self, k, m, args, this=None):
        c = m.code
        if c is None:
            raise ValueError(f"kein Code fuer {m.name}")
        locals_ = [None] * c.max_locals
        idx = 0
        if this is not None:
            locals_[0] = this; idx = 1
        for a in args:
            locals_[idx] = a; idx += 1
            if isinstance(a, int) and False:
                pass
        stack = []
        code = c.code
        pc = 0
        n = len(code)
        while pc < n:
            op = code[pc]; pc += 1
            # --- constants
            if op == 0x00:
                pass
            elif op == 0x01:
                stack.append(None)
            elif 0x02 <= op <= 0x08:
                stack.append(op - 0x03)
            elif op == 0x09:
                stack.append(0)
            elif op == 0x0a:
                stack.append(1)
            elif op == 0x0b:
                stack.append(0.0)
            elif op == 0x0c:
                stack.append(1.0)
            elif op == 0x0d:
                stack.append(2.0)
            elif op == 0x0e:
                stack.append(0.0)
            elif op == 0x0f:
                stack.append(1.0)
            elif op == 0x10:
                stack.append(struct.unpack('>b', code[pc:pc+1])[0]); pc += 1
            elif op == 0x11:
                stack.append(struct.unpack('>h', code[pc:pc+2])[0]); pc += 2
            elif op == 0x14:   # ldc2_w (long/double)
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                stack.append(k.const_value(i))
            elif op in (0x12, 0x13):
                if op == 0x12:
                    i = code[pc]; pc += 1
                else:
                    i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                if k.cp[i] and k.cp[i][0] == 'dyn':
                    stack.append(self.eval_dyn(k, i))
                else:
                    stack.append(k.const_value(i))
            # --- loads
            elif 0x15 <= op <= 0x19:
                stack.append(locals_[code[pc]]); pc += 1
            elif 0x1a <= op <= 0x2d:
                slot = (op - 0x1a) % 4
                stack.append(locals_[slot])
            # --- stores
            elif 0x36 <= op <= 0x3a:
                locals_[code[pc]] = stack.pop(); pc += 1
            elif 0x3b <= op <= 0x4e:
                slot = (op - 0x3b) % 4
                locals_[slot] = stack.pop()
            # --- stack ops
            elif op == 0x57:
                stack.pop()
            elif op == 0x59:
                stack.append(stack[-1])
            elif op == 0x5a:   # dup_x1
                v1 = stack.pop(); v2 = stack.pop()
                stack += [v1, v2, v1]
            elif op == 0x5c:   # dup2
                v = stack[-1]; stack.append(v)
            elif op == 0x5f:
                stack[-1], stack[-2] = stack[-2], stack[-1]
            # --- arithmetic
            elif 0x60 <= op <= 0x83:
                if op in (0x74, 0x75, 0x76, 0x77):          # neg
                    v = stack.pop()
                    if op == 0x74:
                        stack.append(_i32(-v))
                    elif op == 0x75:
                        stack.append(-v)
                    else:
                        stack.append(-float(v))
                elif op <= 0x73:                            # add/sub/mul/div/rem
                    b = stack.pop(); a = stack.pop()
                    typ = op & 3                            # 0=int 1=long 2=float 3=double
                    fam = (op - 0x60) // 4
                    if typ >= 2:
                        a, b = float(a), float(b)
                    if fam == 0:
                        r = a + b
                    elif fam == 1:
                        r = a - b
                    elif fam == 2:
                        r = a * b
                    elif fam == 3:
                        r = (a / b) if b else 0
                    else:
                        r = (a - b * int(a / b)) if b else 0
                    if typ >= 2:
                        stack.append(float(r))
                    elif typ == 1:
                        stack.append(int(r))
                    else:
                        stack.append(_i32(int(r)))
                else:                                       # shifts / and / or / xor
                    b = stack.pop(); a = stack.pop()
                    if op == 0x78:      stack.append(_i32(a << (b & 31)))
                    elif op == 0x79:    stack.append(int(a) << (b & 63))
                    elif op == 0x7a:    stack.append(_i32(a) >> (b & 31))
                    elif op == 0x7b:    stack.append(int(a) >> (b & 63))
                    elif op == 0x7c:    stack.append((_i32(a) & 0xFFFFFFFF) >> (b & 31))
                    elif op == 0x7d:    stack.append((int(a) & 0xFFFFFFFFFFFFFFFF) >> (b & 63))
                    elif op == 0x7e:    stack.append(_i32(a & b))
                    elif op == 0x7f:    stack.append(int(a) & int(b))
                    elif op == 0x80:    stack.append(_i32(a | b))
                    elif op == 0x81:    stack.append(int(a) | int(b))
                    elif op == 0x82:    stack.append(_i32(a ^ b))
                    elif op == 0x83:    stack.append(int(a) ^ int(b))
            elif op in (0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90):
                v = stack.pop()
                if op == 0x85:      # i2l
                    stack.append(int(v))
                elif op == 0x86:    # i2f
                    stack.append(float(v))
                elif op == 0x87:    # i2d
                    stack.append(float(v))
                elif op == 0x88:    # l2i
                    stack.append(_i32(int(v)))
                elif op == 0x89:    # l2f
                    stack.append(float(v))
                elif op == 0x8a:    # l2d
                    stack.append(float(v))
                elif op == 0x8b:    # f2i
                    stack.append(_i32(int(v)))
                elif op == 0x8c:    # f2l
                    stack.append(int(v))
                elif op == 0x8d:    # f2d
                    stack.append(float(v))
                elif op == 0x8e:    # d2i
                    stack.append(_i32(int(v)))
                elif op == 0x8f:    # d2l
                    stack.append(int(v))
                elif op == 0x90:    # d2f
                    stack.append(float(v))
            elif 0x94 <= op <= 0x98:   # lcmp/fcmpl/fcmpg/dcmpl/dcmpg
                b = stack.pop(); a = stack.pop()
                stack.append(0 if a == b else (-1 if a < b else 1))
            elif op == 0x84:
                slot = code[pc]; inc = struct.unpack('>b', code[pc+1:pc+2])[0]; pc += 2
                locals_[slot] = locals_[slot] + inc
            # --- branches
            elif 0x99 <= op <= 0xa6 or op in (0xc6, 0xc7):
                off = struct.unpack('>h', code[pc:pc+2])[0]; pc += 2
                take = False
                if op in (0xc6, 0xc7):
                    v = stack.pop()
                    take = (v is None) if op == 0xc6 else (v is not None)
                elif op in (0xa5, 0xa6):
                    b = stack.pop(); a = stack.pop()
                    take = (a is b or a == b) if op == 0xa5 else not (a is b or a == b)
                elif 0x99 <= op <= 0x9e:
                    a = stack.pop()
                    if op == 0x99: take = a == 0
                    elif op == 0x9a: take = a != 0
                    elif op == 0x9b: take = a < 0
                    elif op == 0x9c: take = a >= 0
                    elif op == 0x9d: take = a > 0
                    elif op == 0x9e: take = a <= 0
                else:
                    b = stack.pop(); a = stack.pop()
                    if op == 0x9f: take = a == b
                    elif op == 0xa0: take = a != b
                    elif op == 0xa1: take = a < b
                    elif op == 0xa2: take = a >= b
                    elif op == 0xa3: take = a > b
                    elif op == 0xa4: take = a <= b
                if take:
                    pc = pc - 3 + off
            elif op == 0xa7:
                off = struct.unpack('>h', code[pc:pc+2])[0]; pc += 2
                pc = pc - 3 + off
            # --- returns
            elif op == 0xac or op == 0xad or op == 0xae or op == 0xaf:
                return stack.pop()
            elif op == 0xb0:
                return stack.pop()
            elif op == 0xb1:
                return None
            # --- fields
            elif op in (0xb2, 0xb3, 0xb4, 0xb5):
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                c_, nm, ds, _kd = k.resolve_member(i)
                if op == 0xb2:
                    if c_ == 'java/nio/charset/StandardCharsets':
                        stack.append(nm.replace('Ljava/nio/charset/Charset;', ''))
                    elif c_ == 'java/lang/Boolean':
                        stack.append(nm == 'TRUE')
                    elif c_ == 'java/lang/Integer' and nm == 'MAX_VALUE':
                        stack.append(2**31-1)
                    elif c_ == 'java/lang/Long' and nm in ('MAX_VALUE', 'MIN_VALUE'):
                        stack.append(2**63-1 if nm == 'MAX_VALUE' else -2**63)
                    else:
                        stack.append(self.getstatic(c_, nm, ds))
                elif op == 0xb3:
                    self.putstatic(c_, nm, ds, stack.pop())
                elif op == 0xb4:
                    o = stack.pop()
                    stack.append(o.fields.get(nm) if isinstance(o, JObj) else None)
                elif op == 0xb5:
                    v = stack.pop(); o = stack.pop()
                    o.fields[nm] = v
            # --- invokes
            elif op in (0xb6, 0xb7, 0xb8, 0xb9):
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                if op == 0xb9:
                    pc += 2
                c_, nm, ds, kd = k.resolve_member(i)
                nargs, _ = self._argcount(ds)
                args = [stack.pop() for _ in range(nargs)][::-1]
                this = None
                if op != 0xb8:      # invokestatic hat kein this
                    this = stack.pop()
                if op == 0xb6 and isinstance(this, JObj):
                    res = self.call(this.cls if this.cls in self.classes or '.' in this.cls else c_, nm, ds, args, 'virtual', this)
                else:
                    res = self.call(c_, nm, ds, args, 'static' if op == 0xb8 else 'virtual', this)
                if ds.split(')')[-1] != 'V':
                    stack.append(res)
            elif op == 0xba:
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 4
                e = k.cp[i]
                bsm_idx = e[1]
                ref_idx, arg_idx = k.bootstrap[bsm_idx]
                nat = k.cp[k.cp[i][2]]
                ds = k.utf(nat[2])
                bsm_ref = k.bootstrap[bsm_idx][0]
                bsm_cls, bsm_name, bsm_desc, _ = k.resolve_member(bsm_ref)
                nargs, _ = self._argcount(ds)
                args = [stack.pop() for _ in range(nargs)][::-1]
                # Lambdas: LambdaMetafactory -> aufrufbares Objekt bauen
                if bsm_name == 'metafactory':
                    impl_idx = arg_idx[1]
                    e2 = k.cp[impl_idx]
                    if e2[0] == 'mh':
                        ref_kind, mem_idx = e2[1], e2[2]
                        cname, mname, mdesc, _kind = k.resolve_member(mem_idx)
                        lam = JFunc(self, cname, mname, mdesc)
                    elif e2[0] == 'member':
                        cname, mname, mdesc, _kind = k.resolve_member(impl_idx)
                        lam = JFunc(self, cname, mname, mdesc)
                    else:
                        raise ValueError('unbekannter Lambda-Handle')
                    stack.append(lam)
                    continue
                recipe = None
                for ai in arg_idx:
                    if k.cp[ai][0] == 'string':
                        recipe = k.utf(k.cp[ai][1]); break
                    if k.cp[ai][0] == 'dyn':      # Rezept selbst als dynamische Konstante
                        v = self.eval_dyn(k, ai)
                        if isinstance(v, str):
                            recipe = v; break
                if recipe is None:
                    raise ValueError('indy ohne Rezept')
                out = []
                ai = 0
                for ch in recipe:
                    if ch == '\u0001':
                        out.append(_jstr(args[ai])); ai += 1
                    elif ch == '\u0002':
                        out.append(str(args[ai])); ai += 1
                    else:
                        out.append(ch)
                stack.append(''.join(out))
            # --- objects
            elif op == 0xbb:
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                stack.append(JObj(k.resolve_class(i)))
            elif op == 0xbc:
                t = code[pc]; pc += 1
                cnt = stack.pop()
                stack.append(JArray(f'[{t}]', [0]*cnt))
            elif op == 0xbd:
                i = struct.unpack('>H', code[pc:pc+2])[0]; pc += 2
                cnt = stack.pop()
                stack.append(JArray(k.resolve_class(i), [None]*cnt))
            elif op == 0xbe:
                stack.append(len(stack.pop().data))
            elif op in (0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35):
                idx = stack.pop(); arr = stack.pop()
                stack.append(arr.data[idx])
            elif op in (0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56):
                v = stack.pop(); idx = stack.pop(); arr = stack.pop()
                arr.data[idx] = v
            elif op == 0xc0:  # checkcast
                pc += 2
            elif op == 0xc1:  # instanceof
                pc += 2
                stack.pop()
                stack.append(1)
            elif op in (0xc2, 0xc3):
                pass
            elif op == 0xbf:
                v = stack.pop()
                _cls = v.cls if isinstance(v, JObj) else 'java/lang/Throwable'
                _msg = v.fields.get('msg', '') if isinstance(v, JObj) else ''
                raise JavaThrow(f"{_cls} @ {k.name}.{m.name}{m.desc} pc={pc-1}: {_msg}", '')
            elif op == 0xaa or op == 0xab:
                key = stack.pop()
                base = pc - 1                      # Offsets relativ zum Opcode
                q = base + 1
                q += (4 - (q % 4)) % 4             # 4-Byte-Ausrichtung
                dflt = struct.unpack('>i', code[q:q+4])[0]; q += 4
                tgt = base + dflt
                if op == 0xaa:
                    low = struct.unpack('>i', code[q:q+4])[0]; q += 4
                    high = struct.unpack('>i', code[q:q+4])[0]; q += 4
                    if low <= key <= high:
                        o = struct.unpack('>i', code[q+4*(key-low):q+4*(key-low)+4])[0]
                        tgt = base + o
                    q += 4 * (high - low + 1)
                else:
                    npairs = struct.unpack('>i', code[q:q+4])[0]; q += 4
                    for _i in range(npairs):
                        kk = struct.unpack('>i', code[q:q+4])[0]
                        o = struct.unpack('>i', code[q+4:q+8])[0]; q += 8
                        if kk == key:
                            tgt = base + o
                pc = tgt
            elif op == 0xc4:

                raise NotImplementedError('wide')
            elif op == 0xc5:
                raise NotImplementedError('multianewarray')
            elif op in (0xa8, 0xa9, 0xc8, 0xc9):
                raise NotImplementedError('jsr')
            else:
                raise NotImplementedError(f'opcode 0x{op:02x} at {pc-1}')
        return None

    @staticmethod
    def _argcount(desc):
        inside = desc[1:desc.index(')')]
        n = 0; need_this = True
        i = 0
        while i < len(inside):
            ch = inside[i]
            if ch == 'L':
                i = inside.index(';', i); n += 1
            elif ch == '[':
                while inside[i] in '[L;':
                    if inside[i] == 'L':
                        i = inside.index(';', i)
                        break
                    i += 1
                if i < len(inside) and inside[i] != ';':
                    pass
                n += 1
                i += 1
                continue
            elif ch in 'ZCBSIFJD':
                n += 1
            i += 1
        return n, need_this

    def invoke(self, cls, name, desc, *args):
        return self.call(cls, name, desc, list(args), 'static')
