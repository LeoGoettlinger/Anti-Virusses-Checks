#!/usr/bin/env python3
"""
Kleiner Disassembler mit aufgelöstem Konstantenpool (für die Kuro-Analyse).

Aufruf:
    python3 analyse/jdis2.py <klasse.class> [methode [descriptor]]

Ohne Methodenangabe werden alle Methoden mit Kurzinfo gelistet.
"""
import sys
sys.path.insert(0, __file__.rsplit('/', 1)[0])
from mini_jvm import Klass

# Länge je Opcode (ohne variable)
LEN = {}
for o in range(256):
    LEN[o] = 1
for o in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a,
          0xa9, 0xbc, 0xbe, 0xc6, 0xc7):
    LEN[o] = 2
for o in (0x11, 0x13, 0x14, 0x84, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0,
          0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xb2, 0xb3, 0xb4, 0xb5,
          0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1):
    LEN[o] = 3
LEN[0xb9] = 5   # invokeinterface
LEN[0xba] = 5   # invokedynamic
LEN[0xc5] = 4
for o in (0xc8, 0xc9):
    LEN[o] = 5

OP = {0x00: 'nop', 0x01: 'aconst_null', 0x02: 'iconst_m1', 0x03: 'iconst_0', 0x04: 'iconst_1',
      0x05: 'iconst_2', 0x06: 'iconst_3', 0x07: 'iconst_4', 0x08: 'iconst_5',
      0x09: 'lconst_0', 0x0a: 'lconst_1', 0x0b: 'fconst_0', 0x10: 'bipush', 0x11: 'sipush',
      0x12: 'ldc', 0x13: 'ldc_w', 0x14: 'ldc2_w', 0x15: 'iload', 0x19: 'aload',
      0x1a: 'iload_0', 0x2a: 'aload_0', 0x2b: 'aload_1', 0x2c: 'aload_2', 0x2d: 'aload_3',
      0x36: 'istore', 0x3a: 'astore', 0x3b: 'astore_0', 0x3c: 'astore_1', 0x3d: 'astore_2',
      0x3e: 'astore_3', 0x57: 'pop', 0x58: 'pop2', 0x59: 'dup', 0x5a: 'dup_x1',
      0x5b: 'dup_x2', 0x5c: 'dup2', 0x60: 'iadd', 0x64: 'isub', 0x68: 'imul', 0x6c: 'idiv',
      0x70: 'irem', 0x74: 'ineg', 0x78: 'ishl', 0x7e: 'iand', 0x80: 'ior', 0x82: 'ixor',
      0x84: 'iinc', 0x85: 'i2l', 0x88: 'l2i', 0x91: 'i2b', 0x92: 'i2c', 0x94: 'lcmp',
      0x99: 'ifeq', 0x9a: 'ifne', 0x9b: 'iflt', 0x9c: 'ifge', 0x9d: 'ifgt', 0x9e: 'ifle',
      0x9f: 'if_icmpeq', 0xa0: 'if_icmpne', 0xa1: 'if_icmplt', 0xa2: 'if_icmpge',
      0xa3: 'if_icmpgt', 0xa4: 'if_icmple', 0xa5: 'if_acmpeq', 0xa6: 'if_acmpne',
      0xa7: 'goto', 0xa8: 'jsr', 0xaa: 'tableswitch', 0xab: 'lookupswitch',
      0xac: 'ireturn', 0xad: 'lreturn', 0xb0: 'areturn', 0xb1: 'return',
      0xb2: 'getstatic', 0xb3: 'putstatic', 0xb4: 'getfield', 0xb5: 'putfield',
      0xb6: 'invokevirtual', 0xb7: 'invokespecial', 0xb8: 'invokestatic',
      0xb9: 'invokeinterface', 0xba: 'invokedynamic', 0xbb: 'new', 0xbc: 'newarray',
      0xbd: 'anewarray', 0xbe: 'arraylength', 0xbf: 'athrow', 0xc0: 'checkcast',
      0xc1: 'instanceof', 0xc2: 'monitorenter', 0xc3: 'monitorexit',
      0xc4: 'wide', 0xc6: 'ifnull', 0xc7: 'ifnonnull', 0xc8: 'goto_w'}


def cp_str(cp, i):
    """Konstantenpool-Eintrag lesbar machen."""
    if i <= 0 or i >= len(cp) or cp[i] is None:
        return f'#{i}'
    e = cp[i]
    t = e[0]
    try:
        if t == 'utf8':
            return f'"{e[1]}"'
        if t == 'string':
            return f'"{cp[e[1]][1]}"'
        if t == 'class':
            return cp[e[1]][1]
        if t == 'int':
            return str(e[1])
        if t == 'member':
            _, tag, ci, nti = e
            cls = cp_str(cp, ci)
            nat = cp[nti]
            return f'{cls}.{cp[nat[1]][1]}:{cp[nat[2]][1]}'
        if t == 'indy':
            nat = cp[e[2]]
            return f'indy {cp[nat[1]][1]}:{cp[nat[2]][1]}'
        if t == 'dyn':
            nat = cp[e[2]]
            return f'dyn {cp[nat[1]][1]}:{cp[nat[2]][1]}'
        if t == 'ref':
            return 'ref'
    except Exception:
        pass
    return f'#{i}'


def dis(code, cp):
    out, pc, n = [], 0, len(code)
    while pc < n:
        op = code[pc]
        name = OP.get(op, f'op_{op:02x}')
        if op == 0xaa:  # tableswitch
            p = pc + 1
            p += (4 - (p % 4)) % 4
            import struct
            d = struct.unpack('>i', code[p:p + 4])[0]; p += 4
            lo = struct.unpack('>i', code[p:p + 4])[0]; p += 4
            hi = struct.unpack('>i', code[p:p + 4])[0]; p += 4
            tg = []
            for k in range(lo, hi + 1):
                tg.append((k, pc + struct.unpack('>i', code[p:p + 4])[0])); p += 4
            out.append((pc, f'tableswitch default->{pc+d} {tg}'))
            pc = p
            continue
        if op == 0xab:  # lookupswitch
            import struct
            p = pc + 1
            p += (4 - (p % 4)) % 4
            d = struct.unpack('>i', code[p:p + 4])[0]; p += 4
            npairs = struct.unpack('>i', code[p:p + 4])[0]; p += 4
            tg = []
            for _ in range(npairs):
                k = struct.unpack('>i', code[p:p + 4])[0]; p += 4
                o = struct.unpack('>i', code[p:p + 4])[0]; p += 4
                tg.append((k, pc + o))
            out.append((pc, f'lookupswitch default->{pc+d} {tg}'))
            pc = p
            continue
        ln = LEN.get(op, 1)
        txt = name
        if op in (0x12,):
            txt += ' ' + cp_str(cp, code[pc + 1])
        elif op in (0x13, 0x14, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1):
            txt += ' ' + cp_str(cp, (code[pc + 1] << 8) | code[pc + 2])
        elif op == 0xb9:
            txt += ' ' + cp_str(cp, (code[pc + 1] << 8) | code[pc + 2])
        elif op == 0xba:
            txt += ' ' + cp_str(cp, (code[pc + 1] << 8) | code[pc + 2])
        elif op == 0x11:
            txt += f' {(code[pc+1]<<8)|code[pc+2] if code[pc+1]<0x80 else ((code[pc+1]<<8)|code[pc+2])-0x10000}'
        elif op == 0x10:
            txt += f' {code[pc+1]}'
        elif op in (0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4,
                    0xa5, 0xa6, 0xa7, 0xa8, 0xc6, 0xc7):
            import struct
            off = struct.unpack('>h', code[pc + 1:pc + 3])[0]
            txt += f' -> {pc + off}'
        elif op == 0x84:
            txt += f' {code[pc+1]}, {code[pc+2] if code[pc+2]<0x80 else code[pc+2]-0x100}'
        elif op in (0x15, 0x19, 0x36, 0x3a, 0xbc):
            txt += f' {code[pc+1]}'
        out.append((pc, txt))
        pc += ln
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    k = Klass(open(sys.argv[1], 'rb').read())
    want_m = sys.argv[2] if len(sys.argv) > 2 else None
    want_d = sys.argv[3] if len(sys.argv) > 3 else None
    print(f'// {k.name}  ({len(k.methods)} Methoden)')
    for (n, d), m in k.methods.items():
        if want_m and n != want_m:
            continue
        if want_d and d != want_d:
            continue
        print(f'\n=== {n}{d} ===')
        if m.code is None:
            print('   (kein Code)')
            continue
        for pc, t in dis(m.code.code, k.cp):
            print(f'  {pc:4d} {t}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
