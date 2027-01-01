#!/usr/bin/env python3
"""
Baut aus den dumpbin-Rohdaten eines Builds einen Markdown-Bericht.

Erwartet im angegebenen Ordner:
    hashes.txt          je Zeile: <datei> <bytes> <sha256>
    <datei>.headers.txt Ausgabe von `dumpbin /HEADERS`
    <datei>.imports.txt Ausgabe von `dumpbin /IMPORTS`

Aufruf:  python analyse/pe_report.py <ordner> [ausgabedatei.md]
"""
import sys, os, re, glob

DLL_LINE = re.compile(r'^\s{2,6}(\S+\.(?:dll|DLL))\s*$')
FUNC_LINE = re.compile(r'^\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$')
ORD_LINE = re.compile(r'^\s+[0-9A-Fa-f]+\s+(\S+)\s+\(ordinal', re.I)


def read(p):
    for enc in ('utf-8', 'utf-16', 'latin-1'):
        try:
            return open(p, encoding=enc).read()
        except (UnicodeDecodeError, UnicodeError):
            continue
    return ''


def parse_headers(txt):
    arch = ''
    sub = ''
    for line in txt.splitlines():
        if 'machine (' in line:
            arch = line.strip()
        elif 'subsystem' in line.lower() and 'subsystem version' not in line.lower():
            sub = line.strip()
    return arch, sub


SKIP = ('Import Address Table', 'Import Name Table', 'time date stamp',
        'Index of first forwarder', 'Section contains', 'Dump of file', 'File Type')


def parse_imports(txt):
    """{dll: [funktion, ...]} — Name ist immer das letzte Token einer Zeile."""
    out, cur = {}, None
    hexre = re.compile(r'^[0-9A-Fa-f]+$')
    for line in txt.splitlines():
        s = line.strip()
        if not s or any(k in s for k in SKIP):
            continue
        if s.lower().startswith('summary'):
            break
        toks = s.split()
        if len(toks) == 1 and re.fullmatch(r'\S+\.(?:dll|DLL)', toks[0]):
            cur = toks[0]
            out.setdefault(cur, [])
            continue
        if cur is None or len(toks) < 2:
            continue
        if all(hexre.match(t) for t in toks[:-1]):
            name = toks[-1]
            if not hexre.match(name) and not name.startswith('.'):
                out[cur].append(name)
    return out


# DLLs, die fuer Verhalten relevant sind — Hervorhebung im Bericht
NOTABLE = {
    'WS2_32.dll': 'Netzwerk (Winsock)',
    'WININET.dll': 'HTTP-Client',
    'WINHTTP.dll': 'HTTP-Client',
    'ADVAPI32.dll': 'Registry/Dienste',
    'CRYPT32.dll': 'Krypto',
    'BCRYPT.dll': 'Krypto',
    'PSAPI.dll': 'Prozess-Aufzaehlung',
    'NTDLL.dll': 'Low-Level (Anti-Debug moeglich)',
    'DBGHELP.dll': 'Debug-API',
    'VERSION.dll': 'Versionsabfrage',
    'USER32.dll': 'Fenster/Eingabe',
    'KERNEL32.dll': 'Systemkern',
}


def extract_block(txt, dll, limit=14):
    """Originalzeilen des Import-Blocks einer DLL (fuer den Beweis-Auszug)."""
    out, grab = [], False
    for line in txt.splitlines():
        st = line.strip()
        if st.lower().startswith(dll.lower()):
            grab = True
            out.append(st)
            continue
        if grab:
            if not st:
                if len(out) > 1:
                    break
                continue
            if re.fullmatch(r'\S+\.(?:dll|DLL)', st):
                break
            out.append(line.rstrip())
            if len(out) >= limit:
                break
    return out


def main(folder, out_path=None):
    lines = []
    def out(s=''):
        lines.append(s)
    hashes = {}
    hp = os.path.join(folder, 'hashes.txt')
    if os.path.exists(hp):
        for line in read(hp).splitlines():
            parts = line.split()
            if len(parts) == 3:
                hashes[parts[0]] = (parts[1], parts[2])

    names = sorted({os.path.basename(p).replace('.headers.txt', '')
                    for p in glob.glob(os.path.join(folder, '*.headers.txt'))})
    if not names:
        out('## Grinch — automatische Prüfung im Build')
        out('')
        out('_Keine dumpbin-Rohdaten gefunden._')
        _flush(lines, out_path)
        return 1

    out('## Grinch — automatische Prüfung im Build\n')
    out('Gebaut aus `Grinch-main.zip` auf einem GitHub-Windows-Runner (MSVC x64).')
    out('**Keine Lizenz im Projekt** — nur für den Eigengebrauch, nicht veröffentlichen.\n')

    out('| Datei | Größe | SHA-256 | Architektur | Subsystem |')
    out('|---|---|---|---|---|')
    info = {}
    for n in names:
        h = hashes.get(n, ('?', '?'))
        arch, sub = parse_headers(read(os.path.join(folder, n + '.headers.txt')))
        info[n] = (arch, sub)
        out(f'| `{n}` | {h[0]} B | `{h[1]}` | {arch or "?"} | {sub or "?"} |')

    for n in names:
        ip = os.path.join(folder, n + '.imports.txt')
        if not os.path.exists(ip):
            continue
        imps = parse_imports(read(ip))
        out(f'\n### Importe: `{n}`\n')
        out('| DLL | Bedeutung | Funktionen |')
        out('|---|---|---|')
        for dll in sorted(imps, key=str.lower):
            note = NOTABLE.get(dll, '')
            fns = imps[dll]
            seen = []
            for f in fns:
                if f not in seen:
                    seen.append(f)
            out(f'| `{dll}` | {note} | {", ".join(seen[:14])}'
                  + (' …' if len(seen) > 14 else '') + ' |')

        # auffaellige Funktionen hervorheben
        flat = {f for v in imps.values() for f in v}
        HOT = ['OpenProcess', 'WriteProcessMemory', 'VirtualAllocEx',
               'CreateRemoteThread', 'SetWindowsHookEx', 'QueueUserAPC',
               'LoadLibraryA', 'LoadLibraryW', 'GetProcAddress', 'socket',
               'connect', 'send', 'RegSetValueEx', 'RegCreateKeyEx',
               'CreateService', 'WinExec', 'ShellExecuteW', 'CreateProcessW']
        hot = [h for h in HOT if h in flat]
        if hot:
            out('')
            out(f'**Relevante Funktionen:** {", ".join("`"+h+"`" for h in hot)}')

        # vollstaendige Liste, damit nichts gekuerzt ist
        out('')
        out(f'<details><summary>alle importierten Funktionen ({len(flat)})</summary>')
        out('')
        out('```')
        for dll in sorted(imps, key=str.lower):
            out(dll)
            for f in sorted(set(imps[dll])):
                out('  ' + f)
        out('```')
        out('</details>')

        # DLLs ohne erkannte Funktionsnamen: Originalzeilen zeigen (Beweis statt Behauptung)
        empty = [d for d in imps if not imps[d]]
        for dll in empty:
            raw = extract_block(read(ip), dll)
            if raw:
                out('')
                out(f'**Rohdaten zu `{dll}` in `{n}`** (kein Funktionsname im Import-Table):')
                out('')
                out('```')
                for line in raw:
                    out(line)
                out('```')
    _flush(lines, out_path)
    return 0


def _flush(lines, out_path):
    text = '\n'.join(lines) + '\n'
    if out_path:
        with open(out_path, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(text)
        print(f'{out_path} geschrieben ({len(text)} Bytes, {len(lines)} Zeilen)')
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        out(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
