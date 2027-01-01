#!/usr/bin/env python3
"""
Baut aus den dumpbin-Rohdaten eines Builds einen Markdown-Bericht.

Erwartet im angegebenen Ordner:
    hashes.txt          je Zeile: <datei> <bytes> <sha256>
    <datei>.headers.txt Ausgabe von `dumpbin /HEADERS`
    <datei>.imports.txt Ausgabe von `dumpbin /IMPORTS`

Aufruf:  python analyse/pe_report.py <ordner>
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
        toks = s.split()
        if len(toks) == 1 and re.fullmatch(r'\S+\.(?:dll|DLL)', toks[0]):
            cur = toks[0]
            out.setdefault(cur, [])
            continue
        if cur is None or len(toks) < 2:
            continue
        if all(hexre.match(t) for t in toks[:-1]):
            name = toks[-1]
            if not hexre.match(name):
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


def main(folder):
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
        print('## Grinch — automatische Prüfung im Build\n')
        print('_Keine dumpbin-Rohdaten gefunden._')
        return 1

    print('## Grinch — automatische Prüfung im Build\n')
    print('Gebaut aus `Grinch-main.zip` auf einem GitHub-Windows-Runner (MSVC x64).')
    print('**Keine Lizenz im Projekt** — nur für den Eigengebrauch, nicht veröffentlichen.\n')

    print('| Datei | Größe | SHA-256 | Architektur | Subsystem |')
    print('|---|---|---|---|---|')
    info = {}
    for n in names:
        h = hashes.get(n, ('?', '?'))
        arch, sub = parse_headers(read(os.path.join(folder, n + '.headers.txt')))
        info[n] = (arch, sub)
        print(f'| `{n}` | {h[0]} B | `{h[1]}` | {arch or "?"} | {sub or "?"} |')

    for n in names:
        ip = os.path.join(folder, n + '.imports.txt')
        if not os.path.exists(ip):
            continue
        imps = parse_imports(read(ip))
        print(f'\n### Importe: `{n}`\n')
        print('| DLL | Bedeutung | Funktionen |')
        print('|---|---|---|')
        for dll in sorted(imps, key=str.lower):
            note = NOTABLE.get(dll, '')
            fns = imps[dll]
            seen = []
            for f in fns:
                if f not in seen:
                    seen.append(f)
            print(f'| `{dll}` | {note} | {", ".join(seen[:14])}'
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
            print(f'\n**Relevante Funktionen:** {", ".join("`"+h+"`" for h in hot)}\n')
    return 0


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1]))
