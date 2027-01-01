#!/usr/bin/env python3
"""
Vollständiger Risiko-Sweep über alle Quellen.

Scannt jede Quelldatei (C++, Java, Bytecode) nach Markern aus elf Risiko-
Kategorien und erzeugt eine Matrix: welche Kategorie kommt in welchem Projekt
wie oft vor, und in welchen Dateien.

Aufruf:
    python3 analyse/full_sweep.py            # Matrix + Trefferliste
    python3 analyse/full_sweep.py --files    # nur Dateien mit Treffern je Kategorie

Erwartet die entpackten Bäume unter /tmp/scan/{grinch,donut,spectre,kuro}.
"""
import sys, os, re, glob, collections

ROOTS = {
    'Grinch':  ('/tmp/scan/grinch',  ('*.cpp', '*.h', '*.hpp', '*.java')),
    'Donut':   ('/tmp/scan/donut',   ('*.java',)),
    'Spectre': ('/tmp/scan/spectre', ('*.java',)),
    'Kuro':    ('/tmp/scan/kuro',    ('*.class',)),
}

# Kategorie -> (Marker, Erläuterung)
CATS = {
    'netzwerk':   (['import java.net.', 'java.net.http', 'HttpURLConnection',
                    'openConnection(', 'new Socket(', 'ServerSocket', 'DatagramSocket',
                    'InetSocketAddress', 'winsock2.h', 'WSAStartup', '::socket(', 'SOCKET '],
                   'Verbindungen aufbauen oder annehmen'),
    'prozess':    (['Runtime.getRuntime().exec', 'new ProcessBuilder', 'ProcessBuilder',
                    'CreateProcess', 'ShellExecute', 'WinExec'],
                   'fremde Programme starten'),
    'injektion':  (['OpenProcess', 'WriteProcessMemory', 'VirtualAllocEx',
                    'CreateRemoteThread', 'QueueUserAPC', 'loadAgent(',
                    'retransformClasses', 'ptrace'],
                   'in anderen Prozess eingreifen'),
    'persistenz': (['RegSetValue', 'RegCreateKey', 'CurrentVersion\\\\Run',
                    'schtasks', 'CreateService', 'launchd', 'crontab'],
                   'Autostart oder Dienst einrichten'),
    'krypto':     (['MessageDigest', 'Signature.getInstance', 'Cipher.getInstance',
                    'AES/GCM', 'BCrypt', 'CryptEncrypt', 'KeyPairGenerator'],
                   'Verschlüsselung oder Signatur'),
    'laden':      (['defineClass', 'URLClassLoader', 'Class.forName', 'System.load(',
                    'LoadLibraryA', 'LoadLibraryW'],
                   'Code zur Laufzeit nachladen'),
    'dateisystem': (['Files.write', 'FileOutputStream', 'CreateFileW', 'fopen(',
                     'GetTempPath', 'deleteIfExists', 'Remove-Item'],
                    'Dateien schreiben oder löschen'),
    'datensammeln': (['System.getenv', 'System.getProperty', 'getenv(',
                      'NetworkInterface', 'getHardwareAddress', 'ManagementFactory'],
                     'Systemdaten auslesen'),
    'eingabe':    (['SetWindowsHookEx', 'GetAsyncKeyState', 'WH_KEYBOARD', 'RawInput',
                    'OpenClipboard', 'GetClipboardData'],
                   'Tastatur/Maus global abfangen'),
    'bildschirm': (['BitBlt', 'CreateCompatibleBitmap', 'createScreenCapture',
                    'getScreenshot', 'Robot('],
                   'Bildschirm aufnehmen'),
    'zugangsdaten': (['Login Data', 'logins.json', 'key4.db', 'cookies.sqlite',
                      'Local State', 'wallet.dat', 'id_rsa'],
                     'Browser-/Wallet-/SSH-Geheimnisse'),
}


def sources(project):
    root, patterns = ROOTS[project]
    if not os.path.isdir(root):
        return []
    out = []
    for p in patterns:
        out += glob.glob(os.path.join(root, '**', p), recursive=True)
    # Fremdbibliotheken und Build-Artefakte ausklammern
    skip = ('/vendor/', '/build/', '/.gradle/', '/run/', '/META-INF/jars/',
            '/.git/', '/out/', '/bin/')
    return [f for f in out if not any(s in f for s in skip)]


def read_text(path):
    try:
        with open(path, 'rb') as fh:
            raw = fh.read()
    except OSError:
        return ''
    if path.endswith('.class'):
        # Bytecode: druckbare Zeichenketten genügen für Marker
        # Slash- in Punkt-Notation wandeln, damit dieselben Marker greifen
        return '\n'.join(m.decode('latin-1').replace('/', '.') for m in
                         re.findall(rb'[\x20-\x7e]{3,}', raw))
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('latin-1')


def main():
    show_files = '--files' in sys.argv
    matrix = collections.defaultdict(lambda: collections.defaultdict(set))
    totals = {}
    for project in ROOTS:
        files = sources(project)
        totals[project] = (len(files), sum(
            len(read_text(f).splitlines()) for f in files))
        for f in files:
            txt = read_text(f)
            for cat, (markers, _) in CATS.items():
                for m in markers:
                    if m in txt:
                        matrix[project][cat].add(os.path.relpath(f, ROOTS[project][0]))
    print('## Sweep über alle Quellen\n')
    print('| Projekt | Dateien | Zeilen |')
    print('|---|---|---|')
    for p, (n, l) in totals.items():
        print(f'| {p} | {n} | {l:,} |')

    print('\n### Treffer je Kategorie (Dateien)\n')
    cats = list(CATS)
    print('| Kategorie | ' + ' | '.join(totals) + ' |')
    print('|---' * (len(totals) + 1) + '|')
    for cat in cats:
        row = []
        for p in totals:
            n = len(matrix[p].get(cat, ()))
            row.append(str(n) if n else '–')
        print(f'| {cat} | ' + ' | '.join(row) + ' |')

    if show_files:
        for p in totals:
            print(f'\n#### {p}\n')
            for cat in cats:
                fs = sorted(matrix[p].get(cat, ()))
                if not fs:
                    continue
                print(f'**{cat}** ({len(fs)}): ' + ', '.join(
                    '`' + os.path.basename(x) + '`' for x in fs[:12])
                    + (' …' if len(fs) > 12 else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
