#!/usr/bin/env python3
"""
Prüft gebaute JARs und erzeugt einen Markdown-Bericht.

Aufruf:  python3 analyse/verify_jars.py <datei-oder-ordner> [...]
Ausgabe: Markdown auf stdout (für Release-Body / Step-Summary)
"""
import sys, os, json, zipfile, hashlib, glob


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def check_mod_json(z):
    """fabric.mod.json auslesen, falls vorhanden."""
    for name in z.namelist():
        if name.endswith('fabric.mod.json'):
            try:
                d = json.loads(z.read(name))
            except Exception as e:
                return f"nicht lesbar ({e})"
            deps = d.get('depends', {}) or {}
            parts = [
                f"id `{d.get('id')}`",
                f"Version `{d.get('version')}`",
                f"Lizenz `{d.get('license')}`",
            ]
            if deps:
                parts.append("depends: " + ", ".join(
                    f"{k} {v}" for k, v in list(deps.items())[:6]))
            return " · ".join(parts)
    return None


def inspect(path):
    size = os.path.getsize(path)
    digest = sha256(path)
    rows = []
    info = {'datei': os.path.basename(path), 'bytes': size, 'sha256': digest}

    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        return info, [f"| `{os.path.basename(path)}` | {size} | `{digest}` | "
                      f"kein gültiges ZIP/JAR ({e}) |"]

    names = z.namelist()
    classes = [n for n in names if n.endswith('.class')]
    natives = [n for n in names if n.endswith(('.dll', '.so', '.dylib', '.jnilib'))]
    signed = [n for n in names if n.startswith('META-INF/') and
              n.endswith(('.SF', '.RSA', '.DSA', '.EC'))]
    traversal = [n for n in names if n.startswith('/') or '..' in n.split('/')]
    dupes = len(names) - len(set(names))

    # Zip-Bombe: größte Entpackquote
    ratio = 0.0
    for i in z.infolist():
        if i.compress_size and i.file_size:
            ratio = max(ratio, i.file_size / i.compress_size)

    info.update({
        'eintraege': len(names), 'klassen': len(classes),
        'natives': len(natives), 'signiert': bool(signed),
        'pfad_traversal': traversal, 'duplikate': dupes,
        'max_quote': round(ratio, 1),
    })

    mod = check_mod_json(z)
    details = [
        f"Einträge: **{len(names)}**",
        f"Klassen: **{len(classes)}**",
        f"Native Libs: **{len(natives)}**" + (f" ({', '.join(sorted({n.split('/')[-1] for n in natives})[:4])}…)" if natives else ""),
        f"signiert: **{'ja' if signed else 'nein'}**",
        f"max. Entpackquote: **{ratio:.1f}:1**" + (" ⚠ Zippbombe?" if ratio > 200 else ""),
    ]
    if dupes:
        details.append(f"⚠ **{dupes} doppelte Einträge**")
    if traversal:
        details.append(f"⚠ **Pfad-Traversal: {traversal[:3]}**")
    if mod:
        details.append(mod)

    rows.append(f"| `{info['datei']}` | {size:,} B | `{digest}` | " +
                "<br>".join(details) + " |")
    return info, rows


def main(targets):
    files = []
    for t in targets:
        if os.path.isdir(t):
            files += sorted(glob.glob(os.path.join(t, '**', '*.jar'), recursive=True))
        elif os.path.isfile(t):
            files.append(t)
    if not files:
        print("Keine JAR-Dateien gefunden.")
        return 1

    print("## Artefakt-Prüfung\n")
    print("| Datei | Größe | SHA-256 | Inhalt |")
    print("|---|---|---|---|")
    results = []
    for f in files:
        info, rows = inspect(f)
        results.append(info)
        for r in rows:
            print(r)

    print("\n### Prüfsummen zum Abgleich\n")
    print("```")
    for info in results:
        print(f"{info['sha256']}  {info['datei']}")
    print("```")
    print("\n## Lizenzen\n")
    print("* **Donut** — MIT, Quellen in `donut-client-main(1).zip`")
    print("* **Spectre** — GPL-3.0, Quellen in `Spectre-main(1).zip` (GPL-Pflicht erfüllt)")
    print()
    print("Nicht enthalten: **Grinch** (keine Lizenz im Projekt, nur Draft) und "
          "**Kuro** (kommerzielles Produkt ohne Quellcode).")
    print()
    print("Prüfbericht: `SCAN-BERICHT.md` · Testhinweise: `TESTPLAN.md` · "
          "Mixin-Audit: Abschnitt 16 · Build-Kette: Abschnitt 18")
    print("\n_Geprüft automatisch im Build (analyse/verify_jars.py)._")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['build/libs']))
