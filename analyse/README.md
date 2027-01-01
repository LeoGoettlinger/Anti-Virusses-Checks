# Runde 7 — Kuros Bytecode ausführen

Werkzeuge, mit denen die Befunde aus **Abschnitt 15** von `SCAN-BERICHT.md`
reproduzierbar sind. Es wird nichts installiert außer `pycryptodome`:

```bash
pip install --break-system-packages pycryptodome
```

## Vorbereitung

Der Interpreter lädt Klassen aus einem Verzeichnis (Default `/tmp/scan/kuro`):

```bash
mkdir -p /tmp/scan/kuro
python3 -c "import zipfile; zipfile.ZipFile('Kuro-26.3-1.0.1.jar').extractall('/tmp/scan/kuro')"
```

## Läufe

```bash
python3 analyse/run7_execute.py --key        # Schlüsselableitung: Kuro-Bytecode vs. Python
python3 analyse/run7_execute.py --pool       # AES-GCM-Stringpool entschlüsseln
python3 analyse/run7_execute.py --inventory  # Inventar-Digest über das echte JAR
python3 analyse/run7_execute.py --init       # alle <clinit> ausführen + auditieren
```

Erwartete Ausgaben:

| Lauf | Ergebnis |
|---|---|
| `--key` | `b924dd65…707e70` — identisch in beiden Spalten |
| `--pool` | 3.510 B Chiffrat → 3.446 B Klartext, 43 Strings |
| `--inventory` | `720d2333…276431` = Wert aus `META-INF/kuroplus-bootstrap-integrity.json` |
| `--init` | 15/15 Initialisierer laufen durch, 44 JDK-Aufrufe, 0 Datei-/Netz-/Prozess-Spuren; 3 native Bibliotheken (Keychain, libsecret) |

## Dateien

- `mini_jvm.py` — Classfile-Parser und Bytecode-Interpreter (inkl. `ConstantDynamic`,
  `LambdaMetafactory`, `tableswitch`/`lookupswitch`, 32-Bit-Überlauf-Semantik).
- `jdis.py` — Disassembler mit korrekter Operandenlänge und Switch-Dekodierung.
- `run7_execute.py` — JDK-Ersatzschicht (JAR/ZIP, Collections, Streams, JCE) und Treiber.

## Sicherheitshinweis

Der Interpreter führt Fremdcode in einem Python-Prozess aus; die Ersatzschicht
erlaubt **keinen** Datei-, Netzwerk- oder Prozesszugriff außer dem Lesen des
übergebenen JAR. Das JAR selbst sollte trotzdem **nie** mit einem echten Java
gestartet werden — dafür gibt es keinen Grund.

## Runde 10 — Prozessaufrufe und HTTP-Server (Abschnitt 20)

```bash
python3 analyse/run10_http.py --procs      # ProcessBuilder-Aufrufe je os.name
python3 analyse/run10_http.py --handlers   # HTTP-Kontexte + OAuth-Strings
python3 analyse/jdis2.py <klasse.class> [methode]   # Disassembler mit CP-Auflösung
```

`--procs` führt **nichts** aus: `ProcessBuilder.start()` ist durch einen Stub ersetzt,
der das Kommando nur protokolliert. Erwartete Ausgabe: `rundll32`/`open`/`xdg-open`
mit der jeweiligen URL.
