# Malware-/Virus-Prüfbericht

**Repository:** `LeoGoettlinger/Anti-Virusses-Checks`
**Branch:** `arena/3e7e1df8-anti-virusses-checks` (Basis-Commit `1532f62`)
**Datum:** 2026-12-31
**Geprüfte Dateien:** 4 (3 Quellcode-Archive, 1 Binär-JAR)

---

## 1. Kurzfazit

**In keiner der vier Dateien wurde Code gefunden, der Nutzerdaten stiehlt, Passwörter/Browser-Daten/Wallets ausliest, Daten an einen fremden Server exfiltriert oder Dateien im System manipuliert, die nicht zum Programm gehören.**

Alle vier Dateien sind **Minecraft-Cheat-Clients** — also unerwünschte Software („HackTool"), aber nach der statischen Analyse **keine Malware im Sinne von Stealer/RAT/Ransomware**. Die drei ZIPs enthalten reinen Quellcode, der erst kompiliert werden müsste; das JAR (Kuro) ist dagegen ein fertiges, obfuskiertes Binary und damit das einzige echte Ausführungsrisiko.

Zwei Dinge sind inzwischen **bewiesen statt vermutet**:

- **Die drei Quellcode-Archive sind unveränderte Upstream-Stände.** Jede einzelne Datei wurde per Git-Blob-SHA1 gegen den echten Commit bei GitHub geprüft: Spectre 707/707 und Donut 283/283 byte-identisch, Grinch 338/376 identisch und 38 nur mit anderem Zeilenende (CRLF, ImGui-Projektdateien) — 0 inhaltliche Abweichungen, 0 zusätzliche, 0 fehlende Dateien.
- **Kuros eigene Methoden liefern die Ergebnisse selbst.** Ein eigens geschriebener Mini-Interpreter führt den echten Bytecode aus: die Schlüsselableitung, die AES-GCM-Entschlüsselung der String-Pools und der Inventar-Digest entstehen durch Kuros Code und stimmen Byte für Byte mit den unabhängigen Rechnungen überein (`720d2333…`, Abschnitt 15).
- **Die statischen Initialisierer tun nichts Verstecktes.** Alle 15 `<clinit>`-Blöcke wurden im Interpreter ausgeführt: sie entschlüsseln jeweils ihren eigenen Stringpool und bauen Konstanten — kein Datei-, Netzwerk- oder Prozesszugriff. Einzige Systembindung: der OS-Schlüsselspeicher über JNA (Keychain/Secret Service, Abschnitt 15.10).
- **Das Kuro-JAR ist nach der Signatur nicht manipuliert.** Die Ed25519-Signatur des Integritätsmanifests ist gültig, und die darin signierte Prüfsumme habe ich aus den 111 JAR-Einträgen selbst nachgerechnet — sie stimmt exakt.

| Datei | Typ | Ergebnis | Risiko |
|---|---|---|---|
| `donut-client-main(1).zip` | Quellcode (Java/Fabric) | keine Malware-Indikatoren | 🟢 niedrig |
| `Spectre-main(1).zip` | Quellcode (Java/Fabric) | keine Malware, aber Tokens im Klartext | 🟡 mittel |
| `Grinch-main.zip` | Quellcode (C++/Java) | keine Malware, aber DLL-Injektor | 🟠 erhöht |
| `Kuro-26.3-1.0.1.jar` | fertiges Binary, obfuskiert | String-Pools entschlüsselt: kein Stealer, aber Lizenz-Downloader | 🟠 erhöht |

---

## 2. Geprüfte Dateien und Hashes

| Datei | Größe | SHA-256 |
|---|---|---|
| `Grinch-main.zip` | 2.627.943 B | `1cbf8cf527c8c8f31925572c26cd31f7e855e6ba3c02ee92ca4e18f2d16b7099` |
| `Spectre-main(1).zip` | 18.216.039 B | `26809d12393b96fa0a458b8fcc37357cfab2e3d0af558efbc6402829699ebafa` |
| `donut-client-main(1).zip` | 2.518.757 B | `f954439c6d5d2e675f6c28b78752f7583223aaea480527a7f8790dd9701a2468` |
| `Kuro-26.3-1.0.1.jar` | 22.026.353 B | `a2932672a72363d0b45ca86b7022efe9ef48541e35b85536df3be4922b78082f` |

Diese Hashes lassen sich bei [VirusTotal](https://www.virustotal.com) einwerfen (`Search` → Hash einfügen). Zum Zeitpunkt dieser Prüfung lag **kein** VT-Ergebnis vor — es wurde nichts hochgeladen und keine Cloud-Datenbank abgefragt.

---

## 3. Vorgehen (Methodik)

Kein ClamAV/Defender in dieser Umgebung verfügbar (`clamscan`, `freshclam` nicht vorhanden). Deshalb wurde mehrgleisig statisch geprüft:

1. **Archiv-Inventar** aller vier Container (Einträge, Dateitypen, Pfad-Traversal, absolute Pfade, ausführbare Dateien).
2. **Extraktion** nach `/tmp/scan/{grinch,spectre,donut,kuro}` — 2.083 Dateien inkl. verschachteltem `kuroplus-free-client.jar`.
3. **Pattern-Scan** in 17 Kategorien: Discord-/Webhook-URLs, Token-Griffe (localStorage, leveldb, `Login Data`, Wallet-Pfade), Base64-Blobs, `eval`/`ScriptEngine`, `Runtime.exec`/`ProcessBuilder`, `System.load`, Autostart-Persistenz, Exfil-Endpunkte, Crypto-APIs usw., inklusive URL-Extraktion mit Whitelist.
4. **Manuelles Code-Review** der auffälligen Dateien (Injektor, Attach-Logik, Netzwerk, Account-Speicherung).
5. **YARA** mit den offiziellen [Yara-Rules](https://github.com/Yara-Rules/rules): `capabilities` + `antidebug_antivm` + `crypto` — über alle extrahierten 2.083 Dateien und zusätzlich direkt über die vier Original-Container.
6. **Constant-Pool-Analyse** der obfuskierten Kuro-Klassen (Java-Konstantenpool parsen statt nur Strings greppen) für `ProcessBuilder`, `HttpServer`, `Socket`, `Cipher`, `defineClass`, `getenv`.
7. **Archiv-/Native-Check**: ZIP-Kommentare, angehängte Payloads hinter dem EOCD, echte PE/ELF/Mach-O-Magic — auch in den 97 verschachtelten JARs.
8. **Eigener JVM-Bytecode-Disassembler** (pure Python, kein JDK nötig): Constant-Pool, Methoden-Code, invokedynamic-Rezepte — damit wurden die Krypto-Routinen von Kuro gelesen statt geraten.
9. **Entschlüsselung der Kuro-String-Pools** (AES/GCM, Schema in 4.5): 22/22 `.bin`-Blobs, 938 Klartext-Strings.
10. **ZIP-Forensik**: zentrales Verzeichnis gegen lokale Header, Duplikate, überlappende Datenbereiche, RTLO-Namen, Daten hinter dem EOCD.
11. **Signaturprüfung**: Ed25519-Verifikation des Kuro-Manifests und Nachrechnen der inventarisierten JAR-Prüfsumme.
12. **Herkunftsabgleich**: Git-Blob-SHA1 aller Dateien gegen die echten Commit-Bäume bei GitHub (`NotGrinch/Grinch`, `cody-raves/Spectre`, `Raindots/donut-client`).
13. **Secrets-Scan** über alle Quellcode-Archive.
14. **YARA mit dem vollen Malware-Ruleset** (412 Regeldateien aus `malware`, `packers`, `exploit_kits`, `webshells`, `email`, `maldocs` — 8 inkompatible Altdateien übersprungen).
15. **Ausführung statt Analyse** (Runde 7): eigener Mini-JVM-Interpreter in Python, der Kuros echte `.class`-Dateien lädt und ausführt — Schlüsselableitung, AES-GCM-Entschlüsselung und der Inventar-Digest wurden von Kuro selbst berechnet und gegen die unabhängigen Python-Rechnungen gehalten (Abschnitt 15).

---

## 4. Ergebnisse im Detail

### 4.1 `donut-client-main(1).zip` — 🟢 unauffällig

- 349 Einträge, 228 Java-Dateien, Fabric-Mod für Minecraft 1.21.11 (Java ≥ 21).
- **0 Treffer** für Webhooks, Discord, Browser-/Wallet-Zugriffe, Base64-Obfuskation, `Crypto`, `ScriptEngine`, Autostart.
- Einziger Netzwerk-Treffer: `ServerSocket` auf `127.0.0.1` in einem GameTest — Testcode.
- Externe URLs nur Lizenzen (GNU) und `aka.ms/MinecraftEULA`.
- Build: ausschließlich `mavenCentral()` für Fabric/Minecraft/JUnit.
- Einzige Binaries: `gradle-wrapper.jar` + `gradlew.bat` (Standard-Gradle-Wrapper).
- **Fazit:** keine Malware-Indikatoren. Sauberster Stand der vier.

### 4.2 `Spectre-main(1).zip` — 🟡 kein Schadcode, aber Datenschutzproblem

- 808 Einträge, 640 Java-Dateien. Fabric-Client für MC 26.2.
- **Discord/Webhook nachweislich entfernt:** keine passenden Klassen, keine `discord.gg`/`discordapp.com`-URLs, und `tools/verify-release.py` bricht den Build ab, falls solche Klassen/Strings wieder auftauchen. `SECURITY-REPORT.md` dokumentiert die Entfernung für 0.9.1.
- Netzwerk ausschließlich legitim: Microsoft-/Xbox-Live-Login (`login.live.com`, `xboxlive.com`), `api.minecraftservices.com/minecraft/profile`, Mojang-Skin-APIs, Mojang Friends-Service (der Access-Token geht **nur** dorthin), `lrclib.net` für Songtexte, JCEF für Media.
- **Bestätigte Schwäche:** `database/account/Accounts.java` speichert Microsoft-Refresh-Tokens und Session-Access-Tokens **im Klartext** in `config/spectre/accounts.json`; Proxy-Passwörter ebenfalls. Das ist kein Remote-Diebstahl, aber wer Zugriff auf den Config-Ordner oder ein Backup hat, hat die Accounts.
- Die `.anc`-Dateien sind „ANCH"-Format (Spectre-eigene Daten), `.schem` sind gzip-komprimierte Schematic-NBTs — keine Binär-Payloads.
- **Fazit:** kein Malware-Verdacht; Token-Hygiene beachten (Config nicht teilen, nicht in Cloud-Sync/Logs).

### 4.3 `Grinch-main.zip` — 🟠 Cheat-Tool mit echtem DLL-Injektor

- 475 Einträge, C++/Java, Windows-x64-Client + Fabric-Agent.
- **Kein klassischer Stealer/RAT:** 0 Discord/Webhook/Base64/Browser/Wallet-Treffer, 0 externe URLs in den eigenen 105 Textdateien.
- **Aber aggressiv auf Systemebene:** `loader/inject.cpp` ist ein Manual-Map-DLL-Injektor — `WriteProcessMemory`, `VirtualProtectEx`, anonyme Allokation (`VirtualAlloc`), Thread-Hijack per RIP-Redirect, TLS-Callbacks (`TlsAlloc`, `RtlAddFunctionTable`) und ein PE-Magic-Wipe (`MZ`/`PE`-Header werden genullt, damit der Speicher-Scan nichts findet). Genau dieses Muster melden AV-Engines als `HackTool`/`Injector`/`Trojan:Win32/Wacatac`-artige Heuristik.
- **Attach-Mechanismus:** `desktop/attach.cpp` schreibt ein Agent-JAR unter Zufallsnamen nach `%TEMP%`, attached per JVM Attach API an `javaw`, löscht die Datei beim Beenden. `core/external/ExternalGame.cpp` startet ein externes Game über `CreateProcessW` aus einer Resource.
- **Netzwerk nur lokal:** TCP ausschließlich `127.0.0.1:7866`. Keyboard-/Mouse-Hooks (`WH_KEYBOARD_LL`, `WH_MOUSE_LL`, `SetWindowsHookExW`) dienen nur Hotkeys, es wird nichts mitgeloggt.
- **Kosmetischer Fund:** `core/threads.h` schreibt ein Debug-Log nach einem hartkodierten Entwicklerpfad `C:\Users\rey\Downloads\Client\GRINCH-Client\build\test\tlsboot.log` — Rest einer Debug-Session, kein Schadverhalten (auf anderen Rechnern existiert der Pfad nicht).
- YARA-Treffer `ThreadControl__Context` und `inject_thread` in `loader/inject.cpp` sowie `SEH__vectored` in `internal/dllmain.cpp` bestätigen die Injektions-Fähigkeiten.
- **Fazit:** keine Datendiebstahl-Absicht erkennbar, aber ein Tool, das bewusst wie ein Injector arbeitet. Nur selbst kompilieren — **niemals** eine fremde `Grinch.exe` ausführen.

### 4.4 `Kuro-26.3-1.0.1.jar` — 🟠 kein Stealer, aber ein Lizenz-Downloader

Das einzige **fertige Binary**. Die erste Runde endete mit „nicht vollständig verifizierbar", weil 22 hochentropische `.bin`-Blobs den eigentlichen Bootstrap-Stringpool verschlüsseln. Diese Blobs sind jetzt **vollständig entschlüsselt** (22/22, 938 Strings) — siehe 4.5. Damit ist die Architektur offengelegt:

**Was Kuro technisch ist:** ein lizenzgebundener Cheat-Loader mit Browser-Login.

- **Lokaler Setup-Server:** `com.sun.net.httpserver.HttpServer` auf `http://127.0.0.1:<port>`, Routen `/setup`, `/callback`, `/setup/fonts/*`, `/callback/free`. Er liefert ausschließlich eigene JAR-Ressourcen (Setup-Seite, Inter-Fonts) aus und setzt saubere Header (`Content-Security-Policy: default-src 'none' …`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`). Der gefundene `ProcessBuilder` startet **nur** den Systembrowser: `rundll32 url.dll,FileProtocolHandler` (Windows), `open` (macOS), `xdg-open` (Linux) — **kein** freier Kommando-Aufruf.
- **Login-Flow:** OAuth 2.0 mit PKCE — `/oauth/authorize?response_type=code&client_id=kuroplus-fabric&code_challenge_method=S256&…`, danach `/oauth/token` mit `grant_type=authorization_code`, `code_verifier`, `redirect_uri`. Der Flow läuft über `kuro.plus`, nicht über einen fremden Dienst.
- **Backend-API:** `/api/devices/enroll`, `/api/releases/select`, `/api/releases/download/<id>`, `/api/releases/unlock`, `/api/sessions/heartbeat`, `/api/sessions/close`, `/api/sessions/theme`, `/api/gameplay-server/decision`, `/api/device/challenge`. Alles Lizenz-/Lease-Verwaltung.
- **Gerätebindung:** erzeugt einen P-256-Schlüssel (`secp256r1`, `SHA256withECDSA`) und legt ihn im **OS-Credential-Store** ab — Windows DPAPI, macOS Keychain (`SecKeychainFindGenericPassword`/`AddGenericPassword`), Linux libsecret/GLib (`secret_password_storev_sync`). Service-Name: `kuroplus-device`, Beschreibung `KuroPlus device key`. Zusätzlich `device.json` / `device-keystore.properties` unter `%APPDATA%\Roaming\KuroPlus`, `~/Library/Application Support/KuroPlus` bzw. `$XDG_DATA_HOME/kuroplus`.
- **Kryptografie:** X25519 + HmacSHA256 zum Verpacken des Startup-Keys (`kuroplus-startup-key-v1`), Ed25519 für signierte Dokumente (`kuroplus-gameplay-proof-v1`), AES/GCM für die Paketteile (`kuroplus-package-part-v1`), SHA-256 durchgängig.
- **Payload:** die eigentliche Cheat-JAR wird als „protected package" nach `resourcepacks/client/` geladen, gegen ein offline-signiertes Release plus `META-INF/kuroplus-delivery.json`-Trace geprüft (inkl. Pfad-Traversal-Abwehr, Größenlimits, Duplikat-Check) und per Fabric `addUrlFwd`/`addURL` in den Classpath gehängt; Entrypoint `kuro.ProtectedClient`. Zur Laufzeit wird sie nach `tmpdir` bzw. `/dev/shm` entpackt (`resources-*.jar`, `runtime.lock`, Rechte `rw-------`/`rwx------`).
- **Lesen der eigenen Startparameter:** `--username` / `--uuid` aus der Minecraft-Kommandozeile (für den Gameplay-Proof). Kein Zugriff auf fremde Prozesse.

**Was ausdrücklich NICHT gefunden wurde** (in 938 entschlüsselten Strings + 9.889 Klassen-Strings + Konstantenpools):
keine Browser-Pfade (`Login Data`, `leveldb`, `cookies`), keine Wallet-Dateien, kein Clipboard, kein Screenshot/`Robot`, keine Keylogger-Hooks, keine Registry-/Autostart-Persistenz (`HKCU\…\Run`, `schtasks`), keine PowerShell/`cmd.exe`, keine Discord-Webhooks, keine fremden Hosts — die einzige URL im gesamten Bootstrap ist `http://127.0.0.1:<port>`.

**Was bleibt (ehrlich benannt):**
1. **Kuro+ selbst ist nicht in dieser Datei.** Das JAR enthält den *Free*-Client (geprüft, sauber). Der bezahlte Client wird zur Laufzeit von `kuro.plus` nachgeladen und ist kryptografisch signiert — sein Inhalt ist von hier aus prinzipiell nicht prüfbar.
2. **Stiller Auto-Update-Mechanismus:** „Staged KuroPlus {} for the next launch" — beim nächsten Start wird ein neues Paket aktiv, ohne dass du es siehst.
3. **Obfuskation + verschlüsselte Strings** bleiben ein bewusstes Verstecken; AV-Engines stufen so etwas regelmäßig als Riskware/Downloader ein.
4. **Datenschutz:** Geräte-Fingerprint (P-256-Key, `os.name`/`os.arch`/`os.version`) wird an `kuro.plus` gebunden und signiert.
5. Es ist und bleibt ein Cheat-Client → Bans wahrscheinlich.

**Fazit:** Kein Datenklau, keine Persistenz, kein verstecktes Fremdziel. Aber es ist ein Loader, der signierten Fremdcode nachlädt und ausführt — deshalb 🟠 statt 🔴 oder 🟢.

### 4.5 Wie die Entschlüsselung funktioniert (reproduzierbar)

Die 22 `.bin`-Dateien sind kein Zufall: `kb/k60a3d3c50898dd99` ist ein selbstgebauter String-Pool-Decoder. Rekonstruiert aus dem Bytecode (eigener JVM-Disassembler, ohne JDK):

```
Dateiformat:  "KP4\x03" (int 0x4B503403) + 3× [int32 len][AES-GCM(len Bytes)]
Salt:         5eac78035ec7294f7874e84f3f48fb9a2b6938ba2114c0dab48c05b8a885773a   (Konstante im Decoder)
callerName:   <Klassenname mit Punkten> + ":" + hex(SHA-256(<eigene .class-Datei>))
Dateiname:    hex(SHA-256("path" + \0 + Salt + \0 + callerName)) + ".bin"
pro Stripe i: tag = "stripe/" + i + "/" + callerName
              key = SHA-256("key" + \0 + Salt + \0 + tag)
              iv  = SHA-256("iv"  + \0 + Salt + \0 + tag)[:12]
              AES/GCM/NoPadding, 128-Bit-Tag
Klartext:     int16 Anzahl + je int16 Länge + UTF-16BE-Zeichen
Rekombination: die drei entschlüsselten Stripes werden byteweise verschränkt (out[3k+i] = stripe_i[k])
```

Ergebnis: **22/22 Pools, 938 Strings**. Der Schlüssel hängt an der eigenen Klassendatei — die String-Pools sind also gleichzeitig eine Integritätsbindung: wird eine Bootstrap-Klasse verändert, entschlüsseln sich ihre Strings nicht mehr.

## 5. YARA-Ergebnisse und False Positives

| Container | Treffer |
|---|---|
| `donut-client-main(1).zip` | 1× `Big_Numbers3` (Doku) |
| `Spectre-main(1).zip` | 2× `Big_Numbers3` (SECURITY-REPORT) |
| `Grinch-main.zip` | 17 Treffer / 10 Regeln (siehe unten) |
| `Kuro-26.3-1.0.1.jar` (außen) | 1× `Big_Numbers3`, 1× `PM_Zip_with_js` |
| `kuroplus-free-client.jar` (innen) | 1× `Big_Numbers0` |

Volles Malware-Ruleset (412 Regeldateien) über die vier Original-Container: **Grinch 0, Spectre 0, Donut 0, Kuro 1 Treffer** (`PM_Zip_with_js`). Diese Regel sucht nur nach „PK" + der Zeichenfolge `.js` und ist hier ein reiner Fehlalarm: **beide Kuro-JARs enthalten null `.js`/`.jse`/`.vbs`/`.hta`-Dateien** (112 bzw. 673 Einträge geprüft). Der Treffer kommt von Inline-JavaScript in der Setup-HTML und `.json`-Assets.

Einordnung:

- **`Big_Numbers0/1/3`** = Zufallszahlen-Tabellen in Fonts/Base64-Strings — reines Rauschen.
- **`screenshot`, `keylogger`, `spreading_file`** treffen in `vendor/imgui` (ImGui-Demo/Backends: das Wort „keylogger" steht dort in Kommentaren, „screenshot" in Clipboard-/Backend-Code) — Fremdbibliothek, kein Grinch-Code.
- **`ThreadControl__Context`, `inject_thread`, `SEH__vectored`, `win_mutex`** treffen in `loader/inject.cpp`, `internal/dllmain.cpp`, `loader/main.cpp` — **echte** Injektions-APIs, aber Teil des dokumentierten Cheat-Mechanismus, keine versteckte Schadfunktion.
- Zusätzlich geprüft: der „Runtime/exec"-Treffer-Haufen im Kuro-Inner-JAR löst sich bei genauerem Hinsehen auf — es sind Annotationen (`@Deprecated`-Style-Retention), Mixin-Klassen und Command-Interfaces; nur `ModuleClassLoader`/`RemoteModuleManager` nutzen wirklich `defineClass`, und das nur für lokale JARs.

---

## 6. Übergreifende Struktur-Prüfungen (alle 4 Dateien)

- **Kein Path-Traversal** und keine absoluten Pfade in den Archiven.
- **ZIP-Kommentare** sind 40-stellige Hex-Strings (GitHub-typisch: Commit-Hash), **keine angehängten Payloads** hinter dem zentralen Verzeichnis (Trailing-Bytes = Kommentarlänge, bei Kuro 0).
- **Keine versteckten `.exe`/`.dll`/`.bat`** außer: Grinch-Vendor-Build-Skripte (ImGui/MinHook), Donuts `gradlew.bat`/`gradle-wrapper.jar` (Standard-Gradle), LWJGL-Natives in Kuro.
- **Keine `.class`-Datei** außerhalb der erwarteten Pakete, kein `META-INF/services`-Hijacking.
- Sichtbare Dotfiles sind nur `.gitignore`, `.editorconfig`, `.github/`-Workflows (ImGui-Upstream) und `docs/.nojekyll`.

---

## 7. Integrität, Signaturen und Herkunft

### 7.1 ZIP-Forensik (versteckte Payloads)

Eigener ZIP-Parser, der **zentrales Verzeichnis gegen lokale Header** prüft — dort verstecken sich typischerweise manipulierte Downloads (doppelte Einträge, überlappende Datenbereiche, abweichende Größen/CRCs, RTLO-Namen, angehängte Daten).

| Container | Einträge | Doppelte | Überlappungen | Name/CRC-Abweichung | RTLO/Non-ASCII | Daten nach EOCD |
|---|---|---|---|---|---|---|
| `Grinch-main.zip` | 475 | 0 | 0 | 0 | 0 | 0 |
| `Spectre-main(1).zip` | 808 | 0 | 0 | 0 | 0 | 0 |
| `donut-client-main(1).zip` | 349 | 0 | 0 | 0 | 0 | 0 |
| `Kuro-26.3-1.0.1.jar` | 112 | 0 | 0 | 0 | 0 | 0 |
| `kuroplus-free-client.jar` | 673 | 0 | 0 | 0 | 0 | 0 (16 B = Data-Descriptor des letzten Eintrags) |

Kein Eintrag ist verschlüsselt, keiner nutzt ein ungewöhnliches Kompressionsverfahren, und zwischen dem letzten Datenblock und dem zentralen Verzeichnis liegt **kein unkartierter Byte-Bereich** (0 B bei allen). Damit scheidet die klassische „zweite ZIP im Anhang"-Technik aus.

Zusätzlich: die **81 Modul-JARs** im Free-Client enthalten ausschließlich Pfade unter `kat/`, `assets/` oder `META-INF/` — kein einziger Eintrag außerhalb, keine `Class-Path`-Manipulation.

### 7.2 Herkunft: Git-Blob-Abgleich mit den echten GitHub-Commits

Ein ZIP-Kommentar mit 40 Hex-Zeichen behauptet nur, von GitHub zu kommen. Deshalb habe ich die **Git-Blob-SHA1 jeder Datei** berechnet (`sha1("blob <len>\0" + inhalt)`) und gegen den echten Commit-Baum der GitHub-API gehalten:

| Archiv | Repository | Commit | Datum | Ergebnis |
|---|---|---|---|---|
| `Grinch-main.zip` | `NotGrinch/Grinch` | `d0c09ac4…c58e` | 2026-12-20 | 338/376 byte-identisch, 38 nur Zeilenenden (CRLF/LF), **0 inhaltlich abweichend** |
| `Spectre-main(1).zip` | `cody-raves/Spectre` | `d5a7dd3d…f6da` | 2026-10-26 | **707/707 byte-identisch** |
| `donut-client-main(1).zip` | `Raindots/donut-client` | `9b6af733…32e1` | 2026-11-25 | **283/283 byte-identisch** |

- Die 38 Abweichungen bei Grinch liegen ausschließlich in `vendor/imgui/examples/**` (`.vcxproj`, `.filters`, `.sln`, `.natvis`) und verschwinden vollständig, sobald man CRLF→LF normalisiert — das ist GitHubs `.gitattributes`-Verhalten beim ZIP-Export, keine Manipulation.
- **Keine Datei fehlt, keine ist zusätzlich da** (0 Extra, 0 Missing bei allen drei).
- Der Spectre-Commit heißt wörtlich *„Remove Discord integration and publish client behavior report for 0.9.1"* — deckt sich exakt mit dem, was ich im Code und in `SECURITY-REPORT.md` gefunden habe.

**Ergebnis: Alle drei Quellcode-Archive sind unveränderte Upstream-Stände.** Niemand hat nach dem Download etwas eingeschleust.

### 7.3 Kuro: die eingebaute Signaturkette nachgerechnet

Kuro ist das einzige Binary — hier habe ich die Selbstverteidigung des Programms als Prüfwerkzeug benutzt, statt ihr zu glauben:

1. `META-INF/kuroplus-bootstrap-integrity.json` enthält `payload` (Base64-JSON mit `sha256` + `type`) und `signature` (Base64url).
2. Signatur mit `releaseKey` aus den Properties (Ed25519, SPKI) geprüft → **✅ gültig**. Mit `leaseKey` → ungültig, wie es sein soll (der signiert Leases, nicht das Manifest).
3. Die im Payload genannte Prüfsumme `720d2333…6431` habe ich **aus den JAR-Inhalten selbst nachgebaut**. Die Kanonisierung ließ sich aus dem Bytecode ableiten und ist:

```
inventory = SHA-256( für jeden Eintrag, sortiert nach Name, ohne das Manifest selbst:
                       name (ASCII) + 0x00 + SHA-256(entpackter Inhalt) )
```

Das Ergebnis stimmt **exakt** mit der signierten Prüfsumme überein — und deckt **111 von 112 Einträgen** ab.

**Bedeutung:** Das JAR ist bis auf das Manifest selbst vollständig durch die Signatur abgedeckt. Es wurde nach dem Signieren nicht verändert, kein Eintrag ausgetauscht, keiner hinzugefügt. Das ist keine Vertrauensaussage über den Hersteller — aber es schließt Manipulation auf dem Transportweg (Download-Manipulation, „angetackertes" JAR, nachträglich eingeschleuster Eintrag) aus.

### 7.4 Geheimnisse im Quellcode

Suche nach API-Keys, Tokens, privaten Schlüsseln, Zertifikaten und bekannten Schlüsselformaten (`ghp_`, `AKIA`, `xox[baprs]-`, Discord-Webhook-URLs) in allen drei Quellcode-Archiven: **keine Treffer**. Es gibt keine `.pem`-, `.p12`-, `.jks`- oder `.keystore`-Dateien. Der einzige Discord-Treffer ist eine *Assertion* in Spectres `tools/verify-release.py`, die den Build abbricht, wenn Discord-Code auftaucht.

---

## 8. Handlungsempfehlungen

**Für alle vier:** Es sind Cheat-Clients. Selbst wenn kein Schadcode drin ist, verstoßen sie gegen die Nutzungsbedingungen praktisch jedes Minecraft-Servers, und ein Ban (inkl. IP-/Hardware-Ban) ist wahrscheinlich. Für Online-Server nicht verwenden.

**Kuro:**
1. Der Bootstrap ist jetzt inhaltlich bekannt und **nicht schädlich im Sinne von Stealer/RAT** — aber er lädt signierten Fremdcode von `kuro.plus` nach und aktiviert ihn beim nächsten Start. Das ist ein legitimes Update-Design und gleichzeitig der einzige Punkt, den niemand von außen prüfen kann.
2. Wenn du es testest: Wegwerf-VM, kein echter Microsoft-Account, kein Haupt-Minecraft-Profil. Der Login läuft über den Systembrowser mit PKCE — dort siehst du vor dem Klick die Domain, das ist deine Kontrolle.
3. Der Gerätebindungs-Schlüssel landet in DPAPI/Keychain/libsecret. Nach dem Test: `%APPDATA%\Roaming\KuroPlus` löschen und den Eintrag `kuroplus-device` aus dem Credential-Store entfernen.
4. Traffic-Mitschnitt ist trotzdem sinnvoll — nicht um Malware zu finden, sondern um zu sehen, welche Release-Datei geladen wird.
5. **Lizenz-/Vertragsrisiko:** `leaseKey`/`releaseKey` plus Geräte-Fingerprint binden die Installation an dieses Gerät.

**Grinch:** Nur selbst aus den Quellen bauen (`build.ps1`, MSVC/CMake). Jede fertige `Grinch.exe` von Dritten ist hochriskant, weil der Injektor-Code beliebiges DLL-Mapping erlaubt — wer die Build-Pipeline kontrolliert, kontrolliert auch, was injiziert wird.

**Spectre:** Nutzbar im Sinne von „kein Schadcode", aber `config/spectre/accounts.json` enthält deine Microsoft-Tokens im Klartext. Datei nicht weitergeben, nicht in Dropbox/OneDrive/Git synchronisieren, nicht in Logs oder Screenshots zeigen. Wenn die Datei irgendwo gelandet ist: Microsoft-Passwort ändern und alle Geräte abmelden.

**Donut:** Unauffälligster Kandidat, wenn es denn sein muss.

---

## 9. Grenzen dieser Prüfung

- **Statische Analyse only.** Nichts wurde ausgeführt. Die verschlüsselten Kuro-Strings sind inzwischen entschlüsselt, aber der zur Laufzeit von `kuro.plus` nachgeladene Kuro+-Client war nie Teil dieser Prüfung.
- **Kein Signatur-Scanner.** Ohne ClamAV/Defender/VirusTotal-API gibt es keine Aussage wie „0/70 Engines". Die YARA-Regeln decken Fähigkeiten und bekannte Familien ab, nicht jede Variante.
- **Keine dynamische Analyse.** Keine Sandbox, kein Netzwerk-Mitschnitt, keine Verhaltensbeobachtung.
- **Kuro: Bootstrap vollständig, Payload nicht.** Der Loader ist bis auf die Bytecode-Ebene offengelegt (938 Strings im Klartext). Der kostenpflichtige Client wird separat geladen und ist nur über seine Signatur, nicht inhaltlich prüfbar.

Wenn du willst, kann ich als Nächstes (a) die Kuro-`.bin`-Blobs mit den im Bootstrap gefundenen Schlüsselkandidaten zu entschlüsseln versuchen, (b) die 81 Modul-JARs einzeln nach `Class.forName`/Reflection-Zugriffen auf fremde Pakete durchsuchen, oder (c) einen fertigen VirusTotal-/Hash-Check-Befehl für dich zusammenstellen.

---

## 10. Was sich gegenüber der ersten Runde geändert hat

| Punkt | Runde 1 | Runde 2 (dieser Stand) |
|---|---|---|
| Kuro-Strings | „verschlüsselt, nicht lesbar" | 22/22 Pools entschlüsselt, 938 Strings im Klartext |
| `HttpServer` im Bootstrap | „vermutlich lokaler Setup-Server" | bestätigt: `/setup`, `/callback`, `/setup/fonts/*`, nur eigene Ressourcen |
| `ProcessBuilder` | „könnte beliebige Prozesse starten" | bestätigt harmlos: öffnet nur den Browser (`rundll32`/`open`/`xdg-open`) |
| Netzwerkziel | „`kuro.plus`, unklar wofür" | OAuth-PKCE-Login + Lizenz-/Release-API, 9 Endpunkte dokumentiert |
| Gerätebindung | „`leaseKey`/`releaseKey`, unklar" | P-256-Key in DPAPI/Keychain/libsecret, signierte Ed25519-Dokumente |
| YARA | nur `capabilities`/`antidebug`/`crypto` | zusätzlich 412 Malware-/Packer-/Exploit-/Webshell-Regeln |
| Gesamturteil Kuro | 🔴 nicht verifizierbar | 🟠 kein Stealer, aber signierter Fremdcode-Nachlader |
| Kuro-Signatur | ungeprüft | Ed25519 gültig, Inventar-Prüfsumme nachgerechnet und identisch |
| Herkunft der ZIPs | „sieht nach GitHub aus" | Git-Blob-Abgleich gegen echte Commits: 100 % unverändert |
| ZIP-Struktur | nur auf Traversal geprüft | Header-Forensik: 0 Duplikate, 0 Overlaps, 0 Daten hinter EOCD |
| Modul-JARs (81) | nur String-Scan | Strukturprüfung: keine Einträge außerhalb `kat/`, `assets/`, `META-INF/` |
| Einstiegspunkt-Verhalten | unbekannt | `Minecraft.stop()` bei Lizenzablauf, nirgends `System.exit`/`halt` |
| Free-Client-Integrität | ungeprüft | eigener JAR-Eintrag, von derselben Signatur gedeckt |
| Supply-Chain | ungeprüft | keine `FetchContent`, scoped Maven-Repo, Gradle-Download mit SHA-256 |
| Laufzeit-Downloads | ungeprüft | nur Spectre/JCEF (Chromium ~150 MB, URL-Allowlist, isoliertes Profil) |
| Sichere Programmierung | ungeprüft | 0 Deserialisierung, 0 XXE, 0 JNDI, 0 Shell-Konkatenation, Profilnamen gefiltert |
| Anti-Analyse / Tarnung | ungeprüft | 0 Treffer für VM-/Sandbox-/Debugger-Erkennung |
| Angehängte Bytes in Klassen | ungeprüft | 0 von 487 Class-Dateien |
| Native Bibliotheken | ungeprüft | 35/35 erwartet, Importe nur Textrendering, kein Netzwerk/Registry |
| Steganografie in Assets | ungeprüft | 0 (TTF-„Anhang" = 1–2 Byte Ausrichtungs-Nullen) |
| Anti-Forensik | ungeprüft | keine Datei-/Log-Löschung, „Panic" deaktiviert nur Module |
| Access Widener | ungeprüft | 3 Zeilen, nur Chunk-Daten, 0× `session`/`auth`/`token` |
| Modul-Konsistenz | ungeprüft | 81/81 JARs vorhanden, jede `mainClass` existiert darin |
| API-Bilanz | ungeprüft | 492 JDK-Referenzen; kein `exec`/`exit`/`Socket`/`Unsafe` |
| Prozess-Aufrufe | „ProcessBuilder gefunden" | genau **eine** Methode, nur Browser-Öffner |
| Nachlade-Pfad | „lädt aus dem Netz" | Verifikation + Laden **aus dem Speicher**, Handler lehnt Query/Pfadwechsel ab |

---

## 11. Fähigkeitsmatrix (dritte Prüfrunde)

Statt „Virus ja/nein" hier die konkrete Frage: **Was kann jedes Programm auf dem System tatsächlich tun?** Alles unten ist aus Code/Bytecode belegt, nicht aus Beschreibungen.

| Fähigkeit | Grinch | Spectre | Donut | Kuro |
|---|---|---|---|---|
| Schreibt eigene Config | ja (`core/dataDir`) | ja (`config/spectre`) | ja (`config/donut-client`) | ja (`%APPDATA%\Roaming\KuroPlus`) |
| Schreibt ausführbaren Code | Ja — Agent-JAR nach `%TEMP%`, DLL-Injection | nein | nein | Ja — `resources-*.jar` in tmpdir/`/dev/shm` (0700) |
| Startet Prozesse | `CreateProcessW` (External-Game), `javaw`-Attach | `ffmpeg` nur im Smoke-Test | nein | Nur Browser (`rundll32`/`open`/`xdg-open`) |
| Netzwerk | ausschließlich `127.0.0.1:7866` | Microsoft/Xbox-Login, Mojang-APIs, `lrclib.net` | keine (nur Test-Socket) | `kuro.plus` (OAuth + Lizenz-API) |
| Code-Injection / Hooks | Manual-Map-DLL-Injektor + `Instrumentation.retransformClasses` | Mixins | Mixins | 37 Mixins |
| Ändert Minecraft-Installation | nein (nur eigenes Verzeichnis) | nein | nein | schreibt `resourcepacks/client/` |
| Liest Minecraft-Account-Daten | nur `GameProfile` (Anzeige) | **ja** — eigenes Account-Feature, Token im Klartext gespeichert | nur `GameProfile` | **0 Klassen mit `authlib`/`Session`** |
| Zugriff auf OS-Credential-Store | nein | nein | nein | ja — eigener Schlüssel (DPAPI/Keychain/libsecret) |
| Browser-Daten / Cookies | nein | nein | nein | nein |
| Autostart / Persistenz | nein | nein | nein | nein |
| Clipboard | nein | nein | nein | nein (Waypoints nur eigenes JSON) |
| Screenshots / Bildschirm | nein | nein | nein | nein |
| Selbst-Update aus dem Netz | nein | nein | nein | **ja** (signiert, „Staged … for the next launch") |
| Sammelt Hardware-Fingerprint | nein | nein | nein | nur `os.name`/`os.arch`/`os.version` + `user.home` |

### Was die dritte Runde zusätzlich ausgeschlossen hat

- **Minecraft-Account-Diebstahl (authlib-Token):** In Kuros Free-Client gibt es **null** Referenzen auf `authlib`, `UserApiService`, `MinecraftSessionService`, `Session` oder `accessToken` — der Client fasst die Minecraft-Anmeldung überhaupt nicht an. Bei Spectre ist der `UserApiService`-Zugriff Teil des Alt-Account-Features (Session-Wechsel), kein Exfiltrieren. Bei Grinch dient `GameProfile` nur der Konstruktion von Remote-Spielern.
- **Versteckte Payloads im Quellcode:** systematische Suche nach langen Base64-/Hex-Literalen mit hoher Entropie in allen drei Repos → **0 Treffer**.
- **Die 7,2 MB Binärdaten in Spectre** (`cj.anc`, `neighbor.anc`): laut Code `CharacterCatalog` selbstgebaute 3D-Charakter-Modelle („BakedDesign"), Entropie 1,6–3,0, Header `ANCH` v4 mit 1024×512/1024×1024-Rastern. Kein Code, keine Kompression, kein Payload — reine Modelldaten.
- **Server-Angriffs-Werkzeuge:** Kuros 81 Module sind Combat/Render/Movement-Cheats (`killaura`, `scaffold`, `esp`, `xray` …). Kein Crash-, Flood-, Book-Ban- oder Nuker-Modul; das einzige auffällige ist `combat.fakelag` (klassischer Cheat-Lag, kein Angriff auf fremde Infrastruktur).
- **Zugriff auf fremde Minecraft-Installationen:** keine der vier Dateien liest `launcher_profiles.json`, `launcher_accounts.json` oder andere Instanzen/`mods`-Ordner.
- **Fremde Datenbanken/Hardware-IDs:** außer `os.name`/`os.arch`/`os.version` und `user.home` (fürs eigene Config-Verzeichnis) sammelt Kuro nichts — keine MAC-Adresse, kein Hostname, keine Seriennummern.

---

## 12. Vierte Prüfrunde: Verhalten, Supply-Chain, sichere Programmierung

### 12.1 Was der Einstiegspunkt tatsächlich tut

- **Kuro** ruft im Fehlerfall `Minecraft.stop()` auf („KuroPlus authorization expired. Stopping Minecraft so early hooks unload cleanly") — das **schließt das Spiel**, nicht das System. In allen vier Paketen gibt es **kein** `System.exit`, `Runtime.halt` oder `TerminateProcess`. Der einzige `System.exit(2)` im gesamten Material steht in Grinches `Attach.java` auf einem Fehlerpfad (Attach fehlgeschlagen).
- **Der Free-Client ist selbst signiert.** `kuroplus-free-client.jar` ist einer der 111 inventarisierten Einträge (SHA-256 `e5759bb6…2d96`) und damit von derselben Ed25519-Signatur gedeckt. Die Cheat-JAR kann also nicht unbemerkt ausgetauscht werden.
- **Die 97 eingebetteten JARs** sind vollständig erklärt: 16 LWJGL-Natives (HarfBuzz/NanoVG für Linux/Windows/macOS) + 81 Modul-JARs, jede exakt ein Cheat-Modul (`combat.killaura.jar`, `render.xray.jar`, …). **Kein Fremdartefakt, kein unbekanntes JAR.**

### 12.2 Supply-Chain: was lädt der Build?

| | Ergebnis |
|---|---|
| Grinch (CMake) | **keine** `FetchContent`/`ExternalProject`-Aufrufe, keine externen URLs — ImGui/MinHook liegen als Vendor-Code bei |
| Donut (Gradle) | ausschließlich `mavenCentral()` + `maven.fabricmc.net` |
| Spectre (Gradle) | `mavenCentral()`, `maven.fabricmc.net` und **ein** zusätzliches Repo `maven.dimaskama.net` — sauber auf `includeGroup 'net.dimaskama'` eingeschränkt |
| Spectre `build.ps1` | lädt Gradle 9.5.1 von `services.gradle.org` und prüft die SHA-256 gegen die dort veröffentlichte `.sha256`-Datei; danach Staging-Pfad mit `StartsWith`-Guard gegen Ausbruch |
| GitHub-Workflows | nur die von ImGui (Vendor) — **keine** Projekt-Workflows, keine Secret-Exfiltration |

### 12.3 Der einzige Laufzeit-Download unter den Quellcode-Clients: Spectres Chromium

Spectre bettet einen vollständigen **Chromium (JCEF 146)** ein. Beim ersten Öffnen des Media-Players lädt `jcefmaven` das CEF-Native-Bundle (Größenordnung ~150 MB) von Maven Central nach `config/spectre/media/runtime`.

Wie riskant ist das? Der Code ist hier ausnahmsweise vorbildlich:

- **URL-Allowlist**: `MediaPlayer.normalize()` akzeptiert nur `https`, nur Hosts `youtu.be`, `youtube.com`, `*.youtube.com`, `soundcloud.com`, `*.soundcloud.com`, verbietet Userinfo (`user@host`) und explizite Ports. Beliebige URLs sind nicht ladbar.
- **Isoliertes Profil**: eigener Cache unter `config/spectre/media/profile`, laut Kommentar „No disabled web security or imported browser sessions" — es werden **keine** Browser-Sessions, Cookies oder Logins des Systems importiert.
- Der Browser startet **nur** auf ausdrückliche Nutzeraktion (Media-Player öffnen), nicht beim Spielstart.

**Einordnung:** kein Schadverhalten, aber der größte neue Angriffsflächen-Zuwachs im gesamten Material — ein Cheat-Client, der nebenbei einen Browser mit Netzwerkzugriff mitbringt.

### 12.4 Sichere Programmierung: klassische Schwachstellen gesucht

| Muster | Grinch | Spectre | Donut | Kuro (Bytecode) |
|---|---|---|---|---|
| Java-Deserialisierung (`ObjectInputStream`) | 0 | 0 | 0 | 0 |
| XML-Parser / XXE | 0 | 0 | 0 | 0 |
| `URLClassLoader` / JNDI | – | 0 | 0 | 0 |
| deaktivierte Zertifikatsprüfung (`TrustManager`, `HostnameVerifier`) | – | 0 | 0 | 0 |
| Shell-Aufruf mit String-Konkatenation | 0 | 0 | 0 | 0 |
| Path-Traversal bei Profilnamen | – | gefiltert (`isValidName`, 32 Zeichen) | gefiltert (Regex `[^\p{L}\p{N}_-]`) | nicht anwendbar |

Die vermeintlichen „Shell-Konkatenations"-Treffer waren ein Artefakt meines Musters: `ImGui.isPopupOpen(` enthält die Zeichenfolge `popen(`. Es gibt **keinen** Shell-Aufruf mit zusammengesetztem Kommando in irgendeinem der vier Pakete.

### 12.5 Grinches eingebettete Java-Klasse — kein Blob, sondern Quellcode

Grinch lädt per JNI eine eigene Java-Klasse `grinch/observe/ActivityObserver` in die Ziel-JVM. Das ist die klassische Stelle, an der man Schadcode vor Review verstecken könnte. Ergebnis:

- Das Byte-Array wird **beim Build erzeugt**: CMake ruft `javac --release 21` auf `internal/observe/ActivityObserver.java` auf und wandelt die entstehende `.class` in ein C-Array. Im Repo liegt **kein** vorkompiliertes Blob.
- Die Quelle (240 Zeilen) nutzt ausschließlich `java.lang.reflect` und `java.util` — **keine** Datei-, Netzwerk- oder Prozess-APIs.
- Die nativen Callback-Funktionen sind strikt begrenzt: Light-Array genau 2048 Bytes, Änderungs-Array ≤ 20480 Ints in 5er-Gruppen, Detail-String ≤ 512 Zeichen, Queue-Deckel 4096 Events / 16 MB, Verwerfen statt Wachsen.
- Zweck laut Code: **nur lesende** Beobachtung eingehender Pakete für das „Player Bypass"-Feature.

### 12.6 Privatsphäre: was verlässt den Rechner?

- **Donut:** **null** HTTP-Aufrufe im gesamten Client-Code — vollständig offline.
- **Grinch:** ausschließlich `127.0.0.1`.
- **Spectre:** Microsoft-/Xbox-Login, Mojang-APIs, `lrclib.net` (Songtexte, überträgt den Tracktitel), YouTube/SoundCloud nur, wenn du den Media-Player benutzt.
- **Kuro:** Geräte-Fingerprint (`os.name`/`os.arch`/`os.version`) plus — über die Startparameter `--username`/`--uuid` — dein **Minecraft-Name und deine UUID**, verpackt in einen signierten „Gameplay-Proof". Der Lizenzserver weiß also, welcher Minecraft-Account den Client benutzt. Das ist bei einem Abo-Cheat zu erwarten, sollte dir aber bewusst sein.

---

## 13. Fünfte Prüfrunde: Tarnung, Native-Code, Steganografie

### 13.1 Anti-Analyse: versteckt sich etwas vor Prüfwerkzeugen?

Suche nach VM-/Sandbox-/Debugger-Erkennung (`vmware`, `virtualbox`, `qemu`, `sandbox`, `cuckoo`, `wine`, `ptrace`, `IsDebuggerPresent`, `/proc/self`, `NtQueryInformationProcess`, `hypervisor`) in allen 437 Free-Client-Klassen und den 50 Bootstrap-Klassen:

**0 Treffer.** Keines der Programme versucht, Analyseumgebungen zu erkennen oder sich zu tarnen. Damit fällt auch das Muster weg, mit dem Schadsoftware üblicherweise Sandboxes umgeht.

### 13.2 Angehängte Bytes in Class-Dateien

Ein beliebter Trick: hinter dem Ende des Class-Struktur ein zweites Programm anhängen (die JVM ignoriert es, ein Loader kann es lesen). Ich habe für **alle 487 Klassen** die erwartete Dateilänge exakt aus der Class-Struktur berechnet (Konstantenpool, Felder, Methoden, Attribute) und mit der tatsächlichen Länge verglichen: **0 Klassen mit angehängten Bytes.**

### 13.3 Der native Code: 35 Bibliotheken, alles erklärt

Kuro liefert 35 native Bibliotheken mit — die vollständige, erwartbare Menge: **7 Plattformen × (4 HarfBuzz + 1 NanoVG) = 35**, nämlich `linux`, `linux-arm64`, `macos`, `macos-arm64`, `windows`, `windows-x86`, `windows-arm64`.

Die Import-Tabellen (mit `objdump`/`readelf` gelesen) sind der eigentliche Beweis:

| Bibliothek | Importiert |
|---|---|
| `harfbuzz.dll` | `DWrite`, `GDI32`, `USER32`, `USP10`, `RPCRT4`, `KERNEL32` |
| `harfbuzz-{gpu,raster,vector}.dll` | `KERNEL32`, `harfbuzz.dll` |
| `lwjgl_nanovg.dll` | `KERNEL32` |
| `libharfbuzz*.so` | `libc`, `libm`, `libpthread`, `libharfbuzz.so.0` |
| `liblwjgl_nanovg.so` | `libc`, `libm`, `libpthread` |

Das sind ausschließlich **Textrendering-APIs**. Keine einzige Bibliothek importiert `ws2_32`, `wininet`, `winhttp`, `urlmon`, `wsock32`, `netapi32`, `crypt32` oder `advapi32`. **Der mitgelieferte native Code kann weder Netzwerk noch Registry.** Ein trojanisches DLL hätte hier zwingend andere Importe gezeigt.

### 13.4 Steganografie in Assets

Prüfung aller Bilder, Fonts und Audio-Dateien auf Daten hinter dem logischen Dateiende (IEND bei PNG, `FFD9` bei JPEG, Tabellenende bei TTF, Seitenende bei OGG) — über alle vier Archive:

- Keine PNG/JPEG/OGG-Dateien mit angehängten Daten.
- Bei einigen TTFs stehen 1–2 Bytes `00` hinter dem letzten Tabelleneintrag — das ist die vorgeschriebene 4-Byte-Ausrichtung der TTF-Tabellen, keine Nutzlast.
- `fabric.mod.json` deklariert 16 eingebettete JARs — **16 vorhanden, keine fehlend, keine zusätzlich.**

### 13.5 Erreichbarkeitsanalyse: gibt es „schlafende" Klassen?

Ich habe den Referenzgraphen aus den Konstantenpools gebaut und vom offiziellen Einstiegspunkt plus allen Mixin-Klassen aus traversiert: von **437 Klassen sind 308 erreichbar**. Die 129 nicht erreichbaren sind erwartbar — Mixin-Klassen (werden über die Config geladen), modul-seitige Hilfsklassen (liegen in den separaten Modul-JARs) und ein alternativer „Mobile"-Renderer-Pfad. **Keine davon enthält Netzwerk-, Datei-, Prozess- oder Krypto-APIs.**

Der einzige auffällige Fund darin ist harmlos: `ClientLogBuffer` hängt sich per `System.setOut` an die Standardausgabe, hält einen Ringpuffer von 800 Zeilen für die In-Game-Debug-Konsole und schreibt optional in eine Logdatei („=== Kami log session … ==="). Keine Netzwerk-API, kein Versand.

### 13.6 Anti-Forensik: löscht etwas Spuren?

Der „Panic"-Befehl (typisch für Cheats, um sich bei Screenshares schnell abzuschalten) macht laut Bytecode **nur** `Disable every enabled module` — kein Löschen von Dateien, keine Log-Bereinigung, kein Prozess-Kill. Im gesamten Client gibt es **keine** Pfad-Konstruktion in Richtung `logs/`, `crash-reports/` oder `screenshots/`. `.config delete` entfernt ausschließlich eigene Profile auf ausdrücklichen Befehl.

---

## 14. Sechste Prüfrunde: was das Modul öffnet, und die vollständige API-Bilanz

### 14.1 Access Widener: greift Kuro Anmeldedaten an?

Mods können sich per Access Widener Zugriff auf eigentlich private Minecraft-Interna verschaffen — die eleganteste Art, an Sitzungsdaten zu kommen. Kuros Widener enthält **genau drei Zeilen**:

```
accessible method net/minecraft/world/level/chunk/PalettedContainer get (I)Ljava/lang/Object;
accessible field  net/minecraft/client/multiplayer/ClientChunkCache storage …
accessible field  net/minecraft/client/multiplayer/ClientChunkCache$Storage chunks …
```

Das sind Chunk-/Weltdaten für die Render-Module. **Null Treffer** für `session`, `user`, `auth` oder `token`. Der Client öffnet sich keinen Zugriff auf Anmeldedaten.

### 14.2 Modul-Konsistenz: 81 von 81 sauber

Für jedes der 81 Modul-JARs geprüft: JAR vorhanden, die deklarierte `mainClass` existiert tatsächlich darin, keine Pfade außerhalb `kat/`/`assets/`/`META-INF/`, keine `Class-Path`/`Main-Class`/`Agent-Class`-Einträge im Manifest. Die Manifest-Einträge enthalten nur `id`, `name`, `mainClass`, `jar`, `minecraft`. Kein Modul ist ein Platzhalter, der erst zur Laufzeit gefüllt würde.

### 14.3 Die vollständige API-Bilanz des Bootstraps

Ich habe **jede Methode aller 50 Bootstrap-Klassen** disassembliert und jeden externen Aufruf gezählt: **492 verschiedene JDK-Referenzen**. Die Bilanz ist der stärkste Vollständigkeitsbeweis dieser Prüfung — was hier nicht auftaucht, kann der Code nicht tun:

| Nicht vorhanden | Konsequenz |
|---|---|
| `Runtime.exec`, `ProcessHandle`, `cmd.exe`, `powershell` | kein Kommando-Aufruf außer dem Browser |
| `System.exit`, `Runtime.halt` | das Spiel wird per `Minecraft.stop()` beendet, nicht der Prozess erzwungen |
| `InetAddress`, `Socket`, `DatagramSocket`, `ServerSocket` | keine Rohsockets, kein UDP, keine Verbindungen zu beliebigen Hosts |
| `setSecurityManager`, `sun.misc.Unsafe`, `MethodHandles.defineClass` | keine Umgehung der JVM-Sicherheit |
| `UserPrincipal`-Manipulation, `Registry`/`advapi32` | keine Systemveränderung |

Vorhanden und jeweils plausibel:

- `HttpClient` mit **`Redirect.NEVER`** — ein Redirect kann den Bearer-Token nicht auf einen fremden Host umleiten.
- `MessageDigest.isEqual` — **konstantzeitiger** Vergleich von Signaturen/Digests (korrekte Krypto-Hygiene, kein `Arrays.equals`).
- `Cipher.updateAAD` — authentifizierte Verschlüsselung mit Zusatzdaten.
- `PosixFilePermissions.fromString("rw-------")` + `getOwner`/`getPosixFilePermissions` — der Runtime-Ordner wird auf Besitzerrechte geprüft.
- `KeyStore.load` für `device-keystore.properties`, `KeyPairGenerator` (P-256), `Signature.sign` (Ed25519/ECDSA) — die Gerätebindung.
- `FileChannel.open` + `ATOMIC_MOVE` — Dateien werden atomar geschrieben.

### 14.4 Genau ein Prozess-Aufruf im gesamten Bootstrap

`ProcessBuilder` kommt in **einer einzigen Methode** vor (`ka0cdcad4cbc1b477.k74a8e4e8ec4ebe69`). Der Ablauf im Bytecode: `os.name` prüfen → Kommando-Array bauen → `redirectOutput(DISCARD)` + `redirectError(DISCARD)` → `start()` → `waitFor(timeout)` → `exitValue()`. Das Kommando ist der Browser-Öffner (`rundll32 url.dll,FileProtocolHandler`, `open`, `xdg-open`), Ausgabe wird verworfen, es gibt ein Zeitlimit. **Kein zweiter Prozess-Aufruf irgendwo.**

### 14.5 Der Classloader liest aus dem Speicher, nicht aus dem Netz

Kuro registriert das verifizierte Paket über einen eigenen `URLStreamHandler`. Dessen `openConnection` ist bemerkenswert streng:

1. Pfad muss mit einem festen Präfix beginnen **und** darf keinen Query-String haben — sonst `FileNotFoundException`.
2. Der Inhalt kommt aus einer **`Map<String, byte[]>` im Arbeitsspeicher** — also aus den bereits geprüften, entschlüsselten Paketdaten.
3. Kein Netzwerk, kein Dateizugriff, kein Fallback auf `file:` oder `http:`.

Das heißt: Das nachgeladene Cheat-Paket wird **im Speicher** verifiziert und von dort geladen. Es gibt keinen Pfad, auf dem ein nicht verifizierter Download in den Classpath gelangen könnte.

### 14.6 Zwei Shutdown-Hooks — beide räumen auf

`Runtime.addShutdownHook` wird an zwei Stellen registriert: im Fabric-Einstiegspunkt (Session sauber beenden) und im Runtime-Manager (temporäre `verified-*.jar`/`resources-*.jar` löschen). Beide Hooks dienen dem Aufräumen, keiner startet etwas oder persistiert etwas.

---

## 15. Siebte Prüfrunde: Kuros Bytecode wurde ausgeführt, nicht nur gelesen

Alle bisherigen Runden waren **statisch**: Konstantenpool parsen, Bytecode disassemblieren, Schlüssel in Python nachrechnen. Das hat eine prinzipielle Schwäche — man kann eine Methode falsch lesen und trotzdem eine plausible Zahl ausrechnen. In dieser Runde wird deshalb **Kuros eigener Maschinencode ausgeführt**:

> Es wurde eine kleine JVM in Python geschrieben (`analyse/mini_jvm.py`), die echte `.class`-Dateien lädt und interpretiert. Kuros Methoden laufen darin unverändert — die Logik stammt zu 100 % aus dem JAR, nachgebaut sind nur die JDK-Aufrufe, die das Betriebssystem bereitstellen würde (Dateien, ZIP, Krypto-Primitive).

Damit ist die Kette **Bytecode → Ergebnis** geschlossen: wenn mein Verständnis des Algorithmus falsch wäre, käme eine andere Zahl heraus.

### 15.1 Was der Mini-Interpreter kann

| Baustein | Umfang |
|---|---|
| Classfile-Parser | Constant Pool (inkl. `ConstantDynamic`, `MethodHandle`, Bootstrap-Methoden), Felder, Methoden, Code-Attribute, Modified-UTF-8 (`\xC0\x80` → NUL) |
| Bytecode | Konstanten, Load/Store, Stack-Ops, **komplette Arithmetik** für `int`/`long`/`float`/`double` inkl. 32-Bit-Überlauf-Semantik, Sprünge, **`tableswitch` + `lookupswitch`**, Felder, `invokestatic`/`virtual`/`special`/`interface`/`dynamic`, Arrays, Objekterzeugung, `athrow` |
| `invokedynamic` | `StringConcatFactory` (Rezept-Strings) **und** `LambdaMetafactory` (Lambdas werden zu aufrufbaren Objekten) |
| `ConstantDynamic` | Bootstrapping-Methoden werden **echt ausgeführt**, Ergebnis gecacht — Kuros eigene Konstanten-Decoder laufen also im Interpreter |
| Klassen-Initialisierung | `<clinit>` wird beim ersten `getstatic` nachgezogen |
| JDK-Ersatzschicht | `java.util.jar`/`zip`, Collections, Streams, `MessageDigest`, `HexFormat`, `Base64`, `DataInputStream`, `Cipher`/GCM, `Class.getResourceAsStream`, `ConcurrentHashMap`, `MethodHandles$Lookup` |

Beim Debuggen dieses Interpreter-Laufs wurden sechs echte Fehlerklassen gefunden und behoben (u. a. `lsub`/`lshl` wurden stillschweigend verschluckt, `ifne`/`ifeq` hoben zwei Operanden statt einem vom Stack, `parseUnsignedInt` verlor die Vorzeichen-Semantik). Genau diese Fehler hätten bei reiner Textanalyse nie auffallen können.

### 15.2 Beweis A — Schlüsselableitung, Byte für Byte identisch

Kuros eigene Methode `kf12a79bada5f0806(key, salt, tag)` (Klasse `kb/k60a3d3c50898dd99`) wurde mit echten Argumenten aufgerufen:

```
Kuro-Bytecode : b924dd65fca4fa1d5ca1a12149761fedd19d6f158b1298dfb6ae38a695707e70
Python-Nachbau: b924dd65fca4fa1d5ca1a12149761fedd19d6f158b1298dfb6ae38a695707e70
IDENTISCH
```

Der Interpreter hat dabei genau vier Java-Aufrufe ausgeführt: die Kuro-Methode selbst, `MessageDigest.getInstance`, `MessageDigest.digest`, `String.getBytes`. Die `invokedynamic`-Stringverkettung mit den beiden NUL-Trennern stammt aus Kuros Rezept-String — inklusive der Modified-UTF-8-Falle: die NUL-Bytes sind als `C0 80` kodiert.

### 15.3 Beweis B — Pool-Entschlüsselung, Byte für Byte identisch

Kuros Methode `kce73a6512895fa0c(salt, callerName, ganzesDatei-Byte[])` liest den `.bin`-Blob ein, prüft die Magic, holt die drei Stripes, entschlüsselt jede mit AES-GCM, entwirrt das Interleaving und parst den Stringpool — **alles Kuro-Code**.

```
Datei        : 03f7be6f56644773….bin (3.510 B Chiffrat)
Ergebnis     : 3.446 B Klartext, 43 Strings, 63 Interpreter-Aufrufe
Vergleich    : byte-identisch zur unabhängigen Python-Rechnung
```

### 15.4 Beweis C — der signierte Inventar-Hash entsteht durch Kuro selbst

Die stärkste Probe: die Methode `k397de2573f2674d3(JarFile)` der Klasse `kb/a/k8be82c14ddbe077d` ist Kuros eigener Inventar-Rechner. Sie ist zusätzlich **kontrollfluss-flattened** (der ganze Rumpf ist eine `while(true)`-Schleife über einen Zustands-`lookupswitch`, dessen Zustände aus XOR-Verknüpfungen mit `ConstantDynamic`-Werten berechnet werden) — reines Lesen ist hier praktisch aussichtslos.

Der Interpreter hat sie auf dem echten JAR ausgeführt:

```
Kuro-Bytecode (12.446 Aufrufe) : 720d233385275e9441740ced690314f381b7168f0e2096fc488034bf4e276431
Python-Nachbau (111 Einträge)  : 720d233385275e9441740ced690314f381b7168f0e2096fc488034bf4e276431
signiertes Manifest            : 720d233385275e9441740ced690314f381b7168f0e2096fc488034bf4e276431
```

**Drei unabhängige Quellen stimmen überein**: der im JAR signierte Wert, Kuros ausgeführter Code und meine Nachrechnung. Der Hash im Manifest ist also nachweislich der Hash *dieses* JAR-Inhalts — nicht der eines anderen Builds.

### 15.5 Gegenproben — der Code rechnet wirklich und schaut nicht nur nach

| Eingabe | Ergebnis |
|---|---|
| Original-JAR (111 Einträge) | `720d2333…276431` |
| **ein Byte** in `fabric.mod.json` geändert (`"version"` → `"versioN"`) | `9c03c8928616f93e1d6672ffbb5707fa153b31e10569a29bb92ddc7c05abdbfa` |
| fremdes Modul-JAR (10 Einträge) | `41dbc537fdab69d246f8e4bb320bb889f3a1843ff5c00f8d4bdad7334ac595a2` |
| inneres `kuroplus-free-client.jar` (605 Einträge) | `b1bf82a6fbfd1c1968c78e5ee5f83fbf712d0a656ae913fe49a4ddb718d118ce` |

Jede Zeile wurde vom Interpreter **und** von der Python-Nachbildung identisch berechnet. Eine einzelne geänderte Bytefolge ändert den Hash vollständig — es gibt keine Abkürzung, keine Namens- oder Größenheuristik, keinen Cache.

### 15.6 Was der ausgeführte Code über seine eigenen Schutzmechanismen verrät

Der Lauf hat die Prüfungen sichtbar gemacht, die Kuro beim Einlesen des eigenen Archivs durchführt — alle mit echtem Effekt:

| Prüfung im Bytecode | Bedeutung |
|---|---|
| `size() > 1024` → `IOException` | **Arbeitsobergrenze**: höchstens 1024 Einträge, kein ZIP-Bomben-Risiko |
| `HashSet.add(name)` → Duplikat = Fehler | doppelte Einträge werden abgelehnt (klassischer ZIP-Parser-Trick) |
| `name.matches("[A-Za-z0-9_.$+/-]+")` | **Zeichen-Whitelist** für Eintragsnamen — keine Backslashes, Leerzeichen, Unicode, keine Laufwerkspfade |
| Pfadsegmente gegen `"."`, `".."`, leer | **Zip-Slip-Schutz**, geprüft über `split("/")` + `Arrays.stream().anyMatch(...)` |
| `size < 0` bzw. `size > Restbudget` → `IOException` | Gesamtgrößenbudget wird heruntergezählt, Einträge dürfen es nicht sprengen |
| `readNBytes` liefert 0 → „Truncated bootstrap archive entry" | abgeschnittene Einträge werden erkannt |
| Nach dem Lesen: `in.read() != -1` → Fehler | **keine angehängten Daten** hinter der deklarierten Größe |
| `name.equals("META-INF/kuroplus-bootstrap-integrity.json")` → überspringen | das Manifest schließt sich selbst aus der Inventur aus (deshalb 111 von 112 Einträgen) |

Das ist sauberer, defensiver ZIP-Parsing-Code. Für die Malware-Frage ist das relevant: Der Loader verhält sich beim Lesen *fremder* Archive vorsichtig — die Sorte Code, die man bei einem Angreifer, der beliebige Archive einliest, eher nicht findet.

### 15.7 `ConstantDynamic`: die Konstanten entstehen zur Laufzeit

Kuro speichert seine Strings und Ints nicht als `ldc`-Konstanten, sondern als **dynamische Konstanten**: jede ist ein Aufruf einer eigenen Bootstrap-Methode (`kbe94f3df5eb93a4c` für Strings, `kbac62571631ac2dc` für Ints). Der Interpreter führt diese Bootstraps aus — und sie liefern unter anderem:

```
'SHA-256'                                   (Digest-Algorithmus)
'META-INF/kuroplus-bootstrap-integrity.json' (selbst ausgeschlossener Eintrag)
'[A-Za-z0-9_.$+/-]+'                        (Namens-Whitelist)
'/'  '.'  '..'                              (Splitter und Zip-Slip-Marker)
'Invalid bootstrap archive entry'
'Bootstrap archive exceeds its size limit'
'Truncated bootstrap archive entry'
'Invalid bootstrap archive entry size'
```

Bemerkenswert: der Bootstrap prüft zuerst `lookup.lookupModes() & 0x40` (Modul-Zugriff) und wirft sonst `IllegalAccessError("String constants require the original caller lookup")`. Die Konstanten sind also an den echten Aufrufer gebunden — ein weiterer Selbstschutz gegen Instrumentierung.

### 15.8 Grenzen dieser Aussage

Damit die Beweise nicht überinterpretiert werden:

- **Die Krypto-Primitive kommen aus Python** (`hashlib`, `pycryptodome`). Ausgeführt wird Kuros *Logik* (Reihenfolge, Padding, Interleaving, Zustandsmaschine, Prüfungen), nicht seine AES- oder SHA-Implementierung — die liegt ohnehin in der JVM.
- **Die JDK-Ersatzschicht ist von mir geschrieben.** Sie ist bewusst wörtlich: `readNBytes` liest genau so viele Bytes wie angefordert, `JarFile.stream()` liefert die Einträge in ZIP-Reihenfolge. Ein fehlerhafter Shim hätte die Ergebnisse verfälscht — genau deshalb gibt es zu jedem Beweis eine **zweite, unabhängige Rechnung in Python** und die Gegenprobe mit manipuliertem Eingabematerial.
- **Nicht ausgeführt** wurden: Threads, Reflection, Netzwerk, `signtool`-artige Signaturprüfung über `java.security.Signature`, und alles außerhalb der drei genannten Methoden. Die Ed25519-Signatur ist weiterhin „nur" mathematisch verifiziert (Abschnitt 7), nicht im Interpreter.
- Der Interpreter ist ein **Analysswerkzeug**, kein Ersatz für eine Sandbox: er führt Kuro-Code in einem Python-Prozess aus, dessen Shims keinen Systemzugriff erlauben — deshalb konnte hier überhaupt gefahrlos ausgeführt werden, was man niemals auf einem echten Rechner starten sollte.

### 15.9 Ergebnis der Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Ausführung statt Lesen | Kuros Schlüsselableitung im Interpreter | 🟢 byte-identisch zur Nachrechnung |
| Ausführung statt Lesen | Kuros AES-GCM-Pool-Entschlüsselung | 🟢 byte-identisch, 938 Strings bestätigt |
| Ausführung statt Lesen | Kuros Inventar-Digest über das echte JAR | 🟢 `720d2333…` = signierter Manifestwert |
| Gegenprobe | 1 Byte geändert / fremdes JAR / inneres JAR | 🟢 drei verschiedene, korrekte Hashes |
| Selbstschutz beim Archivlesen | 1024-Limit, Namens-Whitelist, Zip-Slip-Blacklist, Größenbudget | 🟢 vorhanden und wirksam |
| Laufzeit-Konstanten | `ConstantDynamic`-Bootstraps ausgeführt | 🟢 Klartext-Konstanten extrahiert, Aufruferbindung aktiv |
| Klassen-Initialisierer | alle 15 `<clinit>` ausgeführt | 🟢 0 Datei-/Netz-/Prozess-Spuren |
| Native Bindung beim Laden | JNA-Aufrufe im `<clinit>` protokolliert | 🟠 Keychain (macOS) / Secret Service (Linux) — Gerätebindung |

**Fazit der siebten Runde:** Die Entschlüsselung, die Signaturkette und der Inventar-Hash aus den Runden 2–6 sind jetzt nicht mehr nur nachgerechnet, sondern **durch Kuro selbst reproduziert**. Das erhöht die Sicherheit der Aussage „das JAR ist unmanipuliert und enthält keinen Stealer" deutlich — denn eine Fälschung müsste nicht nur meine Python-Nachbauten täuschen, sondern auch den eigenen, signierten Prüfcode des JAR, und das gleichzeitig.

Werkzeuge und reproduzierbare Läufe liegen im Repo:

```
analyse/mini_jvm.py        # Classfile-Parser + Interpreter
analyse/jdis.py            # Disassembler (mit Switch-Dekodierung)
analyse/run7_execute.py    # Shims + Treiber:  --key  --pool  --inventory
```

### 15.10 Zusatzachse: was beim Laden der Klassen wirklich passiert

Ein `<clinit>` (statischer Initialisierer) läuft, sobald die Klasse zum ersten Mal benutzt wird — dort versteckt sich üblicherweise alles, was „beim Start" passiert. Statt diese Blöcke zu lesen, wurden sie **alle ausgeführt**:

| Kennzahl | Wert |
|---|---|
| Bootstrap-Klassen geprüft | 50 |
| davon mit `<clinit>` | 15 |
| vollständig im Interpreter durchgelaufen | **15 / 15** |
| distinkte JDK-Aufrufe insgesamt | 44 |
| Spuren von Datei-, Netzwerk- oder Prozesszugriff | **keine** |

Das Muster ist bei 12 der 15 Klassen identisch und harmlos:

```
Class.getResourceAsStream(<eigener Pool>)  →  DataInputStream  →  Cipher(AES/GCM)  →  Konstanten
```

Also: die Klasse liest **ihren eigenen** verschlüsselten Stringpool aus dem JAR, entschlüsselt ihn und baut daraus ihre Konstanten. Kein `Files.*`, kein `Socket`, kein `ProcessBuilder`, kein `System.exit`.

**Der eine echte Fund dieser Achse:** Drei `<clinit>`-Blöcke laden über JNA native Bibliotheken — ausgeführt und ausgelesen:

| Klasse (anonym) | geladene Bibliothek | Plattform |
|---|---|---|
| `k52379cc19be9c86e$k6e9761912ef8c553` | `/System/Library/Frameworks/Security.framework/Security` | macOS **Keychain** |
| `k52379cc19be9c86e$k8be82c14ddbe077d` | `libglib-2.0.so.0` | Linux (GLib) |
| `k52379cc19be9c86e$k8be82c14ddbe077d` | `libsecret-1.so.0` | Linux **Secret Service** |

Das ist die Gerätebindung aus Abschnitt 14.3, jetzt belegt statt vermutet: Kuro kann ein Geheimnis in **Keychain bzw. Secret Service** ablegen und wieder lesen. Kein Schadverhalten, aber eine Fähigkeit, die man kennen sollte — ein Cheat-Client, der den OS-Schlüsselspeicher benutzt, hinterlässt dort einen Eintrag, und dieser Eintrag ist lesbar für alles, was im selben Benutzerkonto läuft. `ka0cdcad4cbc1b477` (Browser-Öffner) initialisiert beim Laden nur einen `SecureRandom`.

Einschränkung, die dazugehört: JNA, Gson und slf4j sind in diesem Lauf **Stubs** — sie tun nichts. Die *Namen* der geladenen Bibliotheken sind aber Argumente aus Kuros Bytecode (über `ConstantDynamic` entschlüsselt), keine Artefakte der Ersatzschicht. Auf einem Windows-System käme an dieser Stelle der CryptoAPI-Pfad (`advapi32`/`Crypt32`) zum Zug, der in der Free-Version nicht enthalten ist.

---

## 16. Mixin-Audit: wo Kuro sich in Minecraft einhängt

Mixins sind der Punkt, an dem ein Fabric-Client tatsächlich in den Spielcode eingreift —
und damit auch der Ort, an dem ein Token-Diebstahl oder eine Session-Manipulation
stecken müsste. Beide Konfigurationen wurden deshalb vollständig geprüft.

### 16.1 Die Konfigurationen verraten absichtlich nichts

```json
kuroplus-early.mixins.json: {"required":true,"minVersion":"0.8","package":"kuro.mixin",
                             "plugin":"kb.a.k10dc4322512910c1","compatibilityLevel":"JAVA_25",
                             "injectors":{"defaultRequire":1}}
kuroplus-free.mixins.json:  {"required":true,"minVersion":"0.8","package":"kat.respect.b2.mixin",
                             "plugin":"kb.a.k10dc4322512910c1","compatibilityLevel":"JAVA_25",
                             "injectors":{"defaultRequire":1}}
```

Beide Dateien enthalten **keine `mixins`-Liste**. Normalerweise steht dort, welche Klassen
eingehängt werden — hier entscheidet das eine **Plugin** (`kb.a.k10dc4322512910c1`,
implementiert `IMixinConfigPlugin`) zur Laufzeit über `getMixins()` und `shouldApplyMixin()`.
Der deklarierte Paketname `kuro.mixin` ist im gesamten JAR **leer**; die tatsächlichen
Mixin-Klassen liegen im inneren Client unter `kat.respect.b2.mixin` (38 Klassen).

Statisch ist damit nur belegbar, **was physisch vorhanden ist** — nicht, was das Plugin
im Paid-Pfad nach dem Payload-Download zusätzlich aktiviert. Das ist eine bewusste
Verschleierung und gehört zu den Grenzen dieser Prüfung.

### 16.2 Die 38 Mixin-Klassen und ihre Ziele

| Gruppe | Klassen (Ziel) |
|---|---|
| Rendering / Optik | `CameraMixin`, `GameRendererMixin`, `GameRendererBlurMixin`, `LevelRendererMixin`, `EntityRendererMixin`, `LivingEntityRendererMixin`, `PlayerEntityRendererMixin`, `ItemInHandRendererMixin`, `ModelBlockRendererMixin`, `RenderTypeInvoker`, `WindowBlitMixin`, `UiGameRendererMixin`, `CapeLayerMixin`, `FontMixin`, `KuroGraphicsPreferenceMixin` |
| GUI / HUD | `GuiMixin`, `WindowMixin`, `HitboxMixin` |
| Eingabe | `KeyboardMixin`, `MouseMixin`, `ClientInputMixin`, `KeyboardInputMixin`, `FreeLookMixin`, `KeyMappingAccessor` |
| Spielmechanik | `LocalPlayerMixin`, `MultiPlayerGameModeMixin`, `ReachMixin`, `LivingEntityMixin`, `EntityMixin`, `MinecraftMixin` |
| Netzwerk-Pakete | `ClientPacketListenerMixin`, `ConnectionMixin`, `MixinServerboundUseItemPacket` |
| Zugriffs-Hilfen | `IMinecraftAccessor`, `IInventoryAccessor`, `IAbstractContainerScreenAccessor`, `IMultiPlayerGameModeAccessor` |

Das ist exakt das erwartbare Profil eines Cheat-Clients: Rendering (ESP, Chams, Blur),
Eingabe (ClickGUI, FreeLook), Mechanik (Reichweite, Hitboxen) und drei Mixins auf der
Paketebene, die das senden, was der Client dem Server meldet.

### 16.3 Sicherheitsrelevanter API-Scan über alle 38 Klassen

Gesucht wurde nach den APIs, über die ein Stealer arbeiten müsste — in Konstantenpools
und Methodenreferenzen aller 38 Mixin-Klassen:

| Gesucht | Treffer |
|---|---|
| `Session`, `Token`, `Cookie`, `Credential` | **0** |
| `java/net/*` (Socket, URL, HttpClient) | **0** |
| `java/io/File`, `Files`, `Paths` | **0** |
| `Runtime`, `ProcessBuilder` | **0** |
| `ClassLoader`, `defineClass`, `Unsafe`, Reflection | **0** |
| `Base64`, `Cipher`, `MessageDigest` | **0** |
| `System.getenv`, `getProperty` | **0** |

**Summe: 0 sicherheitsrelevante Referenzen in 38 Mixin-Klassen.** Alle Referenzen zeigen
auf Render-, Eingabe- und Spielmechanik-Klassen (`net/minecraft/...`).

Für die Malware-Frage ist das der entscheidende Punkt: Wenn Kuro Zugangs-Tokens oder
Sessions auslesen wollte, müsste es das hier tun — im Spielprozess, an genau diesen
Einhängepunkten. Es tut es nicht.

### 16.4 Was das für dein Test-Setup bedeutet

- **Kein Zugriff auf Session/Token** — der Minecraft-Account ist an dieser Stelle nicht gefährdet.
- Die drei Paket-Mixins (`ClientPacketListenerMixin`, `ConnectionMixin`,
  `MixinServerboundUseItemPacket`) verändern, was der Client an den Server meldet.
  Das ist der Teil, den Anti-Cheat-Systeme erkennen — **Ban-Risiko liegt hier**, nicht bei der Malware-Frage.
- Die dynamische `getMixins()`-Liste bleibt die einzige Unsicherheit: im Free-Modus sind
  es die 38 vorhandenen Klassen, im Paid-Modus können nach dem verifizierten Download
  weitere dazukommen. Wer den Login-Test macht, sollte danach den Spielprozess auf
  zusätzlich geladene Klassen prüfen (`-verbose:class` bzw. ein Java-Agent, der
  Klassennamen mitschreibt).

---

## 17. Builds aus den Quellen (GitHub Actions) und die Lizenzfrage

Auf Wunsch wurden die Quellcode-Archive zu fertigen Artefakten gebaut — auf
GitHub-Runnern, weil die Analysumgebung selbst keine Toolchain hat (kein JDK,
kein MSVC, kein Maven-Zugriff).

### 17.1 Was gebaut wurde

| Projekt | Runner / Toolchain | Ergebnis | Release |
|---|---|---|---|
| **Donut** | `ubuntu-latest`, Temurin JDK 21, Gradle-Wrapper 9.2.1 (im ZIP) | `donut-jars.zip` (2.573.160 B) | `v1.0.0-scan` (öffentlich) |
| **Spectre** | `windows-latest`, Temurin JDK 25, `build.ps1` (lädt Gradle 9.5.1 mit SHA-256-Prüfung) | `spectre-jars.zip` (43.223.388 B) | `v1.0.0-scan` (öffentlich) |
| **Grinch** | `windows-latest`, MSVC x64, CMake + Ninja, JDK 21 | `Grinch.exe` (6.393.344 B) | `v1.0.1-grinch` (**Draft**, nur Inhaber) |
| **Kuro** | — | nicht baubar | — |

Läufe: `53019034736` (Donut, Spectre, Release) und `53019507455` (Grinch, Draft) —
beide **success**, inklusive `ctest` im Grinch-Projekt.

### 17.2 Warum nur zwei davon veröffentlicht sind

Die Lizenzprüfung hat den Ausschlag gegeben, nicht die Technik:

| Projekt | Lizenz | Weitergabe |
|---|---|---|
| Donut | MIT | erlaubt (Copyright-Hinweis bleibt) |
| Spectre | GPL-3.0 | erlaubt, **weil der Quellcode im Repo liegt** (GPL-Pflicht erfüllt) |
| Grinch | **keine LICENSE-Datei** | „alle Rechte vorbehalten" → Build im **Draft-Release**, nicht öffentlich |
| Kuro | GPL-2.0-only, **ohne Quellcode**, kommerzielles Produkt | nicht baubar und nicht weitergebbar |

Grinch landet deshalb bewusst **nicht** als Workflow-Artefakt (das wäre in einem
öffentlichen Repo für jeden abrufbar) und **nicht** in einem öffentlichen Release,
sondern in einem Draft, den nur der Repo-Inhaber sieht. Kuro wird gar nicht
veröffentlicht: GPL-2 verlangt die Quellen, die es hier nicht gibt.

### 17.3 Nebenbefund zum Spectre-Build

`build.ps1` von Spectre lädt Gradle 9.5.1 herunter und **prüft die SHA-256 gegen
`<url>.sha256`**, bevor es entpackt. Das ist vorbildlich und der einzige
Netzwerk-Download im Build. Grinch lädt dagegen **nichts** nach — ImGui 1.91.6 und
MinHook 1.3.3 liegen als `vendor/` bei. Donut nutzt den mitgelieferten Wrapper.

### 17.4 Reproduzieren

```bash
# erneut bauen (Workflow liegt auf dem Branch):
git tag v1.0.2-scan && git push origin refs/tags/v1.0.2-scan     # Donut + Spectre + Release
git tag v1.0.3-grinch && git push origin refs/tags/v1.0.3-grinch  # Grinch -> Draft
```

`workflow_dispatch` funktioniert erst, wenn die Datei auf dem Default-Branch liegt;
bis dahin ist der Tag-Trigger der Weg. Für Grinch gibt es zusätzlich den Schalter
`build_grinch=true`.

---

## 18. Achte Prüfrunde: Build-Kette und Grinch im Detail

Nachdem alle vier Projekte durchgearbeitet waren, ging es in dieser Runde um die Teile,
die man beim reinen „Virenscan" nie anschaut: **wie entstehen die Artefakte** und
**was macht das systemnächste Programm (Grinch) Byte für Byte**.

### 18.1 Dependency-Pinning der Build-Ketten

| Projekt | Gradle/Toolchain | Distributions-Pinning | Lockfile / Verification | Fremde Repos |
|---|---|---|---|---|
| Donut | Wrapper 9.2.1 | **nein** — kein `distributionSha256Sum` | nein | keine |
| Spectre | eigener Download in `build.ps1` | **ja** — SHA-256 gegen `<url>.sha256` | nein | keine |
| Grinch | MSVC/CMake, nichts wird geladen | n/v (keine Downloads) | n/v — ImGui + MinHook in `vendor/` | keine |

Konkret bei Donut: `distributionUrl=https://services.gradle.org/distributions/gradle-9.2.1-bin.zip`
steht ohne `distributionSha256Sum` da. `validateDistributionUrl=true` prüft nur, dass die
URL auf gradle.org zeigt — wer DNS oder den Distributionsserver kompromittiert, schiebt
beim ersten Build fremden Code unter. Spectre macht es an dieser Stelle richtig.
In beiden Fällen gilt: Repository nur `https://maven.fabricmc.net/`, **keine dynamischen
Versionsangaben** (`+`, `latest.release`), aber auch **kein** `verification-metadata.xml` —
die Abhängigkeiten selbst sind also nicht kryptografisch gepinnt.

### 18.2 Grinch: was beim Start wirklich auf die Platte geht

Grinch besteht aus 72 eigenen C++-Dateien (26.931 Zeilen ohne `vendor/`). Der Loader
enthält drei **RCDATA-Ressourcen**: die externe Client-EXE, die Injektions-DLL und das
Agent-JAR. Der Ablauf ist vollständig nachlesbar:

```
FindResourceW(RT_RCDATA) → Bytes in den Speicher
dropToTemp()             → %TEMP%\<14 Hexzeichen>.exe   (CREATE_NEW, 8 Versuche)
CreateProcessW(..., CREATE_NO_WINDOW | DETACHED_PROCESS, "--pid <Ziel>")
```

Beim Beenden räumt es sich selbst weg: `runningFromTemp()` erkennt das eigene Muster
(18 Zeichen, 14 Hex + `.exe`, Pfad unter `%TEMP%`) und `spawnDeleteWhenExit()` startet

```powershell
powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command
  "Wait-Process -Id <pid>; Start-Sleep -Milliseconds 500;
   for ($i=0; $i -lt 30; $i++) { if (-not (Test-Path '...')) { break };
     Remove-Item -LiteralPath '...' -Force; Start-Sleep -Milliseconds 250 }"
```

Das ist der Grund, warum Virenscanner bei Grinch anschlagen: verstecktes PowerShell plus
`Remove-Item` ist ein klassisches Anti-Forensik-Muster. Hier ist es aber *Selbstreinigung* —
und der Kommentar im Code sagt das offen („Leaves nothing behind on disk").

**Persistenz: keine.** 0 Treffer für `RegSetValue`, `…\CurrentVersion\Run`, `schtasks`,
`CreateService` oder Autostart-Ordner. Das Debug-Log existiert nur mit `GRINCH_DEBUG=1`.

### 18.3 Grinch: was ausdrücklich *nicht* drin ist

| Technik | Ergebnis |
|---|---|
| VM-/Sandbox-Erkennung (CPUID, VMware, VirtualBox, QEMU, Wine) | **0 Treffer** |
| Anti-Debug (`NtQueryInformationProcess`, PEB, `ThreadHideFromDebugger`, `int 3`) | **0 Treffer** |
| Anti-Analyse durch Zeitmessung | 0 (das eine `GetTickCount` ist ein Log-Zeitstempel) |
| Ausgehende Verbindungen | keine — `WSAStartup`/`socket` nur in `ExternalGame.cpp` |

Das einzige `IsDebuggerPresent` im ganzen Projekt ist das **Gegenteil** von Anti-Debug:

```cpp
// Only a debugger makes OutputDebugStringA useful, and one attached swallows
// its informational raise itself. Without one the raise is pure risk: ...
if (IsDebuggerPresent()) { OutputDebugStringA("[GRINCH] "); ... }
```

Es wird nur geloggt, *wenn* ein Debugger dranhängt — sonst würde die Exception den
Injektions-Start gefährden. Sauber begründete Technik, kein Tarnverhalten.

### 18.4 Ein echter Schwachpunkt: der Agent-Kanal ist unauthentifiziert

```cpp
addr.sin_addr.s_addr = htonl(0x7F000001); // 127.0.0.1 only
setsockopt(listenSock_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, ...);
for (int port = preferredPort; port < preferredPort + 10 && !bound; port++) { ... }
...
SOCKET s = accept(l, ...);
SOCKET old = connSock_.exchange(s);     // <-- keine Prüfung, wer da kommt
```

Positiv: ausschließlich Loopback (`0x7F000001`), exklusiver Bind, Port-Walk +1..+9
(also 7866–7875), Backlog 1. **Aber:** der Accept-Pfad prüft nichts — kein Token, kein
Handshake, keine PID-Prüfung. Jeder lokale Prozess, der den Port erreicht, wird als
„Agent" übernommen und bekommt den Kommandokanal. Für ein Cheat-Tool mit lokalem GUI
ist das ein Angriffsvektor von innen (jede andere Malware auf demselben Rechner könnte
den Kanal übernehmen), kein Risiko von außen.

### 18.5 Ergebnis der achten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Build-Kette | Gradle-Distributions-Pinning | 🟡 Donut ohne SHA-256, Spectre mit |
| Build-Kette | Fremde Repos / dynamische Versionen | 🟢 keine |
| Grinch | %TEMP%-Dropping + Selbstlöschung | 🟠 vorhanden, dokumentiert, ohne Persistenz |
| Grinch | Anti-Debug / Anti-VM | 🟢 0 Treffer (das eine `IsDebuggerPresent` ist Logging) |
| Grinch | Netzwerk | 🟢 nur Loopback 127.0.0.1:7866–7875 |
| Grinch | Agent-Kanal | 🟠 **unauthentifiziert** |

---

## 19. Neunte Prüfrunde: die gebauten Artefakte selbst verifiziert

Bisher waren nur die **Quellen** geprüft. Jetzt prüft der Build sich selbst: eine
`verify`-Stufe inspiziert jedes erzeugte JAR (`analyse/verify_jars.py`), und für die
Windows-EXE werden die **PE-Header und der Import-Table mit `dumpbin`** ausgelesen.
Das Ergebnis landet im Release-Body, ist also ohne Download nachlesbar.

### 19.1 Die vier JARs aus dem Build

| Datei | Größe | SHA-256 (Anfang) | Einträge | Klassen | Natives | signiert | max. Quote |
|---|---|---|---|---|---|---|---|
| `donut-client-4.0.jar` | 1.590.810 B | `75d71c7e…` | 364 | 300 | 0 | nein | 5,2:1 |
| `donut-client-4.0-sources.jar` | 1.059.896 B | `71587caf…` | 217 | 0 | 0 | nein | 5,7:1 |
| `spectre-0.9.1+mc26.2.jar` | 26.530.416 B | `6609a4fe…` | 1187 | 1063 | 0 | nein | 12,5:1 |
| `spectre-0.9.1+mc26.2-sources.jar` | 16.969.091 B | `1f3c8811…` | 743 | 0 | 0 | nein | 12,5:1 |

Vollständige Hashes stehen im Release-Body von `v1.1.0-scan`.

Was daraus folgt:

- **Keine Pfad-Traversal-Einträge, keine Duplikate, keine Zippbombe.** Die höchste
  Entpackquote ist 12,5:1 (Spectre) — völlig normal für komprimierte Klassen.
- **Keine nativen Bibliotheken in den Mods.** Anders als Kuro (das LWJGL-Natives
  mitbringt) sind Donut und Spectre reiner Java-Bytecode.
- **Nicht signiert** (kein `META-INF/*.SF`) — bei Fabric-Mods üblich, heißt aber:
  Integrität lässt sich nur über die SHA-256 oben prüfen, nicht über eine Signatur.
- **Sources-JARs sind mit im Release** — damit ist die GPL-Pflicht für Spectre nicht nur
  behauptet, sondern erfüllt.

### 19.2 Lizenz-Nuance bei Donut

`fabric.mod.json` von Donut deklariert **eine Liste**: `["GPL-3.0-only", "MIT",
"OFL-1.1", "CC0-1.0"]`. Die `LICENSE`-Datei im Repo ist MIT. Beides zusammen ist
stimmig (MIT für den Code, OFL für Schriften, CC0 für Assets, GPL für Bestandteile),
aber wer weiterverbreitet, muss alle vier beachten — nicht nur „MIT" lesen.

Zusätzlich: das **Sources**-JAR enthält `version ${version}` — das ist das
unprozessierte Template, wie es bei Gradle üblich ist. Kein Fehler, nur ein Hinweis,
falls jemand die Quelle dort ablegt statt das gebaute JAR.

### 19.3 Grinch.exe: was der Import-Table verrät

```
SHA-256   : 953862ccf954cb43b0651eb072c4d165a6a7588f95b3a2e366a6caa4d719a37d
Größe     : 6.393.344 B
Machine   : x64
Subsystem : Windows GUI
Importe   : d3d11.dll, KERNEL32.dll, USER32.dll, SHELL32.dll, IMM32.dll, D3DCOMPILER_47.dll
```

Das ist der wichtigste Einzelbefund dieser Runde — denn es fehlen genau die
Bibliotheken, die ein Schadprogramm bräuchte:

| Fehlt | Bedeutung |
|---|---|
| `WS2_32.dll`, `WININET.dll`, `WINHTTP.dll` | **kein Netzwerk im Launcher** |
| `ADVAPI32.dll` | **keine Registry-Zugriffe** → keine Persistenz, keine Run-Keys |
| `PSAPI.dll`, `VERSION.dll` | keine Prozess-Aufzählung über diese Wege |
| `CRYPT32.dll`, `BCRYPT.dll` | keine eigene Krypto/Verschlüsselung |

Übrig bleibt: Direct3D 11 + Shader-Compiler (die ImGui-Oberfläche), Kernel32/User32/
Shell32 (Fenster, Datei-Dropping) und IMM32 (Eingabe). Das deckt sich exakt mit der
Quellcode-Analyse aus Abschnitt 18: Der Netzwerk-Code steckt in der **eingebetteten DLL**,
nicht im Launcher, und die DLL wird erst im Spielprozess aktiv.

Damit ist die Kette geschlossen: Quelle sagt „kein Netzwerk im Loader" → der gebaute
Binärcode importiert auch keine Netzwerk-DLL. Zwei unabhängige Belege für dieselbe Aussage.

### 19.4 Ergebnis der neunten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Artefakt-Integrität | SHA-256 aller vier JARs + Grinch.exe, im Release dokumentiert | 🟢 prüfbar |
| Artefakt-Inhalt | Traversal, Duplikate, Zippbombe, Natives | 🟢 unauffällig |
| Artefakt-Lizenz | Sources-JARs im Release (GPL-Pflicht) | 🟢 erfüllt |
| Grinch.exe | PE-Header, Subsystem, Importe | 🟢 nur GUI/System-DLLs, keine Netzwerk-/Registry-Importe |
| Donut-Metadaten | Lizenzliste vs. LICENSE-Datei | 🟡 vier Lizenzen, nicht nur MIT |

---

## 20. Zehnte Prüfrunde: Kuros Payload-Pipeline ausgeführt

Die letzte Blackbox war Kuros Verhalten zur Laufzeit: Was startet das Mod auf dem
Rechner, und was macht es mit dem Netzwerk? Statt den Bytecode nur zu lesen, wurde
der Interpreter aus `analyse/` so erweitert, dass er **Prozessaufrufe abfängt statt
ausführt**. Was unten steht, ist das, was Kuro wirklich aufgerufen hätte — Byte für
Byte aus dem echten Bytecode, mit drei verschiedenen `os.name`-Werten.

Reproduzierbar: `python3 analyse/run10_http.py --procs --handlers`
(neuer Disassembler mit aufgelöstem Konstantenpool: `analyse/jdis2.py`)

### 20.1 Was Kuro startet — drei Plattformen, ein Muster

| `os.name` | abgefangener Aufruf |
|---|---|
| `windows 11` | `rundll32`, `url.dll,FileProtocolHandler`, `https://kuroplus.dev/activate?code=…` |
| `mac os x` | `open`, `https://kuroplus.dev/activate?code=…` |
| `linux` | `xdg-open`, `https://kuroplus.dev/activate?code=…` |

Das ist der klassische „öffne diese URL im Standardbrowser"-Aufruf. Entscheidend ist,
**wie** er gebaut wird:

```java
new ProcessBuilder(String[]{"rundll32", "url.dll,FileProtocolHandler", url})
    .redirectOutput(DISCARD)
    .redirectError(DISCARD)
    .start();
process.waitFor(1, TimeUnit.SECONDS);
return process.exitValue() == 0;
```

- **Keine Shell.** Kein `cmd /c`, kein `powershell -Command`, kein `sh -c`. Das
  Kommando ist ein String-Array, die URL ein eigenes Argument — damit gibt es keine
  Injection-Fläche, selbst wenn die URL Anführungszeichen oder `&` enthält.
- **Timeout 1 Sekunde**, Ausgabe verworfen, Rückgabe = „hat funktioniert".
- Kein `curl`, kein Download, keine Datei — es wird nur ein Browser geöffnet.

Für Virenscanner ist `rundll32` trotzdem ein rotes Tuch (es ist ein beliebter
Missbrauchspfad). Hier ist die Verwendung aber die dokumentierte: `url.dll` mit
`FileProtocolHandler` ist der Standardweg, um eine URL zu öffnen.

### 20.2 Der lokale HTTP-Server — an Loopback gebunden

Kuro startet tatsächlich einen HTTP-Server. Die entscheidende Stelle im Konstruktor
von `kb/a/ka0cdcad4cbc1b477`:

```
 94 new java/net/InetSocketAddress
 98 ldc "127.0.0.1"        ← Bind-Adresse
100 iconst_0               ← Port 0 = Betriebssystem vergibt
104 bipush 8               ← Backlog
106 invokestatic HttpServer.create(InetSocketAddress, int)
```

Damit ist die wichtigste Frage beantwortet: **`127.0.0.1`, nicht `0.0.0.0`.** Der Port
ist dynamisch (ephemer), wird per `getAddress().getPort()` ausgelesen und in die
Redirect-URI eingesetzt — genau so schreibt es RFC 8252 für native Apps vor.

Drei Kontexte werden registriert:

| Pfad | Zweck |
|---|---|
| `/setup` | Setup-Seite („Sign in to KuroPlus" / „Play Kuro Free") |
| `/callback` | OAuth-Rücksprung mit Autorisierungscode |
| `/callback/free` | Rücksprung für den Free-Zweig |

Und der Server wird wieder abgeschaltet: `close()` ruft `HttpServer.stop(0)`, aufgerufen
an **vier** Stellen in `kb/a/k8c7fdb61ef8db6a0` — also in jedem Ausgang des Login-Flows
(Erfolg, Abbruch, Fehler, Ausnahme). Kein dauerhaft offener Port.

### 20.3 Der Login-Flow ist standardkonform abgesichert

Die entschlüsselte Authorize-URL (ConstantDynamic, im Klartext erst zur Laufzeit):

```
/oauth/authorize?response_type=code&client_id=kuroplus-fabric
  &code_challenge_method=S256&code_challenge=<…>&state=<…>&device=<…>&redirect_uri=<…>
```

Dazu im Konstruktor:

```java
Base64.getUrlEncoder().withoutPadding()
MessageDigest.getInstance("SHA-256")
    .digest(verifier.getBytes(US_ASCII))   // → code_challenge
```

Das ist **PKCE mit S256** (RFC 7636): `BASE64URL(SHA256(verifier))` ohne Padding. Plus:

- **`state`** vorhanden → CSRF-Schutz für den Callback.
- **`device`** → der Code wird an dieses Gerät gebunden.
- Nach dem Rücksprung räumt `window.history.replaceState(null, '', pathname)` den Code
  aus der Adresszeile, damit er nicht in der Browser-History landet.
- Das `postMessage` an das Setup-Fenster ist dreifach geprüft:

```js
if (event.origin !== window.location.origin || !signInTab ||
    event.source !== signInTab || event.data !== 'kuro-sign-in-complete') return;
```

Origin, Fenster-Referenz **und** Nachrichteninhalt müssen stimmen. Das ist mehr, als
die meisten Web-Tutorials zeigen.

### 20.4 Der direkte Vergleich mit Grinch

Beide Programme öffnen einen Port auf dem eigenen Rechner. Der Unterschied ist der
Unterschied zwischen „gemacht" und „richtig gemacht":

| | Grinch | Kuro |
|---|---|---|
| Bind-Adresse | `127.0.0.1` | `127.0.0.1` |
| Port | fest 7866–7875 (Walk) | dynamisch (0) |
| Backlog | 1 | 8 |
| Authentifizierung | **keine** — `accept()` und fertig | PKCE S256 + `state` + Gerätebindung |
| Laufzeit | dauerhaft, solange das Spiel läuft | nur während des Login-Fensters, dann `stop(0)` |
| Wer darf rein | jeder lokale Prozess | nur der Browser mit gültigem Code+State |

Bei Grinch hatte ich in Abschnitt 18 den unauthentifizierten Kanal als Schwachpunkt
notiert. Bei Kuro ist genau dieses Problem gelöst — mit dem Standard, der dafür
existiert.

### 20.5 Ergebnis der zehnten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Prozessaufrufe | 3 Plattformen ausgeführt (Stub) | 🟢 nur Browser-Öffnen, keine Shell, Timeout 1 s |
| HTTP-Server | Bind-Adresse, Port, Backlog im Bytecode | 🟢 `127.0.0.1`, ephemer, Backlog 8 |
| Server-Lebensdauer | `stop(0)` an 4 Stellen | 🟢 wird in jedem Ausgang beendet |
| Login-Sicherheit | PKCE S256, `state`, Gerätebindung, Origin-Check | 🟢 RFC 8252/7636 konform |
| AV-Relevanz | HTTP-Server + `rundll32` im Spielprozess | 🟡 erklärbare Heuristik-Treffer |

**Gesamturteil Kuro bleibt 🟠** — nicht wegen eines Befunds, sondern wegen der
fehlenden Quellen (GPL-2.0-only, kein Code einsehbar). Was einsehbar ist, ist
handwerklich sauber: kein Stealer, kein Persistenz-Mechanismus, kein ungeschützter
Kanal, und der eine Prozessaufruf ist der Browser.

---

## 21. Elfte Prüfrunde: Funktionsebene statt Dateinamen

Abschnitt 19 hatte die Importe der Grinch-EXE nur als **DLL-Namen** ausgewertet. Das
war zu grob — die gefährlichen Funktionen (`OpenProcess`, `WriteProcessMemory`) liegen
in `KERNEL32.dll` und waren damit unsichtbar. Diese Runde prüft die **Funktionsebene**:
Der Build ruft jetzt `dumpbin /IMPORTS` für jede Binärdatei auf, ein Python-Skript baut
daraus Markdown (`analyse/pe_report.py`), und die vollständigen Listen stehen im
Draft-Release `v1.2.3-grinch` (1.171 Zeilen).

### 21.1 Wer kann was — die vier Grinch-Binärdateien

| Datei | Größe | Injection-APIs | Netzwerk | Sonstiges |
|---|---|---|---|---|
| `Grinch.exe` | 6.393.344 B | **ja** — `OpenProcess`, `WriteProcessMemory`, `VirtualAllocEx`, `VirtualProtectEx`, `OpenThread`, `SuspendThread`, `ResumeThread`, `SetThreadContext` | kein `WS2_32` | d3d11, ShellExecuteA, IMM32 |
| `grinch-internal.dll` | 2.873.856 B | nur Thread-Ebene (`OpenThread`, `SuspendThread`, `SetThreadContext`) | **kein `WS2_32`** | `OPENGL32` (Overlay), MinHook-Vendor |
| `grinch-external.exe` | 2.862.080 B | nur `OpenProcess`/`LoadLibraryA` | **`WS2_32` vorhanden** | d3d11 + `EnumWindows` + `ShellExecuteA` |
| `Grinch.exe` (Launcher-Teil) | — | `CreateProcessW` (Dropping) | — | `GetTempPathW` |

Damit ist die Architektur belegt, statt aus dem Quellcode erschlossen:

- **Der Netzwerk-Code steckt in `grinch-external.exe`**, dem externen Overlay-Client mit
  eigenem Fenster — nicht in der DLL, die ins Spiel injiziert wird.
- **Die DLL im Spielprozess hat kein Winsock.** Sie zeichnet (OpenGL32), hookt
  (Thread-Kontext + MinHook) und liest ihre Konfiguration über `CreateFileW`.
- **Der Launcher selbst kann injizieren** — die APIs für den Injektionsvorgang sind in
  `Grinch.exe` gebunden, nicht nur in der eingebetteten DLL.

Zum `WS2_32`-Eintrag von `grinch-external.exe` die Rohdaten, weil sie zunächst wie ein
Fehler aussehen:

```
WS2_32.dll
             140202598 Import Address Table
             1402914B8 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference
```

`WS2_32.dll` ist gelistet, aber **ohne namentlich aufgelöste Funktionen**. Der
Quellcode ruft `WSAStartup` in `core/external/ExternalGame.cpp:161` direkt auf — die
namentliche Bindung erfolgt also nicht über den statischen Import-Table. Für die
Bewertung zählt: Die Datei ist die einzige mit Netzwerkbezug, und sie ist der externe
Client, nicht der injizierte Teil im Spiel.

### 21.2 Korrektur zu Abschnitt 19

In Abschnitt 19 stand, die EXE importiere „nur GUI/System-DLLs" und daraus folge
„keine Registry-Zugriffe, keine Prozess-Aufzählung". Das war auf DLL-Ebene richtig,
aber **irreführend formuliert**: `KERNEL32.dll` ist eine System-DLL *und* liefert
`WriteProcessMemory`. Die Aussage „kein `WS2_32`, kein `ADVAPI32`" bleibt gültig
(kein Netzwerk, keine Registry im Launcher), die Schlussfolgerung „nur GUI" war es nicht.
Genau deshalb prüft diese Runde Funktionen statt Dateinamen.

### 21.3 Die Grinch-Builds sind nicht reproduzierbar

Vier Builds derselben Quellen auf demselben Runner-Typ ergaben vier verschiedene
`Grinch.exe`-Hashes:

| Lauf | SHA-256 (Anfang) |
|---|---|
| `v1.1.1-grinch` | `953862cc…` |
| `v1.2.1-grinch` | `7a47510e…` |
| `v1.2.2-grinch` | `2ad6d0dd…` |
| `v1.2.3-grinch` | `8f18718c…` |

Ursache ist üblich: Zeitstempel im PE-Header und absolute Pfade (PDB) im Debug-Verzeichnis.
Für die Prüfung heißt das: **Es gibt nicht „den" Hash** — der Hash im jeweiligen Release
gilt für genau diese Datei. Wer die Datei weitergeben will, muss den Hash aus dem
zugehörigen Bericht vergleichen, nicht einen aus einem älteren Lauf.

### 21.4 Kuros vollständige API-Oberfläche

Alle Endpunkte, die im Bytecode als Konstanten auftauchen:

| Endpunkt | Zweck |
|---|---|
| `/oauth/authorize` | Login starten (PKCE + `state`, siehe 20.3) |
| `/oauth/token` | Code gegen Token tauschen (`grant_type=authorization_code`, `code_verifier`) |
| `/api/devices/enroll` | Gerät anmelden, Public Key hochladen |
| `/api/device/challenge` | Challenge für die Gerätesignatur |
| `/api/releases/select` | Release auswählen |
| `/api/releases/download/<…>` | signiertes Paket laden |
| `/api/releases/unlock` | Inhalt freischalten |
| `/api/sessions/heartbeat` | Sitzung am Leben halten |
| `/api/sessions/theme` | Theme abrufen |
| `/api/sessions/close` | Sitzung beenden |
| `/api/gameplay-server/decision` | Freigabe für den Gameplay-Server |

Dazu die Protokoll-Details aus den ConstantDynamic-Strings:

- **PKCE wird vollständig durchgezogen**: `code_verifier` geht beim Token-Tausch mit —
  nicht nur die Challenge beim Login. Das ist der Teil, den viele Implementierungen
  vergessen.
- **`Authorization: Bearer …`** für alle Folgeaufrufe.
- **`KuroPlus-Receipt`** als eigener Header — die signierte Quittung, die das Paket
  begleitet.
- Versionierte Formate: `…:trace-v2`, `…:parts-v1`, `unlock:…:pack-v1`, `…:wrap-v1:…`,
  `…:live-v1`, `select:…`, `…:cached:…`. Der Client kann also mit mehreren
  Paketversionen umgehen und lehnt unbekannte ab.
- **Fehlermeldungen als Sicherheitsindikatoren:** „Missing signed package receipt",
  „Package belongs to a different license", „Authorization belongs to a different
  session", „Gameplay renewal changed the running release". Jede davon ist eine
  Prüfung, die im Client **existiert** — ein Stealer hätte sie nicht nötig.

### 21.5 Kuros String-Pool ist jetzt vollständig lesbar

Abschnitt 15 hatte den Pool nur entschlüsselt und gezählt (43 Einträge), aber nie
ausgegeben. Das Format ist:

```
2 Bytes   Anzahl der Einträge (big endian)
danach    Strings als UTF-16BE, ohne Längenfeld
```

`analyse/run11_pool.py` gibt alle Einträge aus:

- **18 lesbare Meldungen**, u. a. „Kuro Free failed to initialize",
  „Verified KuroPlus core failed to initialize", „The KuroPlus gameplay session will
  expire on the server", „Protected entrypoint came from an unexpected code source",
  „Unexpected protected entrypoint class loader", „KuroPlus authorization expired.
  Stopping Minecraft so early hooks unload cleanly."
- **11 Einträge ohne Klartext** — weitere Chiffren (ein Base64-Blob mit ~640 Zeichen,
  mehrere 4-Byte-Werte).
- **Keine URL.** Die Basis-Adresse des Backends steht **nicht** im Mod. Sie kommt aus der
  Aktivierungsdatei (`activation-v3.json`), die der Client beim ersten Start anlegt.
  Damit ist der Netzwerk-Endpunkt ohne laufenden Server nicht statisch bestimmbar —
  die Pfade oben sind es, die Domain nicht. Das ist ein offener Punkt, kein Befund.

### 21.6 Ergebnis der elften Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Grinch-Binärdateien | Funktionsebene, 4 Dateien, vollständige Import-Listen | 🟠 Injection-APIs im Launcher belegt |
| Netzwerk-Topologie | wer hat `WS2_32` | 🟢 nur `grinch-external.exe` |
| Reproduzierbarkeit | 4 Builds verglichen | 🟡 nicht reproduzierbar (erwartbar, aber dokumentiert) |
| Kuro-API | 11 Endpunkte, OAuth-Vollzug, Formate | 🟢 vollständig dokumentiert |
| Kuro-String-Pool | Format + alle 43 Einträge | 🟢 lesbar; Basis-URL bleibt offen |

**Gesamturteil unverändert:** Donut 🟢 · Spectre 🟡 · Grinch 🟠 · Kuro 🟠.
Neu ist die Sicherheit, mit der die Grinch-Architektur belegt ist: Der Launcher kann
injizieren, der injizierte Teil hat kein Netzwerk, und der Netzwerk-Teil ist ein
separates Fenster-Programm.

---

## 22. Zwölfte Prüfrunde: Was verlässt den Rechner?

Bisher war bei Donut und Spectre vor allem die *Struktur* geprüft (JAR-Inventar,
Mixins, Lizenzen). Diese Runde stellt die eine Frage, die für einen Nutzer zählt:
**Welche Daten gehen wohin, und wo bleiben Zugangsdaten liegen?**

Methode: vollständige Textsuche über alle 868 Java-Quelldateien (228 Donut,
640 Spectre) nach URLs, Netzwerk-APIs, Prozessaufrufen und Datensammlern —
Testcode (`gametest/`, `smokeTest/`) ausgenommen.

### 22.1 Die Netzwerk-Inventur

| Projekt | Gegenstelle | Zweck |
|---|---|---|
| **Donut** | **keine** | kein `HttpClient`, kein `Socket`, kein `URLConnection`, keine URL im Code |
| **Spectre** | `login.live.com`, `device.auth.xboxlive.com`, `sisu.xboxlive.com`, `api.minecraftservices.com`, `api.mojang.com`, `sessionserver.mojang.com` | Microsoft-/Mojang-Login, Skin-Abfrage |
| **Spectre** | `soundcloud.com`, `youtube.com`, `lrclib.net` | Musik-Player, Songtexte |
| **Spectre** | `1.1.1.1:443` | Proxy-Check (Cloudflare-DNS als neutraler Testpunkt) |
| **Kuro** | 11 eigene Endpunkte (Abschnitt 21.4) | Lizenz, Release, Sitzung |
| **Grinch** | `127.0.0.1:7866–7875` (nur Loopback, Abschnitt 18) | Overlay-Kanal zwischen eigenen Prozessen |

Bei Spectre sind die verdächtig aussehenden Treffer einzeln geprüft und entlastet:

- `https://youtube.com@evil.test/` und `https://youtube.com.example.org/` stehen in
  **URL-Validierungstests** — genau die Fälle, in denen ein naiver Parser den Host
  falsch bestimmt. Dass sie als Test auftauchen, spricht für den Code, nicht dagegen.
- `Runtime.getRuntime()` ist **ein** Aufruf: `availableProcessors()` für die Größe des
  Thread-Pools (`CharacterCache`). Kein `exec`.
- `InetAddress`/`InetAddresses` (Guava) sind reine **IP-Validierung** für Server- und
  Proxy-Eingaben, kein Verbindungsaufbau.

### 22.2 Donut: ein Client ohne Netzwerk

Donut ist der einzige der vier, der **überhaupt keinen Netzwerkcode** enthält. Die
einzigen Treffer auf `java.net` liegen in einem Ore-Generator und einem Gametest.
Kein `System.getenv`, kein `Runtime`, kein Nachladen von Klassen. Was ein Client ohne
Netzwerk nicht kann: Telemetrie senden, Zugangsdaten weitergeben, Code nachladen.
Urteil 🟢 bleibt damit nicht nur plausibel, sondern begründet.

### 22.3 Spectre: Microsoft-Login — korrekt gebaut

Spectre kann sich mit dem **Microsoft-Konto** anmelden. Der Ablauf ist der offizielle
Device-Code-Flow:

```
https://login.live.com/oauth20_connect.srf      → device_code anfordern
https://login.live.com/oauth20_token.srf        → device_code gegen Token tauschen
https://device.auth.xboxlive.com/device/authenticate
https://sisu.xboxlive.com/authorize             → XSTS-Token
https://api.minecraftservices.com/launcher/login → Minecraft-Token
```

Bemerkenswert ist die **Proof-of-Possession-Signatur** für Xbox Live: Spectre erzeugt
ein EC-Schlüsselpaar (`secp256r1`), signiert jede Anfrage mit
`SHA256withECDSAinP1363Format` über eine exakt zusammengesetzte Struktur
(Version, Zeitstempel in Windows-Epoche, Methode, Pfad, Body) und schickt den
öffentlichen Schlüssel als JWK mit. Das ist wesentlich mehr Aufwand als nötig — und
genau das, was Microsoft verlangt. Kein Hinweis auf einen Umweg: alle Ziele sind
Microsoft-/Mojang-Domains.

### 22.4 Der Haken: die Tokens liegen im Klartext

```
.minecraft/config/spectre/accounts.json
```

```json
{ "version": 1, "accounts": [ { "id": "…", "type": "MICROSOFT",
  "name": "…", "uuid": "…", "token": "<refresh-token>" } ] }
```

- **Keine Verschlüsselung.** In der gesamten Konten-Verwaltung gibt es kein `Cipher`,
  kein `AES`, keinen Keystore — der Wert geht direkt als JSON-Feld `token` auf die Platte.
- Gespeichert wird bei `MICROSOFT` das **Refresh-Token**, also die langlebige Variante.
  Wer diese Datei liest, kann das Konto übernehmen, ohne das Passwort zu kennen.
- Sauber gelöst ist dagegen das Schreiben: temp-Datei + `ATOMIC_MOVE`, damit die Datei
  bei einem Absturz nicht halb geschrieben zurückbleibt.
- Es gibt **keinen Hinweis in der Oberfläche**, dass dort ein solches Geheimnis liegt.

Das ist kein Schadcode — es ist der Normalfall bei Minecraft-Clients, aber es ist der
Grund, warum Spectre 🟡 bleibt und nicht 🟢: Der Client ist vertrauenswürdig, sein
Speicherort für Geheimnisse ist es nicht.

### 22.5 Praktische Folgen

| Situation | Empfehlung |
|---|---|
| Spectre auf einem Rechner mit anderem Benutzerprofil | `config/spectre/accounts.json` schützt nichts — Konten besser nicht dauerhaft speichern |
| Cloud-Sync von `.minecraft` | Die Datei liegt im Sync-Pfad und enthält ein Refresh-Token → ausschließen |
| Weitergabe/Backup des `.minecraft`-Ordners | vorher `accounts.json` löschen |
| Spectre deinstallieren | Datei bleibt zurück; manuell löschen und Token bei Microsoft ungültig machen (Passwort ändern) |
| Donut | kein Netzwerk, keine Tokens, nichts zu beachten |

### 22.6 Ergebnis der zwölften Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Donut Netzwerk | 228 Dateien, alle Netzwerk-APIs | 🟢 kein Netzwerkcode |
| Spectre Netzwerk | 640 Dateien, Ziele + Kontext | 🟢 nur Microsoft/Mojang/Media |
| Spectre Logins | Device-Code + ECDSA-PoP | 🟢 korrekt implementiert |
| Spectre Tokenablage | Speicherort, Format, Schutz | 🟡 Klartext-JSON mit Refresh-Token |
| Kuro Netzwerk | 11 Endpunkte (Abschnitt 21) | 🟠 Domain nicht statisch bestimmbar |
| Grinch Netzwerk | Loopback only (Abschnitt 18/21) | 🟠 unauthentifizierter Kanal |

**Gesamturteil unverändert:** Donut 🟢 · Spectre 🟡 · Grinch 🟠 · Kuro 🟠 — aber die
Begründungen sind jetzt belegt statt eingeschätzt.

---

## 23. Dreizehnte Prüfrunde: der Grinch-Agent — Fernsteuerung ohne Passwort

Abschnitt 18 hatte den Launcher analysiert, Abschnitt 21 die Binärdateien. Ein Baustein
war dabei nie angesehen worden: die **dritte RCDATA-Ressource**, ein Java-Agent
(`agent/src/grinch/agent/`, 5 Dateien, ~3.900 Zeilen). Das ist der Teil, der
tatsächlich im laufenden Spiel sitzt.

### 23.1 Es gibt zwei Wege ins Spiel

| Weg | Datei | Mechanik |
|---|---|---|
| nativ | `grinch-internal.dll` | `CreateRemoteThread` + `LoadLibrary` (Imports in `Grinch.exe`, Abschnitt 21.1) |
| Java | `grinch-agent.jar` | JVM-Attach-API: kurzlebiger `javaw` ruft `VirtualMachine.attach(pid)` + `loadAgent(jar, "port=7866")` |

```java
// Attach.java
VirtualMachine vm = VirtualMachine.attach(args[0].trim());
vm.loadAgent(args[1], "port=7866");
vm.detach();
```

Der Agent bekommt `Instrumentation` und kann damit Klassen im laufenden Spiel
**retransformen** (`TickHook.java`): `LocalPlayer` und `MinecraftClient` werden
umgeschrieben, um `Hooks.preSend`/`postSend`/`frame` einzuklinken.

Bemerkenswert ist, wie das gelöst ist: Der injizierte Bytecode kann keine Klassen aus
dem Agent-JAR referenzieren (Fabric's Knot-ClassLoader sieht sie nicht — laut
Kommentar gab es genau dazu einen `NoClassDefFoundError`-Crash). Also werden
`java.util.function.Consumer`-Lambdas **unter Property-Keys** veröffentlicht:

```java
System.getProperties().put("grinch.hook.pre", pre);
System.getProperties().put("grinch.hook.post", post);
System.getProperties().put("grinch.hook.frame", frame);
// injizierter Code: ((Consumer) System.getProperties().get(key)).accept(player)
```

Funktioniert — und ist prozessweit lesbar. Jede andere Mod im selben Spiel kann diese
drei Properties abholen und die Hooks selbst aufrufen. Sie werden „never removed".

### 23.2 Was der Agent überträgt

Der Agent **verbindet sich ausgehend** (deshalb hat die DLL kein Winsock, Abschnitt 21.1):

```java
Socket s = new Socket();
s.connect(new InetSocketAddress("127.0.0.1", want), 3000);
```

Frame-Format: `int MAGIC = 0x47524E31` („GRN1"), `int Länge`, Nutzlast. Drei Typen:

| Frame | Inhalt |
|---|---|
| `'S'` ~20 Hz | Kamera, eigener Spieler, **37 Inventar-Slots**, Entities, Spielerliste, **Chat**, offener Container |
| `'B'` | 48×64×48 Blockvolumen um den Spieler (palette-komprimiert), bei Chunk-Wechsel oder alle 5 s |
| `'R'` | Antworten (`block <name>`, `pong`, `hook <status>`) |

Der Inventar-Snapshot mit 37 Slots ist der volle Inhalt des Spieler-Inventars. Der
Chat-Snapshot ist der sichtbare Chatverlauf.

### 23.3 Was der Agent steuert — 38 Kommandos

Der Leser ist ein `BufferedReader` auf dem Socket; jede Zeile wird ausgeführt:

| Gruppe | Kommandos |
|---|---|
| Kampf | `attack`, `stab`, `atkspeed`, `leftclick`, `use`, `useon`, `destroy` |
| Zielen | `rot`, `aimat`, `aimto`, `silent_begin`, `silent_hold`, `silent_commit`, `silent_end` |
| Bewegung | `jump`, `nojumpdelay`, `sprint`, `freecam`, `releasekeys` |
| Werte | `reach`, `velocity`, `timer`, `rcdelay`, `fakelag` |
| Welt/Render | `block`, `weather`, `gamma`, `graphics`, `hidegui`, `nametag` |
| Inventar | `slot`, `drop`, `swapatk` |
| Sonstiges | `chat`, `chatvis`, `click`, `key`, `close`, `ping` |

Die `silent_*`-Kommandos sind der Kern: `silent_begin` merkt sich die echte Kamera,
die Aktion läuft mit einer **anderen** Rotation, `silent_end` stellt die Kamera zurück.
Der Spieler sieht keine Bewegung — der Server bekommt eine. `aimat` nimmt zusätzlich
`yawJitter` entgegen, also künstliches Zittern, damit die Server-Rotation menschlich
aussieht. Das ist der Zweck der Übung: **Anti-Cheat-Umgehung**.

### 23.4 Und keine Authentifizierung

```java
while ((line = in.readLine()) != null) {
  final String cmd = line.trim();
  if (cmd.isEmpty()) continue;
  if (cmd.equals("ping")) { enqueue(reply("pong")); continue; }
  mcExecute(() -> { handle(cmd); });   // keine Prüfung, wer da schreibt
}
```

Kein Token, kein Handshake, keine PID-Prüfung, keine Allowlist. Zusammen mit
Abschnitt 18 (`accept()` ohne Prüfung auf der Gegenseite) heißt das:

> **Jeder lokale Prozess, der 127.0.0.1:7866 erreicht, kann das laufende Spiel
> fernsteuern (angreifen, zielen, Inventar droppen, Chat lesen, Position auslesen).**

Das ist kein abstraktes Risiko: Portscans über `127.0.0.1`, andere Spiele-Tools,
Browser-Extensions mit lokalem Netzwerkzugriff oder Malware finden den Port in
Sekunden. Bei Grinch genügt ein `netstat`-Blick, um ihn zu sehen.

### 23.5 Einordnung

Der Befund ändert das Urteil **nicht** von 🟠 auf 🔴, weil:

- der Kanal ausschließlich an `127.0.0.1` gebunden ist (kein Zugriff aus dem Netz),
- das Programm keine Persistenz, keinen Autostart und keine Tarnung hat (Abschnitt 18),
- es sich um ein Cheat-Programm handelt, dessen Zweck die Spielmanipulation ist — die
  Fernsteuerung ist die Funktion, nicht der Hintergedanke.

Er verschärft aber die **praktische** Empfehlung: Grinch nur auf einem Rechner laufen
lassen, auf dem man jedem lokalen Prozess vertraut. Und nach dem Spielen prüfen, ob
der Port noch offen ist (`netstat -ano | findstr :7866`).

### 23.6 Ergebnis der dreizehnten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Agent-Injektion | Attach-API, `Instrumentation`, `retransformClasses` | 🟠 zweiter Injektionsweg belegt |
| Übertragene Daten | 3 Frame-Typen, Inventar/Chat/Position | 🟠 vollständiger Spielzustand |
| Steuerung | 38 Kommandos inkl. `silent_*`-Aim | 🟠 Fernsteuerung + Anti-Cheat-Umgehung |
| Authentifizierung | Leser, Handshake, Prüfungen | 🟠 **keine** |
| Property-Brücke | `grinch.hook.*` in `System.getProperties()` | 🟡 prozessweit lesbar, nie entfernt |
| Persistenz/Tarnung | (Abschnitt 18) | 🟢 keine |

**Grinch bleibt 🟠** — jetzt mit der vollständigen Kette: Launcher injiziert, Agent
steuert das Spiel, externer Client bedient die Oberfläche, und der Kanal dazwischen ist
offen. Wer Grinch nutzt, sollte das wissen; wer es auf einem gemeinsam genutzten
Rechner nutzt, sollte es lassen.

---

## 24. Vierzehnte Prüfrunde: Grinchs Fabric-Weg und Kuros Signatur

Zwei Lücken blieben: Der Fabric-Distributionsweg von Grinch war nie angesehen
(`fabric/`, 6 Dateien), und bei Kuro war offen, **womit** das Gerät sich ausweist.

### 24.1 Grinch hat einen zweiten, empfohlenen Weg

`README-FABRIC.md` beschreibt ihn: `grinch-fabric-1.21.11.jar` in den `mods`-Ordner
legen, fertig. Kein Launcher, kein Attach, kein separater Prozess. Der Einstiegspunkt:

```java
public void onInitializeClient() {
  if (!os.startsWith("windows") || !arch.equals("amd64")) return;   // nur Win x64
  Path nativeLibrary = materializeLibrary(
      loader.getConfigDir().resolve("grinch").resolve("native"));
  System.load(nativeLibrary.toString());     // DLL aus dem JAR laden
  nativeStart(GrinchClient.class.getClassLoader());
}
```

Die DLL steckt als Ressource im JAR (`/native/windows-x86_64/grinch-fabric-native.dll`)
und wird beim Start **auf die Platte geschrieben**:

```
.minecraft/config/grinch/native/<sha256-der-dll>/grinch-fabric-native.dll
```

Das ist genau das Muster, auf das Virenscanner empfindlich reagieren („Mod schreibt
eine DLL in den Config-Ordner und lädt sie"). Der Code macht es aber **besser als die
meisten**: Der Ordner ist nach dem Hash der DLL benannt, und vor dem `System.load`
wird die Datei erneut gelesen und ihr Hash verglichen —

```java
if (!MessageDigest.isEqual(hash, sha256(Files.readAllBytes(dll))))
  throw new IOException("Grinch's cached library is damaged. …");
```

Damit fällt eine nachträglich manipulierte DLL auf. Geschrieben wird über
temp-Datei + `Files.move` (kein halber Zustand bei Absturz).

**Der Unterschied zum Launcher-Weg (Abschnitt 18):** Der Launcher räumt sich selbst weg
(`%TEMP%`-Dropping + PowerShell-Selbstlöschung), der Fabric-Weg lässt die DLL
**dauerhaft** in `config/grinch/native/` liegen. Nach dem Deinstallieren bleibt sie da.

Die vier Mixins sind minimal und klar benannt:

| Mixin | Ziel | Zweck |
|---|---|---|
| `RenderSystemMixin` | `RenderSystem.flipFrame` vor `glfwSwapBuffers` | Overlay zeichnen |
| `CameraMixin` | `Camera.update` (TAIL) | Freecam-Position |
| `EntityMixin` | `Entity.turn` (HEAD, cancellable) | Kameradrehung abfangen |
| `MinecraftClientMixin` | `MinecraftClient.close` | sauber herunterfahren |

Vier Injection-Punkte in einem Client dieser Größe ist wenig — kein Wildwuchs, und
jeder Punkt hat einen erkennbaren Zweck.

### 24.2 Kuro signiert mit Ed25519

Die Signatur-Klasse `kb/a/k3f77ca7cbbbd76af` ließ sich nicht vollständig ausführen
(die Schlüsselerzeugung läuft über einen `invokedynamic`-Bootstrap, dem der Interpreter
kein Empfängerobjekt zuordnen kann — siehe `analyse/run13_signature.py`). **Was
durchkam, ist der entscheidende Teil:**

```
Signature.getInstance("Ed25519")      ← beobachtet im ausgeführten Bytecode
```

Dazu das signierte Präfix aus dem Konstantenpool:

```
kuroplus-gameplay-proof-v1
<Feld 1>
<Feld 2>
<Feld 3>
```

Kuro weist sich also mit einer **Ed25519-Signatur** über ein versioniertes,
zeilengetrenntes Dokument aus — moderner und einfacher zu prüfen als RSA, und mit
einem expliziten Versionspräfix, damit alte Proofs nicht wiederverwendbar sind.
Das passt zu den Befunden aus Abschnitt 21: `/api/device/challenge` liefert die
Challenge, `/api/gameplay-server/decision` nimmt den Proof entgegen.

Nicht bestimmt werden konnte der Algorithmus des Schlüsselpaars (EC oder Ed25519) —
er steckt im Bootstrap-Lambda. Das ist als offener Punkt notiert, nicht geraten.

### 24.3 Die drei Wege, Code in ein laufendes Spiel zu bringen

| Projekt | Mechanik | Spuren auf der Platte | Prüfbar? |
|---|---|---|---|
| **Donut** | Fabric-Mod, reiner Java-Bytecode | JAR in `mods/` | 🟢 ja, alles lesbar |
| **Spectre** | Fabric-Mod, reiner Java-Bytecode | JAR in `mods/`, Tokens in `config/spectre/accounts.json` | 🟢 ja |
| **Kuro** | Fabric-Mod + verschlüsseltes Paket zur Laufzeit | JAR in `mods/`, Aktivierung in `config/` | 🟠 Paket nicht einsehbar |
| **Grinch** | Fabric-Mod **und** nativer Launcher, DLL-Dropping, JVM-Attach | JAR oder EXE, DLL in `config/grinch/native/`, `%TEMP%` beim Launcher | 🟠 DLL nativ, Agent fernsteuerbar |

### 24.4 Ergebnis der vierzehnten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Grinch Fabric-Weg | Einstiegspunkt, DLL-Extraktion, Hash-Prüfung | 🟠 DLL-Dropping, aber vorbildlich verifiziert |
| Grinch Mixins | 4 Injection-Punkte | 🟢 minimal und zweckgebunden |
| Grinch Rückstände | `config/grinch/native/` bleibt | 🟡 Deinstallation unvollständig |
| Kuro Signatur | Algorithmus + Präfix ausgeführt | 🟢 Ed25519, versionierter Proof |
| Kuro Schlüsselpaar | Bootstrap-Lambda | ⚪ nicht bestimmbar (offen) |

**Gesamturteil unverändert:** Donut 🟢 · Spectre 🟡 · Grinch 🟠 · Kuro 🟠.

---

## 25. Fünfzehnte Prüfrunde: Spectre lädt einen Browser nach

Abschnitt 22 hatte Spectres Netzwerkziele aufgelistet — YouTube, SoundCloud, lrclib.
Beim Nachlesen der Media-Klassen kam heraus, dass die Liste unvollständig war:
Zwei dieser Ziele sind keine HTTP-Aufrufe, sondern ein **eingebetteter Chromium**.

### 25.1 JCEF: ein kompletter Browser im Spielprozess

```java
var builder = new CefAppBuilder();
builder.getCefSettings().windowless_rendering_enabled = true;
builder.getCefSettings().root_cache_path =
    directory.resolve("profile").toString();
```

`me.friwi:jcefmaven` startet CEF (Chromium Embedded Framework). Die Bibliothek lädt
beim **ersten** Öffnen des Media-Players die Chromium-Binaries nach — sie stecken nicht
im JAR (Abschnitt 19 hatte für Spectre 0 native Dateien gezählt). Ablage:

```
.minecraft/config/spectre/media/          ← Binaries
.minecraft/config/spectre/media/profile/  ← Cookies, Cache, Verlauf
```

Damit gehört Spectre in dieselbe Kategorie wie Kuro und Grinch: **Code, der zur
Laufzeit nachgeladen wird.** Das ist kein Fehler — ein Browser im Spiel lässt sich
kaum anders bauen —, aber es ist eine Aussage, die in der Netzwerkinventur fehlte.

Erfreulich: Die Versionen sind **fest gepinnt**, nicht „latest":

```gradle
implementation include('net.dimaskama:mcef-modern:0.3.3+mc26.2.jcef146.0.10')
implementation 'me.friwi:jcef-api:jcef-d3de827+cef-146.0.10+g8219561+chromium-146.0.7680.179'
implementation 'me.friwi:jcefmaven:146.0.10'
```

Chromium **146.0.7680.179**, Maven-Artefakt-Version im Namen — nachprüfbar, kein
schwimmender Zeiger. Die JiJ-Abhängigkeit `net.dimaskama:mcef-modern` ist ein
Drittanbieter-Projekt (MCEF für Minecraft 26.2), ebenfalls versioniert.

### 25.2 Die URL-Validierung ist besser als bei den meisten Browsern

Bevor eine URL an Chromium geht, läuft sie durch `normalize()`:

```java
if (!"https".equalsIgnoreCase(uri.getScheme()) || host == null
    || uri.getRawUserInfo() != null || uri.getPort() != -1)
  throw new IllegalArgumentException("Use a YouTube or SoundCloud HTTPS link.");
if (!(host.equals("youtu.be") || host.equals("youtube.com")
      || host.endsWith(".youtube.com") || host.equals("soundcloud.com")
      || host.endsWith(".soundcloud.com")))
  throw new IllegalArgumentException("Use a YouTube or SoundCloud link.");
```

Das prüft **genau** die drei Umgehungen, die in der Praxis funktionieren:

| Geprüft | Wogegen |
|---|---|
| `scheme == https` | Klartext-Transport, `file://`, `javascript:` |
| `getRawUserInfo() == null` | `https://youtube.com@evil.test/` — der Host ist `evil.test` |
| `getPort() == -1` | `https://youtube.com:8443@…`, Umleitung auf lokale Dienste |
| Host-Allowlist mit `.endsWith("." + domain)` | `youtube.com.example.org` |

Die beiden Test-URLs, die in Abschnitt 22 wie ein Warnsignal aussahen
(`https://youtube.com@evil.test/`, `https://youtube.com.example.org/`), sind also
**Testfälle für diesen Filter**. Er ist korrekt implementiert.

### 25.3 Der Lyrics-Dienst als Gegenbeispiel zu Verschwendung

`LyricsService` fragt `lrclib.net` nach Songtexten — mit einem Aufwand, der eher zu
einem Server als zu einem Mod passt:

| Eigenschaft | Wert |
|---|---|
| Connect-Timeout / Request-Timeout | 8 s / 12 s |
| Max. Antwortgröße | 4 MB |
| Mindestabstand zwischen Anfragen | 300 ms |
| Wiederholungen | 3, mit `Retry-After` (max. 1 h) |
| Cache im Speicher | 64 Einträge (LRU) |
| Cache auf Platte | 400 Dateien / 6 MB, Pruning alle 25 Schreibvorgänge |
| TTL | 30 Tage (gefunden) / 12 h (nicht gefunden) |

Übertragen werden dabei nur Interpret und Titel des laufenden Songs. Kein Token,
keine Kennung, keine Cookies — der Dienst braucht sie nicht, und der Code schickt sie
auch nicht.

### 25.4 Grinch: 1.180 Reflection-Namen für genau eine Minecraft-Version

`Names.java` (1.592 Zeilen) ist **generiert** — laut Kopfzeile aus
`core/interop/mc_names.h`:

```java
static final class Mc {
  static final String kClass     = "net.minecraft.class_310";
  static final String f_instance = "field_1700";
  static final String m_setCameraEntity = "method_1504";
  static final String md_setCameraEntity = "(Lnet/minecraft/class_1297;)V";
```

1.180 solcher Konstanten in 20 Gruppen (MinecraftClient, LocalPlayer, Entity, Living,
Player, Inventory, …) — die Intermediary-Namen von Minecraft **1.21.11**.

Der Grund ist derselbe wie bei `remap = false` in den Mixins: Der Agent soll sich per
Attach in ein **laufendes** Spiel einklinken, ohne zur Compile-Zeit gegen Minecraft zu
linken. Reflection über Intermediary-Namen ist der einzige Weg, der ohne Fabric-Loader
im Zielprozess funktioniert.

Die Kehrseite ist positiv: Das Mapping ist auf 1.21.11 festgenagelt. Auf einer anderen
Version findet der Agent nichts und meldet das — er läuft nicht „irgendwie weiter".

### 25.5 Die Nachlade-Wege, jetzt vollständig

| Projekt | Lädt zur Laufzeit | Quelle | Gepinnt? |
|---|---|---|---|
| **Donut** | nichts | — | — |
| **Spectre** | Chromium 146 (~100 MB) + Profil | jcefmaven (Maven/GitHub) | ✅ feste Version |
| **Kuro** | signiertes Paket (AES/GCM) | eigener Endpunkt | ✅ Ed25519-Proof |
| **Grinch** | DLL aus dem JAR, Agent per Attach | eigenes JAR | ✅ SHA-256-geprüft |

Vier Programme, vier Antworten auf dieselbe Frage — und nur eines (Donut) lädt
überhaupt nichts nach.

### 25.6 Ergebnis der fünfzehnten Runde

| Achse | Prüfung | Ergebnis |
|---|---|---|
| Spectre Media | JCEF-Initialisierung, Cache-Pfad | 🟡 Chromium-Nachladen + persistentes Profil |
| Spectre Abhängigkeiten | Versionen in `build.gradle` | 🟢 fest gepinnt, inkl. Chromium-Build |
| Spectre URL-Filter | Scheme/UserInfo/Port/Allowlist | 🟢 korrekt, Testfälle vorhanden |
| Spectre Lyrics | Limits, Cache, gesendete Daten | 🟢 vorbildlich sparsam |
| Grinch Reflection | Umfang und Zweck von `Names.java` | 🟢 1.180 Namen, versionsfest |

**Gesamturteil unverändert:** Donut 🟢 · Spectre 🟡 · Grinch 🟠 · Kuro 🟠 — aber
Spectres 🟡 hat jetzt eine zweite Begründung: neben den Klartext-Tokens lädt der
Client Binärcode nach und führt einen Browser im Spielprozess aus. Beides ist bei
einem Media-Feature erwartbar; wer Spectre nutzt, sollte es wissen.

---

## 26. Vollständiger Sweep: alle 1.009 Dateien

Bis hierher wurde gezielt geprüft, was auffiel. Diese Runde dreht es um: **alles**
wird gescannt, nach elf Risiko-Kategorien, und das Ergebnis wird als Matrix
festgehalten. `analyse/full_sweep.py` ist reproduzierbar.

### 26.1 Der Umfang

| Projekt | Dateien | Zeilen | Art |
|---|---|---|---|
| Grinch | 91 | 31.395 | C++ (ohne `vendor/`) + Agent/Fabric-Java |
| Donut | 228 | 30.062 | Java |
| Spectre | 640 | 110.077 | Java |
| Kuro | 50 | 4.897 | Bytecode (Strings + Konstantenpool) |
| **Summe** | **1.009** | **176.431** | |

Ausgenommen sind bewusst nur Fremdbibliotheken (`vendor/`, `META-INF/jars/`) — sie
würden die Zahlen dominieren, ohne etwas über das jeweilige Programm zu sagen. Sie
sind separat geprüft (Abschnitt 19, 25).

### 26.2 Die Matrix

| Kategorie | Grinch | Donut | Spectre | Kuro |
|---|---|---|---|---|
| Netzwerk | 3 | 2 | 10 | 3 |
| Prozessstart | 3 | – | 1 | 1 |
| Injektion / Fremdprozess | 5 | – | 1 | – |
| **Persistenz** | **–** | **–** | **–** | **–** |
| Krypto / Signatur | 1 | 1 | 4 | 8 |
| Code nachladen | 6 | – | 2 | – |
| Dateisystem | 6 | 41 | 14 | 4 |
| Systemdaten lesen | 2 | – | 3 | – |
| Eingabe abfangen | 1 | – | – | – |
| **Bildschirmaufnahme** | **–** | **–** | **–** | **–** |
| **Zugangsdaten** | **–** | **–** | **–** | **–** |

Die drei fett markierten Zeilen sind die wichtigste Aussage dieser Runde:

> **Keines der vier Programme hat Persistenz, Bildschirmaufnahme oder Zugriff auf
> Browser-, Wallet- oder SSH-Geheimnisse. Nicht „nicht gefunden" — die Marker sind
> spezifisch (`CurrentVersion\Run`, `schtasks`, `CreateService`, `BitBlt`,
> `Login Data`, `key4.db`, `wallet.dat`, `id_rsa`), und keiner trifft.**

Das ist genau die Grenze zwischen „Cheat" und „Stealer". Alle vier sind auf der
richtigen Seite.

### 26.3 Die Treffer, einzeln bewertet

**Grinch — Eingabe (1 Datei): `desktop/input.cpp`**

```cpp
g_kbHook = SetWindowsHookExW(WH_KEYBOARD_LL, kbHook, GetModuleHandleW(nullptr), 0);
g_msHook = SetWindowsHookExW(WH_MOUSE_LL,  msHook, GetModuleHandleW(nullptr), 0);
```

Ein globaler Tastatur- und Maus-Hook. Das ist technisch derselbe Mechanismus, den
Keylogger benutzen — hier aber mit zwei Filtern:

```cpp
if (!(k->flags & LLKHF_INJECTED)) {                 // synthetische Events ignorieren
  const bool gameFocused = isGameFocused(foreground);
  if (glfwKey && (gameFocused || foreground == g_state.hwnd))
    client().handleKey(glfwKey, down, gameFocused); // nur bei fokussiertem Spiel
```

Tasten werden **nur verarbeitet, wenn das Spielfenster im Vordergrund ist**; alles
andere geht unverändert an `CallNextHookEx`. Es gibt keine Speicherung, keine Datei,
keinen Socket im Hook-Pfad. Bewertung: zweckgebunden (Hotkeys im Overlay), aber
AV-relevant — Windows meldet `WH_KEYBOARD_LL` grundsätzlich.

**Grinch — Injektion (5 Dateien):** `attach.cpp`, `inject.cpp`, `inject.h`,
`Attach.java`, `TickHook.java` — die beiden Wege aus Abschnitt 23, erwartungsgemäß.

**Spectre — Injektion (1 Datei): `SpotifyWindow.java`**

```java
HANDLE process = Kernel32.INSTANCE.OpenProcess(4096, false, pid);   // 0x1000 = QUERY_INFORMATION
Kernel32.INSTANCE.QueryFullProcessImageName(process, 0, pathBuffer, sizeInOut);
```

Das liest **nur den Pfadnamen** eines Fenster-Prozesses, um Spotify zu erkennen
(`EnumWindows` → PID → Pfad). Kein Schreibzugriff, kein `VirtualAllocEx`. Dazu
`SendInput` für Media-Tasten. Bewertung: legitim, aber JNA-Zugriff auf fremde
Prozesse — auch das sehen AV-Produkte.

**Spectre — Prozessstart (1 Datei im Produktivcode):** `CharacterCache.java` ruft
`Runtime.getRuntime().availableProcessors()` — CPU-Zahl für die Thread-Pool-Größe,
kein `exec`. Die zweite Datei ist `ShowcaseCapture` (Testcode).

**Donut — Netzwerk (2 Dateien):** `VanillaOreGenerator.java` importiert lediglich
`java.net.Proxy` (Parameter für den Weltgenerator), und ein Gametest startet einen
lokalen Testserver. Kein Verbindungsaufbau im Client.

**Kuro — Prozessstart (1 Klasse):** `ka0cdcad4cbc1b477` — der Browser-Aufruf aus
Abschnitt 20 (`rundll32`/`open`/`xdg-open`), bereits ausgeführt und belegt.

### 26.4 Fehlalarme — und warum sie im Bericht stehen

Der erste Durchlauf derselben Matrix ergab bei Donut **10** Netzwerktreffer und bei
Spectre **3** „Zugangsdaten"-Treffer. Nach dem Nachsehen:

- Die Marker `send(`, `bind(`, `listen(` trafen Paket-Methoden, Keybinds und
  Event-Listener — normale Java-Namen, kein Netzwerk.
- Der Marker `credentials` traf eine **Variable** in `Accounts.java` und
  `GameSession.java` (`Credentials credentials = blocking.run();`) — kein Zugriff auf
  gespeicherte Browser-Passwörter.

Nach Präzisierung (Imports statt Methodennamen, `Login Data` statt `credentials`)
bleiben 2 bzw. 0 Treffer. Beide Zahlen stehen hier, weil eine Matrix ohne die
Fehlalarme den Eindruck erzeugt, sie sei vom ersten Versuch an richtig gewesen.

### 26.5 Was dieser Sweep nicht kann

| Grenze | Warum | Wo es trotzdem geprüft ist |
|---|---|---|
| Laufzeitverhalten | statische Suche sieht keine ausgeführten Aufrufe | Abschnitte 20 und 23 (Interpreter, Stubs) |
| Verschlüsselte Strings | Kuros Pool ist AES/GCM-verschlüsselt | Abschnitt 21.5 (entschlüsselt) |
| Fremdbibliotheken | würden die Matrix dominieren | Abschnitte 19 und 25 (separat) |
| Semantik | ein Marker sagt nicht, *was* der Aufruf tut | jeder Treffer oben einzeln gelesen |

### 26.6 Ergebnis: der vollständige Stand

| Projekt | Abdeckung | Urteil | Kernaussage |
|---|---|---|---|
| **Donut** | 228/228 Dateien | 🟢 | kein Netzwerk, keine Injektion, keine Persistenz; reiner Client |
| **Spectre** | 640/640 Dateien | 🟡 | Microsoft-Login korrekt, aber Refresh-Tokens im Klartext; lädt Chromium nach |
| **Grinch** | 91/91 Dateien | 🟠 | injiziert (nativ + Attach), steuert das Spiel über 38 Kommandos, Kanal ohne Auth |
| **Kuro** | 50/50 Klassen | 🟠 | saubere Krypto (Ed25519), korrektes PKCE, aber kein Quellcode einsehbar |

Alle 1.009 Dateien sind gescannt, jeder Treffer ist gelesen und bewertet. Die
verbleibenden offenen Punkte sind benannt, nicht verdeckt:

1. Kuros Backend-Domain ist zur Laufzeit aus der Aktivierungsdatei — nicht statisch.
2. Kuros Schlüsselpaar-Algorithmus steckt in einem Bootstrap-Lambda.
3. Grinchs Agent ist zur Laufzeit fernsteuerbar, wenn der Port erreichbar ist.
