# Testplan: Kuro und Grinch gefahrlos ausprobieren

Begleitdokument zu `SCAN-BERICHT.md` (Abschnitte 4.4, 13–15). Alles hier ist aus dem
Bytecode bzw. dem Quellcode abgeleitet — inklusive der Endpunkte, Dateipfade und
Verhaltensweisen, die du beim Testen erwarten musst.

**Grundregel:** beide Programme sind laut Antivirus-Definition **HackTools**, kein
Stealer. Getestet wird in einer **VM mit Snapshot**, mit **Wegwerf-Accounts**, ohne
Cloud-Sync, ohne echte Passwörter.

---

## 0. Vorbereitung (einmal, vor beiden Tests)

| Punkt | Warum |
|---|---|
| VM (VirtualBox/VMware/Hyper-V), frisches Windows 11 | Snapshot **vor** dem ersten Start |
| Snapshot anlegen, VM-Netzwerk auf NAT | Rückweg: Snapshot zurückrollen, nicht „aufräumen" |
| **Keine** Cloud-Clients in der VM (Dropbox, OneDrive, Google Drive) | verhindert, dass Testdateien den Host erreichen |
| Kein Browser-Login mit echten Konten | Kuro öffnet den Standardbrowser |
| Wegwerf-Microsoft-Konto + Wegwerf-Minecraft-Account | Ban-Risiko trifft nur den Wegwerf-Account |
| Monitoring vorbereiten (siehe Abschnitt 4) | ohne Log ist der Test wertlos |

Ausgehende Verbindungen mitschreiben — entweder Wireshark im NAT-Modus oder:

```powershell
# laufend mitschreiben, was nach außen geht
while ($true) {
  Get-NetTCPConnection -State Established |
    Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } |
    Select-Object -ExpandProperty RemoteAddress -Unique |
    ForEach-Object { "$(Get-Date -f HH:mm:ss)  $_" } |
    Out-File -Append C:\test\verbindungen.log
  Start-Sleep 2
}
```

---

## 1. Kuro — Teil A: Free-Modus (ohne Account, empfohlen als Einstieg)

**Voraussetzungen** (aus `fabric.mod.json`, wörtlich):

```
minecraft    = 26.3
fabricloader >= 0.20.0
fabric-api   >= 0.169.0+26.3
java         >= 25
```

→ Das ist **nicht** dein Spectre-Setup (26.2) und **nicht** Donut (1.21.11).
Lege dafür eine **eigene Instanz** an und lass deine Hauptinstanzen unangetastet.

**Warum ohne Login testbar:** Im JAR steckt `kuroplus-free-client.jar` mit
81 Modul-JARs plus `kuroplus-free.mixins.json`. Der Entrypoint beschreibt sich selbst
als „Starts Kuro Free or loads Kuro+ for a signed-in installation". Ohne KuroPlus-Konto
läuft die freie Version — genau der Teil, den ich analysiert habe.

**Ablauf**

1. Snapshot.
2. Instanz mit MC 26.3 + Fabric Loader 0.20+ + Fabric API anlegen, **Java 25** als Runtime.
3. `Kuro-26.3-1.0.1.jar` in `mods`, starten.
4. **Erwartung:** Spiel startet, Menü erscheint, keine Netzwerkverbindung außer ggf.
   Mojang-Session/Telemetrie. Kein Login-Fenster im Free-Modus.

**Erwartete Spuren (kein Alarm, wenn du sie siehst)**

| Ort | Inhalt |
|---|---|
| `%TEMP%\` bzw. Launcher-Temp | `verified-*.jar`, `resources-*.jar` (werden beim Beenden gelöscht) |
| `-Dkuroplus.deviceHome=<Ordner>` | `device.json`, `device-keystore.properties`, `device.json.lock` — dort ablegen, dann bleibt dein Profil sauber |
| Registry/Keychain | **im Free-Modus sollte nichts** dort landen; ein Keychain-Eintrag „KuroPlus device key" gehört erst zum Login |

---

## 2. Kuro — Teil B: Login (nur wenn du wirklich willst)

Der komplette Ablauf steht im Bytecode. Alle Pfade sind **relativ zu `https://kuro.plus`**
(aus `kuroplus-bootstrap.properties`, Feld `backend`):

| Schritt | Aufruf |
|---|---|
| Browser-Login (PKCE S256) | `GET https://kuro.plus/oauth/authorize?response_type=code&client_id=kuroplus-fabric&code_challenge_method=S256&code_challenge=…&state=…&device=…&redirect_uri=http://127.0.0.1:<port>` |
| Code → Token | `POST /oauth/token` |
| Gerät anmelden | `POST /api/devices/enroll` (P-256-Schlüssel + Zertifikat) |
| Geräte-Challenge | `POST /api/device/challenge` |
| Release wählen / freischalten | `POST /api/releases/select`, `POST /api/releases/unlock` |
| Paket laden | `GET /api/releases/download/<id>` |
| Laufende Session | `/api/sessions/heartbeat`, `/api/sessions/theme`, `/api/sessions/close` |
| Server-Entscheid | `/api/gameplay-server/decision` |

**Wichtig für die Auswertung:**

- **Einziger Host ist `kuro.plus`.** In allen 938 entschlüsselten Bootstrap-Strings
  kommt keine weitere URL vor (nur `http://127.0.0.1:<port>` für den Login-Callback).
  *Jede* Verbindung zu einem anderen Host ist ein Abbruchkriterium.
- Der Device-Key wird im **OS-Schlüsselspeicher** abgelegt (macOS Keychain /
  Linux Secret Service / Windows-Äquivalent) — Eintragsname „KuroPlus device key".
  Das ist die Gerätebindung, kein Diebstahl, aber es bleibt ein Eintrag in deinem Profil.
- **Verhaltenshinweis:** Läuft die Autorisierung ab, **beendet Kuro Minecraft**
  („Stopping Minecraft so early hooks unload cleanly"). Das ist kein Absturz und kein
  Angriff, sondern Absicht — nicht als Fehlverhalten werten.
- Der Download wird im Speicher verifiziert (eigener `URLStreamHandler`, signiertes
  Inventar) und erst dann geladen. Trotzdem gilt: **das nachgeladene Paket ist nicht
  das, was ich geprüft habe.** Was du analysiert bekommst, ist der Loader; das
  Cheat-Paket kommt vom Server.

---

## 3. Grinch — danach

**Voraussetzungen:** Windows x64, **Minecraft 1.21.11** + Fabric Loader ≥ 0.19.2,
**Java 21**; zum Bauen: Visual Studio x64 Developer Shell, CMake ≥ 3.24, Ninja.

```powershell
cd Grinch-main
.\build.ps1                 # -> build-release\Grinch.exe
ctest --test-dir build-release --output-on-failure
```

**Gute Nachricht zur Supply-Chain:** Das CMake-Projekt lädt **nichts** nach — ImGui 1.91.6
und MinHook 1.3.3 liegen als `vendor/` bei, kein `FetchContent`, keine `URL`-Downloads.
Der Build braucht nur MSVC, CMake, Ninja und ein JDK 21.

**Ablauf**

1. Snapshot (eigener, getrennt vom Kuro-Test).
2. Minecraft 1.21.11 mit Fabric starten, Welt betreten.
3. `Grinch.exe` starten, Modus **Internal** wählen (Injektion in `javaw`).
4. Rechts-Shift öffnet das Menü.

**Erwartete Spuren**

| Ort / Ereignis | Inhalt |
|---|---|
| `%TEMP%` | Agent-JAR unter Zufallsnamen (wird beim Beenden gelöscht) |
| `127.0.0.1:7866` | TCP zwischen GUI und injiziertem Agent — **nur loopback** |
| `%LOCALAPPDATA%\Grinch` | Settings, Profile, HUD-Positionen |
| `%LOCALAPPDATA%\Grinch\debug.log` | nur mit `GRINCH_DEBUG=1` |
| `powershell.exe` (versteckt) | erscheint beim **Beenden**: Grinch löscht seine `%TEMP%`-Kopie über ein unsichtbares PowerShell-Skript (`Wait-Process` + `Remove-Item`). Das ist Selbstreinigung, kein Angriff — nicht als Alarm werten |
| Port | nicht nur 7866: Grinch sucht 7866–7875 durch (`SO_EXCLUSIVEADDRUSE`) |
| Defender | **wird anschlagen** (Manual-Map-Injektor + verstecktes PowerShell). Ausnahme **nur in der VM** setzen, niemals auf dem Host |

**Nicht** verwenden: eine fremde, fertige `Grinch.exe` von irgendwo. Im ZIP ist keine
EXE enthalten — wenn dir jemand eine schickt, ist sie nicht das, was ich geprüft habe.

---

## 4. Monitoring, das wirklich etwas zeigt

```powershell
# 1) Welche Prozesse sprechen nach außen?
Get-NetTCPConnection -State Established |
  Where-Object RemoteAddress -notmatch '^(127\.|::1)' |
  Select-Object RemoteAddress, RemotePort, OwningProcess |
  ForEach-Object { $_ | Add-Member -PassThru NoteProperty Prozess (Get-Process -Id $_.OwningProcess).Name }

# 2) Grinch-Kanal: darf ausschließlich loopback sein
netstat -ano | findstr :7866

# 3) Datei- und Registry-Zugriffe: Sysinternals Process Monitor
#    Filter: Process Name is javaw.exe  ->  Operation is WriteFile / RegSetValue / TCP Connect
```

Für Kuro zusätzlich in Wireshark: Filter `dns.qry.name or tls.handshake.extensions_server_name`
— damit siehst du jeden Hostnamen im Klartext, auch bei TLS.

---

## 5. Abbruchkriterien (VM sofort zurückrollen)

- Kuro verbindet zu **irgendeinem** Host außer `kuro.plus` (Ausnahme: Mojang/Microsoft
  für den normalen Minecraft-Login, wenn du dich im Spiel anmeldest).
- Schreibzugriffe auf Browser-Profile, `Login Data`, Wallet-Dateien, `Documents`.
- Kuro startet einen Prozess, der **nicht** dein Standardbrowser ist.
- Grinch: ausgehende Verbindung außerhalb `127.0.0.1`, Injektion in einen anderen
  Prozess als `javaw.exe`, Eintrag im `Startup`-Ordner oder in `Run`-Registry-Keys.
- Bei beiden: plötzliche Dateien in `%APPDATA%\Microsoft\`, `%APPDATA%\discord`,
  `Startup`, oder ein neuer Scheduled Task.

---

## 6. Aufräumen

```powershell
# VM: einfach Snapshot zurückrollen — das ist der Punkt.
# Falls du doch manuell aufräumen musst:
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Grinch"
Remove-Item -Force "$env:TEMP\verified-*.jar","$env:TEMP\resources-*.jar"
# Kuro-Device-Bindung: Eintrag "KuroPlus device key" im OS-Schlüsselspeicher löschen
```

Der Shutdown-Hook von Kuro löscht seine Temp-JARs selbst — prüfe trotzdem nach,
ob wirklich nichts liegen geblieben ist.

---

## 7. Referenzwerte für den Test

| Prüfwert | Wert |
|---|---|
| `Kuro-26.3-1.0.1.jar` SHA-256 | `a2932672a72363d0b45ca86b7022efe9ef48541e35b85536df3be4922b78082f` |
| Inventar-Hash (von Kuro selbst berechnet) | `720d233385275e9441740ced690314f381b7168f0e2096fc488034bf4e276431` |
| Kuro-Backend | `https://kuro.plus` |
| Kuro-Requirements | MC 26.3, Fabric Loader ≥ 0.20.0, Fabric API ≥ 0.169.0+26.3, Java ≥ 25 |
| Grinch-Requirements | Windows x64, MC 1.21.11, Fabric Loader ≥ 0.19.2, Java 21 |
| Grinch-Kanal | `127.0.0.1:7866` |
| Erwartete AV-Meldung | `HackTool` / `Injector` — bei beiden, das ist keine Fehlmeldung |

Vor dem Start gern den SHA-256 bei VirusTotal einwerfen (nur den **Hash** suchen,
die Datei nicht hochladen): zum Prüfzeitpunkt lag dort kein Ergebnis vor.

---

**Kurzfassung:** Kuro im Free-Modus zuerst — dafür brauchst du nur eine separate
MC-26.3-Instanz, kein Konto. Wenn der sauber läuft und nur `kuro.plus` kontaktiert wird,
ist der Login-Test die nächste Stufe. Grinch danach, im eigenen Snapshot, mit
Defender-Ausnahme ausschließlich innerhalb der VM.

### Grinch-Agent (Abschnitt 23)

| Test | Erwartung |
|---|---|
| `netstat -ano | findstr :7866` während das Spiel läuft | Port offen, gebunden an `127.0.0.1` |
| Von einem zweiten Prozess `127.0.0.1:7866` verbinden, `ping` senden | Antwort `pong` — **ohne jede Anmeldung** |
| `silent_begin` / `silent_end` senden | Kamera springt nicht, Server-Rotation ändert sich |
| `chat` senden | Nachricht erscheint im Spiel-Chat |
| Nach Spielende erneut `netstat` | Port geschlossen |
| `jcmd <pid> VM.system_properties | findstr grinch.hook` | drei Consumer-Properties vorhanden |
