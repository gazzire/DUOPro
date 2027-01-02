![DUOPro](capa-duopro-grande.gif)

# DUOPro

[![tests](https://github.com/gazzire/DUOPro/actions/workflows/tests.yml/badge.svg)](https://github.com/gazzire/DUOPro/actions/workflows/tests.yml)
[![Ler em Português](https://img.shields.io/badge/Ler%20em-Portugu%C3%AAs-2ea44f)](README.pt-BR.md)

Point it at a program, an Android app, an installed folder or a website. DUOPro tells you **what it is made of, what it can do, what it talks to, and what could not be examined**, in plain English or Portuguese.

Every finding is marked **seen** (read from the file) or **inferred** (deduced from a clue).

![DUOPro report](docs/report.png)

Each finding says where it was seen, and the report lists what was not examined.

## Use

Python 3.10+, no dependencies.

```bash
git clone https://github.com/gazzire/DUOPro
cd DUOPro
python -m duopro --ui                       # local web screen
python -m duopro path/to/program.exe        # report in the terminal
python -m duopro app.apk --html report.html
python -m duopro "C:/Program Files/SomeApp" --find dwg
python -m duopro https://example.com --lang pt
python -m duopro old.exe --compare new.exe
```

## What it covers

Original code, inspired by the first step of well-known tools. It does not include or replace them.

| Idea from | In DUOPro |
|---|---|
| Detect It Easy | compiler, installer and packer clues |
| strings | ASCII and UTF-16 text, web addresses |
| PE-bear, rabin2 | headers, sections, imports, exports |
| binwalk | entropy and files embedded in programs |
| capa | capabilities deduced from imported functions |
| Apktool, JADX | APK contents and permissions |
| ILSpy | .NET detection |
| Browser DevTools | scripts, forms and endpoints of a site |

## Tool catalog and new readers

- `python -m duopro --catalog apk` searches 750 open projects picked from the 1,507 GitHub repositories tagged `reverse-engineering` with more than 100 stars (snapshot of 2026-12-27, automatic selection, not reviewed one by one). Cracking, cheating and attack tools, lists, courses and archived projects were left out. Also in the web screen.
- Reads Android manifests and DEX classes, ELF programs, Electron `asar` archives and PyInstaller packages.
- In .NET programs, lists types and methods, so `--find` shows where a feature lives.
- `--decompile WORD` shows code through an installed [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (needs JDK 25). Unpack both into `C:\Ferramentas` or set `GHIDRA_HOME`.
- When the [REA](https://github.com/morluto/rea) MCP server is registered, reports point to it for deeper analysis and the skill uses both.
- `--classes [WORD]` lists classes, method signatures and texts of `.class`, JAR, DEX and APK files with DUOPro's own readers, no Java needed.
- `--can` says what a Windows, .NET, Java or Android program is able to do (network, files, keys, camera...) and which code calls it.
- Reads iPhone and Mac programs (Mach-O, universal binaries, IPA): libraries, imports, abilities, minimum system and permissions.
- `--rule` adds a rule the original follows to the sheet.
- `--data` records what the original stores (the field, never real values).
- `--seen` notes where each item was observed, so nothing is invented.
- `--report` writes the sheet as one page that is easy to read.
- Personal data typed into the sheet (e-mail, phone, CPF, CNPJ, keys in addresses) is taken out.
- `--barrier` records what may block the new app (approval, law, brand); it does not count in the score.
- `--screen` records each screen and its states (empty, error, loading).
- `--flow` records a task step by step.
- `--style` notes colors and letters as reference (not to be copied).
- `--check` writes one thing to test for each item of the sheet.
- `--guide` writes the order to build the new app.
- `--appstore <number or address>` shows the public data of an App Store app (goes online; only the number and country are sent). The store country is `br`; change it with `--country us`.
- `--playstore <package or address>` shows the public data of a Google Play app.
- `--apps <words>` lists similar App Store apps with price and rating.
- `--complaints <app number>` lists recent low-rated App Store reviews, without reviewer names.
- `--clone` writes a sheet of what an original does plus how you want the new app; `--score` tracks how much of it the new app already does. With `--clone`, `--want "text"` records how you want the new app (repeatable); with `--score`, `--mark 3=feito` sets an item as `feito`, `parcial` or `falta` (several at once: `--mark 4,5=parcial`).
- `--review` checks source code by fixed rules (exposed keys, SQL injection, XSS, dangerous calls); `--changes [BASE]` looks only at changed lines. Rules do not find logic mistakes: the [skill](skills/duopro/SKILL.md) has the assistant read the code too.
- `--network` reads a saved network capture (.pcap, .pcapng): who talked to whom and which sites (DNS, HTTPS names), unprotected web requests and a warning when a password travels unprotected (never shown).
- `--map` groups the catalog by function and says what DUOPro already does in each.
- `--rules my.json` applies your own patterns: `{"label": "regex"}`.
- `--deep` also runs Detect It Easy, capa, FLOSS, rabin2 or ILSpy when already installed.

## When you need to go deeper

DUOPro does **not** decompile, debug or capture network traffic. The report says which tool to use next and whether it is already installed: [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [x64dbg](https://x64dbg.com/), [Wireshark](https://www.wireshark.org/), [Detect It Easy](https://github.com/horsicq/Detect-It-Easy), [ILSpy](https://github.com/icsharpcode/ILSpy), [JADX](https://github.com/skylot/jadx).

## It builds itself

A search robot finds tools, and DUOPro approves new knowledge on its own:

```bash
python -m duopro --hunt              # new tools on GitHub
python -m duopro --evolve inbox/     # judge candidates dropped by your robots
python -m duopro --history
python -m duopro --undo
```

`python -m duopro --sync` brings the reverse engineering category of the [Alexandria library](https://github.com/gazzire/Alexandria-Biblioteca), with its risk status; anything marked red is left out.

A candidate is a JSON file: `{"label", "pattern", "positive": [...], "negative": [...]}`. It is kept only if it hits its positive examples, misses its negative ones and ordinary text, runs fast, does not collide with what was learned before, and recognises something new. Only data is learned: no downloaded code is ever run. The examples come with the candidate, so approval is not proof of truth; every change is logged and can be undone.

## Use it from an AI assistant

```bash
pip install .
claude mcp add duopro -- duopro-mcp
```

Tools: `inspect`, `compare`, `find_tool`. Also included: a [skill](skills/duopro/SKILL.md), an [agent](agents/duopro-analyst.md) and [ready prompts](prompts/reverse-engineering.md).

## Safety

- The target is **never executed**.
- A website is only downloaded the way a browser would; nothing is submitted or probed.
- Keys and tokens found are **masked** in the report.
- The web screen listens on `127.0.0.1` only (port 8765, or another with `--port`).

Use it on software and sites you are allowed to study. It is not a tool for breaking licences or passwords.

## License

MIT

## Start from your own idea

```powershell
duopro --clone my-app --idea "shopping list" --function "add up the total" --out "login"
```

The same sheet without an original: what goes in and what stays out, before any code.

Say how you will know each item is done, by its number:

```powershell
duopro --clone my-app --accept "1: with 2 and 3 items, shows 5"
```

Record each technical choice with its reason:

```powershell
duopro --clone my-app --choice "SQLite | single user"
```

`duopro --ready my-app` lists what is still undecided before writing code.

## Who uses whom

```powershell
python -m duopro C:\path\to\project --links
```

Reads the Python and JavaScript imports of a folder: the most used files, files that import each other in a circle, and files nobody imports. Nothing is run. The report is in Portuguese.

## Page blocks

```powershell
python -m duopro https://example.com --blocks --html skeleton.html
```

Each block also shows the layout the site declares (columns, widths, spacing). These are declared values, not measured on screen.

Lists the structure of a page (top, menu, highlight, cards, footer) and writes your own skeleton, with none of the original text, images or class names. The report is in Portuguese.

## Watch a page

```powershell
python -m duopro https://example.com --watch copies
```

The first run keeps the visible text of the page; later runs list only what really changed (prices, titles, text), ignoring dates and counters. Blocked or empty pages are refused. The report is in Portuguese.

## Who calls a function

```powershell
python -m duopro C:\path\to\project --who total
```

Shows where a function or class is defined and who uses it, in Python, JavaScript and pages. It matches by name. The report is in Portuguese.

## Colors and fonts

```powershell
python -m duopro https://example.com --colors
```

Colors, color variables and fonts of a site (its page and style sheets) or of a folder, with ready `--style` lines for the clone sheet. Use them as reference, not to copy a brand.
