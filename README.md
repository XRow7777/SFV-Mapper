# SFV-Mapper: Strings Functions Vtables

A fully offline, deterministic reverse-engineering workbench that automatically maps every function, string, and vtable in a Windows executable, annotates them with decades of domain knowledge, and displays everything in a web UI.

## 🧠 What it does
- Upload any EXE/DLL – the tool runs Ghidra headless, decompiles all functions, extracts strings, and auto‑detects C++ vtables.
- Injects a **Static Brain** (DirectX COM interfaces, D3D render states, Win32 messages, physics constants, STL shapes) directly into the data.
- Serves an instant, searchable web dashboard with three tabs: Functions, Strings, Vtables.
- Caches the analysis by file hash – re‑upload the same binary and it loads instantly.

## 🛠️ Languages / Tech Stack
- **Python** (Flask backend, subprocess orchestration, caching)
- **Java** (Ghidra headless scripts – `ExportSFV.java`, `DecompileOne.java`)
- **HTML5 / CSS3 / JavaScript** (Frontend)
- Ghidra (headless analysis engine), Gson, NetworkX

## ⚙️ Algorithm / Flow
1. **Upload** → Flask receives the file, computes a SHA‑256 hash.
2. **Cache check** → if a cached `<hash>.jsonl` exists, load it instantly.
3. **Ghidra headless** → creates a temporary project, imports the binary, runs `ExportSFV.java`.
4. **ExportSFV.java** → extracts all functions (name, signature, callers/callees), all strings (with cross‑references), and auto‑detects C++ vtables (scanning read‑only data for code‑pointer arrays, filtering by constructor references).
5. **Static Brain injection** → the script loads `brain/*.json` and annotates each function with matching constants (graphics, win32, physics, STL shapes).
6. **JSONL output** → all data written to a single `.jsonl` file, renamed to `<hash>.jsonl` in the `cache/` folder.
7. **Frontend** → fetches `/api/functions`, `/api/strings`, `/api/vtables` and builds interactive tables with search, inline details, and “Copy for AI” buttons.

## 🤝 Companion Tool
Pair SFV Mapper with the **Lightweight RE Tool** – a command‑driven query engine that runs on the same Ghidra‑exported data and gives you 33+ commands (`whatswriting`, `trace`, `autoname_deep`, `func` for decompiled C, etc.).

## 🚀 Quick Start
1. Edit `config.json` with your Ghidra paths.
2. Double‑click `start.bat` (or run `python app.py`).
3. Drag an EXE/DLL onto the upload zone.
4. Wait for analysis (first time) – then explore the tabs.
