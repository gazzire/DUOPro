"""Points to the specialist tool for what DUOPro does not do. Nothing is downloaded or run."""
import json
import os
import shutil
from pathlib import Path

from . import ghidra

# name, commands that reveal an installation, official site, what it is for
TOOLS = {
    "ghidra": ("Ghidra", ("ghidraRun", "ghidraRun.bat"), "https://github.com/NationalSecurityAgency/ghidra", "Decompile the code into readable pseudo-C"),
    "x64dbg": ("x64dbg", ("x64dbg", "x96dbg"), "https://x64dbg.com/", "Run step by step and watch memory"),
    "wireshark": ("Wireshark", ("wireshark", "tshark"), "https://www.wireshark.org/", "Capture what the program sends over the network"),
    "die": ("Detect It Easy", ("die", "diec"), "https://github.com/horsicq/Detect-It-Easy", "Identify compilers and packers in depth"),
    "ilspy": ("ILSpy", ("ilspycmd", "ILSpy"), "https://github.com/icsharpcode/ILSpy", "Recover .NET source code"),
    "jadx": ("JADX", ("jadx", "jadx-gui"), "https://github.com/skylot/jadx", "Turn Android code back into Java"),
}


def rea_ready(config=None):
    """True when the REA MCP server is registered in Claude Code or `rea` is on PATH."""
    config = config or Path.home() / ".claude.json"
    try:
        if "rea" in json.loads(config.read_text(encoding="utf-8")).get("mcpServers", {}):
            return True
    except (OSError, ValueError, AttributeError):
        pass
    return bool(shutil.which("rea"))


def installed(key):
    if key == "ghidra" and ghidra.locate():
        return True
    return any(shutil.which(command) for command in TOOLS[key][1]) or (
        key == "wireshark" and os.path.exists(r"C:\Program Files\Wireshark\Wireshark.exe"))


def suggest(report):
    """Add one 'next step' line for each tool that fits this target."""
    wanted = []
    if report.kind.startswith("Windows"):
        managed = any(t.startswith("Written for .NET") for t in report.values("identity"))
        wanted += ["ilspy"] if managed else ["ghidra", "x64dbg"]
        wanted.append("die")
    elif report.kind == "Android app (APK)":
        wanted.append("jadx")
    elif report.kind == "program folder":
        wanted += ["die", "ghidra"]
    if report.kind != "website" and "Uses the network" in report.values("capabilities"):
        wanted.append("wireshark")
    if report.kind != "data or text file" and rea_ready():
        report.add("next", "Ask your assistant to go deeper with the REA tools (connected on this computer)", sure=False)
    for key in wanted:
        name, _, site, purpose = TOOLS[key]
        state = "installed on this computer" if installed(key) else f"not installed: {site}"
        report.add("next", f"{purpose}: {name} ({state})", sure=False)
