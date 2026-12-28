"""Uses an installed Ghidra to show code. The target is analysed, never executed."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HOME = Path(os.environ.get("DUOPRO_TOOLS", r"C:\Ferramentas" if os.name == "nt" else Path.home() / "tools"))


def locate():
    """(analyzeHeadless, java home or None), or None when Ghidra is not installed."""
    name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
    roots = [Path(os.environ["GHIDRA_HOME"])] if os.environ.get("GHIDRA_HOME") else sorted(HOME.glob("ghidra_*"), reverse=True)
    script = next((root / "support" / name for root in roots if (root / "support" / name).is_file()), None)
    if not script:
        return None
    java = next(iter(sorted(HOME.glob("jdk-2[5-9]*"), reverse=True)), None)
    return script, java


def decompile(target, word="", limit=10, timeout=900):
    found = locate()
    if not found:
        raise ValueError("Ghidra not found: set GHIDRA_HOME or unpack it into " + str(HOME))
    script, java = found
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        # a neutral name: the .bat launcher must never see characters from the target's name
        copy = work / "target.bin"
        shutil.copyfile(target, copy)
        out = work / "out.c"
        env = dict(os.environ, DUOPRO_OUT=str(out), DUOPRO_WORD=word[:80], DUOPRO_LIMIT=str(int(limit)))
        if java:
            env["JAVA_HOME"] = str(java)
            env["PATH"] = str(java / "bin") + os.pathsep + env["PATH"]
        try:
            done = subprocess.run(
                [str(script), str(work), "duopro", "-import", str(copy), "-scriptPath",
                 str(Path(__file__).with_name("ghidra_scripts")), "-postScript", "DuoDecompile.java",
                 "-deleteProject", "-analysisTimeoutPerFile", str(timeout // 2)],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ValueError("Ghidra took too long on this file")
        if not out.is_file():
            tail = done.stdout.decode("utf-8", "replace").strip().splitlines()[-4:]
            raise ValueError("Ghidra produced no result: " + " | ".join(tail))
        return out.read_text(encoding="utf-8", errors="replace")
