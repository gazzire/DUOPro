"""Run specialist tools that are ALREADY installed, and merge what they say."""
import shutil
import subprocess

# label, command candidates, arguments placed before the file
RUNNERS = [
    ("Detect It Easy", ("diec",), [], ("Windows", "Linux", "Android", "data")),
    ("capa", ("capa",), ["-q"], ("Windows", "Linux")),
    ("FLOSS", ("floss",), ["-q"], ("Windows",)),
    ("rabin2", ("rabin2",), ["-I"], ("Windows", "Linux")),
    ("ILSpy", ("ilspycmd",), ["-l", "c"], ("Windows",)),
]


def run(report, path, timeout=180):
    ran = False
    for label, commands, arguments, kinds in RUNNERS:
        program = next(filter(None, map(shutil.which, commands)), None)
        if not program or not report.kind.startswith(kinds):
            continue
        ran = True
        try:
            done = subprocess.run([program, *arguments, str(path)], capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            report.cannot(f"{label} did not finish ({type(error).__name__})")
            continue
        lines = [l.strip() for l in done.stdout.decode("utf-8", "replace").splitlines() if l.strip()]
        if done.returncode or not lines:
            report.cannot(f"{label} returned no result")
            continue
        report.keep(label, lines)
        for line in lines[:40]:
            report.add("external", f"{label}: {line[:200]}")
    if not ran:
        report.cannot("Deep mode: none of the supported tools is installed for this kind of target")
