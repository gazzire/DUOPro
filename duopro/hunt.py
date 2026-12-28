"""Search robot: looks on GitHub for reverse engineering projects and adds the good ones.

Reads public metadata only; nothing from those projects is downloaded or run."""
import datetime
import json
import re
import shutil
import subprocess
import time

from . import judge

ABUSE = r"crack|keygen|cheat|aimbot|wallhack|game.?hack|bypass|stealer|jailbreak|leaked|unlock|inject|malware.?(sample|source|collection)|exploit|hacking|rootkit|spoof|license.?(patch|activat)|activator|pirat|scrap|deobfuscat.*license|gpt4free|decrypt|leaked|system.?prompts?|free.?api|web2api|copilot-api|gemini.?api|open-?claude|claude.?code.*source|clone|reverse.?engineered.?api|unofficial"
NOTTOOL = r"awesome|curated|list of|collection of|course|tutorial|book|learn|writeup|write-up|challenge|notes|cheatsheet|roadmap|lessons|training|\bctf\b.*(solution|archive)|decompilation of|decomp\b|recreation|reimplementation|re-implementation|matching decomp|protocol documentation"
CATS = [
 ("MCP, skills, agents and prompts", r"\bmcp\b|model context protocol|\bskills?\b|\bagent(s|ic)?\b(?!.*user.?agent)|\bprompts?\b"),
 ("Android and iOS", r"android|\bapk\b|\bdex\b|smali|\bios\b|ipa\b|objective-c|swift"),
 (".NET, Java, Python, JS", r"\.net\b|dotnet|c#|\bjava\b|jvm|python (byte|decompil)|pyc\b|javascript|electron|webpack|unity|il2cpp|lua|wasm|webassembly"),
 ("Network, web and protocols", r"network|packet|protocol|proxy|http|traffic|mitm|sniff|\bapi\b|browser"),
 ("Debuggers and tracing", r"debugg|\bgdb\b|lldb|tracer|tracing|hook|instrument|emulat|sandbox|monitor"),
 ("Disassemblers and decompilers", r"disassembl|decompil|ghidra|\bida\b|binary.?ninja|radare|rizin|lifter|assembler"),
 ("Firmware and hardware", r"firmware|embedded|hardware|\bjtag\b|\bpcb\b|fpga|bluetooth|\bble\b|\brf\b|\bsdr\b|\busb\b|chip|iot|uefi|bios"),
 ("Files and binary formats", r"hex|binary|format|pe file|\bpe\b|\belf\b|mach-o|unpack|extract|parser|pars(e|ing)|signature|yara|entropy|strings"),

]


def classify(repo):
    """Category for a repository, or None when it must not enter."""
    text = " ".join([repo.get("full_name", ""), repo.get("description") or "", " ".join(repo.get("topics") or [])]).lower()
    if repo.get("archived") or repo.get("stargazers_count", 0) <= 100 or re.search(ABUSE, text) or re.search(NOTTOOL, text):
        return None
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo.get("full_name", "")):
        return None
    return next((category for category, pattern in CATS if re.search(pattern, text)), None)


def _page(number):
    url = ("https://api.github.com/search/repositories?q=topic:reverse-engineering+stars:%3E100"
           f"&sort=updated&per_page=100&page={number}")
    done = subprocess.run([shutil.which("curl") or "curl", "-sS", "--max-time", "60", url], capture_output=True)
    reply = json.loads(done.stdout.decode("utf-8"))
    if "items" not in reply:
        raise ValueError(reply.get("message", "GitHub search failed"))
    return reply["items"]


def hunt(pages=3, fetch=_page, pause=7):
    """Look at the most recently updated projects. Returns the names newly added."""
    found = {}
    for number in range(1, pages + 1):
        for repo in fetch(number):
            category = classify(repo)
            if category:
                found[repo["full_name"]] = [repo["full_name"], repo["stargazers_count"],
                                            (repo.get("license") or {}).get("spdx_id") or "", category,
                                            repo.get("language") or ""]
        if number < pages:
            time.sleep(pause)
    from .catalog import load
    known = {row[0] for row in load()["tools"]}
    new = sorted(set(found) - known)
    stored = {row[0]: row for row in judge._read("catalog.json", [])}
    stored.update(found)
    judge._write("catalog.json", list(stored.values()))
    judge._log("hunt", new=len(new), date=datetime.date.today().isoformat())
    return new
