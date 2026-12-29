"""Groups the catalog by function and says what DUOPro already does in each one."""
import re
from pathlib import Path

from . import catalog

# function, words that place a repository in it, level in DUOPro (done / partial / missing), note
FUNCTIONS = [
    ("Identificar arquivo, compilador e empacotador", r"detect.?it|\bdie\b|packer|unpack|entropy|pe.?bear|\bpe\b", "parte", "cabeçalhos, pistas e entropia; não desempacota"),
    ("Descompilar código nativo", r"decompil|ghidra|\bida\b|binary.?ninja|retdec|lifter", "parte", "mostra o código pelo Ghidra instalado (--decompile)"),
    ("Desmontar instruções", r"disassembl|capstone|zydis|radare|rizin|assembler", "falta", ""),
    ("Depurar e acompanhar a execução", r"debugg|x64dbg|\bgdb\b|lldb|tracer|tracing|emulat|unicorn|qiling", "falta", "o DUOPro não executa o alvo"),
    ("Instrumentar e interceptar", r"frida|hook|instrument|dynamorio", "falta", "o DUOPro não executa o alvo"),
    ("Android", r"android|\bapk\b|\bdex\b|smali|jadx", "parte", "manifesto, permissões, classes e métodos; não volta para Java"),
    ("iOS e macOS", r"\bios\b|macos|mach-o|objective-c|swift|\bipa\b", "parte", "lê programas e classes de Mac e iPhone; não mostra o código"),
    (".NET", r"(?<![\w.])\.net\b|dotnet|c#|ilspy|dnspy|il2cpp", "parte", "tipos e métodos; não mostra o código"),
    ("Java", r"\bjava\b|jvm|bytecode", "parte", "classes e métodos de .class e JAR; não volta para Java"),
    ("JavaScript, Electron e sites", r"javascript|electron|webpack|browser|wasm|webassembly", "parte", "asar, chamadas e peças; não desfaz a compactação do código"),
    ("Python, Lua, Unity e jogos", r"python (byte|decompil)|pyc\b|pyinstaller|lua|unity|unreal", "parte", "lista o pacote PyInstaller"),
    ("Rede e protocolos", r"network|packet|protocol|proxy|mitm|traffic|wireshark|sniff|protobuf", "parte", "lê captura salva (--network); não captura ao vivo"),
    ("Firmware e hardware", r"firmware|binwalk|hardware|jtag|embedded|uefi|bluetooth|\bsdr\b|can.?bus", "parte", "arquivos embutidos em programas"),
    ("Formatos de arquivo", r"hex|binary format|file format|parser|kaitai|strings|yara|signature", "parte", "textos, regras próprias"),
    ("Comparar versões", r"diff|bindiff|compare", "parte", "compara peças e permissões, não funções"),
    ("Ajuda de IA", r"\bmcp\b|llm|\bagent|skill|prompt|\bai\b|gpt|claude", "parte", "MCP, skill, agente e prompts próprios"),
]


# each project goes to ONE group: the most specific subject is tried first
ORDER = ["Android", "iOS e macOS", ".NET", "Python, Lua, Unity e jogos", "Java", "Firmware e hardware",
         "Rede e protocolos", "Comparar versões", "JavaScript, Electron e sites", "Instrumentar e interceptar",
         "Depurar e acompanhar a execução", "Identificar arquivo, compilador e empacotador",
         "Descompilar código nativo", "Desmontar instruções", "Formatos de arquivo", "Ajuda de IA"]


def group_of(text):
    patterns = {name: pattern for name, pattern, _, _ in FUNCTIONS}
    return next((name for name in ORDER if re.search(patterns[name], text)), None)


def build(top=3):
    """[(function, count, level, note, best projects with a declared open licence)]"""
    topics = {row[0]: " ".join([row[0], row[3]]).lower() for row in catalog.load()["tools"]}
    texts = _descriptions()
    rows = catalog.load()["tools"]
    groups = {r[0]: group_of(r[0].lower() + " " + texts.get(r[0], "") + " " + topics[r[0]].split(" ", 1)[1]) for r in rows}
    result = []
    for name, _, level, note in FUNCTIONS:
        found = [r for r in rows if groups[r[0]] == name]
        best = [r for r in found if r[2] and r[2] != "NOASSERTION"][:top]
        result.append((name, len(found), level, note, [(r[0], r[1], r[2]) for r in best]))
    return result


def _descriptions():
    """Short descriptions shipped beside the catalog, used only to group."""
    import json
    path = Path(__file__).with_name("descriptions.json")
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def to_text():
    out = ["Mapa das funções. Situação no DUOPro: pronto, parte ou falta."]
    for name, count, level, note, best in build():
        out.append(f"\n## {name}  [{level.upper()}]  {count} projetos")
        if note:
            out.append(f"  DUOPro: {note}")
        out += [f"  estudar: https://github.com/{repo}  ({stars:,} estrelas, {licence})" for repo, stars, licence in best]
    return "\n".join(out)
