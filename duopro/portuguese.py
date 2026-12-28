"""Plain-Portuguese wording for report sentences. Order matters."""
import re

RULES = [
    (r"^Windows library \(DLL\)$", "Biblioteca do Windows (DLL)"), (r"^Windows program \(EXE\)$", "Programa do Windows (EXE)"),
    (r"^Android app \(APK\)$", "Aplicativo Android (APK)"), (r"^Java archive \(JAR\)$", "Pacote Java (JAR)"),
    (r"^ZIP package$", "Pacote ZIP"), (r"^program folder$", "pasta de programa"), (r"^website$", "site"),
    (r"^AutoCAD drawing \(DWG\)$", "Desenho do AutoCAD (DWG)"), (r"^PDF document$", "Documento PDF"),
    (r"^data or text file$", "arquivo de dados ou texto"),
    (r"^Size: (.*) bytes$", r"Tamanho: \1 bytes"), (r"^Has a window interface$", "Tem janela própria"),
    (r"^Runs in a console / no window$", "Roda no terminal, sem janela"),
    (r"^Carries a digital signature \(not validated\)$", "Tem assinatura digital (não conferida)"),
    (r"^Not digitally signed$", "Sem assinatura digital"),
    (r"^Written for \.NET.*", "Feito em .NET: o ILSpy recupera quase todo o código"),
    (r"^Packed with (.*)", r"Compactado com \1"), (r"^Installer: (.*)", r"Instalador: \1"),
    (r"^Built with (.*) \((.*) inside\)", r"Feito com \1 (\2 por dentro)"), (r"^Built with (.*)", r"Feito com \1"),
    (r"^(\d+) files inside$", r"\1 arquivos dentro"), (r"^(\d+) files in the folder$", r"\1 arquivos na pasta"),
    (r"^Native code for (.*)", r"Código nativo para \1"), (r"^DWG version code: (.*)", r"Código da versão DWG: \1"),
    (r"^Title: \(none\)$", "Título: (sem título)"), (r"^Title: (.*)", r"Título: \1"), (r"^Redirects to (.*)", r"Redireciona para \1"),
    (r"^Reads and writes files$", "Lê e grava arquivos"), (r"^Uses the network$", "Usa a internet ou a rede"),
    (r"^Reads or writes the Windows registry$", "Lê ou grava o registro do Windows"),
    (r"^Starts other programs$", "Abre outros programas"), (r"^Uses cryptography$", "Usa criptografia"),
    (r"^Watches keyboard or mouse$", "Pode observar teclado ou mouse"),
    (r"^Touches other processes' memory$", "Acessa a memória de outros programas"),
    (r"^Checks for a debugger$", "Verifica se está sendo depurado"),
    (r"^Uses the clipboard$", "Usa a área de transferência"), (r"^Prints$", "Imprime"),
    (r"^Android permission: (.*)", r"Permissão no Android: \1"),
    (r"^(.*) \((\d+) functions\)$", r"\1 (\2 funções)"),
    (r"^Section (.*): (.*) bytes, entropy (.*)", r"Seção \1: \2 bytes, entropia \3"),
    (r"^Embedded (.*): (\d+)x$", r"Arquivo embutido (\1): \2x"),
    (r"^Offers (\d+) functions to other programs$", r"Oferece \1 funções a outros programas"),
    (r"^Form sends: (.*)", r"Formulário envia: \1"), (r"^Calls (.*)", r"Chama \1"),
    (r"^Missing security header: (.*)", r"Falta a proteção do site: \1"),
    (r"^Possible exposed key in (.*?): (.*)\((\d+) chars, hidden\)$", r"Possível chave exposta em \1: \2(\3 caracteres, escondida)"),
    (r"^Code looks compressed.*", "O código parece compactado ou cifrado: a leitura será parcial"),
    (r"^DWG/DXF:", "Leitura de DWG/DXF:"), (r"^UI:", "Tela:"), (r"^Engine:", "Motor:"), (r"^Graphics:", "Gráficos:"),
    (r"^Data:", "Banco de dados:"), (r"^Network:", "Rede:"), (r"^Security:", "Segurança:"), (r"^Cloud:", "Nuvem:"), (r"^AI:", "IA:"),
    # suggestions
    (r"^Decompile the code into readable pseudo-C", "Transformar o código em algo legível"),
    (r"^Run step by step and watch memory", "Rodar passo a passo e olhar a memória"),
    (r"^Capture what the program sends over the network", "Capturar o que o programa envia pela rede"),
    (r"^Identify compilers and packers in depth", "Descobrir em detalhe como foi compilado"),
    (r"^Recover \.NET source code", "Recuperar o código .NET"),
    (r"^Turn Android code back into Java", "Voltar o código Android para Java"),
    (r"\(installed on this computer\)$", "(já instalado neste computador)"), (r"\(not installed: ", "(não instalado: "),
    # what could not be examined
    (r"^Internal logic was not decompiled.*", "A lógica interna não foi descompilada"),
    (r"^The program was never run.*", "O programa não foi executado: o que faz ao rodar é desconhecido"),
    (r"^Packed code was not unpacked$", "O código compactado não foi aberto"),
    (r"^DEX code was not decompiled.*", "O código Java do Android não foi recuperado"),
    (r"^Server code cannot be seen from outside$", "O código do servidor não aparece de fora"),
    (r"^Pages behind login.*", "Páginas com senha e partes carregadas depois não foram visitadas"),
    (r"^Script not downloaded: (.*)", r"Script não baixado: \1"),
    (r"^Only (\d+) of (\d+) scripts were downloaded$", r"Só \1 de \2 scripts foram baixados"),
    (r"^Only (\d+) of (\d+) program files were opened$", r"Só \1 de \2 arquivos de programa foram abertos"),
    (r"^More than 80 web addresses.*", "Há mais de 80 endereços: o restante ficou de fora"),
    (r"^Folder is very large.*", "Pasta muito grande: a leitura parou antes do fim"),
    (r"^Password-protected entries were not opened$", "Itens com senha não foram abertos"),
    (r"^Some large entries.*", "Alguns itens muito grandes foram pulados"),
    (r"^(.*): only the first (\d+) MB were read$", r"\1: só os primeiros \2 MB foram lidos"),
    (r"^(.*): could not be opened (.*)", r"\1: não abriu \2"),
    (r"^(.*): program structure could not be read (.*)", r"\1: a estrutura não pôde ser lida \2"),
    (r"^ELF/Mach-O.*", "Programas de Linux/Mac: por enquanto só os textos são lidos"),
]


def translate(text, lang):
    if lang == "pt":
        for pattern, replacement in RULES:
            text = re.sub(pattern, replacement, text)
    return text
