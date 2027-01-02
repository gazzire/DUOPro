# DUOPro

[![Read in English](https://img.shields.io/badge/Read%20in-English-2ea44f)](README.md)

Aponte para um programa, um aplicativo Android, a pasta de um programa ou um site. O DUOPro conta **do que ele é feito, o que consegue fazer, com quem conversa e o que não deu para examinar**, em português ou inglês.

Cada informação vem marcada como **visto** (lido no arquivo) ou **deduzido** (tirado de uma pista).

![Relatório do DUOPro](docs/report.png)

Cada achado diz onde foi visto, e o relatório lista o que não foi examinado.

## Como usar

Precisa só do Python 3.10 ou mais novo.

```bash
git clone https://github.com/gazzire/DUOPro
cd DUOPro
python -m duopro --ui --lang pt                 # tela no navegador
python -m duopro programa.exe --lang pt         # relatório no terminal
python -m duopro app.apk --lang pt --html report.html
python -m duopro "C:/Program Files/UmApp" --find dwg --lang pt
python -m duopro https://example.com --lang pt
python -m duopro antigo.exe --compare novo.exe --lang pt
```

## O que ele cobre

Código próprio, inspirado no primeiro passo de ferramentas conhecidas. Não inclui nem substitui nenhuma delas.

| Ideia vinda de | No DUOPro |
|---|---|
| Detect It Easy | pistas de linguagem, instalador e compactador |
| strings | textos e endereços de internet |
| PE-bear, rabin2 | estrutura do programa e funções usadas |
| binwalk | arquivos escondidos dentro de outros |
| capa | o que o programa consegue fazer |
| Apktool, JADX | conteúdo e permissões de APK |
| ILSpy | identificação de programas .NET |
| Ferramentas do navegador | scripts, formulários e chamadas de um site |

## Catálogo e novas leituras

- `python -m duopro --catalog apk` procura em 750 projetos abertos, separados dos 1.507 repositórios do GitHub marcados `reverse-engineering` com mais de 100 estrelas (retrato de 2026-12-27, seleção automática, sem revisão um a um). Ficaram de fora crack, trapaça, ataque, listas, cursos e projetos arquivados. Também aparece na tela.
- Lê manifesto e classes de aplicativos Android, programas ELF, pacotes `asar` do Electron e pacotes PyInstaller.
- Em programas .NET, lista os tipos e métodos, então `--find` mostra onde está uma função.
- `--decompile PALAVRA` mostra o código usando um [Ghidra](https://github.com/NationalSecurityAgency/ghidra) instalado (precisa do JDK 25). Descompacte os dois em `C:\Ferramentas` ou defina `GHIDRA_HOME`.
- Quando o servidor MCP [REA](https://github.com/morluto/rea) está registrado, o relatório aponta para ele e a skill usa os dois.
- `--classes [PALAVRA]` lista classes, funções e textos de arquivos `.class`, JAR, DEX e APK com leitores próprios, sem precisar de Java.
- `--can` diz o que um programa Windows, .NET, Java ou Android é capaz de fazer (rede, arquivos, chaves, câmera...) e qual código chama.
- Lê programas de iPhone e Mac (Mach-O, universais, IPA): bibliotecas, funções importadas, capacidades, sistema mínimo e permissões.
- `--rule` põe na ficha uma regra que o original segue.
- `--data` anota o que o original guarda (o campo, nunca valores reais).
- `--seen` anota onde cada item foi visto, para nada ser inventado.
- `--report` monta a ficha em uma página fácil de ler.
- Dados pessoais escritos na ficha (e-mail, telefone, CPF, CNPJ, chaves em endereços) são retirados.
- `--barrier` anota o que pode barrar o app novo (aprovação, lei, marca); não conta no placar.
- `--screen` anota cada tela e seus estados (vazia, erro, carregando).
- `--flow` anota uma tarefa passo a passo.
- `--style` anota cores e letras como referência (não para copiar).
- `--check` escreve um teste a fazer para cada item da ficha.
- `--guide` escreve a ordem para construir o app novo.
- `--appstore <número ou endereço>` mostra os dados públicos de um app da App Store (usa a internet; só envia o número e o país). O país da loja é `br`; troque com `--country us`.
- `--playstore <pacote ou endereço>` mostra os dados públicos de um app do Google Play.
- `--apps <palavras>` lista apps parecidos da App Store com preço e nota.
- `--complaints <número do app>` lista comentários recentes com nota baixa da App Store, sem o nome de quem escreveu.
- `--clone` escreve a ficha do que o original faz mais o jeito que você quer; `--score` acompanha quanto o app novo já faz. Com `--clone`, `--want "texto"` anota o jeito que você quer (pode repetir); com `--score`, `--mark 3=feito` marca o item como `feito`, `parcial` ou `falta` (vários de uma vez: `--mark 4,5=parcial`).
- `--review` confere o código-fonte com regras fixas (chaves expostas, injeção de SQL, XSS, chamadas perigosas); `--changes [BASE]` olha só as linhas alteradas. Regra não acha erro de lógica: a [skill](skills/duopro/SKILL.md) faz o assistente ler o código também.
- `--network` lê uma captura de rede salva (.pcap, .pcapng): quem conversou com quem e quais sites (DNS, nomes HTTPS), pedidos web sem proteção e aviso quando uma senha trafega sem proteção (nunca mostrada).
- `--map` agrupa o catálogo por função e diz o que o DUOPro já faz em cada uma.
- `--rules minhas.json` aplica suas próprias regras: `{"nome": "expressão"}`.
- `--deep` também roda Detect It Easy, capa, FLOSS, rabin2 ou ILSpy, se já estiverem instalados.

## Para ir mais fundo

O DUOPro **não** descompila, não depura e não captura a rede. O relatório indica a ferramenta certa e se ela já está instalada: [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [x64dbg](https://x64dbg.com/), [Wireshark](https://www.wireshark.org/), [Detect It Easy](https://github.com/horsicq/Detect-It-Easy), [ILSpy](https://github.com/icsharpcode/ILSpy), [JADX](https://github.com/skylot/jadx).

## Ele se constrói sozinho

Um robô de busca acha ferramentas, e o DUOPro aprova sozinho o conhecimento novo:

```bash
python -m duopro --hunt              # ferramentas novas no GitHub
python -m duopro --evolve entrada/   # julga o que seus robôs deixaram na pasta
python -m duopro --history
python -m duopro --undo
```

`python -m duopro --sync` traz a categoria Engenharia Reversa da [biblioteca Alexandria](https://github.com/gazzire/Alexandria-Biblioteca), com a cor de risco; o que estiver vermelho fica de fora.

Cada novidade é um arquivo JSON: `{"label", "pattern", "positive": [...], "negative": [...]}`. Só fica se acertar os exemplos certos, não pegar os errados nem texto comum, for rápida, não bater com o que já foi aprendido e reconhecer algo novo. Só entram dados: nenhum código baixado é executado. Os exemplos vêm junto com a novidade, então aprovação não é garantia de verdade; tudo fica registrado e pode ser desfeito.

## Usar por um assistente de IA

```bash
pip install .
claude mcp add duopro -- duopro-mcp
```

Ferramentas: `inspect`, `compare`, `find_tool`. Vêm junto uma [skill](skills/duopro/SKILL.md), um [agente](agents/duopro-analyst.md) e [prompts prontos](prompts/reverse-engineering.md).

## Segurança

- O alvo **nunca é executado**.
- De um site, só baixa o que o navegador baixaria; não envia nem testa nada.
- Chaves encontradas aparecem **escondidas**.
- A tela funciona só no seu computador (`127.0.0.1`). A porta é 8765; troque com `--port`.

Use em programas e sites que você tem permissão para estudar. Não serve para quebrar licença ou senha.

## Licença

MIT

## Partir de uma ideia sua

```powershell
duopro --clone meu-app --idea "lista de compras" --function "somar o total" --out "login"
```

A mesma ficha sem um original: o que entra e o que fica de fora, antes de programar.

Diga como saber que cada item ficou pronto, pelo número dele:

```powershell
duopro --clone meu-app --accept "1: com 2 e 3 itens, mostra 5"
```

Registre cada escolha técnica com o motivo:

```powershell
duopro --clone meu-app --choice "SQLite | um usuário só"
```

`duopro --ready meu-app` lista o que ainda falta decidir antes de programar.

## Quem usa quem

```powershell
python -m duopro C:\path\to\project --links
```

Lê os import de Python e JavaScript de uma pasta: os arquivos mais usados, os que se importam em círculo e os que ninguém importa. Nada é executado.

## Cores e fontes

```powershell
python -m duopro https://example.com --colors
```

Cores, variáveis de cor e fontes de um site (a página e as folhas de estilo) ou de uma pasta, com as linhas `--style` prontas para a ficha do clone. Sirva-se como referência, sem copiar marca.

## Blocos da página

```powershell
python -m duopro https://example.com --blocks --html esqueleto.html
```

Cada bloco também mostra a disposição que o site declara (colunas, larguras, espaços). São valores declarados, não medidos na tela.

Lista a estrutura de uma página (topo, menu, destaque, cartões, rodapé) e grava um esqueleto seu, sem texto, imagem ou nome de classe do original.

## Vigiar uma página

```powershell
python -m duopro https://example.com --watch copias
```

Na primeira vez guarda o texto visível da página; depois mostra só o que mudou de verdade (preços, títulos, texto), sem datas e contadores. Página bloqueada ou vazia é recusada.

## Quem chama uma função

```powershell
python -m duopro C:\pasta\do\projeto --who total
```

Mostra onde uma função ou classe é definida e quem a usa, em Python, JavaScript e páginas. Casa pelo nome.
