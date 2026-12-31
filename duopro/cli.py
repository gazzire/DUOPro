import argparse
import json
import struct
import sys
import zipfile
from pathlib import Path

from . import __version__, abilities, alexandria, appstore, blocks, catalog, clone, deep, ghidra, java, hunt, judge, links, net, palette, render, review, roadmap, signatures, watch, who
from .core import analyze


def main(argv=None):
    parser = argparse.ArgumentParser(prog="duopro", description="Inspect a program, app package, folder or website.")
    parser.add_argument("target", nargs="?", help="file, folder or http(s) address")
    parser.add_argument("--find", metavar="WORD", help="show where a word or function appears")
    parser.add_argument("--compare", metavar="OTHER", help="compare with a second target")
    parser.add_argument("--html", metavar="FILE", help="save an HTML report")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--lang", choices=("en", "pt"), default="en")
    parser.add_argument("--deep", action="store_true", help="also run specialist tools already installed")
    parser.add_argument("--rules", metavar="FILE", help='your own JSON rules: {"label": "regex"}')
    parser.add_argument("--catalog", nargs="?", const="", metavar="WORD", help="search the catalog of open tools")
    parser.add_argument("--hunt", action="store_true", help="search robot: look for new tools on GitHub")
    parser.add_argument("--evolve", metavar="FOLDER", help="judge the candidates in a folder and keep what passes")
    parser.add_argument("--sync", nargs="?", const=alexandria.SOURCE, metavar="INDEX",
                        help="bring the reverse engineering category of the Alexandria library")
    parser.add_argument("--undo", action="store_true", help="remove the last thing learned")
    parser.add_argument("--history", action="store_true", help="show what was learned and undone")
    parser.add_argument("--decompile", nargs="?", const="", metavar="WORD", help="show code with Ghidra (functions named like WORD or using that text)")
    parser.add_argument("--classes", nargs="?", const="", metavar="WORD", help="list classes and methods of a Java or Android file")
    parser.add_argument("--can", action="store_true", help="what the program is able to do, and where")
    parser.add_argument("--map", action="store_true", help="functions of the catalog and what DUOPro already does (Portuguese)")
    parser.add_argument("--clone", metavar="FOLDER", help="sheet of the target in FOLDER, to build a new app from it")
    parser.add_argument("--want", action="append", default=[], metavar="TEXT", help="with --clone: how you want the new app (repeatable)")
    parser.add_argument("--function", action="append", default=[], metavar="TEXT", help="with --clone: a function seen in the original (repeatable)")
    parser.add_argument("--rule", action="append", default=[], metavar="TEXT", help="with --clone: a rule the original follows, e.g. it asks before deleting (repeatable)")
    parser.add_argument("--data", action="append", default=[], metavar="TEXT", help="with --clone: something the original stores, e.g. price of each product (repeatable)")
    parser.add_argument("--idea", metavar="TEXT", help="with --clone: your own idea, when there is no original")
    parser.add_argument("--out", action="append", default=[], metavar="TEXT", help="with --clone: what stays out of this version (repeatable)")
    parser.add_argument("--accept", action="append", default=[], metavar="ID: TEST", help="with --clone: how to know an item is done (repeatable)")
    parser.add_argument("--choice", action="append", default=[], metavar="CHOICE | WHY", help="with --clone: a technical choice and its reason (repeatable)")
    parser.add_argument("--seen", metavar="WHERE", help="with --clone: where the items of this call were seen (screen or page)")
    parser.add_argument("--report", metavar="FOLDER", help="write the sheet of FOLDER as one page (RELATORIO.html)")
    parser.add_argument("--barrier", action="append", default=[], metavar="TEXT", help="with --clone: what may block the new app: approval, law, brand (repeatable)")
    parser.add_argument("--screen", action="append", default=[], metavar="NAME=STATES", help="with --clone: a screen and the states seen, e.g. list=empty,error (repeatable)")
    parser.add_argument("--flow", action="append", default=[], metavar="TEXT", help="with --clone: a task step by step, e.g. \'buy: open > choose > pay\' (repeatable)")
    parser.add_argument("--style", action="append", default=[], metavar="TEXT", help="with --clone: a color or letter seen, e.g. background #ffffff (repeatable)")
    parser.add_argument("--check", metavar="FOLDER", help="write what to test in the new app (CONFERENCIA.md in FOLDER)")
    parser.add_argument("--guide", metavar="FOLDER", help="write the order to build the new app (GUIA.md in FOLDER)")
    parser.add_argument("--ready", metavar="FOLDER", help="what is still undecided before writing code")
    parser.add_argument("--score", metavar="FOLDER", help="how much of the sheet the new app already does")
    parser.add_argument("--mark", action="append", default=[], metavar="ID=STATE", help="with --score: 3=feito, 4,5=parcial or falta")
    parser.add_argument("--appstore", metavar="ID", help="public data of an App Store app (number or address); goes online")
    parser.add_argument("--country", default="br", help="with --appstore: store country (default: br)")
    parser.add_argument("--playstore", metavar="PACKAGE", help="public data of a Google Play app (package or address); goes online")
    parser.add_argument("--apps", metavar="WORDS", help="search similar apps in the App Store; goes online")
    parser.add_argument("--complaints", metavar="ID", help="recent low-rated App Store reviews of an app; goes online")
    parser.add_argument("--review", action="store_true", help="review the source code of a folder or file (Portuguese)")
    parser.add_argument("--changes", nargs="?", const="HEAD", metavar="BASE", help="with --review: only lines changed since BASE (default: last commit)")
    parser.add_argument("--links", action="store_true", help="who imports whom in a project folder: most used files, circles and unused ones (Portuguese)")
    parser.add_argument("--who", metavar="NAME", help="where a function or class is defined and who uses it, in a project folder (Portuguese)")
    parser.add_argument("--colors", action="store_true", help="colors and fonts of a site or folder, as reference (Portuguese); a site goes online")
    parser.add_argument("--blocks", action="store_true", help="structure of a web page or saved .html (Portuguese); --html FILE writes your own skeleton")
    parser.add_argument("--watch", metavar="FOLDER", help="keep a copy of a page in FOLDER and say what really changed since then (Portuguese)")
    parser.add_argument("--network", action="store_true", help="read a saved network capture (.pcap, .pcapng)")
    parser.add_argument("--ui", action="store_true", help="open the local web screen")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if args.appstore:
        try:
            print(appstore.report(args.appstore, args.country))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.playstore:
        try:
            print(appstore.play_report(args.playstore, args.country))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.apps:
        try:
            print(appstore.search(args.apps, args.country))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.complaints:
        try:
            print(appstore.complaints(args.complaints, args.country))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.review:
        try:
            print(review.to_text(*review.review(args.target or ".", args.changes)))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.links:
        try:
            print(links.to_text(*links.of(args.target or ".")))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.who:
        try:
            print(who.to_text(args.who, *who.of(args.target or ".", args.who)))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.colors:
        try:
            print(palette.to_text(*palette.of(args.target or ".")))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.blocks:
        try:
            found = blocks.of(args.target or "")
            if args.html:
                with open(args.html, "x", encoding="utf-8") as handle:  # never over an existing file
                    handle.write(blocks.skeleton(found))
            print(blocks.to_text(found))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.watch:
        try:
            print(watch.to_text(*watch.watch(args.target or "", args.watch)))
        except (OSError, ValueError, KeyError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.network:
        try:
            print(net.report(args.target or ""))
        except (OSError, ValueError, struct.error, IndexError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.report:
        try:
            print(clone.report(args.report))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.ready:
        try:
            lacks = clone.missing(args.ready)
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        print("\n".join(["Falta decidir:"] + [f"- {item}" for item in lacks]) if lacks else "Pode programar.")
        return 1 if lacks else 0
    if args.check:
        try:
            print(clone.checklist(args.check))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.guide:
        try:
            print(clone.guide(args.guide))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.score:
        try:
            print(clone.score(args.score, args.mark))
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if args.clone:
        try:
            sheet, new = clone.create(args.clone, args.target, args.function, args.want, args.rule, args.data, args.seen, args.barrier, styles=args.style, flows=args.flow, screens=args.screen, idea=args.idea, out=args.out, tests=args.accept, choices=args.choice)
        except (OSError, ValueError, zipfile.BadZipFile) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        print(f"{clone.to_text(sheet)}\n\n{new} itens novos em {Path(args.clone) / 'FICHA.md'}")
        return 0
    if args.ui:
        from .server import serve
        serve(args.port, args.lang)
        return 0
    if args.hunt or args.evolve or args.undo or args.history or args.sync:
        try:
            if args.hunt:
                new = hunt.hunt()
                print(f"{len(new)} new tools" + "".join(f"\n  https://github.com/{name}" for name in new))
            if args.sync:
                kept, red = alexandria.sync(args.sync)
                print(f"Alexandria: {kept} items, {red} refused as red")
            if args.evolve:
                for name, verdict in judge.evolve(args.evolve):
                    print(f"{name}: {verdict}")
            if args.undo:
                print(f"removed: {judge.undo() or 'nothing to undo'}")
            if args.history:
                print("\n".join(judge.history()) or "nothing yet")
        except (OSError, ValueError) as error:
            print(f"duopro: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
        return 0
    if args.map:
        print(roadmap.to_text())
        return 0
    if args.catalog is not None:
        print(catalog.to_text(args.catalog))
        return 0
    if not args.target:
        parser.error("give a target, or use --ui")
    try:
        if args.rules:
            signatures.load_rules(args.rules)
        report = analyze(args.target, args.find)
        if args.deep and Path(args.target).is_file():
            deep.run(report, Path(args.target).resolve())
        other = analyze(args.compare) if args.compare else None
        if args.html:
            Path(args.html).write_text(render.to_html(report, args.lang, args.find), encoding="utf-8")
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"duopro: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    if args.can or args.classes is not None:
        try:
            if args.can:
                print(abilities.to_text(abilities.of(args.target)))
                return 0
            classes, problems = abilities.classes_of(args.target)
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        print(java.to_text(classes, args.classes) if classes else "no Java, Android or .NET code found")
        if problems:
            print(f"({problems} files inside could not be read)")
        return 0
    if args.decompile is not None:
        try:
            print(ghidra.decompile(Path(args.target), args.decompile) or "no function matched")
        except (OSError, ValueError) as error:
            print(f"duopro: {error}", file=sys.stderr)
            return 1
        return 0
    if other:
        print(render.compare(report, other, args.lang))
    elif args.json:
        data = report.to_dict()
        if args.find:
            data["matches"] = report.find(args.find)
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(render.to_text(report, args.lang, args.find))
    return 0
