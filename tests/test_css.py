import unittest

from duopro import css
from duopro.blocks import tree


def path(html, tag):
    found = []

    def visit(node, above):
        here = above + [node]
        if node.tag == tag:
            found.append(here)
        for child in node.nodes():
            visit(child, here)

    visit(tree(html), [])
    return found[0]


class Css(unittest.TestCase):
    def test_strongest_rule_wins_and_media_is_left_out(self):
        rules, variables = css.parse(
            ":root{--w:60rem} section{width:10px} .a{width:20px} main > section{padding:1rem}"
            "@media (max-width:1px){.a{width:1px}} #x{max-width:var(--w)}")
        style = css.style_of(path('<main><section class="a" id="x">t</section></main>', "section"), rules, variables)
        self.assertEqual(style, {"width": "20px", "padding": "1rem", "max-width": "60rem"})

    def test_child_and_descendant(self):
        rules, variables = css.parse("main > p{gap:1px} main p{height:2px}")
        style = css.style_of(path("<main><div><p>t</p></div></main>", "p"), rules, variables)
        self.assertEqual(style, {"height": "2px"})

    def test_pseudo_selectors_are_ignored_and_inline_wins(self):
        rules, variables = css.parse("a:hover{width:1px} a{width:2px;color:red}")
        style = css.style_of(path('<a style="width:3px">t</a>', "a"), rules, variables)
        self.assertEqual(style, {"width": "3px"})


if __name__ == "__main__":
    unittest.main()
