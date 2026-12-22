import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "src" / "waf-rule-management" / "scripts"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(SCRIPTS))

import seclang_parse  # noqa: E402


class LogicalLinesTests(unittest.TestCase):
    def test_continuation_is_joined_and_starts_at_first_line(self):
        text = '# c\n\nSecRule ARGS "@rx a" \\\n    "id:1,\\\n    phase:2"\nSecMarker END\n'
        got = list(seclang_parse.logical_lines(text))
        self.assertEqual([(s, e) for s, e, _ in got], [(3, 5), (6, 6)])
        self.assertEqual(got[0][2], 'SecRule ARGS "@rx a"     "id:1,    phase:2"')

    def test_crlf_continuation(self):
        got = list(seclang_parse.logical_lines('SecAction \\\r\n    "id:2,pass"\r\n'))
        self.assertEqual([g[:2] for g in got], [(1, 2)])

    def test_space_after_backslash_does_not_continue(self):
        # As ModSecurity v2 and v3 read it: two directives, not one.
        got = list(seclang_parse.logical_lines('SecAction \\  \n    "id:2,pass"\n'))
        self.assertEqual([g[:2] for g in got], [(1, 1), (2, 2)])

    def test_continued_comments(self):
        self.assertEqual(seclang_parse.continued_comments("# a \\\nSecMarker X\n# b\n"), [1])


class TokenizeTests(unittest.TestCase):
    def test_escaped_quote_and_other_escapes(self):
        tokens, err = seclang_parse.tokenize('SecRule ARGS "@rx [\\"\'`]\\s*\\d" "id:3"')
        self.assertIsNone(err)
        self.assertEqual(tokens, ["SecRule", "ARGS", "@rx [\"'`]\\s*\\d", "id:3"])

    def test_unterminated_quote_runs_to_the_end(self):
        tokens, err = seclang_parse.tokenize('SecRule ARGS "@rx a" "id:5,deny')
        self.assertIn("unterminated", err)
        self.assertEqual(tokens, ["SecRule", "ARGS", "@rx a", "id:5,deny"])


class SplitActionsTests(unittest.TestCase):
    def test_commas_inside_single_quotes(self):
        got = seclang_parse.split_actions("id:4, phase:2,msg:'a, b',setvar:'tx.x=+1',chain")
        self.assertEqual(got, [("id", "4"), ("phase", "2"), ("msg", "a, b"), ("setvar", "tx.x=+1"), ("chain", "")])


class RulesTests(unittest.TestCase):
    def test_chain_links_point_at_their_head(self):
        text = (FIXTURES / "multiline_rules.conf").read_text()
        rules = list(seclang_parse.rules(text))
        self.assertEqual([r.action_value("id") for r in rules],
                         ["100100", "100101", "100102", None, None, "100103"])
        self.assertEqual([r.is_chain_link for r in rules], [False, False, False, True, True, False])
        self.assertEqual(rules[4].chain_head.action_value("id"), "100102")
        self.assertEqual(rules[0].line, 4)

    def test_dangling_chain(self):
        text = (FIXTURES / "broken_rules.conf").read_text()
        self.assertEqual(seclang_parse.dangling_chain(text).line, 12)


if __name__ == "__main__":
    unittest.main()
