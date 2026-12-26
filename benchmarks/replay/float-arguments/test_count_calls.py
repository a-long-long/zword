import unittest

from count_calls import calls, expected, integer_verdict, misplaced, places, verdict

TRUTH = {
    "params": {"f": ["p", "d"], "g": ["d", "f"], "h": ["i"], "p": ["p", "..."]},
    "functions": {"4096": "f", "8192": "g", "12288": "h"},
}


def judged(text, cpu="a64", own="f"):
    return [
        (name, kind, verdict(want, floats, integers), marked)
        for name, kind, want, floats, integers, marked, *_ in calls(text, TRUTH, cpu, own)
    ]


class CountCalls(unittest.TestCase):
    def test_a_struct_definition_does_not_make_the_header_a_call(self):
        text = (
            "struct s_1000_1 {\n    uint64_t field_0;\n};\n\n"
            "// assumes: aapcs64 at 1 call with inferred arguments\n"
            "uint64_t f(struct s_1000_1 *x0) {\n    return h(3);\n}\n"
        )
        self.assertEqual(judged(text), [("h", "direct", "no_float", False)])

    def test_a_header_may_start_with_a_comment(self):
        text = "/*double*/ uint64_t f(uint64_t x0, uint128_t v0) {\n    g(/*double*/ v0, /*float*/ 0);\n}\n"
        self.assertEqual(judged(text), [("g", "direct", "right", False)])

    def test_a_name_inside_a_string_is_no_call(self):
        text = 'void f() {\n    h(1);\n    q("g(a, \\"b\\", h(2)" /* 0x10 */);\n}\n'
        self.assertEqual(judged(text), [("h", "direct", "no_float", False)])

    def test_a_loss_and_its_remark(self):
        text = (
            "void f() {\n    g();\n    g(/* unknown arguments */);\n"
            "    f(x0) /* arguments inferred */;\n    sin();\n    return g(/*double*/ v0); /* tail call */\n}\n"
        )
        self.assertEqual(
            judged(text),
            [
                ("g", "direct", "none", False),
                ("g", "direct", "none", True),
                ("f", "recursive", "none", True),
                ("sin", "import", "none", False),
                ("g", "tail", "some", False),
            ],
        )

    def test_invented_and_extra_arguments(self):
        text = "void f() {\n    h(1, /*double*/ v0);\n    g(/*double*/ 1, /*float*/ 2, /*?*/ /*v2*/ v2);\n}\n"
        self.assertEqual([row[2] for row in judged(text)], ["invented", "extra"])

    def test_integer_arguments_are_judged_apart(self):
        text = "void f() {\n    h();\n    h(v1);\n    h(v1, v2);\n    f(v1, v2, /*double*/ v0);\n}\n"
        found = [integer_verdict(row[2], row[4]) for row in calls(text, TRUTH, "a64", "f")]
        self.assertEqual(found, ["missing", "right", "added", "added"])

    def test_the_remark_of_a_list_cut_short_is_no_argument(self):
        text = "void f() {\n    f(x0 /* , more arguments unknown */);\n    h(g(1 /* , more arguments unknown */));\n}\n"
        found = list(calls(text, TRUTH, "a64", "f"))
        self.assertEqual([(row[0], row[3], row[4], row[5]) for row in found], [("f", 0, 1, True), ("h", 0, 1, False), ("g", 0, 1, True)])

    def test_places_follow_the_procedure_call_standards(self):
        names = lambda classes, cpu: [place and place[0] for place in places(classes, cpu)]
        self.assertEqual(names(["i", "d", "f"], "a32"), ["arm_d0", "arm_s2"])
        # AAPCS32 back-fills S1 behind the double in D1.
        self.assertEqual(names(["f", "d", "f"], "t32"), ["arm_s0", "arm_d1", "arm_s1"])
        self.assertEqual(names(["d"] * 9 + ["f"], "a32"), [f"arm_d{n}" for n in range(8)] + [None, None])
        self.assertEqual(names(["H3d", "p", "f"], "a64"), ["v0", "v1", "v2", "v3"])
        self.assertEqual(names(["H3f", "d"], "x64"), ["xmm0", "xmm1", "xmm2"])

    def test_a_later_argument_in_the_place_of_a_lost_one(self):
        self.assertTrue(misplaced(["/*v1*/ 0x4004000000000000"], ["d", "d"], "a64"))
        self.assertTrue(misplaced(["/*float*/ v1"], ["d", "f"], "a64"))
        self.assertTrue(misplaced(["/*double*/ unknown_v1_1000"], ["d", "d"], "a64"))
        self.assertFalse(misplaced(["/*double*/ unknown_v0_1000", "/*v1*/ 2"], ["d", "d"], "a64"))
        # movapd xmm0, xmm12 before the call: the label is the place.
        self.assertFalse(misplaced(["/*xmm0*/ unknown_xmm12_1000"], ["d"], "x64"))
        self.assertTrue(misplaced(["/*double*/ unknown_xmm12_1000"], ["d"], "x64"))
        self.assertFalse(misplaced(["/*float*/ unknown_arm_d0_1000"], ["f"], "a32"))
        # In register order S0, S1, D1, and as declared.
        self.assertFalse(misplaced(["/*float*/ 1", "/*float*/ 2", "/*double*/ 3"], ["f", "d", "f"], "a32"))
        self.assertFalse(misplaced(["/*float*/ 1", "/*double*/ 3", "/*float*/ 2"], ["f", "d", "f"], "a32"))
        self.assertTrue(misplaced(["/*double*/ 3", "/*float*/ 1", "/*float*/ 2"], ["f", "d", "f"], "a32"))

    def test_surplus_arguments_marked_or_not(self):
        text = "void f() {\n    h(1, /*?*/ /*double*/ v0);\n    h(1, /*double*/ v0);\n    g(/*double*/ 1, /*float*/ 2, /*?*/ /*v2*/ v2);\n}\n"
        self.assertEqual([row.surplus_marked for row in calls(text, TRUTH, "a64", "f")], [True, False, True])

    def test_locals_named_like_registers_are_not_floating_point(self):
        self.assertEqual(judged("void f() {\n    f(v1, v2);\n}\n")[0][2], "none")

    def test_expected_pieces(self):
        self.assertEqual(expected(["H3f", "i"], "a64"), (1, 3, False))
        self.assertEqual(expected(["H3f"], "x64"), (0, 2, False))
        self.assertIsNone(expected(["H4d"], "x64"))
        self.assertIsNone(expected(["s24"], "a64"))
        self.assertEqual(expected(["d", "f"], "s32"), (2, 0, False))
        self.assertEqual(expected(["p", "..."], "a32"), (1, 0, True))


class SameCalls(unittest.TestCase):
    def test_functions_whose_calls_differ_are_left_out(self):
        import base64
        import json
        import tempfile
        from pathlib import Path

        from count_calls import count, same_functions

        line = lambda address, text: f"{address:#x}\tcomplete\t{base64.b64encode(text.encode()).decode()}\t{{}}\n"
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "x-a64-O2.json").write_text(json.dumps(TRUTH))
            arms = [folder / "a", folder / "b"]
            for arm, body in zip(arms, ("    g();\n    g();\n", "    g(/*double*/ 1, /*float*/ 2);\n")):
                arm.mkdir()
                (arm / "x-a64-O2.tsv").write_text(
                    line(0x1000, "void f() {\n" + body + "}\n") + line(0x3000, "void h() {\n    g();\n}\n")
                )
            kept, dropped = same_functions(folder, arms)
            self.assertEqual((kept, dropped), ({("x-a64-O2", 0x3000)}, 1))
            table, _, _ = count(folder, arms[1], kept)
        self.assertEqual((table["a64", "O2"]["functions"], table["a64", "O2"]["calls"]), (1, 1))


class PltStubs(unittest.TestCase):
    def test_only_functions_with_dwarf_are_counted(self):
        import base64
        import json
        import tempfile
        from pathlib import Path

        from count_calls import count

        line = lambda address, status, text: f"{address:#x}\t{status}\t{base64.b64encode(text.encode()).decode()}\t{{}}\n"
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "x-a64-O2.json").write_text(json.dumps(TRUTH))
            # The stub at 0x400 is a function of the export and not of DWARF.
            (folder / "x-a64-O2.tsv").write_text(
                line(0x400, "complete", "uint64_t sin() {\n    return sin(); /* tail call: thunk */\n}\n")
                + line(0x1000, "complete", "void f() {\n    sin();\n}\n")
            )
            table, kinds, losing = count(folder, folder)
        row = table["a64", "O2"]
        self.assertEqual((row["functions"], row["calls"], row["complete_losing"]), (1, 1, 1))
        self.assertEqual(kinds["a64", "O2", "import"]["none"], 1)
        self.assertEqual(losing, {("x-a64-O2", 0x1000): "complete"})


if __name__ == "__main__":
    unittest.main()
