#!/usr/bin/env python3
from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_legislative_watch  # noqa: E402
from check_legislative_watch import (  # noqa: E402
    WATCH,
    compare,
    parse_dated_headings,
    parse_entry,
    parse_official_list_row,
    parse_procedure_page,
)

_PAGE = """
<h2 class="es_title-h2 mb-2">Key events</h2>
<table><tr>
  <td class="align-middle" >19/11/2025</td>
  <td class="align-middle">Legislative proposal published</td>
</tr><tr>
  <td class="align-middle" >19/01/2026</td>
  <td class="align-middle">Committee referral announced in Parliament, 1st reading</td>
</tr>{extra}</table>
<h2 class="es_title-h2 mb-2">Technical information</h2>
<table><tr>
  <th class="align-middle" scope="row">Stage reached in procedure</th>
  <td class="align-middle">{stage}</td>
</tr></table>
<table><tr><td class="align-middle">15/12/2026</td><td class="align-middle">DG CONNECT</td></tr></table>
"""


def _page(stage: str, extra: str = "") -> str:
    return _PAGE.format(stage=stage, extra=extra)


class LegislativeWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        entries = json.loads(WATCH.read_text(encoding="utf-8"))["procedures"]
        self.entry = next(e for e in entries if e["id"] == "eu-digital-omnibus-2025-0360")

    def test_registry_entry_points_to_official_procedure_file(self) -> None:
        self.assertEqual(self.entry["procedure"], "2025/0360(COD)")
        self.assertTrue(self.entry["watch_url"].startswith("https://oeil.europarl.europa.eu/"))
        self.assertIn("eu-gdpr", self.entry["affects_modules"])

    def test_parses_stage_and_only_key_events(self) -> None:
        parsed = parse_procedure_page(_page("Awaiting committee decision"))
        self.assertEqual(parsed["stage"], "Awaiting committee decision")
        self.assertEqual(len(parsed["key_events"]), 2)
        self.assertFalse(parsed["final_act"])

    def test_unchanged_state(self) -> None:
        result = compare(self.entry, parse_procedure_page(_page("Awaiting committee decision")))
        self.assertFalse(result["changed"])

    def test_new_stage_and_final_act_are_flagged(self) -> None:
        extra = (
            '<tr><td class="align-middle">01/06/2028</td>'
            '<td class="align-middle">Final act published in Official Journal</td></tr>'
        )
        result = compare(self.entry, parse_procedure_page(_page("Procedure completed", extra)))
        self.assertTrue(result["changed"])
        self.assertTrue(result["stage_changed"])
        self.assertTrue(result["final_act"])
        self.assertEqual(result["new_key_events"], ["01/06/2028 Final act published in Official Journal"])

    def test_missing_stage_is_detected(self) -> None:
        self.assertIsNone(parse_procedure_page("<html></html>")["stage"])


_REGLA = """
<p>Nuevo Reglamento publicado en el Diario Oficial de la Federaci&oacute;n el 20 de noviembre de 2026</p>
<table>
<tr>
  <td>72</td>
  <td><a href="regley/Reg_LFPC.pdf">REGLAMENTO de la Ley Federal de Protecci&oacute;n al Consumidor</a></td>
  <td>19/12/2019</td>
</tr>
<tr>
  <td>73</td>
  <td><a href="regley/Reg_LFPDPPP.pdf">REGLAMENTO de la Ley Federal de Protecci&oacute;n de Datos Personales en Posesi&oacute;n de los Particulares</a></td>
  <td>{date}</td>
</tr>
<tr><td>A</td><td>REGLAMENTO de la Ley Federal de Armas de Fuego y Explosivos</td><td>20/11/2026</td></tr>
</table>
"""


class MexicoReglamentoWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        entries = json.loads(WATCH.read_text(encoding="utf-8"))["procedures"]
        self.entry = next(e for e in entries if e["id"] == "mx-reglamento-lfpdppp-2025")

    def test_entry_points_to_official_list(self) -> None:
        self.assertEqual(self.entry["kind"], "official_list_row")
        self.assertTrue(self.entry["watch_url"].startswith("https://www.diputados.gob.mx/"))
        self.assertEqual(self.entry["affects_modules"], ["mx-lfpdppp"])
        self.assertEqual(self.entry["baseline_dof"], "21/12/2011")

    def test_current_list_is_unchanged_and_ignores_other_new_reglamentos(self) -> None:
        parsed = parse_entry(self.entry, _REGLA.format(date="21/12/2011"))
        self.assertEqual(parsed["stage"], "DOF 21/12/2011")
        self.assertFalse(parsed["final_act"])
        self.assertFalse(compare(self.entry, parsed)["changed"])

    def test_new_reglamento_is_flagged(self) -> None:
        parsed = parse_entry(self.entry, _REGLA.format(date="15/03/2027"))
        result = compare(self.entry, parsed)
        self.assertTrue(result["changed"])
        self.assertTrue(result["final_act"])
        self.assertEqual(result["stage"], "DOF 15/03/2027")

    def test_latin1_page_without_accents_still_matches(self) -> None:
        page = _REGLA.format(date="21/12/2011").replace("&oacute;", "")
        self.assertEqual(parse_entry(self.entry, page)["stage"], "DOF 21/12/2011")

    def test_missing_row_is_detected(self) -> None:
        self.assertIsNone(parse_official_list_row("<table></table>", self.entry["row_pattern"])["stage"])


_CPPA = """
<main>
  <h1>Opt-out Preference Signals (OOPS)</h1>
  {extra}
  <h2>December 4, 2026 &ndash; Public Notice of Rulemaking and Related Documents</h2>
  <h2>Preliminary Rulemaking Activities</h2>
  <h2>Further Information</h2>
</main>
"""


class CppaRulemakingWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        entries = json.loads(WATCH.read_text(encoding="utf-8"))["procedures"]
        self.entry = next(e for e in entries if e["id"] == "us-cppa-oops-rulemaking-2026")

    def test_entry_points_to_cppa_page(self) -> None:
        self.assertEqual(self.entry["kind"], "dated_headings")
        self.assertTrue(self.entry["watch_url"].startswith("https://cppa.ca.gov/"))
        self.assertEqual(self.entry["affects_modules"], ["us-ccpa-cpra"])

    def test_current_page_is_unchanged(self) -> None:
        parsed = parse_entry(self.entry, _CPPA.format(extra=""))
        self.assertEqual(parsed["stage"], "December 4, 2026 Public Notice of Rulemaking and Related Documents")
        self.assertFalse(parsed["final_act"])
        self.assertFalse(compare(self.entry, parsed)["changed"])

    def test_new_milestone_and_approval_are_flagged(self) -> None:
        extra = "<h2>March 2, 2027 &ndash; Notice of Approval of Regulatory Action</h2>"
        result = compare(self.entry, parse_entry(self.entry, _CPPA.format(extra=extra)))
        self.assertTrue(result["changed"])
        self.assertTrue(result["final_act"])
        self.assertEqual(result["stage"], "March 2, 2027 Notice of Approval of Regulatory Action")
        self.assertEqual(result["new_key_events"], ["March 2, 2027 Notice of Approval of Regulatory Action"])

    def test_page_without_dated_headings_is_detected(self) -> None:
        self.assertIsNone(parse_dated_headings("<h2>Further Information</h2>")["stage"])


class UruguayManualWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        entries = json.loads(WATCH.read_text(encoding="utf-8"))["procedures"]
        self.entries = [e for e in entries if e.get("kind") == "manual_check"]

    def test_parliament_bills_are_manual_and_not_modelled(self) -> None:
        ids = {e["id"] for e in self.entries}
        self.assertEqual(ids, {"uy-crr-3580-2026-uaip-urcdp", "uy-css-729-2026-datos-publicos"})
        for entry in self.entries:
            self.assertTrue(entry["watch_url"].startswith("https://parlamento.gub.uy/"))
            self.assertEqual(entry["affects_modules"], ["uy-privacy"])
            self.assertTrue(entry["modelled_as"].startswith("not modelled"))
            self.assertTrue(entry["last_known_stage"])

    def test_manual_entries_are_never_fetched(self) -> None:
        only_manual = {"procedures": self.entries}
        with patch.object(check_legislative_watch, "WATCH") as watch, patch.object(
            check_legislative_watch, "fetch", side_effect=AssertionError("fetched")
        ), redirect_stdout(io.StringIO()) as out:
            watch.read_text.return_value = json.dumps(only_manual)
            code = check_legislative_watch.main(["--json"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["results"], [])
        self.assertEqual(len(report["manual"]), 2)
        self.assertEqual(report["errors"], [])


class UruguayDeadlineWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        entries = json.loads(WATCH.read_text(encoding="utf-8"))["procedures"]
        self.entry = next(e for e in entries if e["id"] == "uy-res-urcdp-24-2026-adaptation-deadline")

    def _run(self, entry: dict, today: str) -> tuple[int, dict]:
        with patch.object(check_legislative_watch, "WATCH") as watch, patch.object(
            check_legislative_watch, "fetch", side_effect=AssertionError("fetched")
        ), redirect_stdout(io.StringIO()) as out:
            watch.read_text.return_value = json.dumps({"procedures": [entry]})
            code = check_legislative_watch.main(["--json", "--today", today])
        return code, json.loads(out.getvalue())

    def test_entry_is_res24_six_month_term(self) -> None:
        self.assertEqual(self.entry["kind"], "deadline")
        self.assertEqual(self.entry["due_date"], "2027-05-18")
        self.assertEqual(self.entry["status"], "open")
        self.assertEqual(self.entry["affects_modules"], ["uy-privacy"])
        self.assertTrue(self.entry["watch_url"].startswith("https://www.gub.uy/unidad-reguladora-control-datos-personales/"))

    def test_before_due_date_is_upcoming(self) -> None:
        code, report = self._run(self.entry, "2027-05-17")
        self.assertEqual(code, 0)
        self.assertFalse(report["deadlines"][0]["due"])
        self.assertEqual(report["deadlines"][0]["days_left"], 1)

    def test_due_date_fails_the_watch_until_reviewed(self) -> None:
        code, report = self._run(self.entry, "2027-05-18")
        self.assertEqual(code, 3)
        self.assertTrue(report["deadlines"][0]["due"])
        code, report = self._run({**self.entry, "status": "reviewed"}, "2027-06-01")
        self.assertEqual(code, 0)
        self.assertFalse(report["deadlines"][0]["due"])


if __name__ == "__main__":
    unittest.main()
