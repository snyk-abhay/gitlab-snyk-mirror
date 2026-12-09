"""Offline tests for setup selection and display names."""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    'setup_wizard', Path(__file__).resolve().parents[1] / 'setup_wizard.py')
wizard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wizard)

REGIONS = {'us-01': 'https://api.snyk.io', 'us-02': 'https://api.us.snyk.io',
           'eu-01': 'https://api.eu.snyk.io', 'au-01': 'https://api.au.snyk.io'}


class SelectionTests(unittest.TestCase):
    def test_choice_retries_invalid_or_blank_and_lists_names_with_ids(self):
        records = [{'id': 'g1', 'name': 'Team One'}, {'id': 'g2', 'name': 'Team Two'}]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch('builtins.input', side_effect=['', 'name', '0', '3', '2']):
            selected = wizard.choose('Snyk group', records, lambda row: f'{row["name"]} ({row["id"]})')
        self.assertIs(selected, records[1])
        self.assertIn('1. Team One (g1)', output.getvalue())
        self.assertEqual(output.getvalue().count('Please enter'), 4)

    def test_single_item_still_requires_explicit_choice(self):
        with contextlib.redirect_stdout(io.StringIO()), patch('builtins.input', return_value='1') as prompt:
            result = wizard.select_record('group', [{'id': '1'}], None, True, lambda row: row['id'])
        prompt.assert_called_once()
        self.assertEqual(result['id'], '1')

    def test_requested_id_must_be_accessible(self):
        records = [{'id': 42}]
        self.assertIs(wizard.select_record('group', records, '42', False, str), records[0])
        with self.assertRaises(wizard.SetupError):
            wizard.select_record('group', records, '99', False, str)

    def test_empty_records_and_noninteractive_missing_id_fail(self):
        for records in ([], [{'id': 'g1'}]):
            with self.subTest(records=records), self.assertRaises(wizard.SetupError):
                wizard.select_record('group', records, None, False, str)

    def test_cancelled_input_is_clear_error(self):
        with contextlib.redirect_stdout(io.StringIO()), patch('builtins.input', side_effect=EOFError):
            with self.assertRaisesRegex(wizard.SetupError, 'cancelled'):
                wizard.choose('group', ['g1'], str)

    def test_names_cannot_inject_terminal_control_characters(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch('builtins.input', return_value='1'):
            wizard.choose('group', ['name\x1b[31m\nnext'], str)
        self.assertNotIn('\x1b', output.getvalue())
        self.assertIn('name [31m next', output.getvalue())


class RegionTests(unittest.TestCase):
    def test_explicit_region_is_validated(self):
        self.assertEqual(wizard.choose_region(REGIONS, 'EU-01', False), 'eu-01')
        with self.assertRaises(wizard.SetupError):
            wizard.choose_region(REGIONS, 'invalid', True)

    def test_prompt_lists_tenant_websites(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch('builtins.input', return_value='2'):
            self.assertEqual(wizard.choose_region(REGIONS, None, True), 'us-02')
        self.assertIn('US-01 (app.snyk.io)', output.getvalue())
        self.assertIn('EU-01 (app.eu.snyk.io)', output.getvalue())

    def test_noninteractive_missing_region_fails(self):
        with self.assertRaises(wizard.SetupError):
            wizard.choose_region(REGIONS, None, False)


class GitLabHostTests(unittest.TestCase):
    def setUp(self):
        self.normalize = Mock(side_effect=lambda value: value.rstrip('/'))

    def test_public_choice_uses_gitlab_com(self):
        with contextlib.redirect_stdout(io.StringIO()), patch('builtins.input', return_value='1'):
            self.assertEqual(wizard.choose_gitlab_host(None, None, True, self.normalize),
                             ('public', 'https://gitlab.com'))

    def test_self_managed_choice_asks_for_url_and_normalizes(self):
        with contextlib.redirect_stdout(io.StringIO()), patch('builtins.input', side_effect=['2', '', 'https://gitlab.company.com/']):
            result = wizard.choose_gitlab_host(None, None, True, self.normalize)
        self.assertEqual(result, ('self-managed', 'https://gitlab.company.com'))
        self.normalize.assert_called_once_with('https://gitlab.company.com/')

    def test_url_can_infer_kind_without_prompt(self):
        self.assertEqual(wizard.choose_gitlab_host(None, 'https://gitlab.com/', False, self.normalize),
                         ('public', 'https://gitlab.com'))
        self.assertEqual(wizard.choose_gitlab_host(None, 'https://internal.example/gitlab', False, self.normalize),
                         ('self-managed', 'https://internal.example/gitlab'))

    def test_conflicting_public_url_fails(self):
        with self.assertRaises(wizard.SetupError):
            wizard.choose_gitlab_host('public', 'https://internal.example', False, self.normalize)

    def test_missing_noninteractive_inputs_fail(self):
        for kind in (None, 'self-managed'):
            with self.subTest(kind=kind), self.assertRaises(wizard.SetupError):
                wizard.choose_gitlab_host(kind, None, False, self.normalize)

    def test_self_managed_cannot_point_to_public_gitlab(self):
        with self.assertRaises(wizard.SetupError):
            wizard.choose_gitlab_host('self-managed', 'https://gitlab.com', False, self.normalize)


class NamingTests(unittest.TestCase):
    def test_readable_application_names(self):
        expected = {'access-management': 'Access Management', 'atompro': 'AtomPro',
                    'atompro-agency': 'AtomPro Agency', 'atompro-alternate': 'AtomPro Alternate',
                    'atompro-banca': 'AtomPro Banca', 'api_ui-ux_crm-erp-sso-iam': 'API UI UX CRM ERP SSO IAM'}
        for name, display in expected.items():
            with self.subTest(name=name):
                self.assertEqual(wizard.pretty_org_name(name), display)

    def test_preserves_human_names_and_acronyms(self):
        self.assertEqual(wizard.pretty_org_name('Abhay DAST Org'), 'Abhay DAST Org')
        self.assertEqual(wizard.pretty_org_name('myBrand_API--service'), 'myBrand API Service')

    def test_empty_name_fails(self):
        with self.assertRaises(wizard.SetupError):
            wizard.pretty_org_name(' _- ')


if __name__ == '__main__':
    unittest.main()
