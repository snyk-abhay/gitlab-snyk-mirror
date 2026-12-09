"""Offline tests for the authenticated setup sequence and accessible selections."""

import contextlib
import importlib.util
import io
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    'mirror_flow', Path(__file__).resolve().parents[1] / 'mirror.py')
mirror = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mirror)

GROUP_A = '11111111-1111-4111-8111-111111111111'
GROUP_B = '22222222-2222-4222-8222-222222222222'
TEMPLATE_A = '33333333-3333-4333-8333-333333333333'
TEMPLATE_B = '44444444-4444-4444-8444-444444444444'


def record(identifier, name):
    return {'id': identifier, 'attributes': {'name': name}}


class MainFlowTests(unittest.TestCase):
    def test_interactive_sync_authenticates_then_uses_selected_tenant_group_template_and_root(self):
        events = []
        gitlab, snyk = Mock(), Mock()
        snyk.base = mirror.REGIONS['us-02']
        gitlab_url = 'https://gitlab.internal/team'
        groups = [record(GROUP_A, 'Alpha Group'), record(GROUP_B, 'Beta Group')]
        templates = [record(TEMPLATE_A, 'A Template'), record(TEMPLATE_B, 'B Template')]
        roots = [{'id': 101, 'full_path': 'other'}, {'id': 202, 'full_path': 'apps'}]

        def api(base, token, kind):
            events.append(('api', kind, base))
            if kind == 'gitlab':
                self.assertEqual((base, token), (gitlab_url + '/api/v4', 'offline-gitlab-secret'))
                return gitlab
            self.assertEqual((base, token), (mirror.REGIONS['us-02'], 'offline-snyk-secret'))
            return snyk

        def gitlab_request(method, path, data=None):
            events.append(('request', 'gitlab', method, path))
            self.assertEqual((method, path), ('GET', '/user'))
            return {'id': 7}, {}

        def snyk_request(method, path, data=None):
            events.append(('request', 'snyk', method, path))
            self.assertEqual(method, 'GET')
            if path.startswith('/rest/self?'):
                return {'data': {'id': 'authenticated-user'}}, {}
            group_id = path.split('/')[3].split('?')[0]
            self.assertIn(group_id, (GROUP_A, GROUP_B))
            owner = 'tenant-a' if group_id == GROUP_A else 'tenant-b'
            return {'data': {'relationships': {'tenant': {'data': {'id': owner}}}}}, {}

        def snyk_pages(path):
            events.append(('pages', 'snyk', path))
            if path.startswith('/rest/groups?'):
                return iter(groups)
            if path.startswith('/rest/tenants?'):
                return iter([record('tenant-a', 'Tenant A'), record('tenant-b', 'Tenant B')])
            self.assertTrue(path.startswith(f'/rest/groups/{GROUP_B}/orgs?'), path)
            return iter(templates)

        gitlab.request.side_effect = gitlab_request
        gitlab.pages.return_value = iter(roots)
        snyk.request.side_effect = snyk_request
        snyk.pages.side_effect = snyk_pages
        plan = {'root': {'id': 202, 'full_path': 'apps'},
                'applications': [{'id': 303, 'full_path': 'apps/atompro', 'name': 'AtomPro', 'repositories': []}]}

        def hidden_token(prompt):
            events.append(('token', prompt))
            return 'offline-gitlab-secret' if prompt.startswith('GITLAB_TOKEN') else 'offline-snyk-secret'

        def submit(*args):
            events.append(('sync',))
            return 0

        output = io.StringIO()
        # Region, hosting, base URL, tenant, group, template, GitLab root.
        answers = ['2', '2', gitlab_url, '2', '1', '2', '2']
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            stack.enter_context(patch.object(mirror.sys.stdin, 'isatty', return_value=True))
            inputs = stack.enter_context(patch('builtins.input', side_effect=answers))
            stack.enter_context(patch.object(mirror.getpass, 'getpass', side_effect=hidden_token))
            stack.enter_context(patch.object(mirror, 'Api', side_effect=api))
            discovery = stack.enter_context(patch.object(mirror, 'discover', return_value=plan))
            sync = stack.enter_context(patch.object(mirror, 'sync', side_effect=submit))
            stack.enter_context(patch.object(mirror, 'state_lock', return_value=contextlib.nullcontext()))
            saved = stack.enter_context(patch.object(mirror, 'write_json'))
            stack.enter_context(contextlib.redirect_stdout(output))
            self.assertEqual(mirror.main(['sync']), 0)
        self.assertEqual(inputs.call_count, len(answers))
        discovery.assert_called_once_with(gitlab, 202, {})
        gitlab.pages.assert_called_once_with('/groups?top_level_only=true&all_available=false&per_page=100')
        args = sync.call_args.args
        self.assertIs(args[0], plan)
        self.assertEqual(args[0]['gitlab_url'], gitlab_url)
        self.assertIs(args[1], snyk)
        self.assertEqual(args[2:5], (GROUP_B, TEMPLATE_B, 'offline-gitlab-secret'))
        self.assertEqual(args[-2:], (True, False))
        saved.assert_called_once()
        text = output.getvalue()
        stages = ['Select Snyk region / deployment:', 'Select GitLab hosting type:',
                  'GitLab authentication successful:', 'Snyk authentication successful:',
                  'Select Snyk tenant:', 'Select destination Snyk Group:',
                  'Select template organization:', 'Select GitLab root group to mirror:', 'GitLab root: apps']
        positions = [text.index(stage) for stage in stages]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('Beta Group', text)
        self.assertIn('B Template', text)
        self.assertNotIn('offline-gitlab-secret', text)
        self.assertNotIn('offline-snyk-secret', text)
        gitlab_auth = events.index(('request', 'gitlab', 'GET', '/user'))
        snyk_auth = next(i for i, event in enumerate(events) if event[:3] == ('request', 'snyk', 'GET'))
        snyk_token = next(i for i, event in enumerate(events) if event[0] == 'token' and event[1].startswith('SNYK_TOKEN'))
        self.assertLess(gitlab_auth, snyk_token)
        self.assertLess(snyk_token, snyk_auth)
        self.assertEqual(events[-1], ('sync',))

    def test_gitlab_authentication_failure_stops_before_snyk_authentication(self):
        gitlab = Mock()
        gitlab.request.side_effect = mirror.ApiError('GitLab token was rejected.', status=401)
        with patch.dict(os.environ, {'GITLAB_TOKEN': 'offline'}, clear=True), \
                patch.object(mirror, 'Api', return_value=gitlab) as api, \
                patch.object(mirror, 'discover') as discover, \
                patch.object(mirror, 'sync') as sync, \
                contextlib.redirect_stderr(io.StringIO()):
            result = mirror.main(['sync', '--non-interactive', '--region', 'us-01', '--gitlab-hosting', 'public'])
        self.assertEqual(result, 1)
        self.assertEqual(api.call_count, 1)
        self.assertEqual(api.call_args.args[2], 'gitlab')
        discover.assert_not_called()
        sync.assert_not_called()

    def test_plan_only_authenticates_gitlab_and_never_runs_sync(self):
        gitlab = Mock()
        gitlab.request.return_value = ({'id': 7}, {})
        plan = {'root': {'id': 202, 'full_path': 'apps'},
                'applications': [{'id': 303, 'full_path': 'apps/atompro', 'name': 'AtomPro', 'repositories': []}]}
        with patch.dict(os.environ, {'GITLAB_TOKEN': 'offline'}, clear=True), \
                patch.object(mirror, 'Api', return_value=gitlab) as api, \
                patch.object(mirror, 'discover', return_value=plan) as discover, \
                patch.object(mirror, 'sync') as sync, \
                patch.object(mirror, 'write_json') as save, \
                contextlib.redirect_stdout(io.StringIO()):
            result = mirror.main(['plan', '--non-interactive', '--gitlab-hosting', 'public', '--root-group', 'apps'])
        self.assertEqual(result, 0)
        api.assert_called_once_with('https://gitlab.com/api/v4', 'offline', 'gitlab')
        discover.assert_called_once_with(gitlab, 'apps', {})
        sync.assert_not_called()
        save.assert_called_once()


class AccessibleGroupTests(unittest.TestCase):
    def test_rest_group_listing_is_sorted(self):
        snyk = Mock()
        snyk.pages.return_value = [record('z', 'Zulu'), record('a', 'Alpha')]
        self.assertEqual([row['id'] for row in mirror.list_snyk_groups(snyk)], ['a', 'z'])
        snyk.request.assert_not_called()

    def test_unavailable_rest_listing_falls_back_to_accessible_orgs_and_deduplicates(self):
        for status in (403, 404):
            with self.subTest(status=status):
                snyk = Mock()
                snyk.pages.side_effect = mirror.ApiError('Unavailable.', status=status)
                snyk.request.return_value = ({'orgs': [
                    {'group': {'id': 'z', 'name': 'Zulu'}}, {'group': None},
                    {'group': {'id': 'a', 'name': 'Alpha'}}, {'group': {'id': 'a', 'name': 'Alpha'}},
                ]}, {})
                self.assertEqual([row['id'] for row in mirror.list_snyk_groups(snyk)], ['a', 'z'])
                snyk.request.assert_called_once_with('GET', '/v1/orgs')

    def test_authentication_or_server_errors_do_not_silently_fall_back(self):
        for status in (401, 500):
            with self.subTest(status=status):
                snyk = Mock()
                snyk.pages.side_effect = mirror.ApiError('Failed.', status=status)
                with self.assertRaises(mirror.ApiError):
                    mirror.list_snyk_groups(snyk)
                snyk.request.assert_not_called()


class TenantSelectionTests(unittest.TestCase):
    def test_unattended_run_without_tenant_keeps_accessible_groups(self):
        snyk = Mock()
        groups = [record('g', 'Group')]
        self.assertIs(mirror.tenant_groups(snyk, groups, None, False), groups)
        snyk.pages.assert_not_called()

    def test_optional_unavailable_tenant_list_keeps_groups(self):
        for status in (403, 404):
            with self.subTest(status=status):
                snyk = Mock()
                snyk.pages.side_effect = mirror.ApiError('Unavailable.', status=status)
                groups = [record('g', 'Group')]
                self.assertIs(mirror.tenant_groups(snyk, groups, None, True), groups)

    def test_explicit_tenant_never_falls_back_when_unavailable(self):
        snyk = Mock()
        snyk.pages.side_effect = mirror.ApiError('Unavailable.', status=403)
        with self.assertRaises(mirror.ApiError):
            mirror.tenant_groups(snyk, [record('g', 'Group')], 'tenant', False)

    def test_requested_tenant_filters_groups_by_verified_relationship(self):
        snyk = Mock()
        snyk.pages.return_value = [record('tenant-a', 'A'), record('tenant-b', 'B')]
        snyk.request.side_effect = [
            ({'data': {'relationships': {'tenant': {'data': {'id': 'tenant-a'}}}}}, {}),
            ({'data': {'relationships': {'tenant': {'data': {'id': 'tenant-b'}}}}}, {}),
            ({'data': {'relationships': {}}}, {}),
        ]
        groups = [record('g1', 'One'), record('g2', 'Two'), record('g3', 'Unknown')]
        self.assertEqual(mirror.tenant_groups(snyk, groups, 'tenant-b', False), [groups[1]])
        self.assertEqual(snyk.request.call_count, 3)

    def test_no_verified_groups_in_requested_tenant_fails(self):
        snyk = Mock()
        snyk.pages.return_value = [record('tenant-b', 'B')]
        snyk.request.return_value = ({'data': {'relationships': {}}}, {})
        with self.assertRaisesRegex(mirror.MirrorError, 'No accessible Groups'):
            mirror.tenant_groups(snyk, [record('g', 'Unknown')], 'tenant-b', False)


if __name__ == '__main__':
    unittest.main()
