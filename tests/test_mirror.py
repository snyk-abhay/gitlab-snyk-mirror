"""Offline behavioral tests. Run: python3 -m unittest discover -s tests -v."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit


SCRIPT = Path(__file__).resolve().parents[1] / 'mirror.py'
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location('mirror', SCRIPT)
mirror = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mirror)


def app(app_id=10, name='atompro', repositories=None):
    display_name = ' '.join('AtomPro' if word == 'atompro' else word.capitalize()
                            for word in name.split('-'))
    return {'id': app_id, 'name': display_name, 'legacy_name': name, 'full_path': 'apps/' + name,
            'repositories': repositories or []}


def repo(repo_id=101, name='atompro-backend', category='backend', branch='main', application='atompro'):
    path = f'apps/{application}/{category}/{name}'
    return {'id': repo_id, 'name': name, 'path': path, 'branch': branch,
            'url': 'https://gitlab.com/' + path}


def raw_repo(repo_id, path, **extra):
    value = {'id': repo_id, 'name': path.rsplit('/', 1)[-1], 'path_with_namespace': path,
             'namespace': {'full_path': path.rsplit('/', 1)[0]}, 'default_branch': 'main',
             'web_url': 'https://gitlab.com/' + path, 'archived': False}
    value.update(extra)
    return value


def org(org_id='org-atompro', name='atompro'):
    return {'id': org_id, 'attributes': {'name': name}}


def completed(project_id='project-1'):
    return {'status': 'complete', 'logs': [{'status': 'complete', 'projects': [
        {'success': True, 'projectId': project_id}]}]}


class DiscoveryTests(unittest.TestCase):
    def test_direct_application_groups_collect_descendant_repositories_once(self):
        gitlab = Mock()
        gitlab.request.return_value = ({'id': 1, 'full_path': 'apps'}, {})
        groups = [
            {'id': 10, 'parent_id': 1, 'path': 'atompro', 'full_path': 'apps/atompro'},
            {'id': 11, 'parent_id': 10, 'path': 'backend', 'full_path': 'apps/atompro/backend'},
            {'id': 12, 'parent_id': 1, 'path': 'old', 'full_path': 'apps/old', 'archived': True},
            {'id': 10, 'parent_id': 1, 'path': 'atompro', 'full_path': 'apps/atompro'},
            {'id': 20, 'parent_id': 1, 'path': 'access-management', 'full_path': 'apps/access-management'},
        ]
        repositories = [
            raw_repo(101, 'apps/atompro/frontend/atompro-frontend'),
            raw_repo(102, 'apps/atompro/backend/nested/atompro-backend'),
            raw_repo(103, 'apps/atompro/library/atompro-library', default_branch=None),
            raw_repo(104, 'apps/atompro/direct-repository'),
            raw_repo(101, 'apps/atompro/frontend/atompro-frontend'),
            raw_repo(105, 'apps/atompro/backend/archived', archived=True),
            raw_repo(106, 'other/shared-repository'),
            raw_repo(107, 'apps/atompro-other/backend/outside'),
            raw_repo(108, 'elsewhere/misleading', namespace={'full_path': 'apps/atompro/backend'}),
            raw_repo(109, 'apps/atompro/backend/shared', namespace={'full_path': 'other'}),
        ]

        def pages(path):
            if '/subgroups?' in path:
                return iter(groups)
            query = parse_qs(urlsplit(path).query)
            self.assertEqual(query['include_subgroups'], ['true'])
            self.assertEqual(query['with_shared'], ['false'])
            self.assertEqual(query['archived'], ['false'])
            return iter(repositories if path.startswith('/groups/10/') else [])

        gitlab.pages.side_effect = pages
        plan = mirror.discover(gitlab, 'apps')
        self.assertEqual(plan['root'], {'id': 1, 'full_path': 'apps'})
        self.assertEqual([a['name'] for a in plan['applications']], ['Access Management', 'AtomPro'])
        self.assertEqual([a['legacy_name'] for a in plan['applications']], ['access-management', 'atompro'])
        atompro = plan['applications'][1]
        self.assertEqual({r['id'] for r in atompro['repositories']}, {101, 102, 103, 104})
        self.assertIsNone(next(r['branch'] for r in atompro['repositories'] if r['id'] == 103))
        self.assertEqual(len(gitlab.pages.call_args_list), 3)

    def test_invalid_application_path_fails_instead_of_crossing_root(self):
        gitlab = Mock()
        gitlab.request.return_value = ({'id': 1, 'full_path': 'apps'}, {})
        gitlab.pages.return_value = iter([
            {'id': 10, 'parent_id': 1, 'path': 'atompro', 'full_path': 'other/atompro'}])
        with self.assertRaisesRegex(mirror.MirrorError, 'application group path'):
            mirror.discover(gitlab, 'apps')

    def test_nested_root_reference_is_encoded(self):
        gitlab = Mock()
        gitlab.request.return_value = ({'id': 1, 'full_path': 'company/apps'}, {})
        gitlab.pages.return_value = iter([])
        mirror.discover(gitlab, 'company/apps')
        gitlab.request.assert_called_once_with('GET', '/groups/company%2Fapps')

    def test_duplicate_formatted_application_names_need_explicit_mapping(self):
        gitlab = Mock()
        gitlab.request.return_value = ({'id': 1, 'full_path': 'apps'}, {})
        groups = [
            {'id': 10, 'parent_id': 1, 'path': 'access-management', 'full_path': 'apps/access-management'},
            {'id': 20, 'parent_id': 1, 'path': 'access_management', 'full_path': 'apps/access_management'},
        ]
        gitlab.pages.side_effect = lambda path: iter(groups if '/subgroups?' in path else [])
        with self.assertRaisesRegex(mirror.MirrorError, 'duplicate organization names'):
            mirror.discover(gitlab, 'apps')
        plan = mirror.discover(gitlab, 'apps', {'20': 'Access Management Portal'})
        self.assertEqual([a['name'] for a in plan['applications']],
                         ['Access Management', 'Access Management Portal'])


class PaginationAndCredentialTests(unittest.TestCase):
    def test_gitlab_follows_page_header(self):
        api = mirror.Api('https://gitlab.com/api/v4', 'dummy-test-token', 'gitlab')
        api.request = Mock(side_effect=[([{'id': 1}], {'x-next-page': '2'}),
                                        ([{'id': 2}], {'x-next-page': ''})])
        self.assertEqual(list(api.pages('/groups/1/subgroups?per_page=100')), [{'id': 1}, {'id': 2}])
        query = parse_qs(urlsplit(api.request.call_args_list[1].args[1]).query)
        self.assertEqual(query, {'per_page': ['100'], 'page': ['2']})

    def test_gitlab_full_page_without_header_uses_next_page(self):
        api = mirror.Api('https://gitlab.com/api/v4', 'dummy-test-token', 'gitlab')
        api.request = Mock(side_effect=[([{'id': i} for i in range(100)], {}), ([], {})])
        self.assertEqual(len(list(api.pages('/groups/1/projects?per_page=100'))), 100)
        self.assertIn('page=2', api.request.call_args_list[1].args[1])

    def test_gitlab_rejects_non_forward_page(self):
        for next_page in ('1', '0', 'not-a-number'):
            with self.subTest(next_page=next_page):
                api = mirror.Api('https://gitlab.com/api/v4', 'dummy-test-token', 'gitlab')
                api.request = Mock(return_value=([], {'x-next-page': next_page}))
                with self.assertRaisesRegex(mirror.MirrorError, 'pagination'):
                    list(api.pages('/groups/1/projects?per_page=100'))

    def test_snyk_relative_and_absolute_next_links(self):
        api = mirror.Api('https://api.snyk.io', 'dummy-test-token', 'snyk')
        api.request = Mock(side_effect=[
            ({'data': [{'id': 1}], 'links': {'next': {'href': '?cursor=second'}}}, {}),
            ({'data': [{'id': 2}], 'links': {'next': 'https://api.snyk.io/rest/groups/g/orgs?cursor=third'}}, {}),
            ({'data': [{'id': 3}], 'links': {}}, {}),
        ])
        self.assertEqual([r['id'] for r in api.pages('/rest/groups/g/orgs?limit=100')], [1, 2, 3])
        self.assertEqual(api.request.call_args_list[1].args[1],
                         'https://api.snyk.io/rest/groups/g/orgs?cursor=second')

    def test_snyk_repeated_link_fails(self):
        api = mirror.Api('https://api.snyk.io', 'dummy-test-token', 'snyk')
        api.request = Mock(return_value=({'data': [], 'links': {'next': '/rest/groups/g/orgs'}}, {}))
        with self.assertRaisesRegex(mirror.MirrorError, 'repeated'):
            list(api.pages('/rest/groups/g/orgs'))

    def test_foreign_pagination_is_rejected_before_second_request(self):
        for next_link in ('https://attacker.invalid/rest/orgs', '//attacker.invalid/rest/orgs',
                          'http://api.snyk.io/rest/orgs', 'https://api.eu.snyk.io/rest/orgs'):
            with self.subTest(next_link=next_link):
                api = mirror.Api('https://api.snyk.io', 'dummy-test-token', 'snyk')
                api.request = Mock(return_value=({'data': [], 'links': {'next': next_link}}, {}))
                with self.assertRaises(mirror.MirrorError):
                    list(api.pages('/rest/groups/g/orgs'))
                self.assertEqual(api.request.call_count, 1)

    def test_credentials_never_sent_to_unrecognized_origin_or_api_path(self):
        api = mirror.Api('https://api.snyk.io', 'dummy-test-token', 'snyk')
        api.opener = Mock()
        for path in ('https://attacker.invalid/rest/orgs', 'http://api.snyk.io/rest/orgs',
                     'https://user:password@api.snyk.io/rest/orgs', '/other/path', '/rest/orgs#fragment'):
            with self.subTest(path=path), self.assertRaises(mirror.MirrorError):
                api.request('GET', path)
        api.opener.open.assert_not_called()
        with self.assertRaises(mirror.MirrorError):
            mirror.Api('https://attacker.invalid', 'dummy-test-token', 'snyk')
        gitlab = mirror.Api('https://gitlab.com/api/v4', 'dummy-test-token', 'gitlab')
        with self.assertRaises(mirror.MirrorError):
            gitlab.url('https://gitlab.com/sign_in')

    def test_validation_reason_keeps_only_sanitized_jsonapi_detail(self):
        body = json.dumps({'errors': [{'detail': 'Bad value for dummy-test-token\nfield', 'meta': 'SECRET'},
                                      {'title': 'Second'}], 'raw': 'SECRET'}).encode()
        reason = mirror.validation_reason(io.BytesIO(body), 'dummy-test-token')
        self.assertEqual(reason, 'Bad value for [redacted] field; Second')
        self.assertIsNone(mirror.validation_reason(io.BytesIO(b'<html>SECRET</html>'), 'x'))
        self.assertIsNone(mirror.validation_reason(io.BytesIO(b'{"errors": "SECRET"}'), 'x'))
        self.assertEqual(len(mirror.validation_reason(
            io.BytesIO(json.dumps({'errors': [{'detail': 'x' * 900}]}).encode()), 'y')), 300)

    def test_http_redirects_are_not_followed(self):
        self.assertIsNone(mirror.NoRedirect().redirect_request(
            None, None, 302, 'Found', {}, 'https://attacker.invalid'))


class ImportJobTests(unittest.TestCase):
    def test_success_is_deduplicated(self):
        body = completed()
        body['logs'][0]['projects'].append({'success': True, 'projectId': 'project-1'})
        self.assertEqual(mirror.summarize_job(body), {'status': 'imported', 'project_ids': ['project-1']})

    def test_no_projects_is_not_successful_import(self):
        for body in ({'status': 'complete', 'logs': []},
                     {'status': 'complete', 'logs': [{'status': 'complete', 'projects': []}]}):
            with self.subTest(body=body):
                self.assertEqual(mirror.summarize_job(body), {'status': 'no-projects', 'project_ids': []})

    def test_mixed_success_and_failure_is_partial(self):
        body = completed()
        body['logs'][0]['projects'].append({'success': False, 'name': 'broken'})
        self.assertEqual(mirror.summarize_job(body)['status'], 'partial')

    def test_aborted_and_failed_jobs_preserve_partial_project_ids(self):
        for status in ('aborted', 'failed'):
            with self.subTest(status=status):
                body = completed()
                body['status'] = status
                self.assertEqual(mirror.summarize_job(body), {'status': 'partial', 'project_ids': ['project-1']})
                self.assertEqual(mirror.summarize_job({'status': status})['status'], 'failed')

    def test_truncated_logs_are_not_complete(self):
        body = completed()
        body['logs'][0]['truncated'] = True
        self.assertEqual(mirror.summarize_job(body)['status'], 'partial')
        body['logs'][0]['projects'] = []
        self.assertEqual(mirror.summarize_job(body)['status'], 'failed')

    def test_missing_project_id_is_not_success(self):
        body = {'status': 'complete', 'logs': [{'status': 'complete', 'projects': [{'success': True}]}]}
        self.assertEqual(mirror.summarize_job(body)['status'], 'failed')

    def test_project_url_supplies_id_when_job_omits_project_id(self):
        project_id = '12345678-1234-1234-1234-123456789abc'
        for url in ('https://app.snyk.io/org/atompro/project/' + project_id,
                    '/org/atompro/project/' + project_id + '/?tab=issues'):
            with self.subTest(url=url):
                body = {'status': 'complete', 'logs': [{'status': 'complete', 'projects': [
                    {'success': True, 'projectUrl': url}]}]}
                self.assertEqual(mirror.summarize_job(body),
                                 {'status': 'imported', 'project_ids': [project_id]})

    def test_pending_and_unknown_status(self):
        self.assertEqual(mirror.summarize_job({'status': 'pending'})['status'], 'pending')
        with self.assertRaisesRegex(mirror.MirrorError, 'Unknown'):
            mirror.summarize_job({'status': 'unexpected'})

    def test_normalizes_legacy_and_modern_job_locations(self):
        path = '/v1/org/org-a/integrations/int-a/import/job-123'
        for location in (path, '/api' + path, 'https://snyk.io/api' + path,
                         'https://api.snyk.io' + path, 'https://app.eu.snyk.io/api' + path):
            with self.subTest(location=location):
                self.assertEqual(mirror.normalize_job_path(location, 'org-a', 'int-a'), path)

    def test_rejects_foreign_wrong_org_and_wrong_integration_job_locations(self):
        prefix = '/v1/org/org-a/integrations/int-a/import/'
        for location in ('https://attacker.invalid' + prefix + 'job-1',
                         'http://api.snyk.io' + prefix + 'job-1',
                         '/v1/org/other-org/integrations/int-a/import/job-1',
                         '/v1/org/org-a/integrations/other-int/import/job-1',
                         prefix + '../job-1', prefix + 'job-1?redirect=other', prefix + 'job-1#frag',
                         prefix, prefix + 'job-1/extra'):
            with self.subTest(location=location), self.assertRaises(mirror.MirrorError):
                mirror.normalize_job_path(location, 'org-a', 'int-a')


class OrganizationResolutionTests(unittest.TestCase):
    def test_reuses_readable_name_and_marks_only_new_apps_for_creation(self):
        resolved = mirror.resolve_orgs([app(), app(20, 'sales')], [org(name='AtomPro')], {'orgs': {}})
        self.assertEqual(resolved, {'10': 'org-atompro', '20': None})

    def test_reuses_legacy_slug_case_insensitively(self):
        resolved = mirror.resolve_orgs([app(10, 'atompro-agency')],
                                       [org(name='ATOMPRO-AGENCY')], {'orgs': {}})
        self.assertEqual(resolved, {'10': 'org-atompro'})

    def test_readable_and_legacy_organizations_cannot_both_match(self):
        with self.assertRaisesRegex(mirror.MirrorError, 'Multiple'):
            mirror.resolve_orgs([app(10, 'atompro-agency')],
                                [org(name='AtomPro Agency'), org('legacy-id', 'atompro-agency')],
                                {'orgs': {}})

    def test_two_applications_cannot_reuse_same_org_through_legacy_alias(self):
        primary, secondary = app(10, 'atompro'), app(20, 'secondary')
        primary['name'], secondary['name'] = 'Primary Application', 'AtomPro'
        with self.assertRaises(mirror.MirrorError):
            mirror.resolve_orgs([primary, secondary], [org('shared-org', 'atompro')], {'orgs': {}})

    def test_duplicate_names_stop_instead_of_choosing_arbitrarily(self):
        for state in ({'orgs': {}}, {'orgs': {'10': {'org_id': 'org-atompro'}}}):
            with self.subTest(state=state), self.assertRaisesRegex(mirror.MirrorError, 'Multiple'):
                mirror.resolve_orgs([app()], [org(), org('other-id')], state)

    def test_saved_application_rename_reuses_existing_id(self):
        state = {'orgs': {'10': {'org_id': 'org-atompro', 'name': 'atompro'}}}
        self.assertEqual(mirror.resolve_orgs([app(name='renamed-application')], [org()], state),
                         {'10': 'org-atompro'})

    def test_saved_snyk_rename_requires_alignment(self):
        state = {'orgs': {'10': {'org_id': 'org-atompro', 'name': 'atompro'}}}
        with self.assertRaisesRegex(mirror.MirrorError, 'renamed'):
            mirror.resolve_orgs([app()], [org(name='renamed-org')], state)

    def test_saved_missing_org_is_not_recreated(self):
        state = {'orgs': {'10': {'org_id': 'missing-org'}}}
        with self.assertRaisesRegex(mirror.MirrorError, 'missing or inaccessible'):
            mirror.resolve_orgs([app()], [org()], state)


class OutputPathTests(unittest.TestCase):
    def test_relative_and_absolute_descendants_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with patch.object(mirror.os, 'getcwd', return_value=str(root)):
                self.assertEqual(mirror.local_path('state/report.json'), root / 'state/report.json')
                self.assertEqual(mirror.local_path(root / 'state'), root / 'state')

    def test_parent_traversal_and_sibling_prefix_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / 'allowed'
            root.mkdir()
            with patch.object(mirror.os, 'getcwd', return_value=str(root)):
                for value in ('../outside', root.parent / 'allowed-sibling/report.json',
                              'nested/../../outside'):
                    with self.subTest(value=value), self.assertRaises(mirror.MirrorError):
                        mirror.local_path(value)

    def test_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            root = parent / 'allowed'
            root.mkdir()
            outside = parent / 'outside'
            outside.mkdir()
            (root / 'link').symlink_to(outside, target_is_directory=True)
            with patch.object(mirror.os, 'getcwd', return_value=str(root)):
                with self.assertRaises(mirror.MirrorError):
                    mirror.local_path('link/report.json')


class FakeSnyk:
    """Small in-memory API with persistent jobs/projects across sync runs."""

    base = 'https://api.snyk.io'

    def __init__(self):
        self.orgs = [org('template-org', 'Template Organization')]
        self.integrations = {}
        self.jobs = {}
        self.projects = set()
        self.calls = []
        self.no_projects = set()
        self.outside_group = set()
        self.pending = False

    def pages(self, path):
        self.calls.append(('PAGES', path, None))
        return iter(self.orgs)

    def request(self, method, path, data=None):
        self.calls.append((method, path, data))
        pieces = path.split('?')[0].strip('/').split('/')
        if method == 'POST' and path == '/v1/org':
            org_id = 'org-' + data['name'].lower().replace(' ', '-')
            self.orgs.append(org(org_id, data['name']))
            return {'id': org_id}, {}
        if pieces[:2] == ['rest', 'orgs'] and len(pieces) == 3:
            value = next((item for item in self.orgs if item['id'] == pieces[2]), None)
            if value is None and pieces[2] in self.outside_group:
                value = org(pieces[2], 'Elsewhere')
            if value is None:
                raise mirror.ApiError('Organization not found.', status=404)
            if method == 'PATCH':
                value['attributes']['name'] = data['data']['attributes']['name']
                return {'data': value}, {}
            if method == 'GET':
                return {'data': value}, {}
        if pieces[:2] == ['v1', 'org'] and len(pieces) == 4 and pieces[3] == 'integrations':
            org_id = pieces[2]
            if method == 'GET':
                integration = self.integrations.get(org_id)
                return ({'gitlab': integration} if integration else {}), {}
            if method == 'POST':
                integration = 'int-' + org_id
                self.integrations[org_id] = integration
                return {'id': integration}, {}
        if method == 'POST' and pieces[-1] == 'import':
            repo_id = data['target']['id']
            job_path = path + '/job-' + str(len(self.jobs) + 1)
            self.jobs[job_path] = (pieces[2], repo_id)
            return {}, {'location': 'https://snyk.io/api' + job_path}
        if method == 'GET' and path in self.jobs:
            if self.pending:
                return {'status': 'pending'}, {}
            org_id, repo_id = self.jobs[path]
            if repo_id in self.no_projects:
                return {'status': 'complete', 'logs': []}, {}
            project_id = 'project-' + str(repo_id)
            self.projects.add((org_id, project_id))
            return completed(project_id), {}
        if method == 'GET' and pieces[:2] == ['rest', 'orgs'] and pieces[3] == 'projects':
            if (pieces[2], pieces[4]) not in self.projects:
                raise mirror.ApiError('Project not found.', status=404)
            return {'data': {'id': pieces[4]}}, {}
        raise AssertionError(f'Unexpected fake API call: {method} {path}')

    def mutations(self, suffix):
        return [call for call in self.calls if call[0] == 'POST' and call[1].endswith(suffix)]


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.snyk = FakeSnyk()
        template = {'id': 'template-org', 'settings': {}, 'gitlab_integration_id': None,
                    'limitations': []}
        load_patch = patch.object(mirror, 'load_template', return_value=template)
        settings_patch = patch.object(mirror, 'apply_template_settings', return_value={'issues': []})
        self.load_template = load_patch.start()
        self.addCleanup(load_patch.stop)
        self.apply_settings = settings_patch.start()
        self.addCleanup(settings_patch.stop)
        self.plan = {'root': {'id': 1, 'full_path': 'apps'}, 'applications': [
            app(repositories=[repo(101), repo(102, 'atompro-frontend', 'frontend'),
                              repo(103, 'atompro-library', 'library')]),
            app(20, 'sales', [repo(201, 'sales-backend', application='sales')]),
        ]}

    def run_sync(self, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return mirror.sync(self.plan, self.snyk, 'destination-group', 'template-org',
                               'dummy-integration-token', self.directory,
                               integration_host=kwargs.pop('integration_host', 'https://gitlab.com'),
                               poll_timeout=kwargs.pop('poll_timeout', 1), poll_interval=0.01, **kwargs)

    def report(self):
        return json.loads((self.directory / 'report.json').read_text())

    def test_first_run_creates_application_orgs_and_imports_then_rerun_skips_confirmed(self):
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual([o['attributes']['name'] for o in self.snyk.orgs],
                         ['Template Organization', 'AtomPro', 'Sales'])
        self.assertEqual(len(self.snyk.mutations('/v1/org')), 2)
        self.assertEqual({call[2]['sourceOrgId'] for call in self.snyk.mutations('/v1/org')},
                         {'template-org'})
        self.assertEqual(self.apply_settings.call_count, 2)
        self.assertEqual(len(self.snyk.mutations('/integrations')), 2)
        imports = self.snyk.mutations('/import')
        self.assertEqual(len(imports), 4)
        self.assertEqual({i[2]['target']['id'] for i in imports}, {101, 102, 103, 201})
        self.assertTrue(all('/org/org-atompro/' in i[1] for i in imports[:3]))
        self.assertIn('/org/org-sales/', imports[3][1])
        self.assertEqual({r['status'] for r in self.report()['repositories']}, {'imported'})
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(len(self.snyk.mutations('/v1/org')), 2)
        self.assertEqual(len(self.snyk.mutations('/import')), 4)
        self.assertEqual({r['status'] for r in self.report()['repositories']}, {'already-imported'})
        self.assertEqual({o['action'] for o in self.report()['organizations']}, {'reused'})
        self.assertEqual(sum(1 for c in self.snyk.calls if c[0] == 'GET' and '/projects/' in c[1]), 4)
        targets = json.loads((self.directory / 'snyk-import-targets.json').read_text())['targets']
        self.assertEqual(len(targets), 4)
        self.assertEqual(targets[0]['target']['name'], 'apps/atompro/backend/atompro-backend')
        self.assertNotIn('dummy-integration-token', (self.directory / 'state.json').read_text())

    def test_pending_jobs_resume_without_duplicate_submission(self):
        self.assertEqual(self.run_sync(poll_timeout=0), 2)
        self.assertEqual({r['status'] for r in self.report()['repositories']}, {'pending'})
        self.assertEqual(len(self.snyk.mutations('/import')), 4)
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(len(self.snyk.mutations('/import')), 4)
        self.assertEqual({r['status'] for r in self.report()['repositories']}, {'imported'})

    def test_no_projects_are_retried_on_later_run(self):
        self.snyk.no_projects.add(103)
        self.assertEqual(self.run_sync(), 2)
        self.assertEqual([r['status'] for r in self.report()['repositories'] if r['gitlab_project_id'] == 103],
                         ['no-projects'])
        self.snyk.no_projects.clear()
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(len(self.snyk.mutations('/import')), 5)
        self.assertEqual(self.snyk.mutations('/import')[-1][2]['target']['id'], 103)

    def test_deleted_confirmed_project_is_reimported(self):
        self.assertEqual(self.run_sync(), 0)
        self.snyk.projects.remove(('org-atompro', 'project-101'))
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(len(self.snyk.mutations('/import')), 5)
        self.assertEqual(self.snyk.mutations('/import')[-1][2]['target']['id'], 101)

    def test_no_default_branch_is_reported_without_submission(self):
        self.plan['applications'][0]['repositories'][0]['branch'] = None
        self.assertEqual(self.run_sync(), 2)
        self.assertEqual(len(self.snyk.mutations('/import')), 3)
        self.assertEqual(self.report()['repositories'][0]['status'], 'no-default-branch')

    def test_existing_organizations_are_reused_on_first_run(self):
        self.snyk.orgs += [org('existing-atompro', 'AtomPro'), org('existing-sales', 'Sales')]
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(self.snyk.mutations('/v1/org'), [])
        self.assertEqual({o['id'] for o in self.report()['organizations']}, {'existing-atompro', 'existing-sales'})

    def test_legacy_slug_organizations_are_renamed_without_creating_duplicates(self):
        self.snyk.orgs += [org('existing-atompro', 'atompro'), org('existing-sales', 'sales')]
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(self.snyk.mutations('/v1/org'), [])
        renames = [call for call in self.snyk.calls if call[0] == 'PATCH']
        self.assertEqual({call[2]['data']['attributes']['name'] for call in renames}, {'AtomPro', 'Sales'})
        self.assertEqual({o['action'] for o in self.report()['organizations']}, {'renamed'})
        self.assertEqual({o['id'] for o in self.report()['organizations']}, {'existing-atompro', 'existing-sales'})
        self.assertTrue(all(any(call[0] == 'GET' and call[1] == rename[1] for call in self.snyk.calls)
                            for rename in renames))

    def test_legacy_state_migration_preserves_org_ids_and_successful_imports(self):
        self.assertEqual(self.run_sync(), 0)
        state_path = self.directory / 'state.json'
        legacy = json.loads(state_path.read_text())
        legacy['version'] = 1
        del legacy['binding']['gitlab_url']
        for application in self.plan['applications']:
            saved = legacy['orgs'][str(application['id'])]
            saved['name'] = application['legacy_name']
            next(item for item in self.snyk.orgs if item['id'] == saved['org_id'])['attributes']['name'] = saved['name']
        state_path.write_text(json.dumps(legacy))
        before_jobs = set(legacy['jobs'])
        self.assertEqual(self.run_sync(), 0)
        current = json.loads(state_path.read_text())
        self.assertEqual(current['version'], 2)
        self.assertEqual(current['binding']['gitlab_url'], 'https://gitlab.com')
        self.assertEqual(set(current['jobs']), before_jobs)
        self.assertEqual({k: v['org_id'] for k, v in current['orgs'].items()},
                         {k: v['org_id'] for k, v in legacy['orgs'].items()})
        self.assertEqual(len(self.snyk.mutations('/v1/org')), 2)
        self.assertEqual(len(self.snyk.mutations('/import')), 4)
        self.assertEqual({r['status'] for r in self.report()['repositories']}, {'already-imported'})
        self.assertEqual({o['action'] for o in self.report()['organizations']}, {'renamed'})

    def test_legacy_public_gitlab_state_cannot_migrate_to_private_server(self):
        legacy = {'version': 1, 'binding': {'gitlab_root_id': 1, 'snyk_api': self.snyk.base,
                                          'snyk_group_id': 'destination-group'},
                  'orgs': {}, 'jobs': {}}
        (self.directory / 'state.json').write_text(json.dumps(legacy))
        self.plan['gitlab_url'] = 'https://gitlab.internal'
        with self.assertRaisesRegex(mirror.MirrorError, 'different source/destination'):
            self.run_sync(integration_host='https://gitlab.internal')
        self.assertEqual(self.snyk.calls, [])

    def test_missing_or_inaccessible_template_fails_before_mutations(self):
        for template_id in (None, 'inaccessible-template'):
            with self.subTest(template_id=template_id), self.assertRaisesRegex(mirror.MirrorError, '[Tt]emplate'):
                mirror.sync(self.plan, self.snyk, 'destination-group', template_id,
                            'dummy-token', self.directory, integration_host='https://gitlab.com')
        self.assertFalse(any(call[0] in ('POST', 'PATCH', 'PUT') for call in self.snyk.calls))
        self.load_template.assert_not_called()

    def test_template_cannot_also_be_application_target(self):
        for template_name in ('AtomPro', 'atompro'):
            with self.subTest(template_name=template_name):
                self.snyk.orgs[0]['attributes']['name'] = template_name
                self.snyk.calls.clear()
                with self.assertRaisesRegex(mirror.MirrorError, '[Tt]emplate'):
                    self.run_sync()
                self.assertFalse(any(call[0] in ('POST', 'PATCH', 'PUT') for call in self.snyk.calls))
                self.assertEqual(self.snyk.orgs[0]['attributes']['name'], template_name)
                self.load_template.assert_not_called()

    def test_reused_integration_must_attest_selected_gitlab_server(self):
        self.assertEqual(self.run_sync(), 0)
        before_mutations = len([call for call in self.snyk.calls if call[0] in ('POST', 'PATCH', 'PUT')])
        with self.assertRaisesRegex(mirror.MirrorError, 'selected GitLab server'):
            self.run_sync(integration_host='https://gitlab.internal')
        self.assertEqual(len([call for call in self.snyk.calls if call[0] in ('POST', 'PATCH', 'PUT')]),
                         before_mutations)

    def test_settings_copy_error_is_reported_and_stops_before_import(self):
        self.apply_settings.side_effect = mirror.TemplateError('Offline settings failure')
        with self.assertRaises(mirror.TemplateError):
            self.run_sync()
        self.assertEqual(self.snyk.mutations('/import'), [])
        self.assertTrue(self.report()['organizations'][0]['settings']['issues'])

    def test_state_from_different_destination_blocks_before_api_requests(self):
        self.assertEqual(self.run_sync(), 0)
        before = len(self.snyk.calls)
        with self.assertRaisesRegex(mirror.MirrorError, 'different source/destination'):
            mirror.sync(self.plan, self.snyk, 'other-group', 'template-org', 'dummy-token', self.directory,
                        integration_host='https://gitlab.com')
        self.assertEqual(len(self.snyk.calls), before)

    def delete_saved_atompro_org(self):
        self.assertEqual(self.run_sync(), 0)
        state_path = self.directory / 'state.json'
        state = json.loads(state_path.read_text())
        state['orgs']['10']['org_id'] = 'deleted-org'
        state['jobs'] = {key.replace('org-atompro', 'deleted-org'): job for key, job in state['jobs'].items()}
        state_path.write_text(json.dumps(state))
        self.snyk.orgs = [item for item in self.snyk.orgs if item['id'] != 'org-atompro']
        self.snyk.calls.clear()
        return state_path

    def mutated(self):
        return any(call[0] in ('POST', 'PATCH', 'PUT') for call in self.snyk.calls)

    def test_deleted_saved_org_requires_explicit_forget(self):
        state_path = self.delete_saved_atompro_org()
        before = state_path.read_text()
        with self.assertRaisesRegex(mirror.MirrorError, '--forget-deleted-orgs'):
            self.run_sync()
        self.assertFalse(self.mutated())
        self.assertEqual(state_path.read_text(), before)

    def test_forgetting_deleted_saved_org_recreates_it_and_drops_its_jobs(self):
        state_path = self.delete_saved_atompro_org()
        self.assertEqual(self.run_sync(forget_deleted=True), 0)
        state = json.loads(state_path.read_text())
        self.assertEqual(state['orgs']['10']['org_id'], 'org-atompro')
        self.assertFalse(any('deleted-org' in key for key in state['jobs']))
        self.assertEqual(len(self.snyk.mutations('/v1/org')), 1)
        self.assertEqual({i[2]['target']['id'] for i in self.snyk.mutations('/import')}, {101, 102, 103})

    def test_interactive_forget_requires_confirmation(self):
        state_path = self.delete_saved_atompro_org()
        before = state_path.read_text()
        with patch('builtins.input', return_value='n'), self.assertRaisesRegex(mirror.MirrorError, 'unchanged'):
            self.run_sync(interactive=True)
        self.assertFalse(self.mutated())
        self.assertEqual(state_path.read_text(), before)
        with patch('builtins.input', return_value='y'):
            self.assertEqual(self.run_sync(interactive=True), 0)
        self.assertEqual(json.loads(state_path.read_text())['orgs']['10']['org_id'], 'org-atompro')

    def test_saved_org_outside_destination_group_is_not_forgotten(self):
        state_path = self.delete_saved_atompro_org()
        self.snyk.outside_group.add('deleted-org')
        with self.assertRaisesRegex(mirror.MirrorError, 'missing or inaccessible'):
            self.run_sync(forget_deleted=True)
        self.assertFalse(self.mutated())
        self.assertEqual(json.loads(state_path.read_text())['orgs']['10']['org_id'], 'deleted-org')

    def test_uncertain_submission_is_not_automatically_retried(self):
        self.assertEqual(self.run_sync(), 0)
        state_path = self.directory / 'state.json'
        state = json.loads(state_path.read_text())
        job = next(iter(state['jobs'].values()))
        job['status'] = 'uncertain'
        state_path.write_text(json.dumps(state))
        self.assertEqual(self.run_sync(), 2)
        self.assertEqual(len(self.snyk.mutations('/import')), 4)
        self.assertEqual(self.report()['repositories'][0]['status'], 'uncertain')
        self.assertEqual(self.run_sync(reimport=True), 0)
        self.assertEqual(len(self.snyk.mutations('/import')), 8)


if __name__ == '__main__':
    unittest.main()
