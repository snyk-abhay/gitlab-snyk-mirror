import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from template_settings import (TemplateError, load_template, apply_template_settings,
                               ensure_gitlab_integration)


class ApiFailure(Exception):
    def __init__(self, status, reason=None):
        super().__init__('SECRET SERVER RESPONSE')
        self.status = status
        self.reason = reason


class Seq:
    """Successive responses; the last one repeats (destination state before/after a write)."""
    def __init__(self, *values):
        self.values = list(values)

    def next(self):
        return self.values.pop(0) if len(self.values) > 1 else self.values[0]


class FakeApi:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def request(self, method, path, data=None):
        self.calls.append((method, path, copy.deepcopy(data)))
        key = (method, path)
        if key not in self.responses:
            raise AssertionError('Unexpected API call ' + method + ' ' + path)
        result = self.responses[key]
        if isinstance(result, Seq):
            result = result.next()
        if isinstance(result, Exception):
            raise result
        return copy.deepcopy(result), {}


def fixture():
    return {
        ('GET', '/v1/org/source/settings'): {
            'requestAccess': {'enabled': True}, 'ignores': {'reasonRequired': True}},
        ('GET', '/v1/org/source/notification-settings'): {
            'new-issues-remediations': {'enabled': False, 'issueSeverity': 'high',
                                      'issueType': 'vuln', 'inherited': True},
            'weekly-report': {'enabled': True, 'inherited': False},
            'unknown-event': {'enabled': True}},
        ('GET', '/v1/org/source/integrations'): {'gitlab': 'source-integration'},
        ('GET', '/v1/org/source/integrations/source-integration/settings'): {
            'pullRequestTestEnabled': True, 'credentials': {'token': 'SECRET'},
            'broker': {'enabled': True},
            'autoRemediationPrs': {'backlogPrsEnabled': False, 'unknown': 'SECRET'}},
        ('GET', '/rest/orgs/source/settings/sast?version=2023-06-22'): {
            'data': {'id': 'source', 'type': 'sast_settings',
                     'attributes': {'sast_enabled': True, 'autofix_enabled': True}}},
        ('GET', '/rest/orgs/source/settings/iac?version=2021-12-09'): {
            'data': {'type': 'iac_settings', 'attributes': {'custom_rules': {
                'is_enabled': False, 'oci_registry_url': '', 'oci_registry_tag': None,
                'parents': {'group': {}}, 'updated': 'yesterday'}}}},
        ('GET', '/rest/orgs/source/settings/open_source/languages?version=2024-08-25~beta'): {
            'data': {'type': 'languages_settings', 'attributes': {'languages': {
                'javascript': {'npm': {'include_dev_dependencies': True,
                    'strict_out_of_sync': True, 'exclude_lockfile_in_pr': False,
                    'registries': [{'type': 'direct', 'repository': 'r',
                                    'url': 'https://registry.example', 'token': 'SECRET'}]}},
                'python': {'pip': {'python_version': '3.12'}}}}}},
    }


def destinations(template):
    """Destination reads return defaults until the write, then the template values."""
    responses = {}
    for name, suffix in (('organization', 'settings'), ('notifications', 'notification-settings')):
        path = '/v1/org/dest/' + suffix
        responses['PUT', path] = {}
        responses['GET', path] = Seq({}, copy.deepcopy(template['settings'][name]))
    path = '/v1/org/dest/integrations/dest-integration/settings'
    responses['PUT', path] = {}
    responses['GET', path] = Seq({}, template['settings']['gitlab_integration'])
    responses['PATCH', '/rest/orgs/dest/settings/sast?version=2023-09-11'] = {}
    responses['GET', '/rest/orgs/dest/settings/sast?version=2023-06-22'] = Seq(
        {'data': {'attributes': {'sast_enabled': False}}},
        {'data': {'attributes': template['settings']['sast']}})
    path = '/rest/orgs/dest/settings/iac?version=2021-12-09'
    responses['PATCH', path] = {}
    responses['GET', path] = Seq({'data': {'attributes': {'custom_rules': {'is_enabled': True}}}},
                                 {'data': {'attributes': template['settings']['iac']}})
    base = '/rest/orgs/dest/settings/open_source/languages'
    query = '?version=2024-08-25~beta'
    languages = template['settings']['languages']
    for language in languages:
        responses['PATCH', base + '/' + language + query] = {}
    # One shared read path: each language is read before and after its write.
    def state(count):
        return {'data': {'attributes': {'languages': dict(list(languages.items())[:count])}}}
    reads = [state(index + step) for index in range(len(languages)) for step in (0, 1)]
    responses['GET', base + query] = Seq(*reads)
    return responses


class TemplateSettingsTests(unittest.TestCase):
    def test_load_filters_read_only_fields_and_credentials(self):
        template = load_template(FakeApi(fixture()), 'source')
        self.assertNotIn('SECRET', json.dumps(template))
        self.assertEqual(template['settings']['organization'], {'requestAccess': {'enabled': True}})
        self.assertEqual(template['settings']['sast'], {'sast_enabled': True})
        self.assertEqual(template['settings']['iac'],
                         {'custom_rules': {'is_enabled': False}})
        self.assertNotIn('inherited', template['settings']['notifications']['weekly-report'])
        self.assertNotIn('unknown-event', template['settings']['notifications'])

    def test_optional_permission_and_unavailable_gaps_are_visible(self):
        responses = fixture()
        responses['GET', '/rest/orgs/source/settings/sast?version=2023-06-22'] = ApiFailure(403)
        responses['GET', '/rest/orgs/source/settings/iac?version=2021-12-09'] = ApiFailure(404)
        template = load_template(FakeApi(responses), 'source')
        gaps = {item['category']: item['reason'] for item in template['limitations']}
        self.assertIn('403', gaps['sast'])
        self.assertIn('404', gaps['iac'])
        self.assertNotIn('sast', template['settings'])
        self.assertNotIn('SECRET', json.dumps(template))

    def test_authentication_error_is_fatal_and_sanitized(self):
        responses = fixture()
        responses['GET', '/v1/org/source/settings'] = ApiFailure(401)
        with self.assertRaises(TemplateError) as caught:
            load_template(FakeApi(responses), 'source')
        self.assertIn('401', str(caught.exception))
        self.assertNotIn('SECRET', str(caught.exception))

    def test_apply_documented_payloads_and_verify_each(self):
        template = load_template(FakeApi(fixture()), 'source')
        api = FakeApi(destinations(template))
        result = apply_template_settings(api, template, 'dest', 'dest-integration')
        self.assertEqual(len(result['copied']), 7)
        self.assertEqual(result['issues'], [])
        writes = {(method, path): body for method, path, body in api.calls if method != 'GET'}
        sast = writes['PATCH', '/rest/orgs/dest/settings/sast?version=2023-09-11']
        self.assertEqual(sast, {'data': {'type': 'sast_settings', 'id': 'dest',
                                       'attributes': {'sast_enabled': True}}})
        language = writes['PATCH', '/rest/orgs/dest/settings/open_source/languages/python?version=2024-08-25~beta']
        self.assertEqual(language['data']['type'], 'language_settings')
        self.assertEqual(language['data']['attributes'], {'package_managers': {'pip': {'python_version': '3.12'}}})
        self.assertFalse(any('/authentication' in path for _, path, _ in api.calls))

    def test_iac_inheritance_sends_only_schema_valid_value(self):
        responses = fixture()
        responses['GET', '/rest/orgs/source/settings/iac?version=2021-12-09'] = {
            'data': {'type': 'iac_settings', 'attributes': {'custom_rules': {
                'inherit_from_parent': 'group', 'is_enabled': True,
                'oci_registry_url': 'https://registry.example/bundle'}}}}
        template = load_template(FakeApi(responses), 'source')
        self.assertEqual(template['settings']['iac'], {'custom_rules': {'inherit_from_parent': 'group'}})

    def test_write_failure_names_category(self):
        template = load_template(FakeApi(fixture()), 'source')
        responses = destinations(template)
        responses['PATCH', '/rest/orgs/dest/settings/iac?version=2021-12-09'] = ApiFailure(400)
        with self.assertRaises(TemplateError) as caught:
            apply_template_settings(FakeApi(responses), template, 'dest', 'dest-integration')
        self.assertEqual(str(caught.exception), 'Template API PATCH failed: HTTP 400 while copying iac.')
        self.assertEqual(caught.exception.status, 400)

    def test_write_failure_includes_sanitized_validation_reason(self):
        template = load_template(FakeApi(fixture()), 'source')
        responses = destinations(template)
        responses['PATCH', '/rest/orgs/dest/settings/iac?version=2021-12-09'] = ApiFailure(
            400, 'custom_rules: oci_registry_url is required.')
        with self.assertRaises(TemplateError) as caught:
            apply_template_settings(FakeApi(responses), template, 'dest', 'dest-integration')
        self.assertEqual(str(caught.exception), 'Template API PATCH failed: HTTP 400 '
                         '(Snyk: custom_rules: oci_registry_url is required) while copying iac.')
        self.assertNotIn('SECRET', str(caught.exception))

    def test_matching_destination_is_verified_without_writing(self):
        template = load_template(FakeApi(fixture()), 'source')
        responses = destinations(template)
        path = '/rest/orgs/dest/settings/iac?version=2021-12-09'
        responses['GET', path] = {'data': {'attributes': template['settings']['iac']}}
        responses['PATCH', path] = ApiFailure(400)
        api = FakeApi(responses)
        result = apply_template_settings(api, template, 'dest', 'dest-integration')
        self.assertIn('iac', result['copied'])
        self.assertNotIn(('PATCH', path), [(method, url) for method, url, _ in api.calls])

    def test_readback_mismatch_stops_before_next_category(self):
        template = load_template(FakeApi(fixture()), 'source')
        responses = destinations(template)
        responses['GET', '/v1/org/dest/settings'] = {'requestAccess': {'enabled': False}}
        api = FakeApi(responses)
        with self.assertRaisesRegex(TemplateError, 'verification failed for organization'):
            apply_template_settings(api, template, 'dest', 'dest-integration')
        self.assertEqual(len(api.calls), 3)  # pre-read, write, read-back

    def test_write_permission_failure_stops_and_sanitizes(self):
        template = load_template(FakeApi(fixture()), 'source')
        responses = destinations(template)
        responses['PUT', '/v1/org/dest/settings'] = ApiFailure(403)
        api = FakeApi(responses)
        with self.assertRaises(TemplateError) as caught:
            apply_template_settings(api, template, 'dest', 'dest-integration')
        self.assertNotIn('SECRET', str(caught.exception))
        self.assertEqual(len(api.calls), 2)  # pre-read, failed write

    def test_source_template_never_mutated(self):
        template = load_template(FakeApi(fixture()), 'source')
        api = FakeApi({})
        result = apply_template_settings(api, template, 'source', 'source-integration')
        self.assertEqual(api.calls, [])
        self.assertEqual(result['copied'], [])

    def test_existing_integration_reused_without_credential_update(self):
        api = FakeApi({('GET', '/v1/org/dest/integrations'): {'gitlab': 'existing'}})
        found = ensure_gitlab_integration(api, {'id': 'source'}, 'dest', 'https://gitlab.com', 'secret')
        self.assertEqual(found, 'existing')
        self.assertEqual(len(api.calls), 1)

    def test_template_integration_cloned_without_credentials(self):
        api = FakeApi({('GET', '/v1/org/dest/integrations'): {},
                       ('POST', '/v1/org/source/integrations/broker-integration/clone'):
                           {'newIntegrationId': 'cloned'}})
        found = ensure_gitlab_integration(api, {'id': 'source', 'gitlab_integration_id': 'broker-integration'},
                                           'dest', 'https://internal.example', 'secret')
        self.assertEqual(found, 'cloned')
        self.assertEqual(api.calls[-1][2], {'destinationOrgPublicId': 'dest'})
        self.assertNotIn('secret', json.dumps(api.calls))

    def test_self_managed_creation_nests_url_in_credentials(self):
        api = FakeApi({('GET', '/v1/org/dest/integrations'): {},
                       ('POST', '/v1/org/dest/integrations'): {'id': 'new'}})
        ensure_gitlab_integration(api, {'id': 'source'}, 'dest', 'https://internal.example/gitlab/', 'secret')
        self.assertEqual(api.calls[-1][2], {'type': 'gitlab', 'credentials': {
            'token': 'secret', 'url': 'https://internal.example/gitlab'}})

    def test_public_creation_omits_url(self):
        api = FakeApi({('GET', '/v1/org/dest/integrations'): {},
                       ('POST', '/v1/org/dest/integrations'): {'id': 'new'}})
        ensure_gitlab_integration(api, {'id': 'source'}, 'dest', 'https://gitlab.com', 'secret')
        self.assertEqual(api.calls[-1][2]['credentials'], {'token': 'secret'})

    def test_missing_integration_id_is_not_success(self):
        api = FakeApi({('GET', '/v1/org/dest/integrations'): {},
                       ('POST', '/v1/org/dest/integrations'): {}})
        with self.assertRaisesRegex(TemplateError, 'valid integration ID'):
            ensure_gitlab_integration(api, {'id': 'source'}, 'dest', 'https://gitlab.com', 'secret')

    def test_unavailable_categories_propagate_to_report(self):
        template = {'id': 'source', 'settings': {}, 'limitations': [
            {'category': 'sast', 'reason': 'HTTP 403: inaccessible.'}]}
        result = apply_template_settings(FakeApi({}), template, 'dest', None)
        self.assertEqual(result['skipped'], template['limitations'])
        self.assertEqual(result['copied'], [])


if __name__ == '__main__':
    unittest.main()
