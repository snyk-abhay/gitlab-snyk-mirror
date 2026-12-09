"""Offline tests for explicitly configured GitLab hosts and credential boundaries."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'mirror.py'
SPEC = importlib.util.spec_from_file_location('mirror_hosts', SCRIPT)
mirror = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mirror)


class GitLabHostTests(unittest.TestCase):
    def test_public_and_private_bases_normalize(self):
        examples = {
            'https://gitlab.com/': 'https://gitlab.com',
            'https://gitlab.com/api/v4/': 'https://gitlab.com',
            'https://GitLab.Internal:8443/gitlab/': 'https://gitlab.internal:8443/gitlab',
            'https://gitlab.internal/gitlab/api/v4': 'https://gitlab.internal/gitlab',
            'https://10.0.0.3/gitlab': 'https://10.0.0.3/gitlab',
            'https://gitlab': 'https://gitlab',
            'https://[fd00::1]:8443/gitlab/api/v4': 'https://[fd00::1]:8443/gitlab',
        }
        for supplied, expected in examples.items():
            with self.subTest(supplied=supplied):
                self.assertEqual(mirror.normalize_gitlab_url(supplied), expected)

    def test_ambiguous_insecure_or_credential_bases_rejected(self):
        invalid = (
            '', 'gitlab.internal', '//gitlab.internal', 'http://gitlab.internal',
            'https://', 'https:///gitlab', 'https://user:secret@gitlab.internal',
            'https://@gitlab.internal', 'https://gitlab.internal?token=x',
            'https://gitlab.internal?', 'https://gitlab.internal/#fragment',
            'https://gitlab.internal/#', 'https://gitlab.internal\\@foreign.invalid',
            'https://gitlab.internal:bad', 'https://gitlab.internal:65536',
            'https://gitlab.internal:0', 'https://gitlab.internal:',
            'https://git\nlab.internal', 'https://[::1]foreign.invalid',
            'https://gitlab.internal/gitlab/../other', 'https://gitlab.internal/./gitlab',
            'https://gitlab.internal/gitlab//other', 'https://gitlab.internal/%2e%2e',
            'https://gitlab.internal/gitlab%2fother', 'https://gitlab.internal/%252e%252e',
            'https://gitlab.internal/gitlab%5cother', 'https://gitlab.internal/%3Fquery',
        )
        for supplied in invalid:
            with self.subTest(supplied=supplied):
                with self.assertRaises(mirror.MirrorError):
                    mirror.normalize_gitlab_url(supplied)

    def test_gitlab_constructor_accepts_site_or_api_base(self):
        for supplied in ('https://gitlab.internal:8443/gitlab',
                         'https://gitlab.internal:8443/gitlab/api/v4/'):
            with self.subTest(supplied=supplied):
                api = mirror.Api(supplied, 'offline-token', 'gitlab')
                self.assertEqual(api.base, 'https://gitlab.internal:8443/gitlab/api/v4')
                self.assertEqual(api.url('/user'), api.base + '/user')

    def test_default_public_api_call_is_compatible(self):
        api = mirror.Api('https://gitlab.com/api/v4', 'offline-token', 'gitlab')
        self.assertEqual(api.url('/groups/company%2Fapps'),
                         'https://gitlab.com/api/v4/groups/company%2Fapps')

    def test_absolute_pagination_retains_self_hosted_prefix(self):
        api = mirror.Api('https://gitlab.internal/gitlab', 'offline-token', 'gitlab')
        path = 'https://gitlab.internal/gitlab/api/v4/groups?per_page=100&page=2'
        self.assertEqual(api.url(path), path)

    def test_foreign_and_cross_prefix_links_rejected(self):
        api = mirror.Api('https://gitlab.internal/gitlab', 'offline-token', 'gitlab')
        invalid = (
            'https://foreign.invalid/gitlab/api/v4/groups',
            '//foreign.invalid/gitlab/api/v4/groups',
            'http://gitlab.internal/gitlab/api/v4/groups',
            'https://gitlab.internal:8443/gitlab/api/v4/groups',
            'https://gitlab.internal/api/v4/groups',
            'https://gitlab.internal/gitlab/api/v4-other/groups',
            'https://gitlab.internal/other/api/v4/groups',
            'https://user:secret@gitlab.internal/gitlab/api/v4/groups',
        )
        for path in invalid:
            with self.subTest(path=path):
                with self.assertRaises(mirror.MirrorError):
                    api.url(path)

    def test_raw_and_encoded_traversal_links_rejected(self):
        api = mirror.Api('https://gitlab.internal/gitlab', 'offline-token', 'gitlab')
        for path in ('/../user', '/groups/../../../../other', '/groups/%2e%2e/user',
                     '/groups/%252e%252e/user', '/groups/a%2F..%2F..%2Fother',
                     '/groups/a%5c..%5cother', '/groups/a%3fredirect=other',
                     '/groups/a#fragment', '/groups/a#', '/groups/a\n', '/groups/a\\b'):
            with self.subTest(path=path):
                with self.assertRaises(mirror.MirrorError):
                    api.url(path)

    def test_snyk_still_requires_known_regions(self):
        for base in ('https://snyk.internal', 'https://api.snyk.io/rest',
                     'http://api.snyk.io', 'https://api.snyk.io?key=value'):
            with self.subTest(base=base):
                with self.assertRaises(mirror.MirrorError):
                    mirror.Api(base, 'offline-token', 'snyk')
        for base in mirror.REGIONS.values():
            self.assertEqual(mirror.Api(base, 'offline-token', 'snyk').base, base)

    def test_unknown_api_kind_rejected(self):
        with self.assertRaises(mirror.MirrorError):
            mirror.Api('https://api.snyk.io', 'offline-token', 'unknown')

    def test_no_custom_unverified_tls_context_is_installed(self):
        with patch.object(mirror.urllib.request, 'build_opener') as build:
            mirror.Api('https://gitlab.internal', 'offline-token', 'gitlab')
        build.assert_called_once_with(mirror.NoRedirect)

    def test_redirects_are_never_followed(self):
        handler = mirror.NoRedirect()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                self.assertIsNone(handler.redirect_request(
                    None, None, code, 'redirect', {}, 'https://foreign.invalid'))


if __name__ == '__main__':
    unittest.main()
