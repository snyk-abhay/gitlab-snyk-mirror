#!/usr/bin/env python3
"""Map direct GitLab subgroups to Snyk organizations (Python 3.10+, stdlib only)."""

import argparse
import contextlib
import getpass
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from setup_wizard import (SetupError, choose_gitlab_host, choose_region,
                          pretty_org_name, select_record)
from template_settings import (TemplateError, load_template, apply_template_settings,
                               ensure_gitlab_integration)

VERSION = '2024-10-15'
GROUPS_VERSION = '2023-01-30~beta'
REGIONS = {
    'us-01': 'https://api.snyk.io',
    'us-02': 'https://api.us.snyk.io',
    'eu-01': 'https://api.eu.snyk.io',
    'au-01': 'https://api.au.snyk.io',
}


class MirrorError(Exception):
    pass


class ApiError(MirrorError):
    def __init__(self, message, status=None, uncertain=False, reason=None):
        super().__init__(message)
        self.status = status
        self.uncertain = uncertain
        self.reason = reason


def validation_reason(error, token):
    """Return JSON:API error detail/title text for a rejected request, or None.

    Only these human-readable strings are kept (never the raw body), with the
    token redacted, control characters removed and the length bounded.
    """
    try:
        errors = json.loads(error.read(65536) or b'{}').get('errors')
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(errors, list):
        return None
    parts = []
    for item in errors[:3]:
        if isinstance(item, dict):
            text = item.get('detail') or item.get('title')
            if isinstance(text, str) and text.strip():
                parts.append(text.strip())
    if not parts:
        return None
    text = '; '.join(parts)
    if token:
        text = text.replace(token, '[redacted]')
    text = re.sub(r'[^\x20-\x7e]', ' ', text)
    return text[:300]


def normalize_gitlab_url(value):
    """Return a validated HTTPS website base, optionally stripping /api/v4."""
    message = 'Use a valid HTTPS GitLab server URL without credentials, query, or fragment.'
    if not isinstance(value, str):
        raise MirrorError(message)
    value = value.strip()
    # Reject ambiguous forms before urlsplit can discard control characters.
    if not value or re.search(r'[\s\\%?#]', value):
        raise MirrorError(message)
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port  # Also validates numeric port syntax and its range.
    except ValueError:
        raise MirrorError(message) from None
    if (parsed.scheme != 'https' or not parsed.netloc or not parsed.hostname
            or '@' in parsed.netloc or parsed.netloc.endswith(':')
            or (port is not None and port < 1)):
        raise MirrorError(message)
    host = parsed.hostname
    # urlsplit validates bracketed IPv6 addresses. Permit explicitly selected
    # private DNS names/IPs; do not perform a public-host allowlist or DNS lookup.
    if ':' not in host and not re.fullmatch(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?', host):
        raise MirrorError(message)
    if ':' in host and not re.fullmatch(r'\[[0-9A-Fa-f:.]+\](?::[0-9]+)?', parsed.netloc):
        raise MirrorError(message)
    path = parsed.path.rstrip('/')
    if '//' in parsed.path or any(part in ('.', '..') for part in path.split('/')):
        raise MirrorError(message)
    if path.endswith('/api/v4'):
        path = path[:-7]
    authority = '[' + host.lower() + ']' if ':' in host else host.lower()
    if port is not None:
        authority += ':' + str(port)
    return urllib.parse.urlunsplit(('https', authority, path, '', ''))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Api:
    def __init__(self, base, token, kind):
        self.kind = kind
        self.token = token
        if kind == 'gitlab':
            self.base = normalize_gitlab_url(base) + '/api/v4'
        elif kind == 'snyk' and base.rstrip('/') in REGIONS.values():
            self.base = base.rstrip('/')
        else:
            raise MirrorError('Unrecognized API endpoint; credentials were not sent.')
        # urllib's default HTTPS handler verifies certificates and honors
        # SSL_CERT_FILE for deployments using an internal certificate authority.
        self.opener = urllib.request.build_opener(NoRedirect)

    def url(self, path):
        if not isinstance(path, str) or re.search(r'[\s\\]', path):
            raise MirrorError('Invalid API link.')
        try:
            supplied = urllib.parse.urlsplit(path)
        except ValueError:
            raise MirrorError('Invalid API link.') from None
        if supplied.netloc and not supplied.scheme:
            raise MirrorError('Refusing an API link to a different origin.')
        url = path if supplied.scheme else self.base + '/' + path.lstrip('/')
        try:
            parsed, base = urllib.parse.urlsplit(url), urllib.parse.urlsplit(self.base)
        except ValueError:
            raise MirrorError('Invalid API link.') from None
        if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
            raise MirrorError('Refusing an API link to a different origin.')
        if '@' in parsed.netloc or '#' in url:
            raise MirrorError('Invalid API link.')
        # Encoded slashes are legitimate in GitLab group/project identifiers.
        # Reject decoded traversal or separators that can change URL routing,
        # including double-encoded forms, while allowing those identifiers.
        decoded = parsed.path
        for _ in range(4):
            if (re.search(r'[\s\\?#]', decoded) or '//' in decoded
                    or any(part in ('.', '..') for part in decoded.split('/'))):
                raise MirrorError('Invalid API link.')
            unquoted = urllib.parse.unquote(decoded)
            if unquoted == decoded:
                break
            decoded = unquoted
        else:
            raise MirrorError('Invalid API link.')
        if self.kind == 'gitlab' and not parsed.path.startswith(base.path + '/'):
            raise MirrorError('Invalid GitLab API link.')
        if self.kind == 'snyk' and not parsed.path.startswith(('/rest/', '/v1/')):
            raise MirrorError('Invalid Snyk API link.')
        return url

    def request(self, method, path, data=None):
        url = self.url(path)
        headers = {'Accept': 'application/json', 'User-Agent': 'gitlab-snyk-mirror/2.0'}
        if self.kind == 'gitlab':
            headers['PRIVATE-TOKEN'] = self.token
        else:
            headers['Authorization'] = 'token ' + self.token
        headers['Content-Type'] = ('application/vnd.api+json' if '/rest/' in url else 'application/json')
        body = None if data is None else json.dumps(data).encode('utf-8')
        for attempt in range(4):
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with self.opener.open(req, timeout=40) as response:
                    raw = response.read()
                    result = json.loads(raw) if raw else {}
                    return result, {k.lower(): v for k, v in response.headers.items()}
            except urllib.error.HTTPError as error:
                status = error.code
                retry = status == 429 or (method == 'GET' and status in (500, 502, 503, 504))
                if retry and attempt < 3:
                    delay = error.headers.get('Retry-After', str(2 ** attempt))
                    time.sleep(min(30, max(1, int(delay))) if str(delay).isdigit() else 2 ** attempt)
                    continue
                hints = {401: 'Check the token and region.', 403: 'Check API entitlement and role permissions.',
                         404: 'Resource not found or not accessible.', 429: 'Rate limit exceeded; retry later.'}
                # Never print server bodies or request headers: either can contain credentials.
                # Validation failures keep only the sanitized JSON:API reason.
                reason = validation_reason(error, self.token) if status in (400, 409, 422) else None
                message = f'{self.kind} {method} returned HTTP {status}. ' + hints.get(status, '')
                if reason:
                    message = message.rstrip() + ' Reason: ' + reason
                raise ApiError(message, status, method != 'GET' and status >= 500, reason) from None
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                if method == 'GET' and attempt < 3:
                    time.sleep(2 ** attempt)
                    continue
                raise ApiError(f'{self.kind} {method} failed: network error or invalid response.',
                               uncertain=method != 'GET') from None
        raise MirrorError('API retries exhausted.')

    def pages(self, path, kind=None):
        kind = kind or self.kind
        seen = set()
        page = 1
        while path:
            url = self.url(path)
            if url in seen:
                raise MirrorError('API returned a repeated pagination link.')
            seen.add(url)
            data, headers = self.request('GET', url)
            rows = data if kind == 'gitlab' else data.get('data')
            if not isinstance(rows, list):
                raise MirrorError('Unexpected paginated API response.')
            yield from rows
            if kind == 'gitlab':
                next_page = headers.get('x-next-page')
                if next_page is None and len(rows) == 100:
                    next_page = str(page + 1)
                if not next_page:
                    return
                if not next_page.isdigit() or int(next_page) <= page:
                    raise MirrorError('Invalid GitLab pagination.')
                page = int(next_page)
                parsed = urllib.parse.urlsplit(url)
                query = dict(urllib.parse.parse_qsl(parsed.query))
                query['page'] = next_page
                path = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))
            else:
                next_link = data.get('links', {}).get('next')
                if isinstance(next_link, dict):
                    next_link = next_link.get('href')
                path = urllib.parse.urljoin(url, next_link) if next_link else None


def discover(gitlab, root_ref, name_overrides=None):
    root, _ = gitlab.request('GET', '/groups/' + urllib.parse.quote(str(root_ref), safe=''))
    root_id, root_path = root['id'], root['full_path']
    applications = []
    app_ids = set()
    for app in gitlab.pages(f'/groups/{root_id}/subgroups?per_page=100&all_available=true'):
        if app.get('parent_id') != root_id or app.get('archived') or app['id'] in app_ids:
            continue
        if app['full_path'] != root_path + '/' + app['path']:
            raise MirrorError('Unexpected application group path.')
        app_ids.add(app['id'])
        repositories, repo_ids = [], set()
        for repo in gitlab.pages(f'/groups/{app["id"]}/projects?include_subgroups=true&with_shared=false&archived=false&per_page=100'):
            if repo.get('archived') or repo['id'] in repo_ids:
                continue
            full_path = repo['path_with_namespace']
            namespace = repo.get('namespace', {}).get('full_path', full_path.rsplit('/', 1)[0])
            if not (namespace == app['full_path'] or namespace.startswith(app['full_path'] + '/')):
                continue
            if not full_path.startswith(app['full_path'] + '/'):
                continue
            repo_ids.add(repo['id'])
            repositories.append({'id': repo['id'], 'name': repo['name'], 'path': full_path,
                                 'branch': repo.get('default_branch'), 'url': repo['web_url']})
        overrides = name_overrides or {}
        display_name = overrides.get(str(app['id']), overrides.get(app['full_path'], overrides.get(app['path'])))
        if display_name is None:
            display_name = pretty_org_name(app.get('name') or app['path'])
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 60:
            raise MirrorError('Organization display names must contain 1 to 60 characters.')
        applications.append({'id': app['id'], 'name': display_name.strip(), 'legacy_name': app['path'],
                             'full_path': app['full_path'],
                             'repositories': sorted(repositories, key=lambda r: r['path'])})
    names = [app['name'].casefold() for app in applications]
    if len(names) != len(set(names)):
        raise MirrorError('Application names map to duplicate organization names. Use --name-map to disambiguate.')
    return {'root': {'id': root_id, 'full_path': root_path},
            'applications': sorted(applications, key=lambda a: a['name'])}


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextlib.contextmanager
def state_lock(directory):
    # flock works on Linux/macOS and releases automatically even after a crash.
    try:
        import fcntl
    except ImportError:
        raise MirrorError('Sync requires Linux/macOS; use WSL on Windows.') from None
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(directory / 'run.lock', 'a', encoding='utf-8') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MirrorError('Another sync is using this state directory.') from None
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def normalize_job_path(location, org_id, integration_id):
    parsed = urllib.parse.urlsplit(location)
    known_hosts = {urllib.parse.urlsplit(host).netloc for host in REGIONS.values()}
    known_hosts.update({'snyk.io', 'app.snyk.io', 'app.us.snyk.io', 'app.eu.snyk.io', 'app.au.snyk.io'})
    if parsed.netloc and (parsed.scheme != 'https' or parsed.netloc not in known_hosts):
        raise MirrorError('Import job Location points to an unrecognized origin.')
    if parsed.query or parsed.fragment:
        raise MirrorError('Unexpected import job Location.')
    path = parsed.path
    if path.startswith('/api/v1/'):
        path = path[4:]
    prefix = f'/v1/org/{org_id}/integrations/{integration_id}/import/'
    if not path.startswith(prefix) or not re.fullmatch(r'[A-Za-z0-9_-]+', path[len(prefix):]):
        raise MirrorError('Import job Location does not match the organization and integration.')
    return path


def summarize_job(body):
    status = body.get('status')
    logs = body.get('logs', [])
    entries = [p for log in logs for p in log.get('projects', [])]
    good = []
    for project in entries:
        project_id = project.get('projectId')
        if not project_id:
            match = re.search(r'/project/([0-9a-fA-F-]{36})(?:/|$)',
                              urllib.parse.urlsplit(project.get('projectUrl', '')).path)
            project_id = match.group(1) if match else None
        if project.get('success') is True and project_id:
            good.append(str(project_id))
    ids = sorted(set(good))
    if status == 'pending':
        result = 'pending'
    elif status in ('failed', 'aborted'):
        result = 'partial' if ids else 'failed'
    elif status != 'complete':
        raise MirrorError('Unknown import job status.')
    elif any(log.get('truncated') or log.get('status') != 'complete' for log in logs) or len(good) != len(entries):
        result = 'partial' if ids else 'failed'
    else:
        result = 'imported' if ids else 'no-projects'
    return {'status': result, 'project_ids': ids}


def forget_deleted_orgs(applications, existing, state, snyk, confirmed=False, interactive=False):
    """Drop saved bindings, with consent, only for organizations Snyk reports as not found."""
    listed = {org['id'] for org in existing}
    deleted = []
    for app in applications:
        saved = state['orgs'].get(str(app['id']))
        if not saved or saved['org_id'] in listed:
            continue
        try:
            snyk.request('GET', f'/rest/orgs/{saved["org_id"]}?version={VERSION}')
        except ApiError as error:
            if error.status != 404:
                raise
            deleted.append(app)
        # An organization that still resolves outside the Group is rejected by resolve_orgs.
    if not deleted:
        return
    print('Saved Snyk organizations no longer exist: ' + ', '.join(app['name'] for app in deleted), flush=True)
    if not confirmed:
        if not interactive:
            raise MirrorError('Saved organizations were deleted from Snyk. Rerun with --forget-deleted-orgs '
                              'to drop them from state.json and recreate or reuse them by name.')
        if input('Forget them and recreate or reuse them by name? [y/N]: ').strip().lower() not in ('y', 'yes'):
            raise MirrorError('Saved organization state was left unchanged.')
    gone = {state['orgs'].pop(str(app['id']))['org_id'] for app in deleted}
    state['jobs'] = {key: job for key, job in state['jobs'].items() if json.loads(key)[0] not in gone}


def resolve_orgs(applications, existing, state):
    by_name, by_id = {}, {}
    for org in existing:
        by_name.setdefault(org['attributes']['name'].casefold(), []).append(org)
        by_id[org['id']] = org
    resolved = {}
    for app in applications:
        key = str(app['id'])
        saved = state['orgs'].get(key)
        candidate_names = {app['name'].casefold(), app.get('legacy_name', app['name']).casefold()}
        candidates = {org['id']: org for name in candidate_names for org in by_name.get(name, [])}
        if len(candidates) > 1:
            raise MirrorError(f'Multiple Snyk organizations named {app["name"]!r}; resolve the ambiguity first.')
        if saved:
            org = by_id.get(saved['org_id'])
            if not org:
                raise MirrorError(f'Saved organization for {app["name"]} is missing or inaccessible. Check state.json.')
            if candidates and saved['org_id'] not in candidates:
                raise MirrorError(f'Organization name collision for {app["name"]}. Resolve it before syncing.')
            allowed_names = candidate_names | {saved['name'].casefold()}
            if org['attributes']['name'].casefold() not in allowed_names:
                raise MirrorError(f'Saved organization for {app["name"]} was renamed independently. Check state.json.')
            resolved[key] = org['id']
        elif candidates:
            resolved[key] = next(iter(candidates))
        else:
            resolved[key] = None
    matched_ids = [org_id for org_id in resolved.values() if org_id is not None]
    if len(matched_ids) != len(set(matched_ids)):
        raise MirrorError('Multiple applications map to the same Snyk organization. Resolve the name or state collision first.')
    return resolved


def sync(plan, snyk, group_id, template_id, integration_token, directory,
         reimport=False, poll_timeout=300, poll_interval=5,
         integration_host=None, interactive=False, forget_deleted=False):
    state_file = directory / 'state.json'
    gitlab_url = normalize_gitlab_url(plan.get('gitlab_url', 'https://gitlab.com'))
    binding = {'gitlab_root_id': plan['root']['id'], 'gitlab_url': gitlab_url,
               'snyk_api': snyk.base, 'snyk_group_id': group_id}
    state = json.loads(state_file.read_text()) if state_file.exists() else {
        'version': 2, 'binding': binding, 'orgs': {}, 'jobs': {}}
    # Version 1 supported GitLab.com only; preserve its organization IDs and jobs.
    legacy_binding = {k: v for k, v in binding.items() if k != 'gitlab_url'}
    if state.get('version') == 1 and gitlab_url == 'https://gitlab.com' and state.get('binding') == legacy_binding:
        state['version'], state['binding'] = 2, binding
    if state.get('version') != 2 or state.get('binding') != binding:
        raise MirrorError('State belongs to a different source/destination. Use a different --state-dir.')
    existing = list(snyk.pages(f'/rest/groups/{group_id}/orgs?version={VERSION}&limit=100'))
    if not template_id:
        raise MirrorError('Select a template organization, or supply --template-org for unattended runs.')
    if template_id not in {org['id'] for org in existing}:
        raise MirrorError('Template organization must be accessible in the destination Snyk Group.')
    forget_deleted_orgs(plan['applications'], existing, state, snyk, forget_deleted, interactive)
    resolved = resolve_orgs(plan['applications'], existing, state)
    if template_id in resolved.values():
        raise MirrorError('The selected template is also an application destination. Select a separate template organization.')
    template = load_template(snyk, template_id)
    existing_by_id = {org['id']: org for org in existing}
    uses_existing_integration = bool(template.get('gitlab_integration_id'))
    for org_id in set(resolved.values()) - {None}:
        integrations, _ = snyk.request('GET', f'/v1/org/{org_id}/integrations')
        uses_existing_integration = uses_existing_integration or bool(integrations.get('gitlab'))
    if uses_existing_integration:
        integration_host = required(integration_host,
            'GitLab HTTPS URL used by the selected template and reused Snyk GitLab integrations', not interactive)
        if normalize_gitlab_url(integration_host) != gitlab_url:
            raise MirrorError('The template/reused integration must connect to the selected GitLab server.')
    report = {'binding': binding, 'template_org_id': template_id,
              'template_limitations': template.get('limitations', []), 'organizations': [], 'repositories': []}
    for limitation in report['template_limitations']:
        print(f'Template copy scope — {limitation["category"]}: {limitation["reason"]}', flush=True)
    targets, pending = [], []

    def save():
        write_json(state_file, state)
        write_json(directory / 'report.json', report)
        write_json(directory / 'snyk-import-targets.json', {'targets': targets})

    save()
    for app in plan['applications']:
        app_key = str(app['id'])
        org_id = resolved[app_key]
        created = org_id is None
        previous_name = existing_by_id[org_id]['attributes']['name'] if org_id else None
        if created:
            payload = {'name': app['name'], 'groupId': group_id, 'sourceOrgId': template_id}
            body, _ = snyk.request('POST', '/v1/org', payload)
            org_id = body['id']
        elif previous_name != app['name']:
            snyk.request('PATCH', f'/rest/orgs/{org_id}?version={VERSION}',
                         {'data': {'type': 'org', 'id': org_id, 'attributes': {'name': app['name']}}})
            renamed, _ = snyk.request('GET', f'/rest/orgs/{org_id}?version={VERSION}')
            if renamed.get('data', {}).get('attributes', {}).get('name') != app['name']:
                raise MirrorError('Organization rename could not be verified.')
        state['orgs'][app_key] = {'org_id': org_id, 'name': app['name']}
        action = 'created' if created else ('renamed' if previous_name != app['name'] else 'reused')
        org_report = {'name': app['name'], 'id': org_id, 'action': action, 'template_org_id': template_id}
        report['organizations'].append(org_report)
        save()
        try:
            integration_id = ensure_gitlab_integration(snyk, template, org_id, gitlab_url, integration_token)
            org_report['settings'] = apply_template_settings(snyk, template, org_id, integration_id)
        except TemplateError:
            org_report['settings'] = {'issues': ['Template settings could not be copied or verified.']}
            save()
            raise
        save()
        print(f'{app["name"]}: Snyk organization {org_id}', flush=True)
        for repo in app['repositories']:
            row = {'gitlab_project_id': repo['id'], 'repository': repo['path'], 'org_id': org_id}
            report['repositories'].append(row)
            if not repo['branch']:
                row['status'] = 'no-default-branch'
                save()
                continue
            targets.append({'orgId': org_id, 'integrationId': integration_id,
                            'target': {'id': repo['id'], 'name': repo['path'], 'branch': repo['branch']}})
            key = json.dumps([org_id, integration_id, repo['id'], repo['branch']], separators=(',', ':'))
            job = state['jobs'].get(key, {})
            if job.get('status') == 'imported' and not reimport:
                # Verify successful checkpoint projects still exist before skipping.
                present = bool(job.get('project_ids'))
                for project_id in job.get('project_ids', []):
                    try:
                        snyk.request('GET', f'/rest/orgs/{org_id}/projects/{project_id}?version={VERSION}')
                    except ApiError as error:
                        if error.status != 404:
                            raise
                        present = False
                if present:
                    row.update({'status': 'already-imported', 'project_ids': job['project_ids']})
                    save()
                    continue
            if job.get('status') in ('submitting', 'uncertain') and not reimport:
                row['status'] = 'uncertain'
                row['message'] = 'A prior submission had no confirmed response. Inspect Snyk, then use --reimport to retry.'
                save()
                continue
            if job.get('status') == 'pending' and job.get('job_path'):
                job['job_path'] = normalize_job_path(job['job_path'], org_id, integration_id)
            else:
                job = {'status': 'submitting', 'repository': repo['path']}
                state['jobs'][key] = job
                save()  # Durable marker before the non-idempotent request.
                try:
                    _, headers = snyk.request('POST', f'/v1/org/{org_id}/integrations/{integration_id}/import',
                                              {'target': {'id': repo['id'], 'branch': repo['branch']}})
                    location = headers.get('location')
                    if not location:
                        raise ApiError('Import accepted without a Location header.', uncertain=True)
                    job['job_path'] = normalize_job_path(location, org_id, integration_id)
                    job['status'] = 'pending'
                except ApiError as error:
                    job['status'] = 'uncertain' if error.uncertain else 'failed'
                    row.update({'status': job['status'], 'message': str(error)})
                    save()
                    continue
            row['status'] = 'pending'
            pending.append((job, row))
            save()
    deadline = time.monotonic() + poll_timeout
    while pending:
        remaining = []
        for job, row in pending:
            if time.monotonic() >= deadline:
                remaining.append((job, row))
                continue
            try:
                body, _ = snyk.request('GET', job['job_path'])
                summary = summarize_job(body)
                job.update(summary)
                row.update(summary)
            except (ApiError, MirrorError) as error:
                row['message'] = str(error)
                # Preserve a known job path for a later resume; never submit again here.
            if job['status'] == 'pending':
                remaining.append((job, row))
            else:
                print(f'{row["repository"]}: {row["status"]}', flush=True)
            save()
        pending = remaining
        if not pending or time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))
    save()
    counts = {}
    for row in report['repositories']:
        counts[row['status']] = counts.get(row['status'], 0) + 1
    print(json.dumps({'organizations': len(report['organizations']), 'repositories': counts}, indent=2))
    print(f'Report: {directory / "report.json"}')
    settings_complete = not any(org.get('settings', {}).get('issues') for org in report['organizations'])
    return 0 if settings_complete and all(r['status'] in ('imported', 'already-imported') for r in report['repositories']) else 2


def secret(name, non_interactive):
    value = os.environ.get(name, '').strip()
    if not value and not non_interactive and sys.stdin.isatty():
        value = getpass.getpass(name + ' (hidden): ').strip()
    if not value:
        raise MirrorError(f'Set {name} in the environment or run interactively.')
    return value


def required(value, label, non_interactive):
    if not value and not non_interactive and sys.stdin.isatty():
        value = input(label + ': ').strip()
    if not value:
        raise MirrorError(label + ' is required.')
    return value


def valid_uuid(value, label):
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError):
        raise MirrorError(label + ' must be a UUID from Snyk settings.') from None


def local_path(value):
    """Keep generated files within the directory from which the operator runs the CLI."""
    base = os.path.realpath(os.getcwd())
    result = os.path.realpath(os.path.abspath(value))
    if os.path.commonpath([base, result]) != base:
        raise MirrorError('Output and state paths must be inside the current working directory.')
    return Path(result)


def list_snyk_groups(snyk):
    try:
        groups = list(snyk.pages(f'/rest/groups?version={GROUPS_VERSION}&limit=100'))
    except ApiError as error:
        if error.status not in (403, 404):
            raise
        # Some deployments do not expose the early-access Groups listing.
        body, _ = snyk.request('GET', '/v1/orgs')
        by_id = {}
        for org in body.get('orgs', []):
            group = org.get('group') or {}
            if group.get('id'):
                by_id[group['id']] = {'id': group['id'], 'attributes': {'name': group.get('name', group['id'])}}
        groups = list(by_id.values())
    return sorted(groups, key=lambda item: item['attributes'].get('name', '').casefold())


def tenant_groups(snyk, groups, requested_tenant, interactive):
    """Region is selected before login; actual tenant resources require authentication."""
    if not requested_tenant and not interactive:
        return groups
    try:
        tenants = list(snyk.pages(f'/rest/tenants?version={VERSION}&limit=100'))
    except ApiError as error:
        if error.status in (403, 404) and not requested_tenant:
            return groups
        raise
    if not tenants and not requested_tenant:
        return groups
    tenant = select_record('Snyk tenant', tenants, requested_tenant, interactive,
                           lambda t: f'{t["attributes"].get("name", t["id"])} — {t["id"]}')
    matching = []
    for group in groups:
        details, _ = snyk.request('GET', f'/rest/groups/{group["id"]}?version={GROUPS_VERSION}')
        owner = details.get('data', {}).get('relationships', {}).get('tenant', {}).get('data', {})
        if owner and owner.get('id') == tenant['id']:
            matching.append(group)
    if not matching:
        raise MirrorError('No accessible Groups could be verified in the selected Snyk tenant.')
    return matching


def read_name_map(path):
    if not path:
        return {}
    value = json.loads(local_path(path).read_text(encoding='utf-8'))
    if not isinstance(value, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
        raise MirrorError('--name-map must contain a JSON object mapping GitLab IDs/paths to display names.')
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('plan', 'sync'):
        child = sub.add_parser(name, help='Preview GitLab mapping' if name == 'plan' else 'Create organizations and import repositories')
        child.add_argument('--root-group', default=os.environ.get('GITLAB_ROOT_GROUP'))
        child.add_argument('--gitlab-hosting', choices=('public', 'self-managed'), default=os.environ.get('GITLAB_HOSTING'))
        child.add_argument('--gitlab-url', default=os.environ.get('GITLAB_URL'))
        child.add_argument('--name-map', default=os.environ.get('MIRROR_NAME_MAP'))
        child.add_argument('--non-interactive', action='store_true')
        if name == 'plan':
            child.add_argument('--output', default='mirror-plan.json')
        else:
            child.add_argument('--snyk-group', default=os.environ.get('SNYK_GROUP_ID'))
            child.add_argument('--snyk-tenant', default=os.environ.get('SNYK_TENANT_ID'))
            child.add_argument('--region', choices=REGIONS, default=os.environ.get('SNYK_REGION'))
            child.add_argument('--template-org', default=os.environ.get('SNYK_TEMPLATE_ORG_ID'))
            child.add_argument('--template-gitlab-url', default=os.environ.get('SNYK_TEMPLATE_GITLAB_URL'),
                               help='GitLab server used by the template and reused integrations')
            child.add_argument('--state-dir', default=os.environ.get('MIRROR_STATE_DIR', '.mirror-state'))
            child.add_argument('--reimport', action='store_true', help='Reimport successful targets and explicitly retry uncertain submissions')
            child.add_argument('--forget-deleted-orgs', action='store_true',
                               help='Drop saved organizations that Snyk reports as deleted, then recreate or reuse them by name')
            child.add_argument('--poll-timeout', type=float, default=300)
            child.add_argument('--poll-interval', type=float, default=5)
    args = parser.parse_args(argv)
    try:
        interactive = not args.non_interactive and sys.stdin.isatty()
        if args.command == 'sync':
            region = choose_region(REGIONS, args.region, interactive)
            if args.poll_timeout < 0 or args.poll_interval <= 0:
                raise MirrorError('Polling timeout must be non-negative and interval must be positive.')
        _, gitlab_url = choose_gitlab_host(args.gitlab_hosting, args.gitlab_url, interactive, normalize_gitlab_url)
        gitlab_token = secret('GITLAB_TOKEN', args.non_interactive)
        gitlab = Api(gitlab_url + '/api/v4', gitlab_token, 'gitlab')
        identity, _ = gitlab.request('GET', '/user')
        if not identity.get('id'):
            raise MirrorError('GitLab authentication did not return a user identity.')
        print(f'GitLab authentication successful: {gitlab_url}')
        if args.command == 'sync':
            snyk = Api(REGIONS[region], secret('SNYK_TOKEN', args.non_interactive), 'snyk')
            identity, _ = snyk.request('GET', '/rest/self?version=2024-04-22')
            if not identity.get('data', {}).get('id'):
                raise MirrorError('Snyk authentication did not return an identity.')
            print(f'Snyk authentication successful: {region.upper()}')
            groups = tenant_groups(snyk, list_snyk_groups(snyk), args.snyk_tenant, interactive)
            group = select_record('destination Snyk Group', groups, args.snyk_group, interactive,
                                  lambda g: f'{g["attributes"].get("name", g["id"])} — {g["id"]}')
            group_id = valid_uuid(group['id'], 'Snyk Group ID')
            orgs = sorted(snyk.pages(f'/rest/groups/{group_id}/orgs?version={VERSION}&limit=100'),
                          key=lambda o: o['attributes'].get('name', '').casefold())
            template = select_record('template organization', orgs, args.template_org, interactive,
                                     lambda o: f'{o["attributes"].get("name", o["id"])} — {o["id"]}')
            template_id = valid_uuid(template['id'], 'Template Organization ID')
        root_ref = args.root_group
        if not root_ref:
            roots = list(gitlab.pages('/groups?top_level_only=true&all_available=false&per_page=100'))
            root = select_record('GitLab root group to mirror', roots, None, interactive,
                                 lambda g: f'{g["full_path"]} — {g["id"]}')
            root_ref = root['id']
        plan = discover(gitlab, root_ref, read_name_map(args.name_map))
        plan['gitlab_url'] = gitlab_url
        print(f'GitLab root: {plan["root"]["full_path"]}')
        for app in plan['applications']:
            print(f'  {app["full_path"]} -> Snyk org {app["name"]} ({len(app["repositories"])} repositories)')
        if not plan['applications']:
            raise MirrorError('No accessible direct application subgroups found.')
        if args.command == 'plan':
            write_json(local_path(args.output), plan)
            print(f'Preview saved to {args.output}. No Snyk resources were changed.')
            return 0
        directory = local_path(args.state_dir)
        with state_lock(directory):
            write_json(directory / 'plan.json', plan)
            return sync(plan, snyk, group_id, template_id,
                        os.environ.get('SNYK_GITLAB_TOKEN') or gitlab_token, directory,
                        args.reimport, args.poll_timeout, args.poll_interval,
                        args.template_gitlab_url, interactive, args.forget_deleted_orgs)
    except (MirrorError, SetupError, TemplateError, OSError, ValueError, KeyError, TypeError) as error:
        # Errors created by this program never contain secret values; omit arbitrary exception details.
        message = str(error) if isinstance(error, (MirrorError, SetupError, TemplateError)) else f'Invalid data or local file error ({type(error).__name__}).'
        print('ERROR: ' + message, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nInterrupted. Saved import jobs can be resumed by rerunning sync.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
