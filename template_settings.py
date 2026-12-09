"""Copy documented Snyk template settings without reading/storing credentials.

Clients implement request(method, path, data=None) -> (JSON object, headers).
Only supported write fields enter the ephemeral template object. API response
bodies and exception text are deliberately excluded from diagnostic messages.
"""

from copy import deepcopy


class TemplateError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


NOTIFICATION_FIELDS = {
    'new-issues-remediations': ('enabled', 'issueSeverity', 'issueType'),
    'project-imported': ('enabled',), 'test-limit': ('enabled',),
    'weekly-report': ('enabled',), 'request-updates': ('enabled',),
    'pending-requests': ('enabled',),
}
INTEGRATION_FIELDS = (
    'autoDepUpgradeLimit', 'autoDepUpgradeIgnoredDependencies',
    'autoDepUpgradeEnabled', 'autoDepUpgradeMinAge',
    'pullRequestFailOnAnyVulns', 'pullRequestFailOnlyForHighSeverity',
    'pullRequestTestCodeEnabled', 'pullRequestTestCodeSeverity',
    'pullRequestTestSecretsEnabled', 'pullRequestTestSecretsSeverity',
    'pullRequestTestEnabled', 'pullRequestAssignment', 'dockerfileSCMEnabled',
)
NESTED_INTEGRATION_FIELDS = {
    'autoRemediationPrs': ('backlogPrsEnabled', 'backlogPrStrategy',
                           'freshPrsEnabled', 'usePatchRemediation'),
    'manualRemediationPrs': ('useManualPatchRemediation',),
}
IAC_FIELDS = ('inherit_from_parent', 'is_enabled', 'oci_registry_tag', 'oci_registry_url')
LANGUAGE_FIELDS = {
    'javascript': {key: ('include_dev_dependencies', 'strict_out_of_sync',
                        'exclude_lockfile_in_pr', 'registries')
                   for key in ('npm', 'yarn', 'pnpm')},
    'python': {'pip': ('python_version',), 'pipenv': ('include_dev_dependencies',),
               'poetry': ('include_dev_dependencies',)},
    'dotnet': {'nuget': ('include_dev_dependencies',)},
    'php': {'composer': ('include_dev_dependencies',)},
    'golang': {'gomodules': ('full_source_code_analysis',)},
    'java': {'maven': ('mirrors', 'repositories')},
}
REPOSITORY_FIELDS = ('type', 'repository', 'integration_type', 'url', 'scope', 'mirror_of')
REST_SETTINGS = {
    'sast': ('sast', '2023-06-22', '2023-09-11'),
    'iac': ('iac', '2021-12-09', '2021-12-09'),
    'languages': ('open_source/languages', '2024-08-25~beta', '2024-08-25~beta'),
}


def _pick(value, fields):
    if not isinstance(value, dict):
        return {}
    return {key: deepcopy(value[key]) for key in fields if key in value}


def _settings(value):
    item = _pick(value.get('requestAccess'), ('enabled',))
    return {'requestAccess': item} if item else {}


def _notifications(value):
    return {key: item for key, fields in NOTIFICATION_FIELDS.items()
            if (item := _pick(value.get(key), fields))}


def _integration_settings(value):
    result = _pick(value, INTEGRATION_FIELDS)
    for key, fields in NESTED_INTEGRATION_FIELDS.items():
        item = _pick(value.get(key), fields)
        if item:
            result[key] = item
    return result


def _attributes(value):
    data = value.get('data', {})
    return data.get('attributes', {}) if isinstance(data, dict) else {}


def _sast(value):
    return _pick(_attributes(value), ('sast_enabled',))


def _iac(value):
    item = _pick(_attributes(value).get('custom_rules'), IAC_FIELDS)
    # The PATCH schema only accepts inherit_from_parent='group' and rejects
    # null/empty values that GET returns for unset fields. An inheriting org
    # takes its registry from the group, so send nothing else in that case.
    if item.get('inherit_from_parent') == 'group':
        item = {'inherit_from_parent': 'group'}
    else:
        item = {key: val for key, val in item.items()
                if key != 'inherit_from_parent' and val not in (None, '')}
    return {'custom_rules': item} if item else {}


def _languages(value):
    languages = _attributes(value).get('languages', {})
    result = {}
    if not isinstance(languages, dict):
        return result
    for language, managers in LANGUAGE_FIELDS.items():
        source = languages.get(language, {})
        if not isinstance(source, dict):
            continue
        selected = {}
        for manager, fields in managers.items():
            item = _pick(source.get(manager), fields)
            for key in ('registries', 'repositories', 'mirrors'):
                if key in item:
                    if not isinstance(item[key], list):
                        raise TemplateError('Template language registry settings have an invalid shape.')
                    # Registry references contain display metadata, not credentials.
                    item[key] = [_pick(row, REPOSITORY_FIELDS) for row in item[key]]
            if item:
                selected[manager] = item
        if selected:
            result[language] = selected
    return result


def _request(snyk, method, path, data=None):
    try:
        result, _ = snyk.request(method, path, data)
    except Exception as error:
        status = getattr(error, 'status', None)
        detail = 'HTTP ' + str(status) if isinstance(status, int) else 'network/API error'
        # Clients may attach a sanitized validation reason; other exception text is excluded.
        reason = getattr(error, 'reason', None)
        if isinstance(reason, str) and reason:
            detail += ' (Snyk: ' + reason.rstrip('.') + ')'
        raise TemplateError('Template API ' + method + ' failed: ' + detail + '.', status) from None
    if not isinstance(result, dict):
        raise TemplateError('Template API returned an invalid response shape.')
    return result


def _optional(snyk, path, category, limitations):
    try:
        return _request(snyk, 'GET', path)
    except TemplateError as error:
        if error.status not in (403, 404):
            raise
        reason = ('HTTP 403: token cannot read this template setting.' if error.status == 403
                  else 'HTTP 404: setting unavailable or inaccessible for this template.')
        limitations.append({'category': category, 'reason': reason})
        return None


def load_template(snyk, template_id):
    """Read a template into memory; do not persist the returned settings object."""
    template = {'id': template_id, 'settings': {}, 'gitlab_integration_id': None,
                'limitations': []}
    limits = template['limitations']
    for category, suffix, select in (
            ('organization', 'settings', _settings),
            ('notifications', 'notification-settings', _notifications)):
        value = _optional(snyk, f'/v1/org/{template_id}/{suffix}', category, limits)
        if value is not None:
            selected = select(value)
            if selected:
                template['settings'][category] = selected
            else:
                limits.append({'category': category, 'reason': 'No supported writable fields returned.'})
    integrations = _request(snyk, 'GET', f'/v1/org/{template_id}/integrations')
    integration_id = integrations.get('gitlab')
    if integration_id is not None and not isinstance(integration_id, str):
        raise TemplateError('Template GitLab integration ID has an invalid shape.')
    template['gitlab_integration_id'] = integration_id
    if integration_id:
        value = _optional(snyk, f'/v1/org/{template_id}/integrations/{integration_id}/settings',
                          'gitlab_integration', limits)
        if value is not None:
            selected = _integration_settings(value)
            if selected:
                template['settings']['gitlab_integration'] = selected
            else:
                limits.append({'category': 'gitlab_integration',
                               'reason': 'No supported writable fields returned.'})
    else:
        limits.append({'category': 'gitlab_integration',
                       'reason': 'The template has no GitLab integration to clone.'})
    for category, select in (('sast', _sast), ('iac', _iac), ('languages', _languages)):
        suffix, version, _ = REST_SETTINGS[category]
        value = _optional(snyk, f'/rest/orgs/{template_id}/settings/{suffix}?version={version}',
                          category, limits)
        if value is not None:
            selected = select(value)
            if selected:
                template['settings'][category] = selected
                if category == 'sast':
                    kind = value.get('data', {}).get('type')
                    if not isinstance(kind, str) or not kind:
                        raise TemplateError('Template SAST resource type is missing.')
                    template['sast_type'] = kind
            else:
                limits.append({'category': category, 'reason': 'No supported writable fields returned.'})
    limits.append({'category': 'other_settings', 'reason':
                   'Existing organizations: policies, ignores, members, service accounts, other '
                   'integrations and undocumented settings are not synchronized. New organizations '
                   'also use sourceOrgId; settings outside this module are not verified.'})
    return template


def _contains(actual, desired):
    if isinstance(desired, dict):
        return isinstance(actual, dict) and all(
            key in actual and _contains(actual[key], value) for key, value in desired.items())
    return type(actual) is type(desired) and actual == desired


def _write_verify(snyk, method, write_path, payload, read_path, desired, select, category):
    """Write only when the destination differs, then verify by reading back.

    Organizations created with sourceOrgId usually match already, and some
    endpoints (IaC custom rules) reject re-asserting the current value.
    Returns True when a write was made.
    """
    if _contains(select(_request(snyk, 'GET', read_path)), desired):
        return False
    try:
        _request(snyk, method, write_path, payload)
    except TemplateError as error:
        raise TemplateError(str(error).rstrip('.') + ' while copying ' + category + '.',
                            error.status) from None
    actual = select(_request(snyk, 'GET', read_path))
    if not _contains(actual, desired):
        raise TemplateError('Template setting verification failed for ' + category +
                            '; repository imports should not proceed.')
    return True


def apply_template_settings(snyk, template, org_id, integration_id):
    """Apply/verify supported settings; never update integration authentication.

    Returns copied category names (written or already matching, both verified),
    skipped limitation objects, and issues (empty on success). A failed write or
    read-back raises TemplateError immediately.
    """
    result = {'copied': [], 'skipped': deepcopy(template.get('limitations', [])), 'issues': []}
    if org_id == template['id']:
        result['skipped'].append({'category': 'template', 'reason': 'Source template is unchanged.'})
        return result
    values = template.get('settings', {})
    for category, suffix, select in (
            ('organization', 'settings', _settings),
            ('notifications', 'notification-settings', _notifications)):
        if category in values:
            path = f'/v1/org/{org_id}/{suffix}'
            _write_verify(snyk, 'PUT', path, values[category], path, values[category], select, category)
            result['copied'].append(category)
    if 'gitlab_integration' in values:
        if not integration_id:
            raise TemplateError('Destination GitLab integration is required to copy its settings.')
        path = f'/v1/org/{org_id}/integrations/{integration_id}/settings'
        desired = values['gitlab_integration']
        _write_verify(snyk, 'PUT', path, desired, path, desired, _integration_settings, 'gitlab_integration')
        result['copied'].append('gitlab_integration')
    for category, select in (('sast', _sast), ('iac', _iac)):
        if category not in values:
            continue
        suffix, read_version, write_version = REST_SETTINGS[category]
        base = f'/rest/orgs/{org_id}/settings/{suffix}?version='
        data = {'type': template['sast_type'] if category == 'sast' else 'iac_settings',
                'attributes': values[category]}
        if category == 'sast':
            data['id'] = org_id
        _write_verify(snyk, 'PATCH', base + write_version, {'data': data},
                      base + read_version, values[category], select, category)
        result['copied'].append(category)
    for language, managers in values.get('languages', {}).items():
        base = f'/rest/orgs/{org_id}/settings/open_source/languages'
        query = '?version=2024-08-25~beta'
        payload = {'data': {'id': org_id, 'type': 'language_settings',
                            'attributes': {'package_managers': managers}}}
        _write_verify(snyk, 'PATCH', base + '/' + language + query, payload, base + query,
                      {language: managers}, _languages, 'languages/' + language)
        result['copied'].append('languages/' + language)
    return result


def ensure_gitlab_integration(snyk, template, org_id, gitlab_url, token):
    """Reuse, clone (including Broker), or create a GitLab integration.

    Caller must validate URLs and attest that template/existing integration points
    to the selected host. Public API metadata cannot establish that match.
    """
    integrations = _request(snyk, 'GET', f'/v1/org/{org_id}/integrations')
    existing = integrations.get('gitlab')
    if existing:
        if not isinstance(existing, str):
            raise TemplateError('Destination GitLab integration ID has an invalid shape.')
        return existing
    source = template.get('gitlab_integration_id')
    if source:
        value = _request(snyk, 'POST',
                         f'/v1/org/{template["id"]}/integrations/{source}/clone',
                         {'destinationOrgPublicId': org_id})
        integration_id = value.get('newIntegrationId')
    else:
        if not token:
            raise TemplateError('A GitLab integration token is required when the template has no integration.')
        credentials = {'token': token}
        if gitlab_url.rstrip('/') != 'https://gitlab.com':
            credentials['url'] = gitlab_url.rstrip('/')
        value = _request(snyk, 'POST', f'/v1/org/{org_id}/integrations',
                         {'type': 'gitlab', 'credentials': credentials})
        integration_id = value.get('id')
    if not isinstance(integration_id, str) or not integration_id:
        raise TemplateError('Integration creation did not return a valid integration ID; inspect Snyk before retrying.')
    return integration_id
