"""Interactive setup helpers; no network calls or side effects on import."""

import re


class SetupError(Exception):
    """The supplied setup cannot be completed safely."""


def _read(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        raise SetupError('Setup cancelled. Supply the required options for a non-interactive run.') from None


def choose(label, entries, label_fn):
    """Display a numbered list and require an explicit, valid selection."""
    entries = list(entries)
    if not entries:
        raise SetupError(f'No accessible {label} found.')
    print(f'\nSelect {label}:')
    for index, entry in enumerate(entries, 1):
        # API-provided names must not add terminal control sequences or extra rows.
        display = ''.join(char if char.isprintable() else ' ' for char in str(label_fn(entry)))
        print(f'  {index}. {display}')
    while True:
        answer = _read(f'Enter a number (1-{len(entries)}): ')
        if answer.isascii() and answer.isdecimal():
            selection = int(answer)
            if 1 <= selection <= len(entries):
                return entries[selection - 1]
        print(f'Please enter a number from 1 to {len(entries)}.')


def choose_region(regions, current, interactive):
    """Select the Snyk deployment/region before accepting a Snyk token."""
    if current:
        current = current.strip().lower()
        if current not in regions:
            raise SetupError('Unknown Snyk region. Choose one of: ' + ', '.join(regions) + '.')
        return current
    if not interactive:
        raise SetupError('Snyk region is required for a non-interactive run.')
    sites = {
        'us-01': 'app.snyk.io',
        'us-02': 'app.us.snyk.io',
        'eu-01': 'app.eu.snyk.io',
        'au-01': 'app.au.snyk.io',
    }
    return choose('Snyk region / deployment', regions,
                  lambda key: f'{key.upper()} ({sites.get(key, regions[key])})')


def choose_gitlab_host(kind, url, interactive, normalize):
    """Return (public|self-managed, normalized GitLab website base URL)."""
    normalized = normalize(url) if url else None
    if kind is None and normalized:
        kind = 'public' if normalized == 'https://gitlab.com' else 'self-managed'
    if kind is None:
        if not interactive:
            raise SetupError('GitLab hosting type or base URL is required for a non-interactive run.')
        kind = choose('GitLab hosting type', ('public', 'self-managed'),
                      lambda entry: {'public': 'Public — GitLab.com',
                                     'self-managed': 'Self-managed — internal / on-premises GitLab'}[entry])
    if kind not in ('public', 'self-managed'):
        raise SetupError('GitLab hosting type must be public or self-managed.')
    if kind == 'public':
        if normalized and normalized != 'https://gitlab.com':
            raise SetupError('Public GitLab uses https://gitlab.com; choose self-managed for a different URL.')
        return kind, 'https://gitlab.com'
    if not normalized:
        if not interactive:
            raise SetupError('A GitLab base URL is required for a self-managed non-interactive run.')
        while not normalized:
            entered = _read('GitLab base URL (for example https://gitlab.company.com): ')
            if not entered:
                print('Please enter the GitLab base URL.')
                continue
            normalized = normalize(entered)
    if normalized == 'https://gitlab.com':
        raise SetupError('https://gitlab.com is public GitLab; select public hosting.')
    return kind, normalized


def select_record(label, records, requested_id, interactive, label_fn):
    """Select only a record present in the authenticated accessible list."""
    records = list(records)
    if not records:
        raise SetupError(f'No accessible {label} found. Check the token and permissions.')
    if requested_id is not None and str(requested_id).strip():
        matches = [record for record in records if str(record.get('id')) == str(requested_id).strip()]
        if len(matches) != 1:
            raise SetupError(f'The requested {label} ID is not uniquely present in the accessible list.')
        return matches[0]
    if not interactive:
        raise SetupError(f'A {label} ID is required for a non-interactive run.')
    return choose(label, records, label_fn)


def pretty_org_name(value):
    """Convert GitLab slug names to readable Snyk organization display names."""
    words = re.sub(r'[-_]+', ' ', value).split()
    if not words:
        raise SetupError('An organization display name cannot be empty.')
    brands = {'atompro': 'AtomPro', 'api': 'API', 'ui': 'UI', 'ux': 'UX',
              'crm': 'CRM', 'erp': 'ERP', 'sso': 'SSO', 'iam': 'IAM'}
    return ' '.join(brands.get(word, word[0].upper() + word[1:]) if word.islower() else word
                    for word in words)
