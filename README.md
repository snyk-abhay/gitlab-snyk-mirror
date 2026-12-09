# GitLab application groups → Snyk Organizations

This script discovers the application groups directly beneath a chosen GitLab root, creates or reuses one Snyk Organization per application, copies supported settings from your selected template Organization, and imports repositories from every subgroup beneath the application.

Use Python 3.10 or later on macOS, Linux, or WSL. There are no third-party Python dependencies. Keep `mirror.py`, `setup_wizard.py`, and `template_settings.py` together in the same directory.

## Run it

Open a terminal in the extracted package directory:

```sh
python3 mirror.py sync
```

The interactive setup shows live choices from your authenticated accounts. You select the destination; the script contains no fixed Snyk Group, template, or GitLab root. Tokens are entered without displaying them.

**Updating an earlier copy:** replace all three Python modules together and retain your existing `.mirror-state` directory. Then run the command above and select the same destination Group. The script renames matching legacy Organizations in place, preserving their IDs and saved import progress.

To preview the GitLab mapping first:

```sh
python3 mirror.py plan
```

`plan` authenticates to GitLab, asks for the hosting type and root group, and writes `mirror-plan.json`. It does not contact Snyk or change either service. `sync` discovers GitLab again; it does not execute an earlier plan file.

## The flow, in order

1. **Select the Snyk region / deployment.** Choose the environment where you sign in: US-01 (`app.snyk.io`), US-02 (`app.us.snyk.io`), EU-01 (`app.eu.snyk.io`), or AU-01 (`app.au.snyk.io`). This determines the authentication endpoint. Snyk's actual Tenant resource, when available to your token, is selected after authentication.
2. **Select GitLab hosting.** Choose public GitLab.com or self-managed GitLab. For self-managed GitLab, enter its HTTPS base URL, such as `https://gitlab.company.com`. A deployment under a path, such as `https://company.com/gitlab`, is supported.
3. **Authenticate to GitLab.** Enter the GitLab token. The script checks it against that instance's user API before proceeding.
4. **Authenticate to Snyk.** Enter the Snyk token for the selected region. The script verifies that identity through Snyk's API. If the token can list Tenant resources, select a Tenant to filter the Group choices; otherwise the script lists accessible Groups directly.
5. **Select the destination and template.** Choose a Snyk Group from the accessible Group list, then choose a template Organization from that Group. A separate template Organization is required. After discovery, if the template or any reused Organization has a GitLab integration, enter the known GitLab base URL used by those integrations; it must match your selected instance.
6. **Select the source and discover applications.** Choose the GitLab root group. Its direct children become application Organizations. The script recursively collects repositories beneath each application, including `frontend`, `backend`, and `library` subgroups, and shows the mapping.
7. **Apply organization names and template settings.** Create missing Organizations; reuse and rename matching legacy Organizations to readable display names. Copy and verify the supported settings, and provision or reuse each GitLab integration.
8. **Import, check, and save.** Submit repositories using their GitLab IDs and default branches, poll import jobs, and save results in `.mirror-state`. Subsequent runs resume pending imports and discover newly added applications and repositories.

Running `sync` applies these changes after setup. It is not a preview command. Values supplied through flags or environment variables skip the corresponding prompts, but accessible Group and template IDs are still validated.

## Names and repository mapping

The default display names for this example are:

| GitLab application group | Snyk Organization display name |
| --- | --- |
| `apps6813740/access-management` | **Access Management** |
| `apps6813740/atompro` | **AtomPro** |
| `apps6813740/atompro-agency` | **AtomPro Agency** |
| `apps6813740/atompro-alternate` | **AtomPro Alternate** |
| `apps6813740/atompro-banca` | **AtomPro Banca** |

Hyphens and underscores become spaces. Lowercase words receive capitals; existing brand capitalization and acronyms are preserved. Common acronyms such as API, UI, CRM, and SSO are capitalized. `atompro` becomes `AtomPro`. These names illustrate the mapping; they are not a hardcoded application list.

```text
GitLab                                         Snyk
apps6813740/                                   Your selected Snyk Group
  atompro/                                      AtomPro Organization
    frontend/atompro-frontend                      atompro-frontend target
    backend/atompro-backend                        atompro-backend target
    library/atompro-library                        atompro-library target
```

The readable name is the Organization's display name. Its Snyk URL slug can still contain hyphens. GitLab names and repository paths remain intact.

To set exact organization names, create a JSON file such as `organization-names.json`:

```json
{
  "apps6813740/atompro": "AtomPro",
  "apps6813740/atompro-agency": "AtomPro Agency",
  "apps6813740/access-management": "Access Management"
}
```

Then run:

```sh
python3 mirror.py sync --name-map organization-names.json
```

A mapping key may be a GitLab application group ID, its full path, or its slug, in that precedence order. Values are exact display names of 1–60 characters. Duplicate display names stop the run so that applications cannot silently merge into one Organization.

Snyk uses Group → Organization → Target → Project. Category subgroups do not become nested Snyk Organizations. One repository can produce zero, one, or several projects, depending on its supported content. Root-level repositories, archived repositories, and repositories shared from another group are excluded. Repositories without a default branch are reported as `no-default-branch`.

## What is copied from the template

The selected template must be accessible in the chosen Snyk Group.

- **New Organizations:** use Snyk's `sourceOrgId` creation option for its supported template cloning, followed by explicit synchronization and verification of supported API-writable settings.
- **Existing and new Organizations:** synchronize supported request-access and notification settings, GitLab integration settings, Snyk Code enablement, IaC custom-rule settings, and Open Source language/package-manager settings. Each setting is read first and written only if it differs from the template, then read back to verify it. A rejected write reports Snyk's sanitized validation reason (never the raw response body).
- **GitLab integrations:** retain existing integration credentials. When missing, copy a working template integration, including its Broker configuration, or create a direct integration when the template has none. A direct self-managed integration uses the selected GitLab URL.

Settings that the API cannot read or does not expose as writable are listed in the console and `report.json`. This is not a universal copy of every setting visible in the Snyk UI. Existing Organization policies, ignores, membership, service accounts, other integrations, and undocumented settings are not synchronized. New Organizations also use `sourceOrgId`; settings outside the explicit copy scope are not independently verified. The source template must be separate from the mapped application Organizations and remains unchanged.

The GitLab integration must point to the same instance selected for discovery. Where its URL cannot be read through the API, the prompt asks you to attest to the template integration's base URL. For unattended use, supply `--template-gitlab-url` or `SNYK_TEMPLATE_GITLAB_URL` with that known URL; this is a configuration assertion, not a connectivity test by Snyk.

## Self-managed and internal GitLab

Use the website base URL, without `/api/v4`, for example:

```sh
python3 mirror.py sync \
  --gitlab-hosting self-managed \
  --gitlab-url https://gitlab.company.com
```

Run the script from a machine or CI runner that can reach the GitLab API, including any required VPN. TLS verification remains enabled. For an internal certificate authority, configure the Python environment's trust using `SSL_CERT_FILE` with your approved CA bundle.

Snyk also needs a working route to the repositories. If GitLab is reachable only inside your network, select a template with an already configured, working GitLab Broker integration. Running the script on your VPN alone does not give Snyk cloud access to an internal GitLab instance.

## Flags and environment variables

| Environment variable | Purpose | Flag or interactive behavior |
| --- | --- | --- |
| `GITLAB_TOKEN` | Read GitLab identity, groups, and repositories | Hidden token prompt |
| `GITLAB_HOSTING` | `public` or `self-managed` | `--gitlab-hosting`; hosting menu when unset |
| `GITLAB_URL` | GitLab website base URL | `--gitlab-url`; required for self-managed hosting |
| `GITLAB_ROOT_GROUP` | Source root group ID or full path | `--root-group`; accessible-group menu when unset |
| `SNYK_TOKEN` | Authorize Snyk API operations | Hidden token prompt; unnecessary for `plan` |
| `SNYK_REGION` | `us-01`, `us-02`, `eu-01`, or `au-01` | `--region`; deployment menu when unset |
| `SNYK_TENANT_ID` | Optional Tenant UUID to restrict Group choices | `--snyk-tenant`; Tenant menu when available interactively |
| `SNYK_GROUP_ID` | Destination Snyk Group UUID | `--snyk-group`; accessible-group menu when unset |
| `SNYK_TEMPLATE_ORG_ID` | Required template Organization UUID | `--template-org`; template menu when unset |
| `SNYK_TEMPLATE_GITLAB_URL` | Known GitLab base URL of the template integration | `--template-gitlab-url`; prompt if applicable |
| `SNYK_GITLAB_TOKEN` | Optional separate credential for a new direct GitLab integration | Falls back to `GITLAB_TOKEN` |
| `MIRROR_STATE_DIR` | Persistent local checkpoints and reports | `--state-dir`; defaults to `.mirror-state` |

`--name-map` (or `MIRROR_NAME_MAP`) supplies a JSON name-mapping file. `--non-interactive` disables prompts and reports missing configuration as an error. Output, state, and name-mapping paths must resolve inside the directory from which you run the script, including when symlinks are used.

A fully configured unattended run uses:

```sh
python3 mirror.py sync --non-interactive
```

Read tokens from your environment or hidden interactive prompts. They are not written to plans, reports, or state files. In GitLab CI, store secrets as masked CI/CD variables; use protected variables where the job runs only on protected branches. A new direct Snyk integration stores its GitLab credential within Snyk so subsequent scans can access the repositories.

## Permissions and custom roles

The GitLab discovery token must read the identity, selected root, application subgroups, and private repositories. A read-only API token is suitable for discovery. The token for a direct Snyk integration must meet Snyk's integration requirements; use `SNYK_GITLAB_TOKEN` when it needs different scopes or a separate identity.

Use a Snyk personal or service-account token with access to the selected Group, template, and destination Organizations. Its role must allow:

- Reading its own identity, accessible Groups, Organizations, template settings, integrations, and integration settings.
- Creating Organizations and updating their display names and supported settings.
- Creating or cloning integrations and updating supported integration settings.
- Submitting repository imports, reading import jobs, and reading projects for verification.

An existing custom role can supply these capabilities. The script does not create or assign roles, and a role name cannot grant permissions by itself. The role must cover newly created Organizations as well as existing ones. API and role availability depend on the Snyk subscription and configuration. API permission failures are reported rather than bypassed; see [Snyk's API reference](https://apidocs.snyk.io/).

## Repeated runs and recovery

Keep the state directory between runs. It binds the GitLab instance and root group to the Snyk tenant and destination Group. Use a different state directory for another source or destination:

```sh
python3 mirror.py sync --state-dir .mirror-state/production
```

The script matches existing Organizations by saved IDs or unambiguous current/legacy application names. It updates a legacy name such as `atompro-agency` to `AtomPro Agency` instead of creating a duplicate. Ambiguous names or conflicting bindings stop the run. If a saved Organization was deleted from Snyk (the direct lookup returns not found), an interactive run asks before dropping its binding and import checkpoints from `state.json`; an unattended run stops unless you pass `--forget-deleted-orgs`. The application is then reused by name or created again from the template. A saved Organization that still exists outside the destination Group always stops the run. A previous version's checkpoint is migrated only when it belongs to public GitLab.com and the same Snyk destination.

Successful import checkpoints are skipped after checking that their Snyk projects still exist; missing projects trigger another import. Pending jobs resume. Failed, partial, and empty results remain visible and eligible for retry. The default polling window is 300 seconds with a five-second interval; adjust `--poll-timeout` and `--poll-interval` as needed. A timeout saves pending jobs for the next run.

If an import submission has an uncertain outcome, inspect the saved report and Snyk before explicitly retrying it. To refresh already successful imports as well:

```sh
python3 mirror.py sync --non-interactive --reimport
```

Repeated runs onboard new applications and repositories and reapply supported template settings. They do not automatically rediscover files in every successfully imported repository; use `--reimport` for that refresh. Existing Snyk integration and monitoring settings govern subsequent scans.

The automation does not delete Snyk Organizations or projects when GitLab content disappears. It does not edit GitLab repository content. Do not delete checkpoints as a routine retry step.

## Reports and validation

The state directory contains:

| File | Purpose |
| --- | --- |
| `plan.json` | Mapping discovered for this sync |
| `state.json` | Organization bindings and successful, pending, or uncertain import checkpoints |
| `report.json` | Organization actions, settings-copy results, and repository outcomes |
| `snyk-import-targets.json` | Repository targets in the `snyk-api-import` JSON format |

Exit code `0` means all repositories were imported or confirmed as already imported and all attempted setting writes were verified. Reported template limitations can still exist; inspect `template_limitations` and each Organization's `settings.skipped`. Exit code `2` indicates incomplete imports, including empty, partial, failed, or timed-out jobs. Exit code `1` indicates setup or execution errors, including failed setting writes or read-back checks; imports for that Organization stop. API acceptance of an import alone is not proof that projects were created.

The example repositories originally contained only README files; these may produce no scannable Snyk projects. Add real supported source/manifests and rerun. The script reports empty imports instead of inventing dependencies to produce results.

Run the offline tests from the package directory:

```sh
python3 -m unittest discover -s tests -v
```

See [VALIDATION.md](VALIDATION.md) for what was verified. The updated script has not been run against a live destination Snyk account as part of this update.

## GitLab CI automation

Copy or merge `.gitlab-ci.example.yml` into an automation repository's `.gitlab-ci.yml`. Put `mirror.py`, `setup_wizard.py`, and `template_settings.py` at the repository root. Configure all required variables above, including the source root, hosting type, Snyk Group, region, and template. If the template has a GitLab integration, supply its known base URL through `SNYK_TEMPLATE_GITLAB_URL`. For self-managed GitLab also supply `GITLAB_URL`.

The job runs from a manually started web pipeline or a pipeline schedule. Use GitLab's **Build → Pipeline schedules** to choose a frequency, branch, and time zone. No schedule has been created by this package.

One `resource_group` prevents overlapping jobs. `.mirror-state` is cached even when imports remain incomplete, and reports are saved as artifacts. Keep that cache available across runs; it is operational checkpoint storage, not a guaranteed backup. Use one source/destination pair per automation job and separate state/cache locations for additional mappings.

Use an automation repository outside the mirrored root if it should not be imported. Adapt the script paths if placing the files in a subdirectory. A self-managed GitLab job must run on a runner with the necessary network route and trusted CA configuration.

## Sources

- [Snyk's GitLab mirroring guide](https://docs.snyk.io/developer-tools/snyk-apps/tool-snyk-api-import/mirroring-gitlab-organizations-and-repos-in-snyk) describes the organization-and-import workflow.
- [GitLab direct subgroups API](https://docs.gitlab.com/api/groups/#list-subgroups) identifies the application boundary; [group project listing](https://docs.gitlab.com/api/groups/#list-projects) supports recursive discovery through `include_subgroups=true` and `with_shared=false`.
- [Snyk API reference](https://apidocs.snyk.io/) documents Organization creation, settings, integrations, and imports. The script handles supported API settings rather than promising every UI option can be cloned.
- The official tool's [GitLab group discovery](https://github.com/snyk/snyk-api-import/blob/v2.24.1/src/lib/source-handlers/gitlab/list-groups.ts) and [repository discovery](https://github.com/snyk/snyk-api-import/blob/v2.24.1/src/lib/source-handlers/gitlab/list-repos.ts) informed the application-specific traversal used here.
