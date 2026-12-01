# Falcon Scan in a CI/CD pipeline

Ready-to-copy templates that check your code before a release, stop the release when the check fails, and keep the report.

| Service | Template in `deploy/pipelines/` | Copy it to | Tried |
|---|---|---|---|
| GitHub Actions | `github-falcon-scan.yml` | `.github/workflows/falcon-scan.yml` | Check scripts and download tried outside GitHub; **not yet run as a copied workflow in another project** |
| Azure DevOps | `azure-falcon-scan.yml` | `azure-pipelines.yml` | **Not run in Azure DevOps** |
| GitLab CI | `gitlab-falcon-scan.yml` | `.gitlab-ci.yml` | **Not run in GitLab** |

The automated tests run each template's check commands with bash on the Panda Test projects. They cannot show that a service accepts
the YAML, so try a template in a test project before you rely on it. If you already have a pipeline, merge the jobs or stages into it.

## What each template does

1. Downloads **one exact version** of Falcon Scan (`FALCON_REF`, a full commit ID) into a temporary folder outside your project.
2. Scans your code. The default **fails on High** findings.
3. Saves a **SARIF** report, also when the release is stopped. It is kept as a pipeline artifact; GitHub and GitLab templates keep it 14 days.
4. Optionally, after release, runs **read-only** checks of your live site.

| Result | Meaning |
|---|---|
| Pass (0) | No finding at or above your level, and nothing detected as unscanned (with `none`, report only) |
| Fail (1) | A finding at or above your level, or something was not scanned |
| Fail (2) | Nothing could be scanned, or a setting is wrong. This is not a pass |

A pass does not show that the application is secure. See the user guide for what is checked.

## Settings

| Setting | Default | GitHub | Azure DevOps | GitLab |
|---|---|---|---|---|
| What to scan (folder or `.zip`) | `.` | `env.FALCON_CODE_PATH` | `codePath` | `FALCON_CODE_PATH` |
| Stop the release at | `High` | `env.FALCON_FAIL_ON` | `failOn` | `FALCON_FAIL_ON` |
| Library check (OSV.dev) | `no` | `env.FALCON_CHECK_LIBRARIES` | `checkLibraries` | `FALCON_CHECK_LIBRARIES` |
| Print findings in the log | `no` | `env.FALCON_PRINT_FINDINGS` | `printFindings` | `FALCON_PRINT_FINDINGS` |
| Live site address | empty | variable `FALCON_SITE_URL` | `siteUrl` | `FALCON_SITE_URL` |
| You may test that site | `no` | variable `FALCON_SITE_AUTHORIZED` | `siteAuthorized` | `FALCON_SITE_AUTHORIZED` |

`High`, `Medium`, `Low` or `none` are accepted for the level. With `none` the findings never stop the release.

- **Library check:** `yes` sends package names, versions and the package system to OSV.dev. Ask first if package names are confidential.
- **Reports are sensitive.** They describe weaknesses. In a **public** project, other people may read logs and download artifacts even with
  printing off. Use these templates there only if that is acceptable.
- **Live site:** set it only for a site you own or may test. It is checked only when both settings are filled in. Put your deployment job
  before it: GitHub `needs:`, an Azure stage that it depends on, or GitLab's `deploy` stage. As delivered, it does **not** wait for a
  deployment, because the template has none.
- **Penetration and signed-in tests are not in the templates.** They are started by a person in the app.
- **Pull or merge requests:** GitHub's template runs on them. In Azure Repos, add a build validation branch policy. In GitLab, add rules
  for merge request pipelines if you use them.
- **Making the check block releases:** require it in your branch protection or release approval, or make your deployment depend on it.
  A failed check that nothing depends on blocks nothing.

## Updating the scanner version

`FALCON_REF` fixes what runs, so a change in Falcon Scan cannot change your pipeline by itself. To update, review the newer version, then
replace the commit ID. The Python packages Falcon Scan installs are given as version ranges, so they can change between runs. For a
stricter setup, keep your own reviewed copy of Falcon Scan and its packages.

## Trying it with the Panda Test projects

| Project in `samples/` | Expected |
|---|---|
| `Panda Test .NET.zip` (deliberately unsafe, made-up) | The check **fails** and saves a report |
| `Panda Test Safe Web.zip` | The check **passes** and saves a report |

Set the code path to the `.zip`. In this repository, the **Pipeline template test** workflow does both on GitHub Actions, using the
template's check commands with the scanner code in the repository (it does not test the download step).
