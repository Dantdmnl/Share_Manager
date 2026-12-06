# Documentation website

This site is built with [Zensical](https://zensical.org/) from the Markdown in `docs/`, so the
pages also read well on GitHub. The generated `site/` folder is not committed.

## Preview locally

Use Python 3.11 or later in a separate virtual environment. From the repository root in
PowerShell:

```powershell
python -m venv .venv\docs
.venv\docs\Scripts\python.exe -m pip install -r requirements\docs.txt
.venv\docs\Scripts\zensical.exe serve
```

Open the address Zensical prints and stop it with `Ctrl+C`. To make the same strict build as CI,
run `.venv\docs\Scripts\zensical.exe build --clean --strict`.

## Publish on GitHub Pages

`.github/workflows/docs.yml` builds the site for every change to `docs/`, and publishes it from
`main` once publishing is switched on:

1. In the repository, open **Settings > Pages** and choose **GitHub Actions** as the source.
2. Under **Settings > Secrets and variables > Actions > Variables**, add `DOCS_PUBLISH_ENABLED`
   with the value `true`.
3. Run **Actions > Documentation > Run workflow** on `main`, or push a docs change.

The site is published at `https://dantdmnl.github.io/Share_Manager/`. Update `site_url` in
`zensical.toml` if the repository name changes. Pull requests only build and validate.

## Writing

- Write for the person doing the task: what they want, the steps, and how to check the result.
- Use the labels the interface shows, and give both the window and the CLI way where they differ.
- One action per numbered step. Explain what is deleted or replaced before the step that does it.
- Use example names such as `\\nas\photos` and `nas\anna`; never real servers, accounts or
  passwords.
- Screenshots go in `docs/assets/`. Use example data and capture only the relevant window.
  `.\scripts\docs-screenshots.ps1` remakes the main window (Windows 11 style light and dark,
  standard look) and the CLI menu from fictional shares in a temporary profile; nothing appears
  on screen. Add `-Only cli` for one. The Windows 11 style needs PowerShell 7.5+.
- Add a new page to `nav` in `zensical.toml`. The strict build fails on broken links and anchors.
