# R, renv & Shiny Config View for VS Code

Inspect `renv.lock`, `.Renviron`, `.Rprofile`, `_shiny.yml`, `_shiny.yaml` and `rsconnect.json` files in VS Code with zero network calls. R project lockfiles and environment files often hide unpinned GitHub remotes, missing package hashes, plaintext HTTP repositories, hardcoded tokens in `.Renviron`, remote `source()` calls in `.Rprofile` and debug mode in Shiny configs. This extension parses R, renv and Shiny configs statically in plain JavaScript without running R or cloud services.

![R, renv & Shiny Config View showing locked packages, repositories, hashes and hygiene findings](https://github.com/theluckystrike/zovo-r-renv-shiny-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- `renv.lock` lockfiles with R version, repository list and package provenance.
- `.Renviron` and `.Rprofile` project startup and environment files.
- `_shiny.yml`, `_shiny.yaml` and `rsconnect.json` Shiny deployment configs.

## The free part

- Summary bar: shows config format, R version, repository count, locked packages, environment entries and static hygiene findings.
- Config table: lists every parsed package, repository, environment key and Shiny setting with source, version and risk status.
- Packages view: lists locked packages with version, source, remote reference and integrity hash status.
- Repos & Env view: lists CRAN, Bioconductor or custom mirror URLs, `.Renviron` keys and `.Rprofile` options.
- Hygiene & Findings view: flags plaintext HTTP repository URLs, missing package hashes, unpinned remote packages, hardcoded secrets, remote `source()` execution, suppressed warnings and Shiny debug or CORS settings.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown provenance and hygiene audit for one R or Shiny config or a folder, compare two `renv.lock` or R config files in Markdown, or export Markdown and CSV package inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

A typical `renv.lock` spans thousands of lines of nested JSON where one unpinned GitHub package, missing hash or plaintext HTTP repository is easy to miss. A local R and Shiny inspector puts package provenance, repository posture and secret checks on one screen without starting an R session.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-r-renv-shiny-auditor/](https://vscode.zovo.one/extensions/zovo-r-renv-shiny-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Quarto QMD & Config Viewer](https://open-vsx.org/extension/zovo/zovo-quarto-qmd-viewer), [Jupyter Notebook .ipynb View](https://open-vsx.org/extension/zovo/zovo-ipynb-notebook-viewer), [Large JSON Viewer](https://open-vsx.org/extension/zovo/zovo-json-tree-viewer).
