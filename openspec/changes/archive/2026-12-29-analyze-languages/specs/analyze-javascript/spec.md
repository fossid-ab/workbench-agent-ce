# analyze-javascript Specification

## Purpose
Define what `analyze` does for JavaScript and TypeScript. The Knowledge Base resolves their manifests, so there is no build tool capability for them.

## ADDED Requirements

### Requirement: Installed JavaScript packages
`node_modules` SHALL be left out everywhere, `bower_components` beside `bower.json`, and `.yarn/cache` beside `yarn.lock`. A `node_modules` folder without a `package.json` beside it MUST be a coverage gap, unless Toolbox read the packages in it.

#### Scenario: Committed without a manifest
- **WHEN** `tools/node_modules` has no `package.json` beside it and Toolbox did not read it
- **THEN** it is listed as a gap

### Requirement: Reading installed JavaScript packages
When no `node_modules` folder in the project has a `package.json` next to it, and the run reads npm manifests, `analyze` SHALL have Toolbox read the installed packages, unless the FDA settings turn that off.

#### Scenario: Committed without a manifest
- **WHEN** `tools/node_modules` is the only such folder and has no `package.json` next to it
- **THEN** its packages are in the dependency list with their installed versions

#### Scenario: Committed next to a normal project
- **WHEN** `tools/node_modules` has no `package.json` next to it and `web/node_modules` has one
- **THEN** the packages are not read, and `tools/node_modules` is listed as a gap

### Requirement: JavaScript output
`.next` and `.nuxt` SHALL be left out beside `package.json`. `dist`, `build` and `out` MUST be scanned unless `.gitignore` or `--exclude` names them, because they can be the files of a copied library.

#### Scenario: Copied library
- **WHEN** `vendor/jquery/package.json` and `vendor/jquery/dist/jquery.js` are in the tree
- **THEN** `jquery.js` is scanned
