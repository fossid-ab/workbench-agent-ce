"""JavaScript and TypeScript."""

import os

from workbench_agent.utilities.analyze.languages.language import InstalledPackages, Language
from workbench_agent.utilities.upload_data_prep import FolderRule

# ``dist``, ``build`` and ``out`` are kept: beside a package.json they are often
# the published files of a copied library, which nothing else would report.
JAVASCRIPT = Language(
    name="javascript",
    label="JavaScript",
    manifests=(
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bower.json",
    ),
    folder_rules=(
        FolderRule("bower_components", ("bower.json",), "installed packages"),
        FolderRule(os.path.join(".yarn", "cache"), ("yarn.lock",), "installed packages"),
        FolderRule(".next", ("package.json",), "Next.js output"),
        FolderRule(".nuxt", ("package.json",), "Nuxt output"),
    ),
    installed_packages=InstalledPackages(
        folder="node_modules",
        manifest="package.json",
        ecosystem="npm",
        setting="da_allow_node_modules_processing",
    ),
    purl_type="npm",
)
