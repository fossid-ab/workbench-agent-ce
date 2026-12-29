"""Ruby."""

import os

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

RUBY = Language(
    name="ruby",
    label="Ruby",
    manifests=("Gemfile", "Gemfile.lock"),
    folder_rules=(
        FolderRule(os.path.join("vendor", "bundle"), ("Gemfile",), "installed packages"),
    ),
    purl_type="gem",
)
