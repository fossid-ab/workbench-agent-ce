"""PHP."""

import os

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

PHP = Language(
    name="php",
    label="PHP",
    manifests=("composer.json", "composer.lock"),
    folder_rules=(
        FolderRule(
            "vendor",
            ("composer.json",),
            "installed packages",
            containing=(os.path.join("composer", "installed.json"),),
        ),
    ),
    purl_type="composer",
)
