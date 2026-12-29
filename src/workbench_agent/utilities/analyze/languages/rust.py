"""Rust."""

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

RUST = Language(
    name="rust",
    label="Rust",
    manifests=("Cargo.toml", "Cargo.lock"),
    folder_rules=(FolderRule("target", ("Cargo.toml",), "Cargo output"),),
    purl_type="cargo",
)
