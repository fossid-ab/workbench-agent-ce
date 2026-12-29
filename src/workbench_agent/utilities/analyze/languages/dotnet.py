""".NET."""

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

_DOTNET_PROJECTS = ("*.csproj", "*.vbproj", "*.fsproj")


DOTNET = Language(
    name="dotnet",
    label=".NET",
    manifests=(*_DOTNET_PROJECTS, "packages.config", "packages.lock.json"),
    folder_rules=(
        FolderRule("bin", _DOTNET_PROJECTS, ".NET output"),
        FolderRule("obj", _DOTNET_PROJECTS, ".NET output"),
        FolderRule("packages", ("*.sln", "*.slnx"), "installed packages", containing=("*.*",)),
    ),
    purl_type="nuget",
)
