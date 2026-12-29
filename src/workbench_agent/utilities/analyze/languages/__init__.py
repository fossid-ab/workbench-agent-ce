"""Language rules for the ``analyze`` command.

A build tool plugin (``ecosystems/``) says how dependencies are resolved. A
language says what its source tree looks like, whichever build tool is used:
which folders and files are output or installed packages, and whether its
imports can be searched. All languages apply to every run, so mixed and
``--buildless`` projects are covered.

To add a language, add its module here and its name to ``LANGUAGES``.
"""

from typing import Set, Tuple

from workbench_agent.utilities.analyze.languages.c_cpp import C_CPP
from workbench_agent.utilities.analyze.languages.dotnet import DOTNET
from workbench_agent.utilities.analyze.languages.go import GO
from workbench_agent.utilities.analyze.languages.java import JAVA
from workbench_agent.utilities.analyze.languages.javascript import JAVASCRIPT
from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.analyze.languages.php import PHP
from workbench_agent.utilities.analyze.languages.python import PYTHON
from workbench_agent.utilities.analyze.languages.ruby import RUBY
from workbench_agent.utilities.analyze.languages.rust import RUST
from workbench_agent.utilities.upload_data_prep import FolderRule

LANGUAGES: Tuple[Language, ...] = (
    JAVA,
    JAVASCRIPT,
    PYTHON,
    GO,
    RUST,
    DOTNET,
    C_CPP,
    PHP,
    RUBY,
)


def all_folder_rules() -> Tuple[FolderRule, ...]:
    """Folders every source scan of a project tree leaves out."""
    return tuple(rule for language in LANGUAGES for rule in language.folder_rules)


def all_file_patterns() -> Set[str]:
    """Files every source scan of a project tree leaves out."""
    return {pattern for language in LANGUAGES for pattern in language.file_patterns}


def import_search_languages() -> Tuple[Language, ...]:
    """Languages whose imports can be searched."""
    return tuple(language for language in LANGUAGES if language.imports)
