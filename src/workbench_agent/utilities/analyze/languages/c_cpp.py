"""C and C++."""

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

# Archives and shared libraries are kept: they can be third-party binaries. So
# are CMake build trees, which can hold sources downloaded by FetchContent.
C_CPP = Language(
    name="c-cpp",
    label="C/C++",
    manifests=("conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json"),
    folder_rules=(FolderRule("CMakeFiles", (), "CMake output"),),
    file_patterns=("*.o", "*.lo"),
)
