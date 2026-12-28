"""
Upload data preparation utilities.

Helpers for preparing payloads to be uploaded to the Workbench API:
- ``UploadArchivePrep``: builds a ZIP archive from a source directory,
  honoring ``.gitignore`` and a set of default exclusions.
- ``cleanup_temp_path(path)``: safely removes a temp file or directory
  created during prep. Used by handlers after upload completes.
- ``prepare_scan_target(path)``: a context manager that yields a file
  path ready to upload. Wraps directory inputs into a temporary ZIP and
  cleans it up on exit; passes file inputs through unchanged.
"""

import bz2
import gzip
import logging
import lzma
import os
import shutil
import tarfile
import tempfile
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePath
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from workbench_agent.exceptions import FileSystemError, ValidationError

logger = logging.getLogger("workbench-agent")


@dataclass(frozen=True)
class FolderRule:
    """
    A folder to leave out because of where it is or what it holds, not only its name.

    ``folder``, ``beside``, ``containing`` and ``under`` accept ``*`` patterns.
    Every condition that is set must hold.
    """

    #: Folder path relative to its parent project, e.g. ``gradle/wrapper``.
    folder: str
    #: One of these files or folders is next to ``folder``.
    beside: Tuple[str, ...]
    #: Shown to the user, e.g. ``Maven output``.
    reason: str
    #: One of these files or folders is inside ``folder``.
    containing: Tuple[str, ...] = ()
    #: One of these files is in a folder above ``folder``, inside the scanned tree.
    under: Tuple[str, ...] = ()

    def matches(self, root: str, relative_dir: str) -> bool:
        """Whether ``relative_dir`` (relative to ``root``) is this folder."""
        parts = PurePath(relative_dir).parts
        folder_parts = PurePath(self.folder).parts
        tail = parts[-len(folder_parts) :]
        if len(tail) != len(folder_parts) or not all(
            fnmatchcase(part, pattern) for part, pattern in zip(tail, folder_parts)
        ):
            return False
        parents = parts[: -len(folder_parts)]
        base = os.path.join(root, *parents)
        if self.beside and not _has_any(base, self.beside):
            return False
        if self.containing and not _has_any(os.path.join(root, *parts), self.containing):
            return False
        return not self.under or any(
            _has_any(os.path.join(root, *parents[:depth]), self.under)
            for depth in range(len(parents) + 1)
        )


def _has_any(directory: str, patterns: Sequence[str]) -> bool:
    """Whether ``directory`` has an entry for one of ``patterns``."""
    for pattern in patterns:
        if "*" not in pattern:
            if os.path.exists(os.path.join(directory, pattern)):
                return True
            continue
        try:
            names = os.listdir(directory)
        except OSError:
            return False
        if any(fnmatchcase(name, pattern) for name in names):
            return True
    return False


@dataclass(frozen=True)
class SkippedFolder:
    """A folder or file left out of the source scan, relative to the scanned directory."""

    path: str
    reason: str


def folder_skip_reason(
    root: str,
    relative_dir: str,
    exclusions: Optional[Set[str]] = None,
    folder_rules: Sequence[FolderRule] = (),
    gitignore_patterns: Sequence[str] = (),
) -> Optional[str]:
    """Why a folder is left out, or ``None`` to keep it."""
    if UploadArchivePrep.should_exclude_file(relative_dir, exclusions):
        name = os.path.basename(relative_dir)
        if name == "node_modules":
            return "installed packages"
        return "default" if name in UploadArchivePrep.DEFAULT_EXCLUSIONS else "--exclude"
    for rule in folder_rules:
        if rule.matches(root, relative_dir):
            return rule.reason
    if gitignore_patterns and UploadArchivePrep._is_excluded_by_gitignore(
        relative_dir, list(gitignore_patterns), is_dir=True
    ):
        return ".gitignore"
    return None


def walk_source_tree(
    source_path: str,
    exclusions: Optional[Set[str]] = None,
    folder_rules: Sequence[FolderRule] = (),
    skipped: Optional[List[SkippedFolder]] = None,
) -> Iterator[Tuple[str, bool]]:
    """
    Walk the files of a source scan, honoring exclusions and ``.gitignore``.

    Yields ``(path relative to source_path, included)`` for every file in a
    folder that is kept. Folders left out are appended to ``skipped``.
    """
    root_path = os.path.abspath(source_path)
    patterns = UploadArchivePrep._parse_gitignore(source_path)
    for root, dirs, files in os.walk(root_path):
        rel_root = os.path.relpath(root, root_path)
        rel_root = "" if rel_root == "." else rel_root
        kept = []
        for name in dirs:
            relative_dir = os.path.join(rel_root, name)
            reason = folder_skip_reason(root_path, relative_dir, exclusions, folder_rules, patterns)
            if reason is None:
                kept.append(name)
                continue
            logger.debug("Skipped folder %s (%s)", relative_dir, reason)
            if skipped is not None:
                skipped.append(SkippedFolder(relative_dir, reason))
        dirs[:] = kept
        for name in files:
            relative_file = os.path.join(rel_root, name)
            included = not UploadArchivePrep.should_exclude_file(relative_file, exclusions)
            if included and patterns:
                included = not UploadArchivePrep._is_excluded_by_gitignore(relative_file, patterns)
            if not included:
                logger.debug("Excluded from source scan: %s", relative_file)
            yield relative_file, included


#: ``skipped`` reason of files that :func:`is_broken_archive` finds.
BROKEN_ARCHIVE = "broken archives"
_COMPRESSED: Dict[Tuple[str, ...], Callable[..., Any]] = {
    (".gz", ".tgz"): gzip.open,
    (".bz2", ".tbz2"): bz2.open,
    (".xz", ".txz"): lzma.open,
}
_TAR_SUFFIXES = (".tar", ".tgz", ".tbz2", ".txz", ".tar.gz", ".tar.bz2", ".tar.xz")
_SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"


def is_broken_archive(path: str) -> bool:
    """
    Whether a file has the name of an archive but cannot be read as one.

    Workbench stops the whole scan when it cannot extract an archive. Such files are
    common in test data.
    """
    name = path.lower()
    try:
        if name.endswith(".zip"):
            return not zipfile.is_zipfile(path)
        if name.endswith(".7z"):
            with open(path, "rb") as stream:
                return stream.read(len(_SEVEN_ZIP_MAGIC)) != _SEVEN_ZIP_MAGIC
        for suffixes, opener in _COMPRESSED.items():
            if name.endswith(suffixes):
                with opener(path, "rb") as stream:
                    while stream.read(1024 * 1024):
                        pass
        if name.endswith(_TAR_SUFFIXES):
            with tarfile.open(path) as archive:
                for _ in archive:
                    pass
        return False
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError, ValueError) as e:
        logger.debug("%s is not a readable archive: %s", path, e)
        return True


def cleanup_temp_path(path: Optional[str]) -> None:
    """
    Remove a temporary file or directory created during upload prep.

    Args:
        path: Path to a temp file or directory. Anything outside
            ``tempfile.gettempdir()`` is logged and skipped.
    """
    if not path or not os.path.exists(path):
        return

    if not path.startswith(tempfile.gettempdir()):
        logger.debug(f"Skipping cleanup of non-temp path: {path}")
        return

    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.unlink(path)
        logger.debug(f"Cleaned up temporary path: {path}")
    except OSError as e:
        logger.warning(f"Failed to clean up temporary path {path}: {e}")


@contextmanager
def prepare_scan_target(
    path: str,
    exclusions: Optional[Set[str]] = None,
    folder_rules: Sequence[FolderRule] = (),
    skipped: Optional[List[SkippedFolder]] = None,
    require_files: bool = False,
    skip_broken_archives: bool = False,
) -> Iterator[str]:
    """
    Yield a file path ready to upload as a scan target.

    If ``path`` is a directory, it is compressed into a temporary ZIP
    archive (via :class:`UploadArchivePrep`); the archive path is yielded
    and the temp directory is removed when the ``with`` block exits.
    If ``path`` is a file, it is yielded as-is with no cleanup.

    Args:
        path: Source path (directory or file) to prepare for upload.
        exclusions: Optional directory/file name patterns for the ZIP
            (defaults to :attr:`UploadArchivePrep.DEFAULT_EXCLUSIONS`).
        folder_rules: Folders to leave out by location.
        skipped: When given, folders left out are appended to it.
        require_files: Raise ``ValidationError`` when no file is left.
        skip_broken_archives: Leave out files that would make extraction fail.

    Yields:
        str: A file path safe to hand to ``ScanContentService.upload_scan_target``.
    """
    if os.path.isdir(path):
        logger.debug("Target path is a directory; creating ZIP for upload")
        print("Compressing target path...")
        archive_path = UploadArchivePrep.create_zip_archive(
            path,
            exclusions=exclusions,
            folder_rules=folder_rules,
            skipped=skipped,
            require_files=require_files,
            skip_broken_archives=skip_broken_archives,
        )
        temp_dir = os.path.dirname(archive_path)
        print("✓ Archived target path")
        try:
            yield archive_path
        finally:
            cleanup_temp_path(temp_dir)
    else:
        logger.debug("Target path is a file; skipped archiving")
        yield path


def _no_files_message(source_path: str, skipped: Sequence[SkippedFolder]) -> str:
    message = f"No source files were left to scan in {source_path}."
    if skipped:
        shown = ", ".join(f"{s.path} ({s.reason})" for s in skipped[:5])
        more = f" and {len(skipped) - 5} more" if len(skipped) > 5 else ""
        message += f" Skipped folders: {shown}{more}."
    return message + " Check --path, --exclude and .gitignore."


class UploadArchivePrep:
    """
    Handles creation of ZIP archive for upload to Workbench.
    """

    # Default exclusions for cleaner archives
    DEFAULT_EXCLUSIONS: Set[str] = {
        ".git",
        ".svn",
        ".hg",  # Version control
        ".DS_Store",
        "Thumbs.db",  # OS files
        "__pycache__",
        "*.pyc",  # Python cache
        "node_modules",  # Node.js
        ".vscode",
        ".idea",  # IDE files
        "*.tmp",
        "*.temp",  # Temporary files
    }

    @staticmethod
    def should_exclude_file(file_path: str, exclusions: Optional[Set[str]] = None) -> bool:
        """
        Determines if a file should be excluded from the archive.

        Args:
            file_path: Path relative to the scanned directory. Folders above
                that directory must not decide what is excluded.
            exclusions: Set of patterns to exclude (uses defaults if None)

        Returns:
            bool: True if file should be excluded
        """
        if exclusions is None:
            exclusions = UploadArchivePrep.DEFAULT_EXCLUSIONS

        path_obj = Path(file_path)

        # Check if any part of the path matches exclusions
        for part in path_obj.parts:
            if part in exclusions:
                return True

        # Check filename patterns (basic wildcard support)
        filename = path_obj.name
        return any(
            pattern.startswith("*") and filename.endswith(pattern[1:]) for pattern in exclusions
        )

    @staticmethod
    def validate_file_for_archive(file_path: str) -> bool:
        """
        Validates if a file can be safely added to an archive.

        Args:
            file_path: Path to the file to validate

        Returns:
            bool: True if file is safe to archive
        """
        try:
            # Check if it's a file (not broken symlink, device file, etc.)
            if not os.path.isfile(file_path):
                return False

            # Check if file is readable
            if not os.access(file_path, os.R_OK):
                return False

            # Basic size check (skip empty files that might be problematic)
            try:
                stat_info = os.stat(file_path)
                # Allow empty files, but not special files with zero size
                if stat_info.st_size == 0 and not os.path.isfile(file_path):
                    return False
            except OSError:
                return False

            return True

        except Exception as e:
            logger.debug(f"File validation failed for {file_path}: {e}")
            return False

    @staticmethod
    def create_zip_archive(
        source_path: str,
        exclusions: Optional[Set[str]] = None,
        archive_name: Optional[str] = None,
        folder_rules: Sequence[FolderRule] = (),
        skipped: Optional[List[SkippedFolder]] = None,
        require_files: bool = False,
        skip_broken_archives: bool = False,
    ) -> str:
        """
        Creates a ZIP archive from a directory for upload to Workbench.
        Respects .gitignore patterns and excludes common development files.

        Args:
            source_path: Path to the directory to archive
            exclusions: Set of patterns to exclude (uses defaults if None)
            archive_name: Custom archive name (auto-generated if None)
            folder_rules: Folders to leave out by location
            skipped: When given, folders left out are appended to it
            require_files: Raise ``ValidationError`` when no file is left
            skip_broken_archives: Leave out files that would make extraction fail

        Returns:
            str: Path to the created archive

        Raises:
            FileSystemError: If archive creation fails
            ValidationError: If ``require_files`` is set and no file is left
        """
        if not os.path.isdir(source_path):
            raise FileSystemError(f"Source path is not a directory: {source_path}")

        temp_dir: Optional[str] = None
        try:
            # Create temporary directory for the archive
            temp_dir = tempfile.mkdtemp(prefix="workbench_upload_")

            # Generate archive name if not provided
            if archive_name is None:
                source_basename = os.path.basename(os.path.abspath(source_path))
                archive_name = f"{source_basename}_upload.zip"
            elif not archive_name.endswith(".zip"):
                archive_name = f"{archive_name}.zip"

            archive_path = os.path.join(temp_dir, archive_name)

            logger.debug(f"Creating ZIP archive: {archive_path}")
            logger.debug(f"Source directory: {source_path}")

            files_added = 0
            files_excluded = 0
            skipped_folders: List[SkippedFolder] = []

            with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zipf:
                abs_path = os.path.abspath(source_path)
                logger.debug("Creating ZIP (respecting .gitignore)...")

                for rel_file_path, included in walk_source_tree(
                    abs_path, exclusions, folder_rules, skipped_folders
                ):
                    if not included:
                        files_excluded += 1
                        continue
                    file_path = os.path.join(abs_path, rel_file_path)

                    if not UploadArchivePrep.validate_file_for_archive(file_path):
                        files_excluded += 1
                        logger.warning(
                            f"Skipped invalid file: {rel_file_path} "
                            f"(type: {UploadArchivePrep._get_file_type_description(file_path)})"
                        )
                        continue

                    if skip_broken_archives and is_broken_archive(file_path):
                        skipped_folders.append(SkippedFolder(rel_file_path, BROKEN_ARCHIVE))
                        continue

                    try:
                        zipf.write(file_path, rel_file_path)
                        files_added += 1

                        if files_added % 100 == 0:  # Progress logging
                            logger.debug(f"Archived {files_added} files...")

                    except Exception as e:
                        files_excluded += 1
                        logger.warning(f"Failed to archive {rel_file_path}: {e}")

                files_excluded += len(skipped_folders)
                logger.debug("%d files archived, %d excluded", files_added, files_excluded)

            if skipped is not None:
                skipped.extend(skipped_folders)
            if require_files and files_added == 0:
                raise ValidationError(_no_files_message(source_path, skipped_folders))

            # Verify the archive was created successfully
            if not os.path.exists(archive_path) or os.path.getsize(archive_path) == 0:
                raise FileSystemError("Archive creation failed - file is missing or empty")

            archive_size_mb = os.path.getsize(archive_path) / (1024 * 1024)
            logger.info(f"Archive created successfully: {archive_path}")
            logger.info(f"Archive size: {archive_size_mb:.1f}MB")
            logger.info(f"Files added: {files_added}, Files excluded: {files_excluded}")

            return archive_path

        except (KeyboardInterrupt, ValidationError):
            cleanup_temp_path(temp_dir)
            raise
        except Exception as e:
            logger.error(
                f"Failed to create archive for {source_path}: {e}",
                exc_info=True,
            )
            # Clean up on failure
            cleanup_temp_path(temp_dir)
            raise FileSystemError(f"Archive creation failed: {e}") from e

    @staticmethod
    def _parse_gitignore(directory_path: str) -> List[str]:
        """
        Parses .gitignore file and returns list of patterns.

        Args:
            directory_path: Path to directory containing .gitignore

        Returns:
            List[str]: List of gitignore patterns
        """
        gitignore_path = os.path.join(directory_path, ".gitignore")
        patterns: List[str] = []

        if not os.path.exists(gitignore_path):
            return patterns

        try:
            with open(gitignore_path, "r", encoding="utf-8") as f:
                for raw_line in f:
                    line = raw_line.strip()
                    # Skip empty lines and comments
                    if line and not line.startswith("#"):
                        patterns.append(line)
            logger.debug(f"Parsed {len(patterns)} patterns from .gitignore")
        except (OSError, UnicodeDecodeError) as e:
            logger.warning(f"Could not read .gitignore file: {e}")

        return patterns

    @staticmethod
    def _get_file_type_description(file_path: str) -> str:
        """
        Gets a description of the file type for logging purposes.

        Args:
            file_path: Path to the file

        Returns:
            str: Description of file type
        """
        try:
            if os.path.islink(file_path):
                target = os.path.realpath(file_path)
                if os.path.exists(target):
                    return f"symlink -> {target}"
                else:
                    return "broken symlink"
            elif os.path.isdir(file_path):
                return "directory"
            elif os.path.isfile(file_path):
                return "regular file"
            else:
                return "special file"
        except OSError:
            return "unknown"

    @staticmethod
    def _is_excluded_by_gitignore(
        path: str, gitignore_patterns: List[str], is_dir: bool = False
    ) -> bool:
        """
        Checks if a path should be excluded based on gitignore.

        Args:
            path: Relative path from project root
            gitignore_patterns: List of patterns from .gitignore
            is_dir: Whether the path is a directory

        Returns:
            bool: True if the path should be excluded
        """
        if not gitignore_patterns:
            return False

        # Normalize path (replace backslashes with forward slashes)
        path = path.replace(os.sep, "/")
        basename = os.path.basename(path)

        # For directories, we'll check with and without trailing slash
        if is_dir and not path.endswith("/"):
            dir_path = path + "/"
        else:
            dir_path = path

        excluded = False
        for raw_pattern in gitignore_patterns:
            pattern = raw_pattern.replace(os.sep, "/")

            # An exception brings back what an earlier pattern left out. As in
            # git, it has no effect inside a folder that is itself left out.
            if pattern.startswith("!"):
                if excluded and UploadArchivePrep._matches_gitignore_exception(
                    path, pattern[1:], is_dir
                ):
                    excluded = False
                continue

            # Case 1: Direct matches
            if path == pattern or (is_dir and dir_path == pattern):
                excluded = True

            # Case 2: Pattern without leading slash (matches anywhere)
            elif not pattern.startswith("/") and (
                basename == pattern
                or path.endswith("/" + pattern)
                or (is_dir and pattern.endswith("/") and dir_path.endswith("/" + pattern))
            ):
                excluded = True

            # Case 3: Pattern with leading slash (matches from root)
            elif pattern.startswith("/") and (
                path == pattern[1:] or (is_dir and dir_path == pattern[1:])
            ):
                excluded = True

            # Case 4: Wildcard patterns (*.xyz)
            elif pattern.startswith("*.") and basename.endswith(pattern[1:]):
                excluded = True

        return excluded

    @staticmethod
    def _matches_gitignore_exception(path: str, pattern: str, is_dir: bool) -> bool:
        """Whether a ``!pattern`` names ``path``, with ``*``, ``?`` and ``**``."""
        if pattern.endswith("/") and not is_dir:
            return False
        anchored = "/" in pattern.rstrip("/")
        parts = pattern.strip("/").split("/")
        if not anchored:
            return fnmatchcase(path.rsplit("/", 1)[-1], parts[0])
        return UploadArchivePrep._match_parts(path.split("/"), parts)

    @staticmethod
    def _match_parts(path: List[str], pattern: List[str]) -> bool:
        if not pattern:
            return not path
        if pattern[0] == "**":
            return any(
                UploadArchivePrep._match_parts(path[i:], pattern[1:]) for i in range(len(path) + 1)
            )
        return (
            bool(path)
            and fnmatchcase(path[0], pattern[0])
            and UploadArchivePrep._match_parts(path[1:], pattern[1:])
        )
