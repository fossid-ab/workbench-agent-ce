"""Handler for the ``import-sbom`` command."""

import argparse
import logging
import os
from typing import TYPE_CHECKING, Any, Dict, Tuple

from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.import_file import SBOM, import_file
from workbench_agent.utilities.post_import_summary import print_import_summary
from workbench_agent.utilities.pre_flight_checks import REPORT_IMPORT
from workbench_agent.utilities.prepare_scan import prepare_scan
from workbench_agent.utilities.sbom_validator import SBOMValidator
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.upload_data_prep import cleanup_temp_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def _validate_sbom_file(file_path: str) -> Tuple[str, str, Dict, Any]:
    """
    Validates SBOM file and returns format information and parsed document.

    Args:
        file_path: Path to the SBOM file to validate

    Returns:
        tuple[str, str, Dict, Any]: (format, version, metadata,
            parsed_document)

    Raises:
        ValidationError: If SBOM validation fails
        FileSystemError: If file doesn't exist or can't be read
        Exception: If an unexpected error occurs
    """
    try:
        (
            sbom_format,
            version,
            metadata,
            parsed_document,
        ) = SBOMValidator.validate_sbom_file(file_path)
        logger.debug(f"SBOM validation successful: {sbom_format} v{version}")
        return sbom_format, version, metadata, parsed_document
    except Exception as e:
        logger.error(f"SBOM validation failed for '{file_path}': {e}")
        raise


def _prepare_sbom_for_upload(
    file_path: str,
    sbom_format: str,
    parsed_document: Any,
    workbench_version: str = "",
) -> Tuple[str, bool]:
    """
    Prepares SBOM file for upload, converting format if needed.

    Args:
        file_path: Original file path
        sbom_format: Detected SBOM format
        parsed_document: Parsed document from validation
        workbench_version: Connected Workbench version for SPDX JSON gating

    Returns:
        tuple[str, bool]: (upload_path, temp_file_created)

    Raises:
        ValidationError: If preparation/conversion fails
        Exception: If an unexpected error occurs
    """
    try:
        upload_path = SBOMValidator.prepare_sbom_for_upload(
            file_path,
            sbom_format,
            parsed_document,
            workbench_version,
        )
        temp_file_created = upload_path != file_path
        logger.debug(
            f"SBOM preparation successful: upload_path={upload_path}, "
            f"converted={temp_file_created}"
        )
        return upload_path, temp_file_created
    except Exception as e:
        logger.error(f"SBOM preparation failed for '{file_path}': {e}")
        raise


def _print_validation_summary(sbom_format: str, version: str, metadata: Dict):
    """Prints a summary of the SBOM validation results."""
    print("SBOM validation successful:")
    print(f"  Format: {sbom_format.upper()}")
    print(f"  Version: {version}")
    if sbom_format == "cyclonedx":
        print(f"  Components: {metadata.get('components_count', 'Unknown')}")
        if metadata.get("serial_number"):
            print(f"  Serial Number: {metadata['serial_number']}")
    elif sbom_format == "spdx":
        print(f"  Document Name: {metadata.get('name', 'Unknown')}")
        print(f"  Packages: {metadata.get('packages_count', 'Unknown')}")
        print(f"  Files: {metadata.get('files_count', 'Unknown')}")


@handler_error_wrapper
def handle_import_sbom(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """
    Import the CycloneDX or SPDX file in ``--path`` into a scan.

    The file is validated before Workbench is changed. SPDX JSON is converted to
    RDF for Workbench versions before 2025.2.0.
    """
    print_section(f"Running {params.command.upper()} Command")

    print_section("Validating SBOM File")
    sbom_format, version, metadata, parsed_document = _validate_sbom_file(params.path)
    _print_validation_summary(sbom_format, version, metadata)

    print_section("Preparing SBOM for Upload")
    upload_path, converted = _prepare_sbom_for_upload(
        params.path, sbom_format, parsed_document, client.get_workbench_version()
    )
    try:
        if converted:
            print(f"  Converted for upload: {os.path.basename(upload_path)}")
        else:
            print("  Using original file format")

        scan = prepare_scan(client, params, [REPORT_IMPORT], import_from_report=True)
        print_section("Importing SBOM")
        import_file(client, params, scan.scan_code, SBOM, upload_path)
    finally:
        if converted:
            cleanup_temp_path(upload_path)

    print_import_summary(
        client,
        params,
        scan.scan_code,
        True,
        show_summary=getattr(params, "show_summary", False),
    )
    return True
