"""
Report type registry: scopes, async behavior, capabilities, and version gates.

Used by ReportService and other callers that need capability metadata.
"""

from typing import Any, Dict

# ``capabilities``: which optional generate parameters apply for this type.
# ``supports_cdx_content_options`` covers CycloneDX ``content_type`` and
# ``based_on``.
REPORT_DEFS: Dict[str, Dict[str, Any]] = {
    "html": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": True,
            "supports_selection_view": True,
            "supports_vex": True,
            "supports_dep_det_info": False,
            "supports_disclaimer": True,
            "supports_report_content_type": True,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "dynamic_top_matched_components": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": False,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "string_match": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": True,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "file-notices": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": False,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "component-notices": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": False,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "aggregated-notices": {
        "scopes": frozenset({"scan"}),
        "is_async": False,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": False,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "xlsx": {
        "scopes": frozenset({"scan", "project"}),
        "is_async": True,
        "capabilities": {
            "supports_selection_type": True,
            "supports_selection_view": True,
            "supports_vex": True,
            "supports_dep_det_info": True,
            "supports_disclaimer": False,
            "supports_report_content_type": True,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "spdx": {
        "scopes": frozenset({"scan", "project"}),
        "is_async": True,
        "capabilities": {
            "supports_selection_type": True,
            "supports_selection_view": True,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": True,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "spdx_lite": {
        "scopes": frozenset({"scan", "project"}),
        "is_async": True,
        "capabilities": {
            "supports_selection_type": True,
            "supports_selection_view": True,
            "supports_vex": False,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": False,
            "supports_cdx_content_options": False,
        },
    },
    "cyclone_dx": {
        "scopes": frozenset({"scan", "project"}),
        "is_async": True,
        "capabilities": {
            "supports_selection_type": False,
            "supports_selection_view": False,
            "supports_vex": True,
            "supports_dep_det_info": False,
            "supports_disclaimer": False,
            "supports_report_content_type": False,
            "supports_file_info": False,
            "supports_cdx_spec_version": True,
            "supports_cdx_content_options": True,
        },
    },
}

ASYNC_REPORT_TYPES: set[str] = {rt for rt, d in REPORT_DEFS.items() if d["is_async"]}

# Notice file reports (scan scope): map CLI name -> API check_status type
NOTICE_REPORT_TYPE_MAP: Dict[str, str] = {
    "file-notices": "NOTICE_EXTRACT_FILE",
    "component-notices": "NOTICE_EXTRACT_COMPONENT",
    "aggregated-notices": "NOTICE_EXTRACT_AGGREGATE",
}
NOTICE_REPORT_TYPES: frozenset[str] = frozenset(NOTICE_REPORT_TYPE_MAP)

# Minimum Workbench version for specific payload fields (API changelog)
# Versions use the server's full YYYY.N.P form (e.g. 2026.3.0), matching
# normalize_workbench_version().
MIN_VERSION_FOR_FIELDS: Dict[str, str] = {
    "include_dep_det_info": "2025.1.0",
    "include_vex": "2024.3.0",
    "include_file_info": "2026.3.0",
    "cdx_spec_version": "2026.3.0",
}

# Minimum Workbench version for specific report types
MIN_VERSION_FOR_REPORT_TYPES: Dict[str, str] = {
    "aggregated-notices": "2025.1.0",
}

# Workbench version from which a report type is no longer available.
# File-level notices were produced by shinobi.jar; from 2026.3.0 the toolbox
# license extractor is the default and Workbench rejects NOTICE_EXTRACT_FILE.
REMOVED_IN_VERSION_FOR_REPORT_TYPES: Dict[str, str] = {
    "file-notices": "2026.3.0",
}

# CycloneDX specification versions accepted by ``cdx_spec_version``.
# When omitted, Workbench produces 1.5 (its behaviour before 2026.3.0).
CDX_SPEC_VERSIONS: tuple[str, ...] = ("1.5", "1.6", "1.7")

# ``report_content_type`` values (xlsx and html). "abbreviated" leaves out
# file paths; it is sent as ``type`` for scan reports and as
# ``report_content_type`` for project reports.
REPORT_CONTENT_TYPES: tuple[str, ...] = ("default", "abbreviated")

# CycloneDX ``content_type`` (output format; Workbench default JSON) and
# ``based_on`` (Workbench default components; files adds file-level
# identifications).
CDX_CONTENT_TYPES: tuple[str, ...] = ("JSON", "XML")
CDX_BASED_ON: tuple[str, ...] = ("based_on_components", "based_on_files")

# File extension mapping for saving reports
EXTENSION_MAP: Dict[str, str] = {
    "xlsx": "xlsx",
    "spdx": "rdf",
    "spdx_lite": "xlsx",
    "cyclone_dx": "json",
    "html": "html",
    "dynamic_top_matched_components": "html",
    "string_match": "xlsx",
    "file-notices": "txt",
    "component-notices": "txt",
    "aggregated-notices": "xlsx",
}
