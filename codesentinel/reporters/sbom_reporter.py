from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from codesentinel.models.report import Report
from codesentinel.reporters.base import BaseReporter


ECOSYSTEM_PURL = {
    "PyPI": "pypi",
    "npm": "npm",
    "crates.io": "cargo",
    "Go": "golang",
    "RubyGems": "gem",
    "Maven": "maven",
    "NuGet": "nuget",
}


class SbomReporter(BaseReporter):
    def generate(self) -> Path:
        output = self.output_dir / "sbom.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        doc = self.to_cyclonedx()
        with output.open("w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        return output

    def to_cyclonedx(self) -> dict:
        components: list[dict] = []
        seen: set[str] = set()

        for dep in self.report.dependencies:
            name = dep.get("name", "")
            version = dep.get("version", "0.0.0")
            source = dep.get("source", "")
            ecosystem = dep.get("ecosystem", "")

            purl_ecosystem = ECOSYSTEM_PURL.get(ecosystem, ecosystem.lower())
            purl = f"pkg:{purl_ecosystem}/{name}@{version}"

            if purl in seen:
                continue
            seen.add(purl)

            component = {
                "type": "library",
                "name": name,
                "version": version,
                "purl": purl,
                "bom-ref": purl,
                "evidence": {
                    "identity": {
                        "field": "purl",
                        "confidence": 1.0,
                        "methods": [{"technique": "manifest-analysis", "value": f"found in {source}"}],
                    }
                },
                "properties": [
                    {"name": "codesentinel:source", "value": source},
                ],
            }

            properties = []
            if dep.get("vulnerable"):
                properties.append({"name": "codesentinel:vulnerable", "value": "true"})
                component["properties"] = properties

            components.append(component)

        return {
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{self.report.summary.scan_id}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"name": "CodeSentinel", "version": "1.0.0"}],
                "component": {
                    "type": "application",
                    "name": Path(self.output_dir).parent.name or "unknown",
                },
            },
            "components": components,
        }

    def to_spdx(self) -> dict:
        packages: list[dict] = []
        seen: set[str] = set()

        for dep in self.report.dependencies:
            name = dep.get("name", "")
            version = dep.get("version", "0.0.0")
            source = dep.get("source", "")
            ecosystem = dep.get("ecosystem", "")

            purl_ecosystem = ECOSYSTEM_PURL.get(ecosystem, ecosystem.lower())
            spdx_id = f"SPDXRef-{name}-{version}"

            if spdx_id in seen:
                continue
            seen.add(spdx_id)

            pkg = {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": version,
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:{purl_ecosystem}/{name}@{version}",
                    }
                ],
            }
            packages.append(pkg)

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{Path(self.output_dir).parent.name}-sbom",
            "creationInfo": {
                "created": datetime.now(timezone.utc).isoformat(),
                "creators": ["Tool: CodeSentinel-1.0.0"],
            },
            "packages": packages,
        }
