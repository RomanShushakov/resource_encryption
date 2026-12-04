#!/usr/bin/env python3

"""Generate third-party license notices for the resource encryption SDK."""

import json
import subprocess
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent

PACKAGE_DIR = ROOT_DIR / "npm_pkg"

OUTPUT_FILE = ROOT_DIR / "THIRD_PARTY_LICENSES.txt"
PACKAGE_OUTPUT_FILE = PACKAGE_DIR / "THIRD_PARTY_LICENSES.txt"

TARGET = "wasm32-unknown-unknown"

SEPARATOR = "=" * 80


def load_packages():
    """Load the target-filtered Cargo dependency inventory."""

    result = subprocess.run(
        [
            "cargo",
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            TARGET,
        ],
        cwd=ROOT_DIR,
        check=True,
        capture_output=True,
        text=True,
    )

    metadata = json.loads(result.stdout)

    packages = [
        package
        for package in metadata["packages"]
        if package["source"] is not None
    ]

    return sorted(
        packages,
        key=lambda package: (package["name"], package["version"]),
    )


def select_license_files(package):
    """Select applicable license and copyright files."""

    directory = Path(package["manifest_path"]).parent
    license_expression = package["license"]

    files = {
        path.name.upper(): path
        for path in directory.iterdir()
        if path.is_file()
    }

    selected = []

    if license_expression in (
        "MIT OR Apache-2.0",
        "Apache-2.0 OR MIT",
        "Unlicense OR MIT",
    ):
        selected.append("LICENSE-MIT")

        selected_license = "MIT"

    elif license_expression == "MIT":
        candidates = (
            "LICENSE-MIT",
            "LICENSE",
            "LICENSE.TXT",
            "LICENSE.MD",
        )

        for candidate in candidates:
            if candidate in files:
                selected.append(candidate)
                break
        else:
            raise RuntimeError(
                "MIT license file not found for {}".format(
                    package["name"]
                )
            )

        selected_license = "MIT"

    elif license_expression == (
        "(MIT OR Apache-2.0) AND Unicode-3.0"
    ):
        selected.extend([
            "LICENSE-MIT",
            "LICENSE-UNICODE",
        ])

        selected_license = "MIT AND Unicode-3.0"

    else:
        raise RuntimeError(
            "Unsupported license for {} {}: {}".format(
                package["name"],
                package["version"],
                license_expression,
            )
        )

    # Preserve additional licensing and copyright notices.

    for name in sorted(files):
        if name.startswith((
            "NOTICE",
            "COPYRIGHT",
            "COPYING",
        )):
            selected.append(name)

        elif name in (
            "LICENSE",
            "LICENSE.TXT",
            "LICENSE.MD",
        ):
            selected.append(name)

    # Remove duplicates while preserving the original order.

    selected = list(dict.fromkeys(selected))

    for name in selected:
        if name not in files:
            raise RuntimeError(
                "Required license file missing for {}: {}".format(
                    package["name"],
                    name,
                )
            )

    return selected_license, [files[name] for name in selected]


def generate_notices(packages):
    """Generate the consolidated third-party license document."""

    sections = [
        "Resource Encryption - Third-Party Licenses",
        "",
        "This document contains license and copyright notices for",
        "third-party Rust dependencies associated with the SDK.",
        "",
        "The dependency inventory is generated from Cargo metadata",
        "using the locked dependency versions and the following target:",
        "",
        TARGET,
        "",
        "The inventory conservatively includes runtime, build and",
        "development dependencies. Not every listed dependency is",
        "necessarily incorporated into the distributed WASM binary.",
        "",
        "Where alternative licenses are available, the MIT license",
        "has been selected. Additional mandatory licenses and",
        "copyright notices are retained where applicable.",
        "",
        "Total third-party packages: {}".format(len(packages)),
        "",
    ]

    for package in packages:
        selected_license, license_files = select_license_files(package)

        sections.extend([
            SEPARATOR,
            "{} {}".format(
                package["name"],
                package["version"],
            ),
            SEPARATOR,
            "",
            "Declared license: {}".format(package["license"]),
            "Selected license: {}".format(selected_license),
            "Source: {}".format(package["source"]),
        ])

        if package.get("repository"):
            sections.append(
                "Repository: {}".format(package["repository"])
            )

        sections.append("")

        for path in license_files:
            content = path.read_text(encoding="utf-8").rstrip()

            if not content:
                raise RuntimeError(
                    "Empty license file: {}".format(path)
                )

            sections.extend([
                "--- {} ---".format(path.name),
                "",
                content,
                "",
            ])

        print(
            "{} {}: {}".format(
                package["name"],
                package["version"],
                ", ".join(path.name for path in license_files),
            )
        )

    return "\n".join(sections).rstrip() + "\n"


def main():
    """Generate repository and distribution license files."""

    if not PACKAGE_DIR.is_dir():
        raise RuntimeError("Package directory does not exist")

    packages = load_packages()
    content = generate_notices(packages)

    OUTPUT_FILE.write_text(content, encoding="utf-8")
    PACKAGE_OUTPUT_FILE.write_text(content, encoding="utf-8")

    print()
    print("Third-party packages: {}".format(len(packages)))
    print("Generated: {}".format(OUTPUT_FILE.relative_to(ROOT_DIR)))
    print("Generated: {}".format(
        PACKAGE_OUTPUT_FILE.relative_to(ROOT_DIR)
    ))


if __name__ == "__main__":
    main()
