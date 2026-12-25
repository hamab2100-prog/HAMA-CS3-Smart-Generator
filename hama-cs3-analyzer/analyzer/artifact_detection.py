"""Artifact classification without executing or unpacking the supplied application."""
from __future__ import annotations

import zipfile
from pathlib import Path

from analyzer.universal_analysis import ArtifactDescriptor, ArtifactKind


def _zip_kind(path: Path) -> ArtifactKind:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist()[:50000])
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return ArtifactKind.UNKNOWN

    if any(name.startswith("Payload/") and name.endswith(".app/Info.plist") for name in names):
        return ArtifactKind.IOS_ARCHIVE
    if "base/manifest/AndroidManifest.xml" in names or any(
        name.startswith("base/dex/classes") and name.endswith(".dex") for name in names
    ):
        return ArtifactKind.ANDROID_AAB
    if "AndroidManifest.xml" in names:
        return ArtifactKind.ANDROID_APK
    if "toc.pb" in names and any(name.endswith(".apk") for name in names):
        return ArtifactKind.ANDROID_APKS
    if any(name.endswith(".class") for name in names):
        return ArtifactKind.JVM_ARCHIVE
    if "package.json" in names or "index.html" in names:
        return ArtifactKind.WEB_BUNDLE
    return ArtifactKind.UNKNOWN


def describe_artifact(path: Path) -> ArtifactDescriptor:
    """Classify known artifact containers; unknown inputs remain explicitly unknown."""
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Artifact does not exist: {resolved}")
    if resolved.is_dir():
        if (resolved / "package.json").is_file() or (resolved / "index.html").is_file():
            kind = ArtifactKind.WEB_BUNDLE
        else:
            source_markers = {
                ".git", "pyproject.toml", "Cargo.toml", "go.mod", "pom.xml",
                "build.gradle", "build.gradle.kts", "settings.gradle",
                "settings.gradle.kts", "Makefile", "src", "app",
            }
            kind = (
                ArtifactKind.SOURCE_TREE
                if any((resolved / marker).exists() for marker in source_markers)
                else ArtifactKind.UNKNOWN
            )
        return ArtifactDescriptor(
            path=resolved,
            kind=kind,
            media_type="inode/directory",
            metadata={"name": resolved.name},
        )
    if not resolved.is_file():
        raise ValueError("Artifact path must be a regular file or directory.")

    suffix = resolved.suffix.lower()
    if suffix == ".har":
        return ArtifactDescriptor(
            path=resolved,
            kind=ArtifactKind.NETWORK_CAPTURE,
            media_type="application/json",
            metadata={"name": resolved.name, "size_bytes": resolved.stat().st_size},
        )
    extension_kinds = {
        ".apk": ArtifactKind.ANDROID_APK,
        ".aab": ArtifactKind.ANDROID_AAB,
        ".apks": ArtifactKind.ANDROID_APKS,
        ".ipa": ArtifactKind.IOS_ARCHIVE,
        ".jar": ArtifactKind.JVM_ARCHIVE,
        ".war": ArtifactKind.JVM_ARCHIVE,
        ".ear": ArtifactKind.JVM_ARCHIVE,
        ".exe": ArtifactKind.DESKTOP_PACKAGE,
        ".msi": ArtifactKind.DESKTOP_PACKAGE,
        ".msix": ArtifactKind.DESKTOP_PACKAGE,
        ".appx": ArtifactKind.DESKTOP_PACKAGE,
        ".deb": ArtifactKind.DESKTOP_PACKAGE,
        ".rpm": ArtifactKind.DESKTOP_PACKAGE,
        ".dmg": ArtifactKind.DESKTOP_PACKAGE,
        ".appimage": ArtifactKind.DESKTOP_PACKAGE,
    }
    kind = extension_kinds.get(suffix)
    if kind in {ArtifactKind.ANDROID_APK, ArtifactKind.ANDROID_AAB,
                ArtifactKind.ANDROID_APKS, ArtifactKind.IOS_ARCHIVE,
                ArtifactKind.JVM_ARCHIVE}:
        detected = _zip_kind(resolved)
        if detected is not ArtifactKind.UNKNOWN:
            kind = detected
        elif kind is not ArtifactKind.DESKTOP_PACKAGE:
            kind = ArtifactKind.UNKNOWN
    elif suffix == ".zip":
        kind = _zip_kind(resolved)
    elif kind is None:
        kind = ArtifactKind.UNKNOWN

    return ArtifactDescriptor(
        path=resolved,
        kind=kind,
        metadata={"name": resolved.name, "size_bytes": resolved.stat().st_size},
    )
