#!/usr/bin/env bash
# Installs the scanners for the GitHub action, each in one fixed version. When that fails the check still runs, and says what was not checked.
set -uo pipefail
if ! command -v semgrep >/dev/null; then
  pipx install semgrep==1.190.0 || echo "::warning::Semgrep could not be installed, so the project's own code is not checked."
fi
if ! command -v trivy >/dev/null; then
  version=0.77.0
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=Linux-64bit sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
    Linux-aarch64) name=Linux-ARM64 sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;;
    Darwin-x86_64) name=macOS-64bit sum=80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7 ;;
    Darwin-arm64) name=macOS-ARM64 sum=83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5 ;;
    *) echo "::warning::Trivy is not installed on this kind of machine, so settings such as Dockerfiles are not checked."; exit 0 ;;
  esac
  dir="$(mktemp -d)"
  if curl -fsSL --retry 3 -o "$dir/trivy.tar.gz" "https://github.com/aquasecurity/trivy/releases/download/v$version/trivy_${version}_$name.tar.gz" \
    && echo "$sum  $dir/trivy.tar.gz" | shasum -a 256 -c - >/dev/null \
    && tar -xzf "$dir/trivy.tar.gz" -C "$dir" trivy; then
    rm "$dir/trivy.tar.gz"
    echo "$dir" >> "$GITHUB_PATH"
  else
    echo "::warning::Trivy could not be downloaded or was not the expected file, so settings such as Dockerfiles are not checked."
  fi
fi
exit 0
