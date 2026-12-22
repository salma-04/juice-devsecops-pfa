#!/usr/bin/env bash
# Affiche l'empreinte (digest) de chaque image utilisée ; à recopier dans le workflow, le Dockerfile et compose.yml.
set -euo pipefail
for img in ghcr.io/gitleaks/gitleaks:v8.30.1 aquasec/trivy:0.77.0 anchore/syft:v1.58.0 \
  hadolint/hadolint:v2.17.0 ghcr.io/zaproxy/zaproxy:stable python:3.13-alpine postgres:17-alpine; do
  docker pull -q "$img" >/dev/null
  echo "$img -> $(docker inspect --format '{{index .RepoDigests 0}}' "$img")"
done
