#!/bin/bash
# SPDX-FileCopyrightText: © 2026 Peter Lemenkov and the SeerODBC contributors
# SPDX-License-Identifier: CC0-1.0
#
# Build the tree the way Fedora does, in a Fedora container (#445):
#   1. compile with the distribution's %{optflags} / %{build_ldflags} and
#      -Dwerror=true, then run the unit tests;
#   2. rpmbuild the in-tree spec from a tarball of this tree, laid out like
#      the GitHub tag archive the spec's Source: points at.
# -Werror goes through meson's werror option, not CFLAGS: CFLAGS also reach
# meson's configure probes, and a probe failing on an unrelated warning
# silently changes its answer (#443).
#
# Usage: fedora-rpm.sh [--no-werror]   (run from the source root)
set -euo pipefail

werror=true
[[ ${1:-} == --no-werror ]] && werror=false

version=$(sed -n "s/^ *version *: *'\([^']*\)'.*/\1/p" meson.build | head -1)
[[ -n $version ]] || { echo "no version in meson.build" >&2; exit 1; }

echo "::group::Build with Fedora's flags (werror=$werror)"
CFLAGS="$(rpm --eval '%{optflags}')" LDFLAGS="$(rpm --eval '%{build_ldflags}')" \
  meson setup build-fedora --buildtype=plain -Dwerror="$werror"
meson compile -C build-fedora
meson test -C build-fedora --print-errorlogs
echo "::endgroup::"

echo "::group::rpmbuild the spec"
top=$(mktemp -d)
mkdir -p "$top/SOURCES"
# The GitHub archive of a tag unpacks to <repo>-<version>/.
git archive --format=tar.gz --prefix="SeerODBC-$version/" \
  -o "$top/SOURCES/seerodbc-$version.tar.gz" HEAD
rpmbuild -ba --define "_topdir $top" packaging/seerodbc.spec
echo "::endgroup::"
find "$top/RPMS" "$top/SRPMS" -name '*.rpm' -print
