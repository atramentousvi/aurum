#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Writes the latest review's verdict, counts and every check that did not
# pass to the GitHub job summary (or to standard output outside CI).
#
# Usage: ci/review-summary.sh [RESULTS_DIR]   (default: review-results)

set -euo pipefail

results="${1:-review-results}"
out="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

report="$(ls -1d "$results"/Aurum_Review_*/ 2>/dev/null | sort | tail -n 1 || true)"
if [ -z "$report" ] || [ ! -f "$report/report.md" ]; then
    echo "### Aurum review: no report was written (the review could not start)" >> "$out"
    exit 0
fi

{
    echo "### Aurum review ($(uname -s))"
    echo
    # The verdict, the counts table and the "Not passed" section.
    sed -n '/^\*\*/p' "$report/report.md"
    echo
    sed -n '/^| Status | Count |/,/^$/p' "$report/report.md"
    sed -n '/^## Not passed/,/^## Every check/p' "$report/report.md" | sed '$d'
} >> "$out"
