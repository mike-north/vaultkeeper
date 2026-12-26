#!/usr/bin/env bash
# Compare the complete set of observed outcomes with the reviewed pending set.
set -euo pipefail
mode=$1
pending=$2
results=$3

awk -v mode="$mode" '
  FILENAME == ARGV[1] {
    if (NF != 2 || $1 !~ /^[a-z][a-z0-9-]*$/ || $2 !~ /^#[0-9]+$/ || ($1 in expected)) {
      print "Invalid or duplicate pending entry: " $0 > "/dev/stderr"; bad = 1; next
    }
    expected[$1] = $2; next
  }
  {
    id = $1; outcome = $2
    if (NF != 2 || (outcome != "pass" && outcome != "fail") || (id in seen)) {
      print "Invalid or duplicate result: " $0 > "/dev/stderr"; bad = 1; next
    }
    seen[id] = 1
    if (id in expected) {
      if (outcome == "pass") { print "UNEXPECTED PASS " id " " expected[id]; bad = 1 }
      else { print "PENDING " expected[id] " " id; if (mode != "--expect-red") bad = 1 }
    } else if (outcome == "fail") { print "FAIL " id; bad = 1 }
    else print "PASS " id
  }
  END {
    for (id in expected) if (!(id in seen)) { print "MISSING " id " " expected[id]; bad = 1 }
    exit bad
  }
' "$pending" "$results"
