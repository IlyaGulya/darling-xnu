#!/usr/bin/env bash
# Runtime smoke for dar-q95.29.1: single-entry getattrlist/fgetattrlist/
# getattrlistat share the packer for name+objtype, and getattrlistbulk can
# report ATTR_CMN_ERROR records through the same packer.
# dar-q95.29.2 (genuine Ruby 3.4.8 ext/Setup glob ENOTDIR): getattrlist also
# resolves the object before packing, so missing objects, non-directory path
# components and bad descriptors fail with ENOENT/ENOTDIR/EBADF even for
# ATTR_CMN_NAME-only requests. Ruby's Dir.glob depends on that contract to
# reject fabricated trailing paths.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/guest-verdict-test-lib.sh"

guest_verdict_run_c \
	getattrlist_shared_packer \
	"$here/getattrlist_shared_packer_test.c" \
	GETATTRLIST_SHARED_PACKER_OK \
	"${GETATTRLIST_PACKER_TIMEOUT:-60}"
