/*
 * Riptide - the public half of the release signing key (Ed25519).
 *
 * tools/sign-release.sh newkey makes a key pair outside the repository
 * and prints the line to put here; the private half never comes near
 * GitHub. All zero: no key yet, and rtupdate refuses to install (it
 * says so) unless told NOSIG.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "update.h"

const u8 up_release_key[32] = {
	0
};
