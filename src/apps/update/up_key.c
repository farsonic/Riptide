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

#ifdef UP_TEST_KEY
/* tests only (rtupdate-testkey, never packaged): RFC 8032 7.1 test 1's
 * key, whose private half is published in the RFC */
const u8 up_release_key[32] = {
	0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
	0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
};
#else
const u8 up_release_key[32] = {
	0
};
#endif
