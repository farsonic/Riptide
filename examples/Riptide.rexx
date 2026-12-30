/* Riptide.rexx - ask Riptide how things are, from ARexx.
 *
 *   rx Riptide.rexx           ; address, online, policy summary
 *   rx Riptide.rexx sessions  ; the session table too
 *
 * Needs RexxMast running (it is on a standard Workbench). Riptide's port
 * is RIPTIDE; scripts may only ask questions unless riptide.conf says
 * "arexx on". See "ARexx" in Docs/AMIGA.md.
 * SPDX-License-Identifier: GPL-2.0-only
 */
OPTIONS RESULTS
PARSE ARG what

IF ~Show('P', 'RIPTIDE') THEN DO
  SAY 'Riptide is not running.'
  EXIT 10
END
ADDRESS RIPTIDE

VERSION
SAY RESULT
GETHOSTNAME
SAY 'Host name:' RESULT
GETADDRESS
IF rc = 0 THEN SAY 'IPv4:     ' RESULT
ELSE SAY 'IPv4:      none yet'
GETADDRESS IPV6
IF rc = 0 THEN SAY 'IPv6:     ' RESULT
ONLINE
IF RESULT = 1 THEN SAY 'Online:    yes'
ELSE SAY 'Online:    no (no route off this network)'
POLICY STATUS
IF rc = 0 THEN SAY 'Firewall: ' SubWord(RESULT, 1, 5)

IF Upper(what) = 'SESSIONS' THEN DO
  'POLICY SESSIONS'
  IF rc = 0 THEN SAY RESULT
  ELSE DO
    LASTERROR
    SAY 'Sessions: ' RESULT
  END
END
EXIT 0
