; SPDX-License-Identifier: GPL-3.0-or-later
; ---------------------------------------------------------------------------
; M0(a) UCI socket spike configuration.
; Edit these three values, then `make` again.
;
; The default connects to example.com:80 and issues a small HTTP/1.0 GET so
; the spike proves DNS, TCP connect, socket write, multi-chunk socket read,
; and close.  For an SSH-banner smoke test set UCI_PORT to 22 and the request
; path to something that makes the server send its banner (the banner arrives
; immediately after OPEN_TCP, before any client data; the GET would simply
; produce a protocol error line after the banner).
; ---------------------------------------------------------------------------
.define UCI_HOST "example.com"
.define UCI_PORT 80
.define UCI_REQUEST_PATH "/"
