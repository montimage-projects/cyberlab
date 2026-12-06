#!/bin/bash
# INERT web-shell stand-in (T1505.003). It NEVER executes anything. Whatever is passed in ?cmd=
# (or a POST body) it returns one fixed canned string, so a detection rule can test the web-shell
# request pattern (the cmd= parameter, the response body) with zero command execution.
echo "Content-Type: text/plain"
echo ""
echo "uid=0(root) gid=0(root) groups=0(root)"
