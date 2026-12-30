# WPA Handshake Debugger (Python)

Finds 4-way handshake frames in a capture, groups them by AP and client, and reports
where each handshake stopped with a likely cause.

    pip install -r requirements.txt
    python handshake.py capture.pcap

Tests: `pytest`

Limits: judges by which messages appear; it does not verify MICs or track replay
counters, so repeated attempts by one client are merged. Causes are hints, not proof.
