"""Read daemon status for the network namespace tests."""

import json
import socket
import sys
from urllib.parse import urlsplit


def query(path, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ctl:
        ctl.settimeout(1)
        ctl.connect(str(path))
        ctl.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
        with ctl.makefile("rb") as response:
            line = response.readline((1 << 20) + 1)
        if not line.endswith(b"\n"):
            raise OSError("incomplete or oversized UAPI response")
        return json.loads(line)[request + "Response"]


def candidate(peer):
    return urlsplit("//" + peer["selected_candidate"])


def main(path, operation, *args):
    if operation == "links":
        print(len(query(path, "GetLinks")))
    elif operation == "routes":
        print(query(path, "GetStats")["mesh"]["routes"])
    elif operation == "connected":
        print(query(path, "GetStats")["fullmesh"]["connected"])
    elif operation == "peer":
        name, *fields = args
        peers = query(path, "GetFullMeshPeers")["peers"]
        for peer in peers:
            if peer["peer_name"] == name and peer["state"] == "Connected":
                print(*(candidate(peer).hostname if f == "selected_ip" else peer[f] for f in fields))
                return
        sys.exit(1)
    else:
        sys.exit(f"unknown UAPI query {operation}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except OSError:
        # Polls may start before the daemon binds its socket.
        sys.exit(1)
