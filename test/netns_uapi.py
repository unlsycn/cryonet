"""Read daemon status for the network namespace tests."""

import json
import socket
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


def query(path, request):
    with TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ctl:
        ctl.bind(f"{tmp}/client")
        ctl.settimeout(1)
        ctl.sendto(json.dumps(request).encode(), str(path))
        return json.loads(ctl.recv(1 << 20))[request + "Response"]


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
