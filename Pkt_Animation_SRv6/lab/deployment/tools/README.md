# TShark on Containerlab nodes

Both `lab/topology/SRv6_lab.yml` and `lab/topology/IPv6 only.yml` bind
`install-tshark.sh` read-only into every node and run it first in each node's
`exec` list. Deploy with your usual Containerlab command; no separate installation
step is required:

```sh
containerlab deploy -t lab/topology/SRv6_lab.yml
```

The installer verifies TShark and JSON-capable `iproute2`, or installs both OS packages
using `apk` (current Alpine-based images) or noninteractive `apt-get`. It returns
an error on installation failure; check Containerlab's exec results. New containers
need access to their configured package repositories over the management network.
No captures are started, and no routing or service configuration is changed by the
installer. Existing images are not rebuilt. A recreated container runs the installer
again; an existing installation is verified without upgrading it.

To install on an already running lab without redeploying:

```sh
.venv/bin/python lab/deployment/tools/install_running_tshark.py
# Or select the other topology:
.venv/bin/python lab/deployment/tools/install_running_tshark.py --topology 'lab/topology/IPv6 only.yml'
```

This command matches nodes by Containerlab labels, installs on at most three nodes
at once, checks `ip -j link show` and `tshark --version`, and saves per-node results under
`data/tshark-installations/`. It exits nonzero if any node is missing, ambiguous,
or fails installation. Use the same Docker permissions you normally use for the lab.

TShark is not a Python/pip dependency. Phase 3 launches TShark on the host, so it
also needs a host installation available on PATH; node installations do not satisfy
that requirement. On a Debian/Ubuntu host, install the `tshark` OS package.

References: [Containerlab binds and exec](https://containerlab.dev/manual/nodes/),
[Alpine TShark package](https://pkgs.alpinelinux.org/package/v3.22/community/x86_64/tshark).
