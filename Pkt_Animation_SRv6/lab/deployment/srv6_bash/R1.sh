#!/bin/bash
# Classic SRv6 node SID. End performs a routed lookup toward the next SID.
#ip -6 route replace fcbb:2000:1::/128 encap seg6local action End count dev eth1

# End.X alternative (keep only ONE of the two lines active, then re-run this script).
# Same SID, but forwarded on the R1->R2 adjacency (eth2, R2 = fc00:1000:203::2)

ip -6 route replace fcbb:2000:1::/128 encap seg6local action End.X nh6 fc00:1000:203::2 count dev eth2
