#!/bin/bash
# Classic SRv6 node SID. End performs a routed lookup toward the next SID.
ip -6 route replace fcbb:2000:5::/128 encap seg6local action End count dev eth1

