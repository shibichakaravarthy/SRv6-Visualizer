#!/bin/bash

# SRv6 local SID
ip -6 route replace fcbb:2000:10:100::/128 encap seg6local action End.DX6 nh6 fc00:1000:c210::2 count dev eth2

# Client1 return policy: firewall -> R8 -> R7 -> ids1 -> R1 -> edge1.
ip -6 route replace fc00:1000:1101::10/128 encap seg6 mode encap segs fcbb:2000:77::,fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:1::,fcbb:2000:82::,fcbb:2000:11:100:: dev eth1

