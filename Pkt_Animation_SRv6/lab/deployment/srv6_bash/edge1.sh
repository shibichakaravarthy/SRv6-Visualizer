#!/bin/bash

# Local decapsulation SID: deliver return traffic to ce1.
ip -6 route replace fcbb:2000:11:100::/128 encap seg6local action End.DX6 nh6 fc00:1000:c111::2 count dev eth1

# Webserver policy: R1 -> ids1 -> R7 -> R8 -> firewall -> edge4.
ip -6 route replace fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:77::,fcbb:2000:10:100:: dev eth2



# ip -6 route replace fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:5::,fcbb:2000:3::,fcbb:2000:8::,fcbb:2000:77::,fcbb:2000:10:100:: dev eth2