# SRv6 Packet Journey Visualizer

This project helps users study how IPv6 packets travel through an SRv6 network. It uses a Containerlab network to collect router settings, capture real packets, and compare packet observations across network interfaces. A local web interface provides a packet viewer and controls for sending test pings.

SRv6 stands for Segment Routing over IPv6. It allows a network to guide packets through selected paths and network functions using IPv6 addresses called Segment Identifiers (SIDs).

## How the project works

The project is organized into four phases:

1. **Collect network information:** Read the lab topology, router configuration, interfaces, and installed routes.
2. **Capture packets:** Send a controlled IPv6 probe and capture packets on the lab interfaces.
3. **Analyze observations:** Read the captures with Scapy, check selected fields with TShark, and find possible matches between packet observations.
4. **Assess the evidence:** Compare packet headers and network state to evaluate possible forwarding events, while keeping uncertain or ambiguous results clearly marked.

The results include packet capture files, structured observations, and reports. These records help users inspect packet changes and understand the evidence behind a possible packet journey.

## Purpose

The project supports learning, troubleshooting, and research into IPv6 and SRv6 forwarding. It brings network configuration and packet captures together so users can investigate where packets were observed and how their headers changed.

It uses Python, Docker, Containerlab, FRRouting, tcpdump, Scapy, and TShark, alongside a local web interface.

## Current status

The project collects and analyzes real packet evidence, but a possible match between observations is not yet a fully verified end-to-end journey. The current evidence assessment does not prove that a specific SID behavior executed. Further validation is needed before producing animations of fully verified packet journeys.
