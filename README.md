# Lab 1: Detecting an Nmap Scan

Performing and detecting TCP port scans in an isolated lab, from both the attacker's and the defender's point of view.

| | |
|---|---|
| **Focus** | Network traffic analysis, log analysis, detection logic |
| **Tools** | Nmap, tcpdump, Nginx, Docker, Ubuntu (WSL 2) |
| **MITRE ATT&CK** | [T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Date** | December 23, 2026 |

## Summary

I performed automated reconnaissance against a web server using Nmap and analyzed the resulting traffic and logs. The source host (172.17.0.2) scanned 1,000 TCP ports on the target (172.17.0.1) in about 15 milliseconds. I identified the activity using tcpdump and Nginx access logs.

## Lab setup

| Role | Host | IP address |
|---|---|---|
| Attacker | Alpine Linux container with Nmap | 172.17.0.2 |
| Target | Ubuntu on WSL 2 with Nginx on port 80 | 172.17.0.1 |

All traffic stayed on a private Docker network on my own machine.

## Scans performed

```bash
nmap -sS -n -p 80 172.17.0.1        # SYN (half-open) scan
nmap -sT -n -p 80 172.17.0.1        # TCP connect scan
nmap -sV -sC -n -p 80 172.17.0.1    # Service detection and default scripts
nmap -sS -n 172.17.0.1              # SYN scan of the 1,000 most common ports
```

## Analysis

### SYN scan (-sS)

```text
18:33:14.442263 IP 172.17.0.2.52458 > 172.17.0.1.80: Flags [S], seq 3028735759, win 1024, options [mss 1460], length 0
18:33:14.442544 IP 172.17.0.1.80 > 172.17.0.2.52458: Flags [S.], seq 391413748, ack 3028735760, win 64240, options [mss 1460], length 0
18:33:14.442789 IP 172.17.0.2.52458 > 172.17.0.1.80: Flags [R], seq 3028735760, win 0, length 0
```

The source host sent a SYN packet, received a SYN-ACK, and replied with an RST. The TCP handshake was never completed.

### TCP connect scan (-sT)

```text
18:33:24.651140 IP 172.17.0.2.45236 > 172.17.0.1.80: Flags [S], seq 1048230194, win 64240, options [mss 1460,sackOK,TS val 3150034358 ecr 0,nop,wscale 10], length 0
18:33:24.651590 IP 172.17.0.1.80 > 172.17.0.2.45236: Flags [S.], seq 2654604262, ack 1048230195, win 65160, options [mss 1460,sackOK,TS val 2853265875 ecr 3150034358,nop,wscale 10], length 0
18:33:24.652302 IP 172.17.0.2.45236 > 172.17.0.1.80: Flags [.], ack 1, win 63, options [nop,nop,TS val 3150034359 ecr 2853265875], length 0
18:33:24.655129 IP 172.17.0.2.45236 > 172.17.0.1.80: Flags [R.], seq 1, ack 1, win 63, options [nop,nop,TS val 3150034362 ecr 2853265875], length 0
```

The source host completed the three-way handshake, then reset the connection without sending any data.

### Comparison

| | `-sS` | `-sT` |
|---|---|---|
| Handshake completed | No | Yes |
| Third packet | RST | ACK |
| SYN window size | 1024 | 64240 |
| SYN options | `mss` only | `mss`, `sackOK`, `TS`, `wscale` |
| SYN built by | Nmap | Operating system |

### Service scan (-sV -sC)

```text
172.17.0.2 - - [23/Dec/2026:18:39:00 -0300] "GET / HTTP/1.0" 200 615 "-" "-"
172.17.0.2 - - [23/Dec/2026:18:39:00 -0300] "GET /.git/HEAD HTTP/1.1" 404 162 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
172.17.0.2 - - [23/Dec/2026:18:39:00 -0300] "PROPFIND / HTTP/1.1" 405 166 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
```

This scan sent real HTTP requests, so Nginx recorded it: 26 requests within the same second.

- 25 requests contained the Nmap User-Agent. One had no User-Agent, so a rule based only on that field would have missed it.
- 21 of the 26 requests returned an error (18 with status 405 and 3 with status 404).
- The requests included unusual methods (`PROPFIND`, `OPTIONS`) and a sensitive path (`/.git/HEAD`).

Nmap identified the service as nginx 1.28.3. Several of its scripts failed to run in this environment, as shown in the output file, but this did not affect the detection analysis.

### Port scan

```text
18:43:09.937926 IP 172.17.0.2.57315 > 172.17.0.1.5900: Flags [S], seq 4213434214, win 1024, options [mss 1460], length 0
...
18:43:09.952677 IP 172.17.0.2.57315 > 172.17.0.1.1186: Flags [S], seq 4213434214, win 1024, options [mss 1460], length 0
```

The first and last packets share the same source port and sequence number, which is unusual for independent connections.

## Evidence of scanning

1. A single source IP sent SYN packets to 1,000 different ports in about 15 milliseconds, which is not consistent with human activity.
2. During the `-sS` scan, the source host replied to the SYN-ACK with an RST, so the handshake was never completed.
3. During the service scan, 25 of the 26 requests in the Nginx access log contained the User-Agent `Nmap Scripting Engine`. This supports the conclusion, but a User-Agent can be spoofed, so it is not proof on its own.

## Detection logic

I would count the distinct destination ports contacted by each source IP within a time window. A longer window helps to detect slow scans, and a baseline of normal traffic helps to detect unexpected connections.

| Rule | Condition | Severity |
|---|---|---|
| Fast scan | One source IP contacts more than 20 ports in 60 seconds | High |
| Slow scan | One source IP contacts more than 50 ports in 24 hours | Medium |
| Outside baseline | Connection to a port that is not on the allowed list | Low |

These thresholds are starting points. They have not been tested against production traffic and would need tuning. Authorized scanners and monitoring systems should be excluded.

## Response steps

1. Check whether the source IP is internal or external.
2. Confirm whether the scan was authorized.
3. Look for completed connections from the same IP after the scan.
4. Block or escalate if needed, and document the findings.

## Lessons learned

- **Missing logs do not mean that nothing happened.** Nginx did not record the `-sT` scan at 18:33. Its first entry from the source host is from 18:39, during the service scan. This is because its access log records HTTP requests and the scan never sent one.
- **Capture filters can hide evidence.** My filter for the port scan only showed SYN packets from the source host, so the target's responses were not visible.
- **Different sources show different things.** Packet captures and application logs work best together.

## Evidence files

| File | Content |
|---|---|
| [`01-baseline-scan.txt`](evidence/01-baseline-scan.txt) | Initial scan: port 80 open, ports 22 and 443 closed |
| [`02-capture.txt`](evidence/02-capture.txt) | Packet capture of port 80: `-sS` (lines 1-3), `-sT` (lines 4-7) and the service scan (from line 8) |
| [`03-service-scan.txt`](evidence/03-service-scan.txt) | Nmap output with `-sV` and `-sC` |
| [`04-nginx-access.txt`](evidence/04-nginx-access.txt) | Nginx access log entries from the source host |
| [`05-port-scan.txt`](evidence/05-port-scan.txt) | SYN packets from the 1,000-port scan |

## Disclaimer

This lab was performed on my own machine for educational purposes. Only scan systems that you own or have permission to test.
