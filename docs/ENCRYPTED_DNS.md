# Encrypted DNS context on the Network page

A TCP connection whose remote endpoint is port 853 is marked `· encrypted DNS port`, and the row's detail pane adds a
**Port context** field. Port 853 is the registered DNS-over-TLS port.

## Why it is shown

The DNS page reads the Windows resolver cache. DNS-over-TLS bypasses that cache, so names resolved that way never appear
there. A marked connection explains the absence instead of leaving it unexplained. The same detector recognises known
DNS-over-HTTPS host names on 443, but it is only used with a host name; the connection table holds addresses.

## What it is not

- A port observation, not proof the traffic is DNS. Any program may use port 853.
- Not a DNS-over-HTTPS claim on 443: the endpoint is an address, not a resolver name.
- Read-only: nothing is blocked, resolved, inspected or persisted. No packet contents, names or queries are read.

## Verification

`EncryptedDnsDetector` tests cover the port/host rules and `host:port` parsing, including bracketed IPv6 and malformed
endpoints. The row suffix and the detail field were compiled but not viewed in a running build.
