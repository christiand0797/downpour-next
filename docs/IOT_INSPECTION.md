# IoT subnet inspection

The IoT route performs read-only local-subnet discovery and an optional per-device port probe.

## Discovery is not a threat scan

`IoTDeviceScanner.ScanLocalNetwork` reads the Windows ARP table with `GetIpNetTable` and fingerprints the MAC vendor from an embedded OUI table. It opens no sockets and sends no probe packets. A device that appears in the cache is therefore **not probed**:

- `ThreatLevel` is `UNKNOWN` (`IoTDeviceScanner.UnprobedThreatLevel`), `RiskScore` is 0, and no botnet indicator is set.
- `IoTSummary.BotnetThreats` is 0 because nothing was checked, not because the device is clean.
- The page badge reads `NOT PROBED` (or `NO DEVICES IN ARP CACHE`), never `CLEAN`.
- The report says `Devices Probed: 0 of N` and each device is "Not probed…".

## The probe

`ProbeDeviceAsync` connects to ten fixed ports (23, 80, 443, 554, 1883, 2323, 5555, 7547, 8080, 9999) with a 400 ms timeout each. Open ports and known botnet ports produce a risk score. Only after a probe does a device get `CLEAN`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`.

A probed device marked `CLEAN` means **no indicator was found in those ten ports**. It does not mean the device is safe: RTSP on another port, an authenticated management interface, a vulnerable firmware version and a device that only talks outbound are all outside this check. The page badge says `NO INDICATORS IN PROBED PORTS`; the report says the score is based on the ten probed ports.

Probing updates the page metrics, the posture badge and the report snapshot, so an exported report reflects the probes that ran.

## Discovery failure is distinct from an empty network

`GetIpNetTable` is checked. `ERROR_NO_DATA` is a readable, empty table. Any other failure returns `DiscoveryFailed = true`, the findings say the table could not be read, the page badge reads `DISCOVERY FAILED`, and the report does not describe an empty network.

## Limits

- The ARP cache only lists addresses the machine recently exchanged packets with. Silent or newly joined devices may be absent; there is no active subnet sweep.
- Hostname resolution is not performed: the host name field is the IP address.
- The OUI table is embedded and deliberately partial; an unknown vendor is reported as unknown, not as suspicious.
- No blocking, isolation or configuration change is offered. The Block control explains that a mutating action needs the audited broker (DN-008).
- Everything is local and read-only; nothing is uploaded.
