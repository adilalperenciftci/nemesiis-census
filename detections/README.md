# Windows event coverage

The R213 rules use host changes described in nine PE images. The R111 rules use host and path references from the checker. The IIS worker is an investigative hypothesis. No process telemetry came from the repository.

| Hunt | Sigma | Defender XDR | Check before using |
| --- | --- | --- | --- |
| MCP lookup and request | [DNS](sigma/mcp-dns.yml) and [proxy](sigma/mcp-proxy.yml) | [R111 network](kql/mcp.kql) | Inspect the hostname and exclude query values. |
| Account and group | [Account correlation](sigma/account.yml) | [Account events](kql/account.kql) | Use member servers or standalone systems. Domain controllers can report domain accounts. |
| Temp file | [File event](sigma/file.yml) | [File events](kql/file.kql) | Map the full destination path. Sysmon event 11 reports creation or overwrite. |
| HTTP request | [Enriched proxy](sigma/request.yml) | [HTTP inspection](kql/request.kql) | Both method and sending process must be present. HTTPS often hides the method. |
| Outbound connection | [Network event](sigma/connection.yml) | [Network events](kql/connection.kql) | Use connection evidence if HTTP is unavailable. A connection alone cannot prove a request. |
| New firewall rule | [Security log](sigma/firewall.yml) | [Registry events](kql/firewall.kql) | Event 4946 gives the local rule name. Check rule direction and ports separately. |

## Account creation

Load all three documents in `sigma/account.yml` together. The first document also works as a standalone 4720 rule. The second is an input to the correlation. Suppress it as an independent alert. The correlation joins `TargetSid` from 4720 to `MemberSid` from 4732 on the same computer. It requires a group SID of `S-1-5-32-544` within ten minutes. This window is a tuning choice. Drop events with missing SIDs before correlation.

The KQL returns each creation with a SID. `AddedToAdministrators` indicates a matching addition. Check `AccountSid` and `AdditionalFields.GroupSid` against the local event schema. A false value can also mean that the audit record is missing.

## File and network fields

Map `Image` to the responsible process. Map `TargetFilename` to the full file path. The file query accepts a directory or a full path in `FolderPath`. It only accepts the two filenames in `C:\Windows\Temp`.

Normalize `cs-host` to a host without a trailing dot or port. The proxy rule needs the application process on the same event. A server IP alone cannot identify an IIS worker. The XDR HTTP query expects `HttpConnectionInspected` with `host` and `method` under `AdditionalFields`. Verify local sensor availability. The connection query matches the host boundary in `RemoteUrl`. Shared hosting is common. Never block the entire domain on this evidence.

## Firewall events

Enable the relevant audit policies before relying on Windows Security events. The registry query looks for a value set without a known previous value. Some sensors omit the previous data on edits. Confirm creation with 4946. Check for inbound TCP allow rules on local port 3389 for RDP or 22 for SSH. Use change records to rule out routine administration.

## R111 DNS and proxy events

Check the exact names in the [indicator table](../iocs.md#r111-a-checker-that-collects-ai-agent-keys). One host appeared in the middle README revision only. Tunnel assignments can change. Retain the event time and the client process.

* [DNS](sigma/mcp-dns.yml) uses Windows DNS query events. Map `QueryName` and `Image`. Both hosts are listed with and without a trailing dot. A lookup may come from a link preview.
* [Proxy](sigma/mcp-proxy.yml) requires the host and one of the five known paths. Normalize `cs-host` by removing ports and a trailing dot. Map `cs-uri-stem` to the path only. Strip the query first. Never include authorization headers in an alert.
* [Defender XDR](kql/mcp.kql) uses `DeviceNetworkEvents`. Verify `AdditionalFields.query` for inspected DNS traffic and `host` and `uri` for HTTP. The query falls back to `RemoteUrl`. A DNS event cannot prove an HTTP request. An encrypted connection can yield only a host.

The KQL result omits raw URLs and returns a fixed path label. The Sigma `fields` entries are display suggestions. Some systems attach the full event regardless. Restrict raw log access and remove credentials before exporting alerts. A config reference alone cannot establish key disclosure.

## Validation

pySigma 2.5.0 parsed nine documents across seven files and resolved the account correlation. A local evaluator passed 68 predicate examples. Kusto.Language 12.4.1 checked six queries against declared schemas in an offline VM. Another 76 cases exercised the regular expressions and path labels. The checks included lookalike domains and unrelated paths. No live XDR query or SIEM deployment took place. Verify mappings locally.

## References

- Microsoft documents [4720](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720), [4732](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732) and [4946](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4946).
- See [Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and the [Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html).
- Microsoft lists [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table).
- Check the [file](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table), [network](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) and [registry](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table) schemas. Microsoft describes [HTTP inspection events](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/enrich-your-advanced-hunting-experience-using-network-layer-signals-from-zeek/3794693).
