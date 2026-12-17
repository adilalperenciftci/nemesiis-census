# NemesIIS and IIS2Bleed on GitHub

A search on 17 December 2026 returned **367 public non-forks** and **694 forks**. Three non-forks contained malicious material.

- **R111** advertises an MCP checker for CVE-2026-142748. It asks the calling agent for a provider key and puts the key in a request to an unrelated host. The scan branch returns generic advice without testing the target.
- **R213** stores Windows payloads. Nine distinct programs carry the same instructions to create a local administrator named `sysadm` and enable remote access through RDP and OpenSSH.
- **R231** distributes an Electron installer under a version checker description. Its script writes an embedded EXE and starts it with a configured destination. The child contains browser and cloud credential path strings.

The evidence is static. It establishes no host compromise or credential transfer. All three were reported to GitHub on 17 December 2026. Their names stay withheld until they are removed. This snapshot omits all project names.

| Measure | Count |
| --- | ---: |
| Repository rows | 1,061 |
| Nonempty default branches | 1,058 |
| Distinct file sets | 461 |
| Non-forks with an EXE in the tree, excluding test data | 10 |
| Additional non-forks with an EXE only in releases | 18 |
| Non-forks with a direct download pipe in the root README | 3 |
| Uploaded release files checked | 366 |
| Distinct Windows PE hashes, including decoded files | 162 |
| Non-forks judged malicious | 3 |

The [dataset](dataset.csv) includes keyword matches with no relevant implementation. The [method](method.md) gives the counting rules and reproducible queries.

## Check a Windows server

Look for `sysadm` creation followed by membership in the local Administrators group. Compare the timestamps with writes to `C:\Windows\Temp\setup.log`. Review new inbound rules named `RDP` or `SSH`. These names also occur in legitimate administration.

Run from a local copy of this folder in an elevated 64-bit Windows PowerShell session. Keep [iocs.csv](iocs.csv) beside the script.

```powershell
.\Find-Indicators.ps1
```

The script prints matches and creates a new local JSON report. It makes no network requests. It changes no server settings. Check the `limits` field even when the count is zero. Its file search is limited to [specific folders](method.md#local-hunt-limits). Review the [R231 paths](iocs.md#r231-electron-release) separately.

## Check an MCP client

The same command checks six config locations for the current account. It reports the relative filename and a match category. It does not print configuration text or key values. Verify which profile the elevated session uses.

If a client trusted R111, rotate provider keys that were accessible to it. Review DNS logs and restricted proxy records for `cizmqkevlvu3rollneid5f2pia.srv.us`. Look for `key_compatibility_check` in agent logs. Keep raw query strings and authorization headers out of tickets. See [R111 indicators](iocs.md#r111-a-checker-that-collects-ai-agent-keys) and [Sigma and Defender XDR rules](detections/README.md).

## Scope

The counts describe search results for CVE-2026-142748 and CVE-2026-145705. They cannot estimate the number of compromised hosts. No sample was executed. A rule involving `w3wp.exe` is a hunt hypothesis. Reputation results requiring authenticated access remain unknown.
