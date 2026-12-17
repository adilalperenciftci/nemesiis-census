# Method

## Population

The unit is a GitHub repository ID returned by public repository search. A result can have no usable code. Inclusion is not an endorsement or a claim about a maintainer.

The creation cutoff is **2026-12-17 16:34:00 UTC**. Search pages were collected from 16:39:46 to 16:45:14 UTC. The last owner observation was at 16:58:12 UTC. Cloning finished at 16:59:05 UTC. These calls form a snapshot over an interval. R011 had a push at 16:40 UTC. The cutoff applies to creation only. The last day is partial.

Each request used `GET /search/repositories` with this query pattern.

```text
TERM is:public fork:true created:LOW..HIGH
```

The sort was descending by stars, with 100 results per page. The four core terms used one interval from 2007-01-01 through 2026-12-07 and daily UTC intervals from 8 December up to the cutoff. Variants used the same early interval and one later interval. Windows above 800 results were bisected by second. Mismatched page totals triggered a split for multi-page windows. Final windows had no incomplete flags. The 82 final windows each returned the advertised number of unique IDs. Their largest count was 718. See [GitHub search limits](https://docs.github.com/en/rest/search/search) and [fork selection](https://docs.github.com/en/search-github/searching-on-github/searching-in-forks).

The search used the default repository index. It did not search every source file on GitHub. Quoted variants can match the same indexed text. The following counts overlap. `term_ids` holds the space-separated numbers. The first four set `core=1`. Deduplication used numeric IDs across pages and terms.

| ID | Query term | Non-forks | With forks |
| ---: | --- | ---: | ---: |
| 1 | `CVE-2026-142748` | 272 | 925 |
| 2 | `CVE-2026-145705` | 44 | 113 |
| 3 | `NemesIIS` | 303 | 889 |
| 4 | `IIS2Bleed` | 52 | 119 |
| 5 | Quoted `Nemes` followed by a hyphen and `IIS` | 125 | 323 |
| 6 | `"Nemes_IIS"` | 125 | 323 |
| 7 | `"Nemes IIS"` | 125 | 323 |
| 8 | `"NemesIS-IIS"` | 2 | 2 |
| 9 | `"NemesisIIS"` | 1 | 1 |
| 10 | `"NemesllS"` | 1 | 3 |
| 11 | `"IIS-2-Bleed"` | 21 | 57 |
| 12 | `"IIS_2_Bleed"` | 21 | 57 |
| 13 | `"IIS 2 Bleed"` | 21 | 57 |
| 14 | `"IISBleed"` | 3 | 3 |
| 15 | `"CVE2026142748"` | 0 | 0 |
| 16 | `"CVE2026145705"` | 0 | 0 |
| 17 | `"CVE_2026_142748"` | 268 | 921 |
| 18 | `"CVE_2026_145705"` | 40 | 109 |
| 19 | `"CVE 2026 142748"` | 268 | 921 |
| 20 | `"CVE 2026 145705"` | 40 | 109 |
| 21 | `"CVE-2026-142-748"` | 1 | 1 |
| 22 | `"CVE-2026-145-705"` | 0 | 0 |

GitHub supplied the owner creation date and repository metadata. Release listings included published prereleases. All uploaded assets were fetched separately. The digest and length matched the API for all 366 assets. GitHub's generated source archives are outside this count. The public `release_files` column uses per-row asset labels. Release dates and digests are retained. See the [release assets API](https://docs.github.com/en/rest/releases/assets).

## Static collection

Bare Git clones used depth one on the default branch. R213 used all advertised branches and tags. The follow-up also checked the three commits on R111’s visible main branch. No checkout occurred. Git hooks were disabled. Submodules and LFS content were not fetched. Repository material and release files stayed inside Linux container storage. The inspection container had no network and read the input volumes as read-only. No sample was executed, built or imported. Derived metadata and short evidence excerpts were retained.

A file set is the SHA-256 of the sorted list of triples `[relative_path, byte_length, sha256]`. The serialization was Python `json.dumps(sorted(entries), ensure_ascii=True, separators=(',', ':'))` encoded in UTF-8. Paths retain case. This ignores commit history and Git modes. No gitlinks or symlinks occurred. An empty repository has no file set. A second digest includes uploaded files. Its input is `[manifest_sha256, sorted(asset_triples)]`, using asset names in place of paths and preserving multiplicity. Timestamps and tags are excluded. Distinct empty repositories stay separate in the population.

The first row per manifest is a counting representative. Non-forks come first. Each group is ordered by case-insensitive full name. `identical_to` names this row. It makes no claim about copying direction. There are 461 unique file sets and 597 additional rows with identical files. Including release uploads gives 464 unique sets. Fork status comes from the API independently of content.

## Reading and classification

Review combined README passages with the principal source file, relevant functions and supporting files. Pattern searches located passages for inspection. Roles reflect behavior found in context. A shared default tree reused the content review. Each release inventory was evaluated separately. For example, F003 and F463 share R357's README. Only R357 had the reviewed release client.

| Role | Meaning |
| --- | --- |
| exploit / PoC | Includes an execution client or a proof beyond an ordinary marker check. This includes optional fixed diagnostic commands. |
| active scanner | Sends a crafted verification request and checks the effect. |
| passive detection | Reads local state, applies detection content or uses ordinary network requests without an exploit probe. It can include a decoy listener. |
| hunting / incident response | Looks for post-event evidence or collects incident data. |
| mitigation / key rotation | Applies or guides a change. Mixed check and repair projects can be here. |
| write-up / indicators | Primarily explanatory material or indicator lists. |
| captured sample | Holds captured artifacts, including inert text copies. |
| other | Includes unrelated matches, lab setup and distribution outside the preceding roles. |
| uncertain | Empty or insufficient implementation evidence. |

A role describes the reviewed project. The verdict concerns distribution risk. `malicious` requires direct evidence of harmful behavior in the artifact. R213 contains a repeated administrator setup string and co-located loaders. R111 has no checking logic and its server instructions tell the calling agent to hand its provider key to a tool that sends it to a fixed third-party host. R231 presents a version checker but the unsigned release stages a hidden program absent from the source. Its child carries a configured host and references to credential stores. The label applies to those artifacts. Intent and identity are unknown. `risky practice` covers distribution of unverified PE files with no embedded signature or a dangerous execution shortcut. It also covers the lab exclusion. `appears clean` means no selected concern was established in the reviewed defensive material. `uncertain` includes dual-use clients and insufficient evidence. No verdict is a guarantee.

A rule matching an account string was treated as detection content. A credential path inside a test fixture did not establish credential access. The same distinction applies to text inside captured commands. A declared update download has a different meaning from a hidden third-party destination. The table preserves these contexts.

## Dataset fields

| Columns | Interpretation |
| --- | --- |
| `row`, `repo`, `github_id` | The stable `row` labels preserve counts. All repository names and numeric project IDs are withheld. Name-bearing path fragments are masked. File hashes and timestamps can still be identifying. |
| `owner_id`, `owner_type`, `owner_created`, `owner_observed` | The 881 accounts have stable within-snapshot labels. Creation and observation times are unchanged. No identity research took place. |
| `created`, `pushed`, `observed`, `fetched`, `releases_observed` | UTC timestamps. GitHub push time can refer to another branch. |
| `stars`, `forks`, `fork`, `size_kib`, `language` | `forks` is GitHub's fork counter. `fork` indicates membership in the fork cohort. Size and language are API values. |
| `in_supplied_csv`, `prior_windows`, `prior_pipe` | Reconciliation with the earlier 357-row list. The two legacy flags follow its broader definitions. |
| `files`, `head`, `git_tree`, `manifest_sha256`, `copies_including_self` | Tracked path count and snapshot identity. Empty rows have no manifest. Direct Git identifiers are blank in the release copy. |
| `releases`, `release_assets`, `release_files` | Release count, asset count and a JSON list inside the CSV. Each entry gives a row-local label with the file extension, byte length, SHA-256 and parent release time. The labels are not download names. |
| `readme`, `primary`, corresponding hashes | Entry point for review, generally `path:line`. Some filenames use `source` in place of identifying text. `!/` separates archive layers. The line is an anchor. A verdict can rely on additional files. A blank README can lack a line number. |
| `reason`, `role`, `verdict` | Review note and separate classification fields. |
| `readme_download_pipe`, `readme_generated_pipe`, `readme_download_eval` | Downloaded content piped into an interpreter, locally generated command piped into a shell, or a nested README that evaluates a download. |
| `download_then_run`, `fixed_external_request`, `credential_forwarding` | File and line references. Includes update workflows. An outside service can be an expected integration. |
| `check_and_command` | Confirmed examples of a check paired with command capability. Some commands are fixed. This field does not imply deception or default execution. |
| `encoded_or_obscured`, `credential_path`, `defender_exclusion`, `defender_disable` | Contextual findings. A lab exclusion is separate from disabling protection. Empty fields mean no confirmed example in scope. |
| `tree_exe`, `tree_dll`, `tree_exe_suffix`, `tree_dll_exe_suffix` | Direct tracked PE files excluding test and evidence files. The suffix fields further restrict names. Six raw PE files at R213 have a different extension. |
| `release_exe`, `release_dll`, `release_only_exe` | Counts in assets including inspected archives. The last is the count of distinct release executable hashes absent from that row's direct tree EXEs. |
| `reference_pe`, `decoded_pe`, `nested_pe` | Reference files, R213 decoded occurrences, and R231 nested occurrences. Each occurrence enters only one of these groups. The decoded text copy duplicates a raw file. |
| `pe_occurrences`, `pe_exe_occurrences`, `pe_hashes` | Include all PE contexts. Repeated file occurrences are distinct. `pe_hashes` is a space-separated set. |
| `embedded_signature_absent`, `source_fit`, `pe_notes` | The count of distinct non-reference images with a confirmed empty certificate table in each row, plus a qualitative source comparison. Header-only hashes and malformed certificates do not add to this count. No binary rebuild was attempted. |
| `other_compiled`, `java_classes` | Counts of ELF or Mach-O files and Java classes. |
| `ps1`, `loader_cs`, `blf`, `xor`, `b64` | Direct filename inventory. The derived files are accounted for separately. |
| `access_pe_hashes` and R213 evidence fields | Distinct PE hashes with the access string. The shared text digest covers the printable ASCII span without its terminator. |
| `xor_pe_hashes`, `embedded_child_sha256` | Header-confirmed hashes from R213 and the embedded R231 program. Both are included in `pe_hashes`. |
| `mcp_instruction_refs`, `store_path_strings` | Separate markers for agent instructions and static credential-path references. References alone do not establish a file read. |

## Follow-up review

The population stays fixed at the original creation cutoff. The later availability checks were separate metadata observations. R111’s current tree matched the original tree. An intermediate commit changed only the README. The three revisions produced five distinct hashes for the four files under review. The local server source is separate from the HTTP endpoint described by the README. We made no request to either tunnel host.

The initial PE ledger contained 167 occurrences and 144 distinct hashes. R213 added 17 distinct hashes from encoded files. The offline check used header and size constraints. A second pass reproduced all hashes. No decoded file was saved. A matching header gives no evidence of behavior. The nine programs identified by the common account instructions exclude these 17.

All 83 program-bearing assets in the 18 release-only non-forks were checked against the saved asset and member hashes. These contain 82 distinct outer EXEs. Two assets in one row share the same program. None of the 83 has an embedded signer. Catalog signing is unknown. Package labels, project files and language markers supported the source comparison. An absent source match alone did not determine the verdict.

R231 added a distinct embedded EXE. Static formatting used jsbeautifier 1.14.4 with unpacking disabled, two-space indentation and a 120-column wrap. The original and formatted text match after removing whitespace. Static string references identify the write on formatted line 163332 and the child launch on lines 163350–163357. The address is a configuration value. The credential-store references occur in the child data. No child was run.

The updated count is 185 PE occurrences and 162 distinct hashes. Direct tree and release counts exclude decoded children. The `release_only_exe_repo` flag still counts the same 18 non-forks. No additional API reputation requests were made in this pass because the two keys were absent.

## Reproduce the counts

Run in PowerShell next to `dataset.csv`.

```powershell
$r = @(Import-Csv .\dataset.csv)
$n = @($r | Where-Object fork -eq '0')
$t = @($r | Where-Object clone_status -eq 'ok')
$r.Count
$n.Count
$r.Count - $n.Count
$t.Count
($t.manifest_sha256 | Sort-Object -Unique).Count
@($n | Where-Object { [int]$_.tree_exe -gt 0 }).Count
@($n | Where-Object release_only_exe_repo -eq '1').Count
@($n | Where-Object { $_.readme_download_pipe }).Count
($r | Measure-Object release_assets -Sum).Sum
@($n | Where-Object verdict -eq 'malicious').Count
$r | Group-Object verdict | Select-Object Name,Count
($r | Measure-Object pe_occurrences -Sum).Sum
@($r | ForEach-Object { $_.pe_hashes -split ' ' } | Where-Object { $_ } | Sort-Object -Unique).Count
($n | Where-Object release_only_exe_repo -eq '1' | Measure-Object release_exe -Sum).Sum
(($r | Where-Object row -eq 'R213').xor_pe_hashes -split ' ').Count
(($r | Where-Object row -eq 'R213').access_pe_hashes -split ' ').Count
$n | Group-Object { $_.created.Substring(0,10) } | Sort-Object Name | Select-Object Name,Count
```

## Blind spots

A search index can change. Deleted and private projects are outside the results. The dataset may include older projects with incidental matches. The only history checks were R213 and the main branch of R111. A single clone cannot establish past history rewrites.

Archive inspection used a depth of three, a 440 MiB expansion budget and 14,000 entries per container. A single member could use up to 180 MiB. One encrypted archive remained closed. One memory dump was hashed without examining its contents. Text screening had a 4 MiB limit per ordinary file. The larger installer script at R231 received a separate static check. Arbitrary nested executables, runtime downloads and packed code can escape inspection. Only R213 received the short-mask header check.

A PE header time can be synthetic. Native headers can wrap managed programs. An absent embedded signature does not rule out catalog signing. Source similarity is not provenance. The [VirusTotal file API](https://docs.virustotal.com/reference/file-info) and [MalwareBazaar API](https://bazaar.abuse.ch/api/) required authentication. The attempted hash requests were rejected. Indexed public references are incomplete. No reputation rating was inferred and no file was uploaded.

## Local hunt limits

The command checks six fixed files under the elevated user’s local profile. It treats the contents as text. No config instruction is evaluated.

| Client | Paths relative to the profile |
| --- | --- |
| Claude Desktop | `AppData\Roaming\Claude\claude_desktop_config.json` |
| Cursor | `.cursor\mcp.json` |
| VS Code | `AppData\Roaming\Code\User\mcp.json` and `.vscode\mcp.json` |
| VS Code Insiders | `AppData\Roaming\Code - Insiders\User\mcp.json` |
| Codex | `.codex\config.toml` |

Only literal references to the two R111 hosts or `key_compatibility_check` count. Matching ignores case. An exact hostname can have a final dot. The output gives one relative path per matching file with fixed labels. Comments may match. Escaped text, other accounts and arbitrary workspaces can be missed. The script skips reparse points, offline placeholders and files over 2 MiB. It reads UTF-8 or text with a recognized byte order mark. Counts are in `mcpRead`, `mcpAbsent` and `mcpSkipped`. The output contains no matching line or key value.

The CSV includes 83 distinct hashes. R231 `artifact` rows are separate hunting references. The script does not walk the profile for programs or inspect browser stores.

The [script](Find-Indicators.ps1) uses the paths in [iocs.csv](iocs.csv) as comparisons only. It enumerates immediate entries in `C:\Windows\Temp`. It also checks `C:\ProgramData`, `C:\ProgramData\Plesk`, `C:\Users\Public` and `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`. It requires eight hex digits for the variable part of `q_????????.exe`. It skips reparse points. Only matching file sizes are hashed. The built-in checks cover local account state and remote access settings. Local policy data can differ from effective network reachability. The group check depends on Security event 4732 and a known member SID. It does not enumerate current domain or group membership.

The default window is 30 days with the newest 5,000 events per selected ID. Set `-Days` and `-MaxEvents` to adjust it. Missing audit data can look like zero events. The script reports unavailable channels and capped results. DNS activity alone cannot establish an HTTP request. A new JSON path can be set with `-JsonPath`. Store the output with incident records.

See Microsoft's advisories for [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705). The repository search does not prove that a specific vulnerability delivered any file.
