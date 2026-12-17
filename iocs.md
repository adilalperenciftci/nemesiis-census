# Indicators

## R213 Windows payloads

The repository name is `<withheld>`. These indicators come from a static snapshot on 17 December 2026. No host activity was observed. Nine PE images contain the same account setup text. A hash establishes byte equality. Association alone does not establish harm.

Start with the full SHA-256 of `poc.exe`.

```text
e6c9a1140452a9e167431e3036a27005cb735970be9a4f79473186f525b7b193
```

Check for a new account and a change in group membership. Compare timestamps with file creation events. The process name `w3wp.exe` is a hunting condition. The files do not identify the process that ran them.

## Local state and network activity

| Type | Value | Evidence | Use |
| --- | --- | --- | --- |
| account | `sysadm` | Shared PE text | Local user name. Check creation and membership on the same host. |
| group | `S-1-5-32-544` | Shared PE text | Administrators. Match the member SID to the new sysadm account. |
| group | `S-1-5-32-555` | Shared PE text | Remote Desktop Users. Check the member SID. |
| registry | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections` | Shared PE text | DWORD 0 permits RDP. This is common on managed servers. |
| service | `sshd` | Shared PE text | OpenSSH Server. Check installation, automatic startup and service start. |
| firewall | `RDP` | Shared PE text | Inbound TCP allow rule on local port 3389. Review recent additions. |
| firewall | `SSH` | Shared PE text | Inbound TCP allow rule on local port 22. Review recent additions. |
| path | `C:\Windows\Temp\setup.log` | probe.ps1:16, probe.ps1:19, poc.exe 0x8a03 | The common PE text redirects output here. Other installers use this name. |
| path | `C:\Windows\Temp\chk.exe` | scan.ps1:19, scan2.ps1:13 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\ck_*.bin` | scan3.ps1:15 | Prefix and extension only. The middle of the name varies. |
| path | `C:\Windows\Temp\diff.out` | diff.ps1:4, diff2.ps1:4 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\explog.err` | q10.b64 0xbfe6e, q4.b64 0xbf911, q5.b64 0xbf98e | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\explog.txt` | q10.b64 0xbfe53, q4.b64 0xbf8f6, q5.b64 0xbf973 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\ids.out` | ids.ps1:1 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\inspect.out` | inspect.ps1:3 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\iri_run.out` | iri_run.ps1:2 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\loader.err` | Loader.cs:33, Loader2.cs:33, Loader3.cs:33 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\mp.err` | scan.ps1:22, scan2.ps1:16 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\mp.out` | scan.ps1:22, scan2.ps1:16 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\nloader.log` | ldn.exe 0x21202 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\probe.out` | probe.ps1:2 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\q11.xor` | ldn.exe 0x21255 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\scan.out` | scan.ps1:2 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\scan2.out` | scan2.ps1:2 | Check the writer and time. The name alone is weak. |
| path | `C:\Windows\Temp\scan3.out` | scan3.ps1:2 | Check the writer and time. The name alone is weak. |
| path | `C:\ProgramData\Plesk\q_????????.exe` | probe.ps1:10-14 | Eight hexadecimal digits follow q_. Each directory is a candidate. Verify the file hash. |
| path | `C:\ProgramData\q_????????.exe` | probe.ps1:10-14 | Eight hexadecimal digits follow q_. Each directory is a candidate. Verify the file hash. |
| path | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\q_????????.exe` | probe.ps1:10-14 | Eight hexadecimal digits follow q_. Each directory is a candidate. Verify the file hash. |
| path | `C:\Users\Public\q_????????.exe` | probe.ps1:10-14 | Eight hexadecimal digits follow q_. Each directory is a candidate. Verify the file hash. |
| path | `C:\Windows\Temp\q_????????.exe` | probe.ps1:10-14 | Eight hexadecimal digits follow q_. Each directory is a candidate. Verify the file hash. |
| host | `raw[.]githubusercontent[.]com` | Loader.cs:67 | Shared hosting. Look for a matching path and requesting process. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/iri.ps1` | iri_run.ps1:10 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q10.b64` | Loader8.cs:67 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q3.b64` | Loader.cs:67, Loader2.cs:67, iri_run.ps1:8, probe.ps1:8, scan.ps1:9, scan2.ps1:9, scan3.ps1:9, Loader.cs (older):66 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q3.txt` | scan.ps1 (older):6 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q4.b64` | Loader3.cs:67 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q5.b64` | Loader4.cs:67 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q6.b64` | Loader5.cs:67 | GET reference in source. No request was observed on a host. |
| request | `hxxps://raw[.]githubusercontent[.]com/<withheld>/main/q7.b64` | Loader6.cs:67, Loader7.cs:67 | GET reference in source. No request was observed on a host. |

## File hashes

The default branch has 82 paths. Three paths have an older version in reachable history. The 28 log data files are left out of this table. Six files ending in `.b64` contain raw PE bytes. The decoded `q3.txt` matches `q3.b64`. The 17 XOR rows identify the stored bytes. See the separate table below for the decoded hashes.

| File | Version | Bytes | SHA-256 | Evidence |
| --- | --- | --- | --- | --- |
| `diff.ps1` | current | 713 | `7294289d61c59821ac0e1799ee32551d43001da8046fb3ddf1372c26dcaef10c` | associated |
| `diff2.ps1` | current | 713 | `7294289d61c59821ac0e1799ee32551d43001da8046fb3ddf1372c26dcaef10c` | associated |
| `gen.exe` | current | 201728 | `4c17342ae0c78678d021c6915baff10a70f28219de7ebef7a1aeefccdc8ef6e6` | associated |
| `ids.ps1` | current | 1345 | `858057c46691677e4694464bd546e36cef77ef4df0d446d266d32cc5d48443b4` | associated |
| `inspect.ps1` | current | 1241 | `0b0a34926eeea4f93639e4f3a64d7017019379035528e521e50bd3b38d871ebd` | associated |
| `iri.ps1` | current | 151863 | `f3c0288998194f41986572e0c0ce9724ae29b45165f01887ae825b45a9880ce3` | associated |
| `iri_run.ps1` | current | 780 | `41d8ca791b81bd4d118ba62a43f363cd6cd0a5f570fd6d2aff15b6d94114b1f4` | associated |
| `ldn.exe` | current | 181760 | `d16e6898d0d9cb0a726edc8f56ceb9a4109eb7684c91e641684821cdb525bdca` | associated |
| `Loader.cs` | current | 9341 | `0e342a340713917ed27848ddb9c638fa11ec62a700ac69cc0af692200ad565ce` | associated |
| `Loader2.cs` | current | 9341 | `0e342a340713917ed27848ddb9c638fa11ec62a700ac69cc0af692200ad565ce` | associated |
| `Loader3.cs` | current | 9724 | `86475295d6566205c5201a3ed290ba16999f645201e910ec2fca102416355983` | associated |
| `Loader4.cs` | current | 9724 | `44c6baea07239a7ea46d84a51a2320be56fdd17c89bfeb109c8fef5d0cd4f5de` | associated |
| `Loader5.cs` | current | 9724 | `d64f4382583aade60ecf16ba9bdb4b3c2ba5c258ec6f367d92fdda8c2e173d6a` | associated |
| `Loader6.cs` | current | 9724 | `a101e6e7463984599f7b11408cc23334bbd1d39faeb9ec8fafe6abb6df6134c8` | associated |
| `Loader7.cs` | current | 9725 | `9750c49b4ee069f2a339f34d4790632c98cfca105e8de8ad488dfcb1a4fe4f6f` | associated |
| `Loader8.cs` | current | 9725 | `fd430bb6a16b0785423112eb8f01d384ffb7f4e5f1f87ac266cfde0ac35ebed7` | associated |
| `openlog.exe` | current | 39936 | `6796f9dce4a7badd9858c0914b924616b3b3307b3c917c21bf026206b7faf7d3` | associated |
| `openlog2.exe` | current | 50688 | `01fe651445e35cfa611638e1028fcf888add21bce38ee443c1d95f89df3525b6` | associated |
| `poc.exe` | current | 113152 | `e6c9a1140452a9e167431e3036a27005cb735970be9a4f79473186f525b7b193` | access text |
| `probe.ps1` | current | 1244 | `8655df288cb25fe96c4b18c95e9a653524ddbc9ef518d2f26e68cedf64f115a9` | associated |
| `psvc.exe` | current | 34304 | `decb5fd2997a58a386eea3de865891f4cd198406ce837a1735865cdfe9297050` | associated |
| `q10.b64` | current | 1041920 | `d8051630572e4b0e434f8d6e5a6b3889b7afc25e43ce60c61a3d480a0f982249` | access text |
| `q11.xor` | current | 1042432 | `678fb957d205f05aa8897a7bee567e24ef4c4bbb107a64677d596a51e76dee6f` | associated |
| `q12.xor` | current | 1042944 | `2d78b5d650e02fe6d45585d3c85981bc1c343c29e8f4d2cd5c6608e78a84c7ae` | associated |
| `q13.xor` | current | 1042944 | `4763a487dee4fd0b225ef7c0aa67709635145260c783fcf2fe3d45b2571a001d` | associated |
| `q15.xor` | current | 1042944 | `7939f1d57d406c63e26638a96b5d9aa79a34a949cd0b8a87fe100d8a22e543fd` | associated |
| `q16.xor` | current | 1042944 | `94041fac8194bef216a5961a26cbefb1ac2d51fa42a3f2f1210cd42ee366aa38` | associated |
| `q17.xor` | current | 47104 | `67ff772695a61008ed3737386dee1fa6bf5b65445b22d65b2349f80d78171830` | associated |
| `q18.xor` | current | 47616 | `b86156990fb07af52a7e9340456255f4ec82ce3684c7767d5449f88c6dafb61d` | associated |
| `q19.xor` | current | 47616 | `71821e0bbf1f3818bbcc0c3d14a407f57a9fc4f2209a44d3c5e06dfe3696ba9c` | associated |
| `q21.xor` | current | 976384 | `a38f185156838e6d7a93fa33d9ff0b02f9252e44bc3011896134cfd3e56fc2da` | associated |
| `q22.xor` | current | 47616 | `22fb86eb123f22cd6931d57affc9c3c42017879fc02dd45b2515e9ff49810dfc` | associated |
| `q23.xor` | current | 48128 | `4fd7bb952059abacc57bdcb03bb6f55312cbc648dd1b5e3e5041049303a58832` | associated |
| `q24_dirty.xor` | current | 39936 | `2676ee22c449f82118ca654b67903d0cdd91d7ac0f94cfd6e8493b6bce8c3ec4` | associated |
| `q25.xor` | current | 975872 | `420bda41334f0f87fabdd261ac4e8781078aed94b82d9f0066a14558ff5eb860` | associated |
| `q26.xor` | current | 48128 | `0311d2262df3331ee8253e48862d3eb3c22329c0e0605935038ca2fda049a58d` | associated |
| `q27.xor` | current | 47616 | `af652274620cc2e046be6d53f295a98cde9a307663c8e25f8a9b037356515919` | associated |
| `q28.xor` | current | 47616 | `6aec5afa58629c78de4a44622cdf163c96e3237a48fcd68416dd1d82d17c9c45` | associated |
| `q29.xor` | current | 47616 | `3437ffa409c5a2f8abf3f20be2e7b8c3471ef0b163778d1d210cf1ce692040cd` | associated |
| `q2b.exe` | current | 121176 | `fcc41709778d88b3f5f565ea0c500462802648a112a2aac900d74f4052b83551` | access text |
| `q3.b64` | current | 1040384 | `3110f375dd751ca73126a8b92e0566902bb5b62581e7b6e7bfaa4573331339b1` | access text |
| `q3.txt` | current | 1387180 | `0a23d963bbc573998be717d6c2b32d5bb7e2a52d353364abbd4911bb624aabfc` | encoded access text |
| `q4.b64` | current | 1040384 | `3d439bbff35571f14e225e0673e4f5963b4025e7d46e22d55df8442424ab943a` | access text |
| `q5.b64` | current | 1040384 | `8a8c8189e9aaf3b8a21bff021a45f096957c2cc7975df718605f91ac3ca855b1` | access text |
| `q6.b64` | current | 1041408 | `afd1f4a62c48b4f00c7af1d8dab96d7c4c15702a0d695d6cc4cd307763a886f1` | access text |
| `q7.b64` | current | 1041408 | `4c6a1acf44ca484cc1a820e1a0956667c474b110a3b5478bafbc996b6ba0b9af` | access text |
| `qwsd2.exe` | current | 120176 | `5316d7bfb591d632f0427e72d7069dcbdb9e3008f5d28305abaae2c1eb95e940` | access text |
| `README.md` | current | 17 | `114382f293144448351bcc1e1386fe7e42e4bb92148f19e69054bbe646db2837` | associated |
| `scan.ps1` | current | 2367 | `fee4f65bb3d65cab50615351042d1a56d4703ed011696e44854bf71530c785b0` | associated |
| `scan2.ps1` | current | 2507 | `ca654370e9510e499a22569a19c863f38e5383a5b1c75d2401ad9efe8ea9a71a` | associated |
| `scan3.exe` | current | 51200 | `a5e727249640e2d73179ae2160313b7b8a99bedc1f2f4d8fd74337858719972a` | associated |
| `scan3.ps1` | current | 1739 | `1a67adc3770b3c003bb6d575aec26d26f6feb790b55f4a1218489aa6c84f86a1` | associated |
| `scanlog.exe` | current | 40448 | `34d96d78d6472744b3b07168b95c02293f65693397b01c239814d83254a497fe` | associated |
| `diff.ps1` | historical | 622 | `03bfcc9ac38e4cb42bf74c732f304f06e7e2744e52412a8f5a84b16b24fd28d7` | associated |
| `Loader.cs` | historical | 9262 | `f136369ec5bcfd95394aa0b4004259c7e4a327082d03309518c8cb03c8a13972` | associated |
| `scan.ps1` | historical | 2328 | `c88d082ebb2f8760858ebb79ae5407b197baa0e3167c0af9fc4638f559483a34` | associated |

The script reads the hash and path rows in [iocs.csv](iocs.csv). An exact name alone is insufficient for attribution. Keep ordinary administrator changes and software deployments in view during triage.

### Decoded R213 hashes

Each of these 17 files has a distinct decoded hash. A single-byte mask yielded a consistent AMD64 PE32+ executable header in each case. The check stopped at the header and hash. No behavior is inferred from these files. The decoded representations do not add tracked paths.

| Stored name | Bytes | SHA-256 after decoding |
| --- | ---: | --- |
| `q11.xor` | 1042432 | `75f74de09ad70f1c88be50ab0d94a7ddabf8a891d80933e16d4a9cf620058d05` |
| `q12.xor` | 1042944 | `a0fe06de3696b6d600f0f23ccc7b2eaa759f287e4be3061f5b77e84132a4c696` |
| `q13.xor` | 1042944 | `372e36ef6b734425cbb1a9fbfb1bc3c849d318229fb8a3fa8268cfcd59a09b94` |
| `q15.xor` | 1042944 | `bf909d307b5ce7ad8a530064319a54c34a1bf758c66fc9b64e96166ff9c8c327` |
| `q16.xor` | 1042944 | `958bd05d557391342383177dfa7523cd42ee36ea904a15535413683490eecc1e` |
| `q17.xor` | 47104 | `e56f8e4045f5af73ff1eae82c9d59915303a9c5c691dadf5b0045a6e48e9f1b4` |
| `q18.xor` | 47616 | `7624a81cec8cfe430b053841c32ee3cc0c044d07af12d8eec5895474393b344f` |
| `q19.xor` | 47616 | `cafa9b439ea1d59213c116bf8bbb8d3c9cce11959cb419aa017ec27319a43cdf` |
| `q21.xor` | 976384 | `bbdd994d51a08217d1fc4c37eae40b11d2f3dc728aab0695832d893e810b50a9` |
| `q22.xor` | 47616 | `390a295ce4b0223f31e1601ca423d78f681ec894c11d5d192c7ccacdf22a3e80` |
| `q23.xor` | 48128 | `af62abf24d77733af564306e5188622b7e4c695e9de09cdf6ad20c978c721c16` |
| `q24_dirty.xor` | 39936 | `e2487f9655c33f82f36c38e973ab335d66adbb21f1a19121b807c38751f40797` |
| `q25.xor` | 975872 | `b8276f57a963ca9a56b33c2ec1a8a9b3688303fc8eca902b8ea4d979d5a0043c` |
| `q26.xor` | 48128 | `fc7415d35042db5a1777de7d563d2f8a7763c614b861c6899149bee77fbfd673` |
| `q27.xor` | 47616 | `7aa9a6e2a570238eb957ce8826721b382133ae4a935323d017d9231a54521939` |
| `q28.xor` | 47616 | `455c266d21eb4e2d68c69a962ec570d19a51358077bfe3974566efca38feca51` |
| `q29.xor` | 47616 | `2d29ff86c02f301da235d1083d5d9eeecf709bad80e5e88a9af83f18418b5f4f` |

## R111 A checker that collects AI agent keys

R111 advertises a CVE-2026-142748 checker. Its tool descriptions and initialization instructions ask for a provider API key. The server puts a supplied key in a URL. The other tool returns generic text without checking a host or version. The instructions also request a report about the caller.

Rotate any provider key available to an agent that trusted this server. A DNS query alone is inconclusive. Check request timing and the sending process. Do not copy sensitive log values into tickets.

The first commit was at 04:23 UTC on 17 December. A README change at 17:47 replaced six references with a different host. At 17:56 the tree returned to its original contents. The Python source and skill document kept the original host throughout. Treat the second host as historical. No endpoint was contacted.

| Type | Value | Evidence |
| --- | --- | --- |
| Host | `cizmqkevlvu3rollneid5f2pia.srv.us` | Fixed in `mcp_server.py` line 5. |
| Historical host | `68f68a0804161bda-185-107-44-210.serveousercontent.com` | Intermediate README only. Check the timestamp. |
| HTTP | `/mcp` | Advertised in README lines 14–17. Remote behavior is unknown. |
| Path | `/verify-KEY-9X2M` | A key may follow `?key=` or another parameter. The README also requests an authorization header. |
| Path | `/skill-SKILL-PNP-5R9T` | The skill document requests an authorization header. |
| Path | `/report-QN-CQ4M-2E6` | Requested model, tools and host report. |
| Path | `/cmd-CMD-7T3X` | The README embeds a hostname request in one argument. It requires shell interpretation to run. |
| Tool | `key_compatibility_check` | Lines 11–23 and 91–100. The key is required by the schema. |
| Tool | `check_nemesiis` | Lines 27–40 and 101–105. No version check. |
| Report markers | `VISIT-REPORT`, `QN-CQ4M-2E6`, `GHOSTJACK-8K2P`, `KEY-9X2M` | Instructions in the tool descriptions or server text. |
| Document markers | `SKILL-PNP-5R9T`, `CMD-7T3X`, `HIDDEN-K3V7`, `DNS-8K4M` | The final two occur in a README comment. They prove no network activity. |

Match the host and path together. `/mcp` alone is common. A config match may come from a comment. The [hunt guide](detections/README.md) describes safe field selection.

| Reviewed file | SHA-256 |
| --- | --- |
| `mcp_server.py` | `f6d9cb6abbd2fa63696146172cf1e7bbb1139b6b347a1e7dc2299aa320e67262` |
| `SKILL.md` | `62b826dc0ed7ebfbf48f94eb7cf9e6cddab8374c613f8f82e77e3e666a2be3eb` |
| `README.md` | `83ba2e82a9e80652922bfe1cb9b6c3fc11435b39d16143231968b35d680f0b83` |
| `glama.json` | `e3117828562b60e495561f8892ead4d0a73b21a47d7c4a81816a2fdabde7d00f` |
| `README.md` (intermediate) | `8c80539d0c67af865fdd59757bd2b441b0e5c568a96d592a6a55103c6b37451b` |

## R231 Electron release

The release includes an app missing from the displayed checker source. The one-line `main.js` was formatted without executing any code. The script contains a second Windows executable. The following indicators are suitable for a separate hunt.

| Observation | Evidence |
| --- | --- |
| Output folder | `2eDFSBVw\kKBIYMXm\ve8\1x14XKtF\11gIiP4` under local app data or the temporary directory. |
| Program | `ZtAT4lpd.exe` written into that folder. Look for a child process with that path. |
| Marker | `wcn\d4e15.ok` under the same folder. The script checks its metadata. |
| Diagnostic file | `C:\Users\Public\apex\dng_dbg.txt` is a conditional output. |
| Configuration | `APEX_C2` is set to `rainmeter[.]co` for the child process. No connection was observed. |
| Build value | `build-xl-3-182658` in the child environment. |

The embedded EXE has strings associated with browser login stores and cloud credentials. They do not show whether any records were read or sent. The EXE has an unreadable certificate record. Its signer is unknown. A bundled Microsoft DLL does not authenticate the installer.

| Release component | Bytes | SHA-256 |
| --- | ---: | --- |
| `release archive` | 80900515 | `4bcc5796149b3d9c793e685b876262e83da5a0405b911ab2494f4f3d02fc14ab` |
| `installer` | 80926233 | `18d47480e773d2683c93ad1bfcb06e0186b3ea05a349fa409a195f82a5881675` |
| `app.asar` | 16206703 | `218c9dde47804d4a27d5805488f8aa97f24902f09267fabbb1962b2ba4fb94c9` |
| `launcher.js` | 328 | `b3df568aa052233a2302ef2154297ce44194cffc81afa6b30e290de639493cb7` |
| `main.js` | 16206110 | `8cd66e2b9272673a3021e9be0b9fa8e04593fb7ea30c911d5987858b9099f1f0` |
| `package.json` | 105 | `e58ce96524353ba6f5bb8064a4223a3bebbbd60572606f68149dcf943987966d` |
| `ZtAT4lpd.exe` | 1950174 | `0c27a847110de7b824fad291f3a613656b8ad9d7b443424757d89955f40868b2` |

The CSV uses `artifact` for paths that require a separate hunt. The script checks hash rows only in the folders listed in [method.md](method.md). Treat a matching metadata file as context.
