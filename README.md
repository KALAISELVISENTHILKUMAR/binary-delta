# BinaryDelta · Binary release inspector

Review what changed between a trusted baseline and a candidate build, even when source history or release notes are missing. BinaryDelta reads executable metadata and hashes file-backed sections. It does not execute binaries, upload them, require an account to run locally, or label files as malware.

| Task | What you get |
| --- | --- |
| Review a release | Whole-file and section SHA-256, changed offsets and sizes, entry-point drift, and writable/executable flags |
| Focus on the important changes | Text search and separate views for changed executable sections, all changes, or all sections |
| Gate a release in CI | PASS/HOLD, exact baseline and candidate digest pins, and narrowly scoped approvals for reviewed executable byte changes |
| Retain an evidence receipt | Deterministic SHA-256 checksum over the complete JSON report, with a CLI verification command |

## Browser

Open the hosted workbench if you have access, or run:

```sh
python -m http.server 8000 --bind 127.0.0.1
```

Open http://127.0.0.1:8000 in a current browser. Select **two files you are authorized to inspect**, optionally select a trusted policy JSON file, then choose **Compare builds**. There are no sample controls or embedded binaries. The worker runs locally; an HTTPS host only serves the app assets. Use localhost or HTTPS, not a file:// URL. Each binary is limited to 32 MiB.

## CLI and CI

Requires Node.js 22 or newer. Use Windows PowerShell, macOS Terminal or a Linux terminal.

```sh
node cli.mjs inspect baseline
node cli.mjs compare baseline candidate > evidence.json
node cli.mjs gate baseline candidate --policy approved-policy.json
node cli.mjs gate baseline candidate --identical
node cli.mjs verify evidence.json
node --test
```

For **gate**, exit **0** = PASS, **1** = HOLD, **2** = unreadable input or execution error. For **verify**, exit **0** = valid checksum, **1** = receipt does not verify, **2** = unreadable input. A checksum detects alteration against the expected checksum, but anyone could edit a report and recalculate it. Use independent signatures or trusted storage when authenticity matters.

The default gate holds a changed target, entry point, unreviewed executable changes, writable/executable section flags, or missing executable evidence. It also holds whole-file drift with no section changes unless the exact versions are pinned. It is **not** a substitute for release signing, approval workflows, runtime testing, or malware analysis.

### Approved release policy

Create policy JSON in a protected repository or under your release team's trusted configuration. Use schema `binarydelta-policy/v1`. Optional `baselineSha256` and `candidateSha256` accept exact lowercase 64-character hex digests. `identical: true` requires exact byte identity.

To allow a reviewed code change, pin **both files** and include an `allowedExecutableChanges` array. Each entry needs `name`, one-based `occurrence`, `beforeSha256`, and `afterSha256`. Match the exact name and digests from the review. An approval only applies to a change in executable bytes with the same section layout and permissions; it cannot override writable/executable flags or entry-point changes. Duplicate, unused and invalid approvals fail closed. Never generate or accept this policy from the candidate's untrusted CI job.

## Verification and boundaries

The Windows/Linux/macOS CI matrix runs tests and compares two harmless native compiler outputs without running them. The C fixture exists only in the test source; no example executable is distributed or served. The parser handles PE, ELF and thin Mach-O, not universal Mach-O, APKs, archives, or arbitrary firmware. Format flags are metadata: ELF read access is inferred from allocation flags, and Mach-O permissions reflect initial segment protection. Neither proves runtime memory access.

References: [Microsoft PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [ELF System V ABI](https://refspecs.linuxfoundation.org/elf/gabi4%2B/ch4.sheader.html), [LLVM Mach-O definitions](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/BinaryFormat/MachO.h).

AI-assisted implementation. For interviews, practice explaining how the parser bounds reads, why code digests can change without a compromise, and which evidence is needed to trust an approval.
