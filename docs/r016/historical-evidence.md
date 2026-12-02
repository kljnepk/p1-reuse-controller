# Evidence and history

The complete R016 source registry records an origin, digest and disposition for each of the 2327 paths. It distinguishes runnable code, test data, archived material, equivalent path aliases and administrative evidence. The 500 Python modules in the active `KOD/` are identical to the developer release. The 22 files of the earlier public line retain their existing history. [Source registry](../../provenance/r016/paths.json) · [Original source manifest](../../provenance/r016/source-manifest.json)

| Original evidence group | Technical content retained and where to verify it |
| --- | --- |
| C77/C78 requirements, their historical copies and R004 implementation maps | Contracts for durable results, request identity, physical receipts, partial replay and repair. The architecture guide identifies the actual implementing modules. The classes, files and R017 profiles verify the delivered result, the resumed state and the physical probes. |
| R001–R003, the earlier ZTM demonstration and C81 historical receipts | The Git benchmark tests checkout depth, release channel and source revision against real Git operations. It checks all 25 requests in each of three configurations against direct Git and the historic projected decisions. The new eight-commit fixture has its own object IDs. Old timings and the old object identities belong to the historical input. |
| R004/R005 and R008–R011 | Parser and file workers provide independent truth functions. The files and R017 tests cover cross-context refusal, physical value replacement and the result held by the client. The R011 calibration tests cover interpolation, missing witnesses and out-of-scope coordinates. |
| R006/R007 and the ZTM results | The R006 protocol uses a dated GTFS source and an independent CSV reader. Two questions, 55 client answers per arm and four paired repetitions expose both repeated work and incorrect intermediate effects. `gtfs` compares with the original semantic record. |
| R012/R013 | Two R012 parser panels compare repair with classical controls under the defined budgets. The R013 error-value profile exercises 27 requests and 80 target reads, preserving the structured error value. The original evidence verifier is the sole member of a newly built import ZIP. |
| R014/R015 and R016 | Local branches have separate SQLite state, while new and old requests share the router. Six past responses survive the tested migration. The two-spelling trial improves from 8/9 to 9/9 with 54 parser calls in both versions. The direct baseline uses 13 calls for 9/9. |
| R017/R018 | Six technical phases connect evidence, scopes, physical reads and the checked response. SQL and parser trials retain stronger classical baselines and initial delivery errors as well as final accuracy. |

The per-path field `previous` records the Stage 2 classification. `shipped` identifies exact original bytes. Small technical reference inputs are in the checkout to support offline use. `alias` references the canonical source with the same digest. `technical-summary` points to this technical guide and the associated tests. `reference-only` archives exact identity or historical context, including formal filing documents. `public-fixture` replaces the Git bundle. `code-only-archive` identifies the new single-member ZIP containing the original verifier. These last two entries have different public identities from their private sources. [Scientific protocols and commands](guide.md) · [Measured references](../../evidence/reference/)

| Stage 2 selection | Decision implemented in this candidate |
| --- | --- |
| 823 paths proposed for Git | All 823 retain their source bytes. Historical harness programs are identified by their source directory and profile. |
| 124 external reproduction artefacts | All 124 ship in Git. Together they occupy 7,167,653 uncompressed bytes. Offline clean runs can reach the expected fixtures and comparison inputs directly. |
| 18 conditional artefacts | Two ship unchanged. The ZTM feed has confirmed upstream bytes and reuse terms. The R005 ZIP contains a receipt and result and is a pinned input to the GTFS run. One Git bundle is replaced by a newly generated public fixture. The remaining 15 archives stay in the historical references. |
| 1240 former path aliases | Their source hash resolves to a canonical public file. The R003 and C81 technical views materialize them when a profile needs the old layout. |
| 41 proposed extracts | The table above organizes technical requirements and results by original version. Their individual paths and source hashes remain in the registry. |
| 81 internal originals | 80 retain source-identity records only. One archive supplies a critical module. Its public replacement contains the original `odtworz.py` and omits the separate filing text, HTML report and historical raw output. The public ZIP can be rebuilt with `python3 -I -B -S reproduction/audit_fixture.py --output NEW_FILE`. |

This gives 949 directly shipped original paths, 1240 aliases, 41 technical-summary entries, 95 historical reference-only entries, one public Git fixture and one code-only audit archive. [Source integrity report](../../provenance/r016/source-verification.json)

The code for the archived R006 and R012 profiles is reconstructed into a temporary directory from pinned sources. Across these profiles, two R006 source files had to be supplied from its earlier release in addition to the available R016 contents. That distinction affects actual measurements. Using later versions with the R006 controller changes the all-stops P1 trace and its history digest. [R006 source mapping](../../provenance/r006-profile.json) · [R012 source mapping](../../provenance/r012-profile.json)

To inspect the historical R003 or C81 technical trees, materialize them outside the checkout. The command verifies original content hashes before copying. The native formal verifier of R016 and R017 separately requires the complete historical archive and its administrative evidence.

```sh
python3 -I -B -S reproduction/verify.py --materialize KOD_GIT_R003 --dest ../p1-r003
```

The embedded C4B/C4C hooks load an old external bridge from `P1_C4_BRIDGE_MODULES`. Their standalone experiments refer to `CORE_R070C4A`, `RUN_R070C3A`, `HSPACE_R070C4B`, `HSPACE_R070C4C` and `EMPTY_H_R070C4E`. Historical `RUN_M3B.run()` also launches `SERVICE_M3B.py`. Multiple locally archived revisions exist. Independent acceptance here covers the R016 runtime and the documented profiles. Releasing those older standalone experiments would need a separate versioned provenance and acceptance run.

