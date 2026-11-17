# The shared contract

`finding.schema.json` and `report.schema.json` are copies of ITTEN's `schema/finding.schema.json` and `schema/report.schema.json` on branch `release/0.3.5` at commit `0b8837b` ("finding/1 and report/1, the formats the set of specialists shares"). That branch is not merged, so these track the **unmerged** contract. `../schema.js` is ITTEN's validator from the same commit (`scripts/lib/schema.js`), with only its header comment changed.

They were read with `git show 0b8837b:<path>` and nothing in ITTEN was written. The copy stays pinned at `0b8837b` until release 0.3.5 merges (ITTEN will widen `location.symbol`'s description to cover a variable's name, which KERCKHOFFS already puts there). To update after the contract changes, copy the files from the new commit the same way, record it here, and run `node scripts/fixture-test.js`.

| File | SHA-256 at 0b8837b |
|---|---|
| finding.schema.json | `88949d835f7bd9c4b85ca58dd45fccaa2400445bbaf3c007312e4bc36dbd701d` |
| report.schema.json | `00efc3e15d106ba40760fd8d6a26177909d02ccbb397b280636801ec95bb6d83` |
| ../schema.js (before the header change) | `fd7498913f8b481bac3872772b857708120a60b2866432d06a51869fee8f52fb` |
