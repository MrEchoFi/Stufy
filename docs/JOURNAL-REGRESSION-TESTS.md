# Journal parser regression coverage

Stufy reads `journalctl --output=json` output as newline-delimited JSON (one JSON object per journal entry). A malformed record must not prevent later valid entries from being inspected, and no raw journal content may appear in a report.

## Covered behavior

- Current and previous boot records are counted separately.
- A malformed JSON line is counted and sampled by line number; later valid lines are still parsed.
- JSON values that are not objects (`null`, arrays, strings) are not accepted as journal records.
- Missing, `null`, array, numeric, or otherwise non-string `MESSAGE` fields count as unclassifiable messages, not malformed JSON objects.
- A record larger than 8 MiB is discarded through its newline and parsing resumes at the next record.
- Malformed line-number samples are capped at 20; the total malformed count is retained.
- Command output is capped at 32 MiB per boot and boot-list output at 1 MiB. Truncated command output is rejected rather than presented as a completed inspection.
- `journalctl` command integration is exercised with a fake executable. No host journal is read by this test.
- Raw messages, paths embedded in messages, and secret-like payloads are not included in `JournalScopeReport` or `JournalSignal`.

## Run the tests

```bash
go test -count=1 ./internal/diagnose
go test -race -count=1 ./internal/diagnose
```

## Expected coverage semantics

- `inspected`: both boot scopes were read and all non-empty records were parsed as JSON objects.
- `partial`: at least one scope has usable records, but some records are malformed/oversized or another scope is unavailable.
- `parse-error`: journal output exists, but no usable JSON objects were recovered from the requested scopes.
- `inaccessible-or-error`: the boot-list probe succeeded, but both scope reads failed for command/access reasons.
- `unavailable`: the journalctl binary or inspectable journal store/boot listing is unavailable.

A valid JSON object without a string `MESSAGE` still counts as a parsed record. It is counted separately under `messages_unavailable`, and no signature is inferred from it.

These tests prove parser behavior for synthetic inputs and the fake-command boundary. They do not prove that every systemd/journald version on every distribution emits identical JSON, or that the invoking user can read all system records.
