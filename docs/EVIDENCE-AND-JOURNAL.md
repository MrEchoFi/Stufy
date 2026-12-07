# Evidence and journal inspection

## Keyring metadata inspection

Stufy inspects `~/.local/share/keyrings` without changing its contents. It checks the `default` alias, file names, regular-file type, symlink status, file size, permissions, known GNOME Keyring binary header, and plaintext key-file candidates beginning with `[keyring]`.

The plaintext syntax checker reports non-empty, non-comment lines without a `key=value` assignment. If such a line occurs after a `secret=` property inside an item section, Stufy reports that the position is consistent with an unescaped multiline secret. It does not identify the originating application or claim that all payload bytes can be recovered.

Limits and safeguards:

- Only `*.keyring` entries are considered.
- Symlinked directories, aliases, and keyring files are not followed.
- File content reads are bounded to 16 MiB.
- Reports contain line numbers, not file content or secret values.
- Binary keyrings are identified by a header only; Stufy does not decrypt or validate them.

## Journal sources and limits

Stufy invokes `journalctl` with a bounded query. It first checks `journalctl --list-boots --no-pager` and requires a row with a numeric boot index. A header-only output, empty output, or explicit no-journal/no-boot message is not considered an inspected journal.

It then requests:

- `--boot 0` — current boot;
- `--boot -1` — previous boot;
- `--output=json --output-fields=MESSAGE` (journalctl emits newline-delimited JSON records; it may include mandatory cursor, timestamp, and boot metadata; Stufy decodes only `MESSAGE` and discards the other fields);
- `--lines 5000` per boot.

`LC_ALL=C` is set for stable command output. The journal command output is capped at 32 MiB per boot, each individual JSON line is capped at 8 MiB, and the boot-list probe is capped at 1 MiB. Command output beyond the 32 MiB cap is rejected rather than parsed as a truncated result. An individual overlong record is skipped through its newline, counted as malformed/oversized, and parsing resumes with the next record. Raw messages are processed in memory and never copied to the report. Only supported signature IDs, counts, boot split, parser counters, bounded malformed-line samples and scope status are retained.

The NDJSON parser validates each non-empty line as one JSON object. A malformed record increments a counter and records its line number (first 20 only), but does not prevent later valid records from being inspected. A scope with both valid and malformed records is `partial`; a scope with malformed records and no valid records is `parse-error`. Valid objects whose `MESSAGE` field is missing or not a JSON string are counted as `messages_unavailable` and are not classified. This is not treated as malformed JSON.

Recognized message fragments are matched case-insensitively:

- `keyring was in an invalid or unrecognized format`
- `gkr-pam: no password is available for user`
- `gkr-pam: couldn't unlock the login keyring`

## Journal states

- `inspected`: both current and previous boot queries completed without malformed records. An empty successful query is still an inspected query; it is not proof that the host is healthy.
- `partial`: at least one scope has usable records, while another scope is unavailable or one or more records in a scope were malformed/oversized.
- `parse-error`: journal output was returned, but neither boot scope contained a usable JSON object because the returned records could not be parsed.
- `inaccessible-or-error`: the boot-list probe succeeded, but neither requested scope produced usable records due to command/access errors rather than record parse errors.
- `unavailable`: `journalctl` is absent or the probe could not establish an inspectable journal (for example, no persistent journal data or no boot row).

Each scope separately reports `inspected`, `partial`, `unavailable`, or `parse-error`, together with the parser mode, physical lines, non-empty entries, valid object count, malformed-record count, bounded malformed-line samples, records without a classifiable string `MESSAGE`, configured limit, limit-reached boolean and sanitized error code.

A first-boot system may not have a previous boot. Rotated logs may no longer contain the event. Permissions may prevent reading system records. Hitting the 5,000-entry limit may omit older events. Older `journalctl` versions may not support the requested output fields. For these reasons, **absence of a matching signature is not evidence that the system is healthy**.

## User's reproduced signal set

The Omarchy user previously observed all three relevant strings in a boot journal. Stufy includes regression tests for those messages using synthetic JSON journal records. Those tests verify recognition and sanitization, but they do not imply that every live system will expose the same historical journal records to the invoking user.
