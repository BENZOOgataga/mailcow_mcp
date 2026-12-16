# Mailbox workflows

The scoped mailbox tools support attachments, replies, drafts, threads and durable outbound submission tracking. They require an existing private mailbox configuration.

## Configuration

- Set the allowed folders to the personal Inbox, Sent and Drafts paths. Enable draft creation using the optional `draftFolder` field and Sent archiving using `sentFolder`. Both must be in the allowed folder list. The server discovers a matching SPECIAL-USE Sent folder among those allowed paths.
- Set `MCP_MAIL_SUBMISSION_STORE` to an absolute, private writable directory (mode 0700 on Linux, owned by the runtime user). Mount it separately from the read-only container root filesystem. Run only one MCP process against a submission directory. Back up this directory securely; its MIME spool may contain private message contents.
- Keep IMAP and SMTP app credentials outside Git and require TLS certificate verification. Remote send and reply tools still require the existing outbound opt-in and write scope. Draft creation and archive repair use the write scope but never submit SMTP.

## Sending

`send_email` takes optional `attachments` (filename, content_base64, optional content_type), `in_reply_to` or its alias `reply_to_message_id`, `references` (an array of RFC Message-IDs), and `idempotency_key`. `reply_email` derives headers from an existing message locator and requires an explicit expected recipient that matches the single Reply-To or From address.

Up to four attachments and 512 KiB total decoded bytes fit the existing 1 MB HTTP request limit. Only inline bytes are accepted, never filesystem paths or URLs. `get_email_attachment` uses the existing message UID/UIDVALIDITY and a 1-based attachment index; the same 512 KiB decoded limit and 1 MiB message size limit apply when reading.

Use a stable idempotency key for each intended email. Reusing a key with different content fails. If no key is supplied, identical normalized payloads are deduplicated. A new key is needed for an intentional new send.

SMTP response, next-hop acceptance, local delivery and Sent archive status are separate. After SMTP acceptance, exact MIME bytes are appended to Sent and verified by rereading their Message-ID and SHA-256. If APPEND fails or its result is ambiguous, the original MIME is retained. `repair_sent_archive` reconciles the existing copy first and never sends SMTP. `get_email_submission` takes a submission ID or explicit idempotency key. `reconcile_email_submission` can recover uncertain SMTP acceptance when recent Postfix logs contain both the unique Message-ID and corresponding enqueue evidence. If evidence is absent, the status remains unknown and no message is retransmitted. The journal stops new transmissions at 5,000 records or 256 MiB of pending MIME, rather than discarding recovery data. Archived MIME is removed from the spool only after verification, while idempotency metadata is retained.

## Conversations

`create_draft` writes a new editable draft via IMAP APPEND; it does not send. `search_email_threads` groups matching metadata using exact Message-ID, In-Reply-To and References, then returns anchor locators for `get_email_thread`. The latter searches allowed folders and returns chronological metadata and bounded recent bodies. Thread scans inspect up to 1,000 candidates per folder and 3,000 overall; a partial scan is reported. Subject alone never defines a thread. Reading or searching preserves message read state.
