# OAuth client registration persistence

Set `MCP_OAUTH_CLIENT_STORE` to an absolute file path inside a private writable directory. On Linux, give the directory mode 0700 and the server process ownership. When using the Docker image, mount only that state directory as writable; leave the container root filesystem read-only.

The server retains up to 32 client registrations that have completed authorization. Unapproved dynamic registrations are not written to disk. The file is replaced atomically with mode 0600 and is tied to the configured issuer URL. Treat it as confidential and keep it out of Git and image build contexts.

Access tokens, refresh tokens, authorization codes and pending consent forms remain in memory. A restart requires authorization again, but a previously approved client can reuse its registered client ID. A client ID lost before persistence was enabled must be registered again.
