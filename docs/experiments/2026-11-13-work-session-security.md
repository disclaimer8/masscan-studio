# macOS work-session authorization update

The privileged work-session host pins its approved executable identities for the lifetime of the session. Replacing the host or runner requires fresh authorization through macOS. Stop or replace an older running host to apply the update.

The host validates the connecting process using the kernel audit token and code identity. Start and replacement generate their installation instructions from the selected executable and its expected hash.

The Studio test suite checks approved and mismatched identities, rejection of legacy staging requests, and validation of the prepared executable. See the [authorization guide](../../studio/AUTHORIZATION.md) for the operator workflow.
