# Generated recovery after controller interruption

R26 remains the sole task store. All probes use disposable synthetic tasks in a
loopback-only Linux network namespace. A recovered UNKNOWN is unresolved and
does not authorize verification, a replacement attempt, or release.

For an enrolled worker the controller writes a fresh launch ID, source, task,
attempt, parent and lease identity after claim and before starting the process.
It records the observed child PID and start ticks with a hash of this launch.
The recovery receipt includes the source and hash of that binding. Hashes use
compact JSON with sorted keys and a trailing newline. This detects drift within
the owned fixture directory. It does not authenticate a rewritten directory.

Recovery holds the exclusive owner lease and checks enrollment, R26 state,
attempt, byte count, absence of digest and retirement of the exact occurrence.
A surviving worker inherits the lease. A lease alone cannot prove a binding.
Pending files are written exclusively and synced before same-directory rename.
Only one owner may publish. Existing evidence is never deliberately overwritten.

| Interruption | Allowed outcome on explicit recovery |
| --- | --- |
| Claim before launch record, or launch without child evidence | Remain RUNNING and block dispatch |
| Complete pending binding or published binding | Confirm retirement, then reconcile RUNNING to UNKNOWN |
| Recovery intent before R26 commit | Validate intent and retirement again, then reconcile |
| R26 UNKNOWN before final receipt | Publish the exact matching intent only |
| Matching final receipt | Read-only replay |
| Missing intent and receipt on UNKNOWN, conflicting names, partial or changed evidence | Refuse and retain evidence |

Older source generations are not migrated. The generated R75 CLI accepts
existing dynamic IDs only for status and recovery, with the R76 fixture gate.
Offline recovery requires the service and inherited worker leases to be gone.
The dynamic test explicitly removes its own observed stale socket inode under
the reacquired lease. Automated stale-socket recovery remains outside this test.

The R80B workflow exercises real process exits in Crash, Binding, OwnerDeath and
ReceiptGap, plus Routine, Dynamic and the R79 cancellation regression. Failure
to hit a trace marker fails that test. Process interruption tests do not simulate
power loss or arbitrary disk corruption.
