# R73 receipt-time external broker fence — generated-only candidate

R26 existing ExternalAuthoritySource remains the sole injected authority.
Previous implementation samples time before the source call. Delayed positive
responses may pass with expired/stale evidence or cancelled caller. Candidate
propagates a bounded context, rejects a cancelled caller before contact,
resamples clock after the source call, rejects rollback, excessive read
duration, late/cancelled positive and rechecks receipt freshness/expiry.
No goroutine masks a non-cooperative provider; its call can still block until
it returns, so this is not proof of transport deadline enforcement. No HLIB
protocol, real authentication, native effect, gateway or release authority.
Independent exact predecessor red and full race-enabled existing Go suite plus
five repetitions of receipt-time controls. No main merge.