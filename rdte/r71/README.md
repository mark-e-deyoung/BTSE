# R71 operational ingress — candidate, NOT acceptance

Exact R70 predecessor b11736110a26436ceb509a783c7880b7344bde47 is preserved.
Source review identifies three direct falsifiers: lexical '..' bypasses the
owned-root check, duplicated Content-Length can bypass the first-value check,
and error-level verbosity suppresses required observer lifecycle/pulse events.
Additional candidate guards reject ambiguous or non-ASCII Authorization,
non-printable local tokens, and bound idle AF_UNIX clients to two seconds of
inactivity. Recheck enrolled path custody immediately before each snapshot.
This is not atomic same-UID filesystem custody, an absolute request deadline,
HLIB authentication, live worker liveness, task mutation or acquisition.
No worker, provider, scheduler, public network or production authority added.

Two independent direct public standard-runner jobs: predecessor three
counterexamples must fail for their assertion (not setup), candidate seven
tests must pass in normal and optimized Python. Original logs and exact source
identity retained. Full R70 real functional integration remains a separate
required follow-on; no checkpoint promotion until terminal evidence reviewed.

First run 49017961087: candidate seven normal + seven optimized passed;
predecessor lane failed before executing tests because shallow checkout omitted
the exact predecessor object. Corrected checkout depth and asserted original
blob identity; retained original failure. R70 full integration workflow is
explicitly enabled for the R71 branch to qualify unchanged runtime behavior.
