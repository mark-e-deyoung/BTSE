# R77 — absolute Unix transport deadline (candidate)
Independent from R76 dynamic service, exact R75 predecessor.
A paced header with inter-byte gaps shorter than the idle timeout
can hold a client slot indefinitely. Existing socket inactivity guard
remains; add a four-second monotonic relative timer on the exact accepted
socket, cancel/join on handler retirement and report observer-only
deadline event. No cancellation of application work, proof of no side
effect, or permission to retry; a handler blocked outside socket I/O
may outlive its transport deadline. Tests use actual owned AF_UNIX
sockets, no acquisition or provider. Original predecessor must fail for
the paced header assertion, corrected two tests + seven R71 regressions
run in normal and optimized Python. Converge with R76 only after evidence.

R78 convergence adds structured sanitized socket-close diagnostics and a
regression test; original R77 evidence retains the benign BrokenPipe traceback.
