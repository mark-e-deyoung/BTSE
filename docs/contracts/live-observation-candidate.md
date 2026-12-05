# Live observation contract — candidate 0.1

This is a proposed public-safe interface, not a released product contract.

A cached discovery observation is not a current swarm measurement. A targeted live query is scoped to an authorized vantage, an observation deadline, a target identity and explicit work budgets. A vantage is identified by an opaque stable identifier and an epoch; region labels are descriptive, not authorization or proof of independence. Record address family, route identity/readiness proof, probe method, timestamps and expiration, outcomes and limitations. No credentials in observations.

Separate evidence: METADATA_VERIFIED, PEER_ENDPOINTS_OBSERVED, PEER_REACHABLE, PIECES_OBSERVED, COMPLETE_PAYLOAD_VERIFIED. Outcomes such as EMPTY_SAMPLE, UNKNOWN_TRANSPORT, BUDGET_EXHAUSTED, POLICY_BLOCKED are not evidence of global absence. A peer list is not proof of seed status or content reachability. Multiple vantage evidence remains separately attributable; deduplicate endpoint observations only within compatible policy and time scopes. Distinct sockets require independent DHT node identities as described by BEP 45. Node-ID/address validation and actual iterative lookup must be qualified before deployment. Read-only reconnaissance does not announce or implicitly acquire payload.

The experiment fixture uses controlled BEP-5-style get_peers request/reply datagrams, not an actual general DHT implementation. It also compares controlled HTTP responses. The two isolated tunnel pairs deliberately expose distinct peer lists or source health. Actual global coverage improvement, provider concurrency, production gateway enforcement, v2/hybrid identity, metadata retrieval, DNS, IPv6 and content acquisition are not established by this test.

References: [BEP 5](https://www.bittorrent.org/beps/bep_0005.html), [BEP 42](https://www.bittorrent.org/beps/bep_0042.html), [BEP 45](https://www.bittorrent.org/beps/bep_0045.html), [WireGuard namespaces](https://www.wireguard.com/netns/).
