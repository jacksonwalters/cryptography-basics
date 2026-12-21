# PQC transition engineering roadmap

This roadmap targets Booz Allen's Washington, DC Post Quantum Cryptography
Engineer requisition R0254970. Its required qualifications include applied PQC
experience, software or security engineering, AWS experience, programming and
low-level fundamentals, secure protocols and PKI, documentation for security
authorization, and experience leading small projects. It also lists a bachelor's
degree in physics, mathematics, or computer science and the ability to obtain a
Secret clearance. Cloud lab automation and cloud security operations appear
among the preferred qualifications. [Employer posting](https://bah.wd1.myworkdayjobs.com/en-US/bah_jobs/job/Washington-DC/Post-Quantum-Cryptography-Engineer_R0254970)

Your ML-KEM implementation experience and the existing labs give you a starting
point for the algorithm and protocol pieces. The [ML-DSA lessons](examples/ml-dsa/README.md)
cover signing and verification. The [TLS lab](examples/tls13/README.md) shows a
negotiated hybrid group, ECDSA authentication, and the Hello bytes that support
the finding. Build on that work by answering one operational question: **Can
you migrate a service to PQC, prove what changed, and explain the remaining
dependencies to the team that owns it?**

## Build one migration pilot

Use a small Linux service behind a TLS-terminating proxy. Give the client-facing
and proxy-to-origin connections independent TLS policies. Develop the pilot
locally, then reproduce it on AWS. Keep the scenario the same as you add
networking, PKI, cloud key management, and assessment evidence.

| Order | Learn and apply | Demonstrate |
| --- | --- | --- |
| 1. TLS and Linux networking | TCP listeners, DNS names, TLS termination, group and signature negotiation, and runtime configuration. | Record negotiated group, peer signature, and verification result for both legs. Show a case where the edge negotiates hybrid and the origin still negotiates classical. Enable hybrid on the origin and reproduce the test. |
| 2. PKI and trust | X.509 chains, trust anchors, SANs, key usage, certificate rotation, and service identity. Review FIPS 203, 204, and 205 at the integration level, including key and signature sizes and protocol support. | Replace the lab's self-signed leaf with a private CA and test trust failures, hostname mismatch, and rotation. Test an ML-DSA chain on a supported stack and record peer compatibility. Explain when a hash-based SLH-DSA signature might suit an artifact verifier. |
| 3. AWS networking and signing | VPC subnets and routing, security groups, EC2 roles, IAM policy evaluation, and KMS key policies and audit events. | Reproduce the two TLS legs on EC2. Use an ML-DSA KMS key to sign a small release manifest and verify it locally with the exported public key. Show a denied signing attempt by a separate role and record the audit event. Reproduce the setup from versioned configuration and document teardown. |
| 4. Discovery and rollout | Inventory public-key dependencies, identify data and device lifetimes, prioritize migration risk, and decide what to do with peers that lack hybrid support. | Produce an inventory, classical/hybrid compatibility matrix, pilot criteria, rollback procedure, and a measurement of handshake size or latency under stated conditions. Record the negotiated group per leg with software versions and configurations. |
| 5. Assessment and project ownership | Learn system boundaries, control implementation statements, assessment evidence, and the distinction between algorithm conformance and module validation. Scope the pilot and track tradeoffs and decisions. | Deliver an architecture diagram, a short assessment matrix linking requirements to evidence and findings, and a two-page rollout memo. Ask a collaborator to reproduce the pilot or review the evidence, and record what their feedback changes. |

Write the lab automation in Python and use your existing implementation work to
explain byte encodings, parameter sets, and low-level behavior. For the cloud
lab, distinguish the TLS connection to the KMS API from the algorithm of the
key used by KMS to sign a manifest. Check capability for the region and
endpoint you actually use. [AWS KMS post-quantum keys](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) ·
[AWS KMS transport security](https://docs.aws.amazon.com/kms/latest/developerguide/data-protection.html)

Use the NCCoE migration work for discovery and interoperability, NIST IR 8547
for transition planning, and RMF and SP 800-53A to structure the evidence.
For a FIPS 140-3 claim, verify the specific module, version, approved mode,
and operating conditions against its CMVP record and security policy.
[NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) ·
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) ·
[NIST RMF](https://csrc.nist.gov/pubs/sp/800/37/r2/final) ·
[NIST assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) ·
[Example CMVP record](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586)

## Start with evidence from one connection

Run the existing TLS lab and use the trace to draft the first two rows of
the pilot's compatibility matrix. For each run, record the offered group,
the group selected in ServerHello, the handshake signature, and the
certificate verification result. Write one sentence stating what the result
establishes for that connection.

```sh
openssl version
bash examples/tls13/compare-groups.sh --trace
```

Next, run the [TLS-terminating proxy lab](examples/tls13/README.md#measure-both-legs-of-a-tls-terminating-proxy)
and collect the same evidence independently on each leg.
Then run the [private CA lab](examples/tls13/README.md#verify-both-peers-with-a-private-ca)
to distinguish issuer trust from hostname verification. The interview demo is complete when a
reviewer can reproduce which leg is hybrid, explain which authentication
dependencies still use classical signatures, and see the evidence supporting
the rollout and rollback decisions.
