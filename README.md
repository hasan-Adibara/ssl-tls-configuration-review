# SSL/TLS Configuration Review

TLS review is the most deceptively simple work in network pentesting: everyone can run testssl.sh, and almost nobody turns the output into findings a client can prioritize. After twelve years of reviewing configurations across web farms, load balancers, VPN gateways, SBCs and management planes, my position is that the scan is ten percent of the work. The value is in what you scan, what you compare the results against, and which endpoint you deliberately saved for last.

## Where the scan actually fails

The classic failure is scanning what the asset register says exists. The real TLS estate always contains hosts the register does not: appliance admin interfaces, replication endpoints, legacy management cards on PDUs and UPSes, and the second listener on the load balancer nobody touched since the migration. I find the interesting TLS findings by scanning the network's edges, not its front doors - take the IP inventory from the segmentation review and TLS-fingerprint every management and service port, not just 443.

Second failure: trusting the scanner's letter grade. A+, B, these grades collapse decisions the client needs to see separately. A host can rate fine on ciphers while shipping a certificate with a 2048-bit RSA key shared across fourteen hosts, an OCSP URL that no longer resolves, and a SAN that leaks a three-tier-internal hostname. Report the grade as one line and spend the space on the decisions.

## The decision points that matter

Protocol and cipher analysis needs a reference, and the reference must be the client's own standard, not a generic internet grade. If the client has adopted BSI TR-02102 or NIST SP 800-52 as their baseline, findings are deviations from that baseline; if they have no baseline, that absence is the first finding, because otherwise your report becomes an unsolicited hardening standard and remediation dies in committee. On telco estates the baseline question has a second layer: customer-facing TLS (the shop, the self-service portal, the APIs) usually follows the web baseline, while signaling and interconnect TLS (SIP-TLS, Diameter, GTP-C over TLS in some cores) follows vendor defaults that nobody has reviewed since commissioning. Review those separately; SBC TLS profiles set by the integrator are a reliably ugly find.

Certificate lifecycle is where I now spend the most time, because operational risk has overtaken cryptographic risk. Inventory: expiry dates clustered into a single renewal event (one failed renewal takes out half the estate - I have watched it happen to a payment portal on a Monday), weak or reused keys, wildcard certificates on the DMZ tier combined with any key-visibility problem anywhere, and internal hostnames in publicly logged certificates, which is free reconnaissance for anyone doing subdomain work against the client. Missing CT-log monitoring converts every future mis-issuance into a silent one.

## Non-HTTPS TLS and the management plane

SMTP, LDAP, MQTT, database wire protocols and appliance management interfaces all do TLS and all get reviewed with different threat models. STARTTLS-based services deserve downgrade testing: verify that the plaintext fallback fails closed, because a mail relay that silently accepts SMTP after a failed STARTTLS negotiation is a machine-in-the-middle invitation on any network where you can inject reset packets. LDAP with the "channel binding and signing" negotiation mismatch between client and DC patch levels is a classic
- test whether the estate actually enforces channel binding or just logs warnings, because many estates have lived in the warning regime since the 2020 hardening updates and nobody closed it out.

The management plane is the endpoint I assess last and weight highest. Appliance and out- of-band management TLS is consistently the weakest TLS in the estate - old Java crypto stacks, vendor tools with pinned legacy ciphers, iDRAC/iLO/IEM cards on firmware four versions back - and it is also the TLS that guards the keys to everything else. When I report management-plane TLS, I report it as a privilege-scope finding with the TLS detail as supporting evidence, and it lands differently with management than "TLS 1.0 enabled" ever would.

## mTLS and the trust store

Where the client claims mTLS, verify what the client-side validation actually enforces: does the service check the client certificate chain, revocation, or just the presence of a cert? Service meshes and appliance "certificate authentication" modes frequently reduce mTLS to possession of any cert from any CA in the store. And review the trust store itself on the endpoints that matter - I have found vendor security-scanner root CAs and long- forgotten proxy CAs installed on production gateways, which turns the estate's TLS assurance into a question of who still has that CA's key.

Scope and authorization. TLS scanning is low impact, but certificate inventory pulls and any active downgrade testing against production services should be time-boxed and approved, and testing termination endpoints behind CDNs or scrubbing services needs coordination so findings are attributed to the right hop.