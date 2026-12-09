# VoIP Security Assessment

VoIP assessment is network pentesting plus a fraud discipline the network team usually does not share. The damage model is different: the realistic outcomes are toll fraud, service disruption and signaling manipulation rather than data theft, and the most severe findings are often invisible to a standard vulnerability scanner. This guide encodes the methodology we run against enterprise and telco PBX estates, with the telecom-specific failure modes that generic methodology misses.

## Discovery: map the telephony estate before touching it

Telephony estates are always larger and less documented than the client believes. Enumerate SIP services across the estate (5060/5061 and the non-standard ports that integrators love), identify the PBX platforms, SBCs, media gateways and the conference bridges, and map extensions through directory integrations, call-server configs and - where the client provides them - the numbering plan. The discovery output is the scope conversation: in every telco engagement I have run, discovery found gateways the security team did not know existed, typically a legacy PBX kept for one department and exposed on a management VLAN, or a test SBC running an EOL firmware with a public management interface. Reconcile against the client's inventory in writing before any active work; the delta is already a finding.

## Signaling: the assessment core

The signaling assessment asks three questions. First, registration and call admission: can an unauthenticated endpoint register (a scripted probe with a handful of extensions, never a five-thousand-extension sweep - I coordinate every registration attempt with the telephony team because a careless probe can wedge a production media gateway, and I have seen a colleague do exactly that to a carrier's IVR platform on a Friday)? Second, enforcement: is SIP TLS actually enforced end to end, or is 5060 cleartext accepting everything while 5061 exists for show, and is SRTP negotiated or is the media path (RTP) riding the internal segments in cleartext where a capture from any compromised host yields call audio? Third, the SBC: is it actually doing its job - topology hiding, media anchoring where configured, rate limiting, and do its "protection" profiles have real values or the integrator's defaults?

Extension probing deserves its own discipline note: controlled, small, and never during business-critical windows, because the same probe that demonstrates extension enumeration also lights up every desk phone's display in the office, and users noticing their phones ringing is an incident-ticket generator. A handful of extensions proves the technique; the report generalizes.

## Fraud vectors: the part the telecom business actually cares about

Toll fraud is the headline: an exposed or weakly authenticated SIP gateway is an international-dialing engine for strangers, and TollFraud campaigns against unauthenticated SIP are among the most common telecom findings in the industry. Assess the fraud controls explicitly: international routing permissions and who can change them, after-hours dial restrictions, IRSF (International Revenue Share Fraud) exposure paths - the premium/short-code ranges whose dialed sequences are the payload, and test-number abuse where ranges are reserved for testing but reachable in production. The evidence standard is strict: never complete an actual call to any premium or international destination. Demonstrate the routing path from call logs, dial-peer and route-plan configuration, and a controlled call to a client-owned safe destination; the fraud finding stands on the routing analysis, and a real completed call to a premium number is both a ROE violation and a payment to the fraudster.

Frame every fraud finding with an estimated financial exposure model - per-minute rates times plausible call volume times the detection delay observed in the client's fraud monitoring (or absence of monitoring) - because that is the language telecom management budgets against, and a fraud finding without a number gets filed as theoretical.

## PBX and

SBC hardening, reporting

Platform hardening follows the vendor guides (Asterisk, Cisco Unified CM, carrier SBCs) with attention to the telecom-specific defaults: default management accounts, vendor engineering access accounts that the integrator retained, management interface exposure per the DMZ and segmentation playbooks, and conference bridge access controls (PIN enforcement, participant enumeration, and whether the bridge is reachable from unauthenticated segments). Report structure: signaling integrity findings first, fraud exposure with the financial model second, hardening third. MITRE does not model telecom fraud well, which is precisely why the methodology and the evidence standard in the report matter more here than anywhere else in the network domain.

Scope and authorization. VoIP testing requires coordination with the telephony operations team, named test extensions and accounts, explicit prohibition on completed calls to premium or international destinations, and volume caps on all registration and probing activity against production call servers.