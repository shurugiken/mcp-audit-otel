/**
 * The control catalog — the second half of the moat. Each entry maps an MCP
 * audit event to a specific, real control in SOC 2, HIPAA, CMMC/NIST 800-171, or
 * DORA. Every control id in this file was adversarially verified against its
 * authoritative source (AICPA TSC, eCFR Title 45, NIST SP 800-171 Rev. 2,
 * Regulation (EU) 2022/2554 + RTS 2024/1774).
 *
 * The `basis` flag is the integrity feature, stating HONESTLY what an MCP audit
 * log does for a control:
 *   - `records`   the audit event is itself the record the control requires to be
 *                 CREATED / CAPTURED. Co-bundled obligations in the same control
 *                 (retention, tamper-protection, examination) remain the
 *                 consumer's — the mapping text notes them.
 *   - `evidences` the control's real subject is elsewhere (ID assignment,
 *                 clock-sync, integrity crypto, access provisioning, enforcement);
 *                 the log corroborates it.
 *   - `feeds`     a downstream process or derived artifact (review, correlation,
 *                 an incident register, classification, retention) must consume
 *                 the log to satisfy the control.
 * An MCP log never "makes you compliant"; see the README boundary.
 */
import { AUDIT_EVENT_NAMES, type AuditEventName } from "../schema.js";
import type { ControlMapping } from "../catalog.js";

/** Every event type — for controls satisfied by the audit trail as a whole. */
const CORE_TRAIL: AuditEventName[] = [...AUDIT_EVENT_NAMES];

const SRC = {
  soc2: "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022",
  hipaa312: "https://www.ecfr.gov/current/title-45/section-164.312",
  hipaa308: "https://www.ecfr.gov/current/title-45/section-164.308",
  nist171r2: "https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final",
  dora: "https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng",
  doraRts: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng",
} as const;

export const CONTROLS: ControlMapping[] = [
  // ───────────────────────────── SOC 2 (AICPA TSC) ─────────────────────────────
  {
    framework: "SOC2",
    id: "CC7.2",
    title: "Detection and monitoring of anomalies / security events",
    auditRequirement:
      "The entity monitors system components and the operation of those components for anomalies indicative of malicious acts, natural disasters, and errors; anomalies are analyzed to determine whether they represent security events.",
    mcpEventMapping:
      "Each audit event records who invoked which component, with what params, the outcome and errors, and when — the substrate a SIEM runs anomaly detection over (unusual actor, off-hours access, abnormal params, error spikes).",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC7.3",
    title: "Evaluation of security events",
    auditRequirement:
      "The entity evaluates security events to determine whether they could or have resulted in a failure to meet objectives (security incidents) and, if so, takes action.",
    mcpEventMapping:
      "The actor + timestamp + tool/resource + params + outcome trail is the forensic record responders use to scope an event and judge whether it became an incident.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC7.1",
    title: "Detection of configuration changes and vulnerabilities",
    auditRequirement:
      "The entity uses detection and monitoring procedures to identify changes to configurations that introduce new vulnerabilities and susceptibilities to newly discovered vulnerabilities.",
    mcpEventMapping:
      "Events recording configuration- or state-changing tool calls give a change-detection trail; they cover the change half of CC7.1, not vulnerability scanning itself.",
    events: ["mcp.audit.config_change", "mcp.audit.tool_call"],
    basis: "feeds",
    confidence: "medium",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC6.1",
    title: "Logical access security over protected information assets",
    auditRequirement:
      "The entity implements logical access security software, infrastructure, and architectures over protected information assets to protect them from security events.",
    mcpEventMapping:
      "Every tool/resource call ties an authenticated actor to a specific protected asset with an allowed/denied outcome — evidence that logical access controls operate at the resource level.",
    events: [
      "mcp.audit.tool_call",
      "mcp.audit.resource_read",
      "mcp.audit.resource_subscribe",
      "mcp.audit.prompt_get",
      "mcp.audit.auth",
      "mcp.audit.auth_failure",
    ],
    basis: "evidences",
    confidence: "high",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC6.2",
    title: "User registration, authorization, and deprovisioning",
    auditRequirement:
      "Prior to issuing credentials and granting access, the entity registers and authorizes new users; credentials are removed when access is no longer authorized.",
    mcpEventMapping:
      "The actor-identity field lets auditors confirm all activity traces to a currently authorized identity and that a deprovisioned identity stops appearing after its removal date.",
    events: CORE_TRAIL,
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC6.3",
    title: "Role-based access / least privilege and segregation of duties",
    auditRequirement:
      "The entity authorizes, modifies, or removes access based on roles and responsibilities, considering least privilege and segregation of duties.",
    mcpEventMapping:
      "Actor + role + the specific tool/resource exercised lets reviewers check that actors only used capabilities consistent with their role and flag segregation-of-duties violations.",
    events: CORE_TRAIL,
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC6.8",
    title: "Prevention/detection of unauthorized or malicious software",
    auditRequirement:
      "The entity implements controls to prevent or detect and act on the introduction of unauthorized or malicious software.",
    mcpEventMapping:
      "Tool-invocation events (esp. code-execution/command tools with anomalous params) provide a detection trail for unauthorized executable actions routed through the MCP server.",
    events: ["mcp.audit.tool_call"],
    basis: "feeds",
    confidence: "medium",
    sourceUrl: SRC.soc2,
  },
  {
    framework: "SOC2",
    id: "CC7.4",
    title: "Incident response program execution",
    auditRequirement:
      "The entity responds to identified security incidents by executing a defined incident response program to understand, contain, remediate, and communicate incidents.",
    mcpEventMapping:
      "The event trail is the primary forensic input for the understand and contain phases — reconstructing what an actor did, to which resources, over what window.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "medium",
    sourceUrl: SRC.soc2,
  },

  // ───────────────────────── HIPAA Security Rule (45 CFR 164) ─────────────────────────
  {
    framework: "HIPAA",
    id: "164.312(b)",
    title: "Audit controls (technical safeguard)",
    auditRequirement:
      "Implement hardware, software, and/or procedural mechanisms that record and examine activity in information systems that contain or use electronic protected health information.",
    mcpEventMapping:
      "An MCP audit event directly satisfies the 'record activity' half (actor, tool/resource, params, outcome, timestamp = an application audit trail per HHS). The 'examine' half is a consumer-run review.",
    events: CORE_TRAIL,
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.hipaa312,
  },
  {
    framework: "HIPAA",
    id: "164.308(a)(1)(ii)(D)",
    title: "Information system activity review (required)",
    auditRequirement:
      "Implement procedures to regularly review records of information system activity, such as audit logs, access reports, and security incident tracking reports.",
    mcpEventMapping:
      "The MCP events ARE the 'records of information system activity' this control mandates be reviewed; the control is satisfied when the entity runs a recurring review over them.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.hipaa308,
  },
  {
    framework: "HIPAA",
    id: "164.308(a)(5)(ii)(C)",
    title: "Log-in monitoring (addressable)",
    auditRequirement:
      "Procedures for monitoring log-in attempts and reporting discrepancies.",
    mcpEventMapping:
      "Authentication/session-establishment events (actor, timestamp, success vs failure, error detail) are exactly the 'log-in attempts' to monitor and the 'discrepancies' to report.",
    events: ["mcp.audit.initialize", "mcp.audit.auth", "mcp.audit.auth_failure"],
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.hipaa308,
  },
  {
    framework: "HIPAA",
    id: "164.308(a)(6)(ii)",
    title: "Security incident response and reporting (required)",
    auditRequirement:
      "Identify and respond to suspected or known security incidents; mitigate harmful effects; and document security incidents and their outcomes.",
    mcpEventMapping:
      "Events supply the detection signal (anomalous actor, error/failure spikes) and the timestamped substrate to reconstruct and document an incident and its outcome.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.hipaa308,
  },
  {
    framework: "HIPAA",
    id: "164.312(c)(2)",
    title: "Mechanism to authenticate ePHI / integrity corroboration (addressable)",
    auditRequirement:
      "Implement electronic mechanisms to corroborate that electronic protected health information has not been altered or destroyed in an unauthorized manner.",
    mcpEventMapping:
      "Events for write/modify/delete operations record who altered ePHI and when, letting the entity distinguish authorized from unauthorized changes — a detective integrity control complementing hashing/signing.",
    events: ["mcp.audit.tool_call", "mcp.audit.config_change"],
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.hipaa312,
  },
  {
    framework: "HIPAA",
    id: "164.312(a)(2)(i)",
    title: "Unique user identification (required)",
    auditRequirement:
      "Assign a unique name and/or number for identifying and tracking user identity.",
    mcpEventMapping:
      "The actor-identity field records the unique identifier accountable for each operation, operationalizing the 'tracking user identity' the rule requires and evidencing unique IDs are in use.",
    events: CORE_TRAIL,
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.hipaa312,
  },

  // ─────────────── CMMC Level 2 / NIST SP 800-171 Rev. 2 ───────────────
  {
    framework: "CMMC",
    id: "3.3.1",
    title: "Create and retain system audit logs and records",
    auditRequirement:
      "Create and retain system audit logs and records to the extent needed to enable monitoring, analysis, investigation, and reporting of unlawful or unauthorized system activity (timestamps, user/process ids, event descriptions, success/fail, objects involved).",
    mcpEventMapping:
      "The single most directly satisfied control: an MCP event captures the NIST-enumerated record content (actor=user/process id, tool/resource=event description, params, outcome=success/fail, timestamp). A retained MCP log IS the system audit log for the MCP component.",
    events: CORE_TRAIL,
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.2",
    title: "Trace actions to individual users (accountability)",
    auditRequirement:
      "Ensure that the actions of individual system users can be uniquely traced to those users so they can be held accountable.",
    mcpEventMapping:
      "Per-event actor identity is the unique linkage between a recorded action and the individual who performed it — exactly the traceability this control demands.",
    events: CORE_TRAIL,
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.3",
    title: "Review and update logged events",
    auditRequirement:
      "Periodically re-evaluate which event types are logged, since the set of events that should be logged changes over time.",
    mcpEventMapping:
      "The event taxonomy and field set are the concrete 'set of logged event types' this control requires be reviewed; the catalog is the auditable artifact for that review.",
    events: CORE_TRAIL,
    basis: "evidences",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.4",
    title: "Alert on audit logging process failure",
    auditRequirement:
      "Alert in the event of an audit logging process failure, including capture-mechanism failures and audit storage capacity being reached.",
    mcpEventMapping:
      "The logging_failure event type is the signal source for this alert; the alerting mechanism over it is an additional consumer-side control.",
    events: ["mcp.audit.logging_failure"],
    basis: "feeds",
    confidence: "medium",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.5",
    title: "Correlate audit review, analysis, and reporting",
    auditRequirement:
      "Correlate audit record review, analysis, and reporting processes for investigation of and response to suspicious activity.",
    mcpEventMapping:
      "Uniformly-fielded events (consistent actor, tool, params, outcome, synchronized timestamp) are correlation-ready and can be joined with OS/network/IdP logs in a SIEM.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.6",
    title: "Audit record reduction and report generation",
    auditRequirement:
      "Provide audit record reduction and report generation to support on-demand analysis and reporting.",
    mcpEventMapping:
      "Structured (not free-text) events are directly amenable to filtering and report generation by actor, tool, window, or failed outcome; this package's report CLI demonstrates that reduction.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.7",
    title: "Synchronize internal clocks for audit timestamps",
    auditRequirement:
      "Provide a capability that compares and synchronizes internal system clocks with an authoritative source to generate timestamps for audit records.",
    mcpEventMapping:
      "The timestamp field consumes the synchronized clock; recording UTC timestamps from an NTP-synced host satisfies the requirement. The clock-sync mechanism itself is host-level (consumer).",
    events: CORE_TRAIL,
    basis: "evidences",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.8",
    title: "Protect audit information and tools from unauthorized access/modification/deletion",
    auditRequirement:
      "Protect audit information and audit logging tools from unauthorized access, modification, and deletion.",
    mcpEventMapping:
      "Indirect: the event does not protect the log. Satisfaction comes from how the consumer stores it (append-only/off-host SIEM, restricted access). Events that record access to the audit store provide supporting evidence.",
    events: ["mcp.audit.config_change", "mcp.audit.logging_failure"],
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.3.9",
    title: "Limit management of audit logging to a privileged subset",
    auditRequirement:
      "Limit management of audit logging functionality to a subset of privileged users, separated from other privileges.",
    mcpEventMapping:
      "Events recording any actor who alters logging configuration or invokes audit-management tooling provide evidence that only the authorized subset manages it; enforcement of the restriction is a separate control.",
    events: ["mcp.audit.config_change"],
    basis: "evidences",
    confidence: "medium",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.1.7",
    title: "Capture execution of privileged functions in audit logs (logging element of 3.1.7)",
    auditRequirement:
      "Prevent non-privileged users from executing privileged functions and capture the execution of such functions in audit logs.",
    mcpEventMapping:
      "Covers only the audit-logging sub-requirement; the prevent-execution element is enforced by access control outside this library. Where MCP tools expose privileged functions, the event (actor + tool + params + outcome + timestamp) is the required audit log of privileged-function execution and helps detect non-privileged attempts.",
    events: ["mcp.audit.tool_call", "mcp.audit.config_change"],
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.1.12",
    title: "Monitor and control remote access sessions",
    auditRequirement:
      "Monitor and control remote access sessions; automated monitoring audits the connection activities of remote users.",
    mcpEventMapping:
      "When the server is reached over a remote transport (network.transport=tcp), its events audit remote-user connection activity; full coverage also needs VPN/gateway logs.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.4.3",
    title: "Log changes to organizational systems",
    auditRequirement:
      "Track, review, approve or disapprove, and log changes to organizational systems (activities before and after changes).",
    mcpEventMapping:
      "Configuration-affecting tool calls produce a change log (actor + change + params + outcome + timestamp) satisfying the logging element of this control.",
    events: ["mcp.audit.config_change", "mcp.audit.tool_call"],
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.14.6",
    title: "Monitor systems to detect attacks and indicators of attack",
    auditRequirement:
      "Monitor organizational systems, including inbound/outbound communications, to detect attacks and indicators of potential attacks (achieved by observing audit record activities in real time).",
    mcpEventMapping:
      "Streaming events (failed/anomalous calls, unexpected actors, error spikes) into real-time monitoring provides the 'audit record activities' this control names; outcome/error fields are the attack indicators.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },
  {
    framework: "CMMC",
    id: "3.14.7",
    title: "Identify unauthorized use of organizational systems",
    auditRequirement:
      "Identify unauthorized use of organizational systems (detectable via audit record monitoring).",
    mcpEventMapping:
      "Events expose who invoked which tool/resource with what result; unexpected actors, denied authorizations, or out-of-policy tool usage become detectable from the actor + outcome + tool fields.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.nist171r2,
  },

  // ─────────────── DORA — Reg (EU) 2022/2554 + RTS 2024/1774 ───────────────
  {
    framework: "DORA",
    id: "Art.9(1)",
    title: "Protection and prevention — continuous monitoring and control of ICT",
    auditRequirement:
      "Continuously monitor and control the security and functioning of ICT systems and tools and minimise the impact of ICT risk through appropriate security tools, policies and procedures.",
    mcpEventMapping:
      "Events give the always-on, queryable activity stream needed to monitor and control how ICT tools are exercised; per-tool granularity demonstrates monitoring of the specific components the server exposes.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "Art.9(4)(e)",
    title: "ICT change management — changes recorded in a controlled manner",
    auditRequirement:
      "Implement policies, procedures and controls for ICT change management ensuring all changes to ICT systems are recorded, tested, assessed, approved, implemented and verified in a controlled manner.",
    mcpEventMapping:
      "When a tool effects a change (write, config change, deployment), the event records who changed what, the result, and when — satisfying the 'recorded' element and evidencing controlled change.",
    events: ["mcp.audit.config_change", "mcp.audit.tool_call"],
    basis: "records",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "Art.10(1)",
    title: "Detection — promptly detect anomalous activities and ICT incidents",
    auditRequirement:
      "Have mechanisms to promptly detect anomalous activities, including ICT network performance issues and ICT-related incidents, and identify potential single points of failure.",
    mcpEventMapping:
      "Events are the raw data for anomaly detection: baseline normal usage and flag deviations (unusual actors, off-hours access, abnormal params, error spikes); outcome/error fields surface incidents.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "Art.10(3)",
    title: "Detection — resources to monitor user activity, anomalies and incidents",
    auditRequirement:
      "Devote sufficient resources and capabilities to monitor user activity, the occurrence of ICT anomalies and ICT-related incidents, in particular cyber-attacks.",
    mcpEventMapping:
      "An MCP audit log is precisely a user-activity monitoring capability — every invocation with actor, target, inputs, outcome and timestamp — the substrate for detecting anomalies and cyber-attacks.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "Art.17(2)",
    title: "ICT-related incident management — record all incidents and significant cyber threats",
    auditRequirement:
      "Record all ICT-related incidents and significant cyber threats and ensure consistent, integrated monitoring, handling and follow-up so root causes are identified, documented and addressed.",
    mcpEventMapping:
      "The timestamped, attributable event record captures and reconstructs an incident (which actor, via which tool/resource, with what params, producing what outcome, when) and supplies the root-cause trail. The adjudicated incident register is a process the consumer runs over this stream.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "Art.17(3)(b)",
    title: "Incident management — procedures to identify, track, log, categorise and classify incidents",
    auditRequirement:
      "Include procedures to identify, track, log, categorise and classify ICT-related incidents by priority, severity and criticality of impacted services.",
    mcpEventMapping:
      "The event schema supports the track and log elements (each operation logged, traceable across related events); outcome/error and affected resource feed the categorisation and severity classification, which the consumer's incident process performs.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.dora,
  },
  {
    framework: "DORA",
    id: "RTS Art.12",
    title: "RTS on ICT risk management — logging (events, retention, protection, failure detection, clock sync)",
    auditRequirement:
      "Develop and implement logging procedures covering: events to log and retention; log detail aligned to detect anomalies; logging of access/identity, change, capacity, ICT operations and network events; protection of logs against tampering/deletion/unauthorised access; detection of logging failures; and synchronisation of clocks to a reliable reference time source.",
    mcpEventMapping:
      "Events log ICT operations and access/identity activity at the detail needed for anomaly detection; outcome/errors support failure detection; timestamps satisfy the time-reference need IF the host clock is synced. The bulk of Art.12 — retention, tamper/access protection, and the logging-failure detection mechanism — is a procedure the consumer must run over the stream.",
    events: CORE_TRAIL,
    basis: "feeds",
    confidence: "high",
    sourceUrl: SRC.doraRts,
  },
];
