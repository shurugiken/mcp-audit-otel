/**
 * Typed accessor over the control catalog: query controls by framework or by the
 * MCP audit event that satisfies them, and read the reverse (event -> controls)
 * index. The catalog data lives in ./catalog/controls.ts; this module is the
 * stable public surface for it (exported as `mcp-audit-otel/catalog`).
 */
import { SCHEMA_VERSION, type AuditEventName } from "./schema.js";
import { CONTROLS } from "./catalog/controls.js";

export type ComplianceFramework = "SOC2" | "HIPAA" | "CMMC" | "DORA";

/**
 * What an MCP audit log does for a control, honestly:
 *  - `records`   the log is itself the primary artifact the control requires.
 *  - `evidences` the control's real subject is elsewhere; the log corroborates it.
 *  - `feeds`     a downstream process (review, retention, correlation) must
 *                consume the log to satisfy the control.
 */
export type ControlBasis = "records" | "evidences" | "feeds";

export type ControlConfidence = "high" | "medium";

export interface ControlMapping {
  /** The compliance framework this control belongs to. */
  framework: ComplianceFramework;
  /** The exact, verified control identifier from the authoritative source. */
  id: string;
  /** Short control title. */
  title: string;
  /** The audit/logging obligation the control imposes. */
  auditRequirement: string;
  /** How an MCP audit event maps to / helps satisfy the control. */
  mcpEventMapping: string;
  /** Which audit-event types contribute to this control. */
  events: AuditEventName[];
  /** Honest classification of the log's role for this control. */
  basis: ControlBasis;
  /** Confidence in the mapping (all ids are verification-confirmed). */
  confidence: ControlConfidence;
  /** Authoritative source URL. */
  sourceUrl?: string;
}

/** Catalog schema/version, kept in lockstep with the event schema during 0.x. */
export const CATALOG_VERSION = SCHEMA_VERSION;

/** All control mappings (a defensive copy). */
export function getControls(): ControlMapping[] {
  return CONTROLS.map((c) => ({ ...c, events: [...c.events] }));
}

/** The distinct frameworks present in the catalog, in canonical order. */
export function getFrameworks(): ComplianceFramework[] {
  const order: ComplianceFramework[] = ["SOC2", "HIPAA", "CMMC", "DORA"];
  return order.filter((f) => CONTROLS.some((c) => c.framework === f));
}

/** Controls for a given framework. */
export function getControlsByFramework(framework: ComplianceFramework): ControlMapping[] {
  return getControls().filter((c) => c.framework === framework);
}

/** Controls that the given audit event type contributes to. */
export function getControlsForEvent(eventName: AuditEventName): ControlMapping[] {
  return getControls().filter((c) => c.events.includes(eventName));
}

/** Look up a single control by id (optionally scoped to a framework). */
export function getControl(
  id: string,
  framework?: ComplianceFramework,
): ControlMapping | undefined {
  return getControls().find(
    (c) => c.id === id && (framework === undefined || c.framework === framework),
  );
}

/** Reverse index: event type -> the controls it contributes to. */
export function eventControlIndex(): Record<AuditEventName, ControlMapping[]> {
  const index = {} as Record<AuditEventName, ControlMapping[]>;
  for (const control of getControls()) {
    for (const event of control.events) {
      (index[event] ??= []).push(control);
    }
  }
  return index;
}

/** Count of controls per framework. */
export function frameworkCounts(): Record<ComplianceFramework, number> {
  const counts = {} as Record<ComplianceFramework, number>;
  for (const f of getFrameworks()) {
    counts[f] = getControlsByFramework(f).length;
  }
  return counts;
}

export interface CatalogDocument {
  version: string;
  frameworks: ComplianceFramework[];
  counts: Record<ComplianceFramework, number>;
  controls: ControlMapping[];
}

/** The whole catalog as one machine-readable document (mirrors catalog.json). */
export function getCatalogDocument(): CatalogDocument {
  return {
    version: CATALOG_VERSION,
    frameworks: getFrameworks(),
    counts: frameworkCounts(),
    controls: getControls(),
  };
}
