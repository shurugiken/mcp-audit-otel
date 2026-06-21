import {
  logs,
  type Logger,
  type LoggerProvider,
  type LogRecord,
} from "@opentelemetry/api-logs";
import { resetAuditLogger } from "../src/emit.js";

export interface Capture {
  records: LogRecord[];
}

/**
 * Register a global LoggerProvider that records every emitted LogRecord, so we
 * can assert on what the middleware/emitter produced. Resets the cached audit
 * logger so the new provider takes effect.
 */
export function installCapturingProvider(): Capture {
  const records: LogRecord[] = [];
  const logger: Logger = {
    emit: (record) => {
      records.push(record);
    },
    enabled: () => true,
  };
  const provider: LoggerProvider = {
    getLogger: () => logger,
  };
  logs.disable();
  logs.setGlobalLoggerProvider(provider);
  resetAuditLogger();
  return { records };
}

/** A minimal stub Logger for emit tests that pass it via EmitOptions.logger. */
export function stubLogger(): { logger: Logger; records: LogRecord[] } {
  const records: LogRecord[] = [];
  return {
    records,
    logger: {
      emit: (record) => {
        records.push(record);
      },
      enabled: () => true,
    },
  };
}
