import { SDKError } from './errors.js';

/**
 * Log levels
 */
export enum LogLevel {
  DEBUG = 0,
  INFO = 1,
  WARN = 2,
  ERROR = 3,
  NONE = 4,
}

/**
 * Logger configuration
 */
export interface LoggerConfig {
  level: LogLevel;
  prefix?: string;
  timestamp?: boolean;
}

/** Text is only logged under these names, or a name ending in `Id` or `Ids` */
const SAFE_TEXT = new Set(['id', 'state', 'from', 'to', 'code', 'mediaType', 'errorType']);

const REDACTED = '[redacted]';

/**
 * What may be logged about an error. The text of errors that are not from this SDK is
 * left out: a database error, for example, can quote the row it failed on.
 */
function describeError(error: Error): Record<string, unknown> {
  const { code } = error as { code?: unknown };
  return {
    name: error.name,
    ...(typeof code === 'string' || typeof code === 'number' ? { code } : {}),
    ...(error instanceof SDKError ? { message: error.message } : {}),
    // The first lines of a stack repeat the text
    stack: (error.stack ?? '')
      .replace(error.message, '')
      .split('\n')
      .filter((line) => /^\s+at .+:\d+:\d+\)?$/.test(line))
      .map((line) => line.trim()),
  };
}

function redactValue(key: string, value: unknown): unknown {
  if (value === undefined || value === null || typeof value === 'boolean' || typeof value === 'number') {
    return value;
  }
  if (typeof value === 'string') {
    return SAFE_TEXT.has(key) || key.endsWith('Id') ? value : REDACTED;
  }
  if (key.endsWith('Ids') && Array.isArray(value)) {
    return value.map((id) => (typeof id === 'string' ? id : REDACTED));
  }
  return REDACTED;
}

/** Keeps what is known to be harmless, instead of removing what looks secret */
function redact(data: unknown): unknown {
  if (data instanceof Error) return describeError(data);
  if (typeof data !== 'object' || data === null || Array.isArray(data) || ArrayBuffer.isView(data)) {
    return redactValue('', data);
  }
  return Object.fromEntries(Object.entries(data).map(([key, value]) => [key, redactValue(key, value)]));
}

/**
 * Structured logger that only writes IDs, numbers, booleans and states. Other values
 * become `[redacted]`, whatever the level.
 */
export class Logger {
  private config: LoggerConfig;

  constructor(config: Partial<LoggerConfig> = {}) {
    this.config = {
      level: config.level ?? LogLevel.WARN,
      prefix: config.prefix ?? '[ChatSDK]',
      timestamp: config.timestamp ?? true,
    };
  }

  private shouldLog(level: LogLevel): boolean {
    return level >= this.config.level;
  }

  private formatMessage(level: string, message: string, data?: unknown): string {
    const parts: string[] = [];
    
    if (this.config.timestamp) {
      parts.push(new Date().toISOString());
    }
    
    parts.push(this.config.prefix!);
    parts.push(`[${level}]`);
    parts.push(message);
    
    let formatted = parts.join(' ');
    
    if (data !== undefined) {
      formatted += ' ' + JSON.stringify(redact(data), null, 2);
    }
    
    return formatted;
  }

  debug(message: string, data?: unknown): void {
    if (this.shouldLog(LogLevel.DEBUG)) {
      console.debug(this.formatMessage('DEBUG', message, data));
    }
  }

  info(message: string, data?: unknown): void {
    if (this.shouldLog(LogLevel.INFO)) {
      console.info(this.formatMessage('INFO', message, data));
    }
  }

  warn(message: string, data?: unknown): void {
    if (this.shouldLog(LogLevel.WARN)) {
      console.warn(this.formatMessage('WARN', message, data));
    }
  }

  error(message: string, error?: unknown): void {
    if (this.shouldLog(LogLevel.ERROR)) {
      console.error(this.formatMessage('ERROR', message, error));
    }
  }

  setLevel(level: LogLevel): void {
    this.config.level = level;
  }

  getLevel(): LogLevel {
    return this.config.level;
  }
}

// Default logger instance
export const logger = new Logger();
