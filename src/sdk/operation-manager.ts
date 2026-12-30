import { SentinelError } from './sdk.errors.js';
import { readAbortSignalState } from './sdk.validation.js';

export const DEFAULT_MAX_CONCURRENT_OPERATIONS = 4;
export const MAX_CONCURRENT_OPERATIONS = 16;

export class OperationManager {
  readonly #maximum: number;
  #active = 0;

  constructor(maximum: number) {
    if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_CONCURRENT_OPERATIONS) {
      throw new SentinelError('INVALID_INPUT', 'createSentinel');
    }
    this.#maximum = maximum;
  }

  get maximum(): number { return this.#maximum; }

  async run<T>(operation: string, signal: AbortSignal | undefined, work: () => Promise<T>): Promise<T> {
    if (this.#active >= this.#maximum) throw new SentinelError('CAPACITY_EXCEEDED', operation);
    this.#active += 1;
    try {
      if (signal !== undefined && readAbortSignalState(signal, operation)) throw new SentinelError('CANCELLED', operation);
      const result = await work();
      if (signal !== undefined && readAbortSignalState(signal, operation)) throw new SentinelError('CANCELLED', operation);
      return result;
    } finally {
      this.#active -= 1;
    }
  }
}
