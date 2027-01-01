import type { Data } from 'ejs';
import type { SafeRenderOptions } from './safeEjs';
import { jsonMapperFormulasEnabled } from '../parser/json-mapper-formula';
import { renderInPool } from './safeEjs.pool';

export type WorkerOptions = {
  timeout?: number;
  useJsonEscape?: boolean;
  usePlainTextEscape?: boolean;
  // Adds patternFromValue / extractWithRegexp / decisionMatrix to the data, built in the worker
  useJsonMapperHelpers?: boolean;
};

export const safeRender = async (template: string, data: Data, options?: SafeRenderOptions & WorkerOptions): Promise<string> => {
  if (options?.useJsonMapperHelpers && !jsonMapperFormulasEnabled()) {
    throw new Error('JSON mapper formulas are disabled');
  }
  // Handle empty template directly without worker
  if (!template) {
    return '';
  }

  const timeout = options?.timeout ?? 5000; // Default 5 seconds

  // Handle escape function - remove it from options if it exists (can't be serialized)
  const workerOptions = { ...options };
  if (workerOptions.escape) {
    delete workerOptions.escape;
  }

  try {
    return await renderInPool({
      template,
      data,
      options: workerOptions,
      useJsonEscape: options?.useJsonEscape,
      usePlainTextEscape: options?.usePlainTextEscape,
      useJsonMapperHelpers: options?.useJsonMapperHelpers,
    }, timeout);
  } catch (error) {
    // Enhance error messages
    if (!(error instanceof Error)) {
      throw new Error('Unknown rendering error', { cause: error });
    }
    if (error.message.includes('Worker terminated')) {
      throw new Error('Rendering exceeded memory limits', { cause: error });
    }
    throw error;
  }
};
