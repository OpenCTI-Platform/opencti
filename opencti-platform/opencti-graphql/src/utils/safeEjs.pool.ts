import conf from '../config/conf';
import type { WorkerRequest } from './safeEjs.worker';
import { createWorkerPool } from './workerPool';

const pool = createWorkerPool<WorkerRequest, string>({
  workerFile: 'safeEjs.worker.mjs',
  idlePoolSize: conf.get('safe_ejs:idle_pool_size') ?? 2,
  maxTasksPerWorker: conf.get('safe_ejs:max_renders_per_worker') ?? 1000,
  // A V8 flag of the process overrides these caps: --max-old-space-size the old generation (NODE_OPTIONS in the images),
  // --max-semi-space-size the young one (the Node 22 images)
  resourceLimits: {
    maxOldGenerationSizeMb: conf.get('safe_ejs:resource_limits:max_old_generation_size_mb') ?? 50,
    maxYoungGenerationSizeMb: conf.get('safe_ejs:resource_limits:max_young_generation_size_mb') ?? 10,
    codeRangeSizeMb: conf.get('safe_ejs:resource_limits:code_range_size_mb') ?? 10,
    stackSizeMb: conf.get('safe_ejs:resource_limits:stack_size_mb') ?? 4,
  },
  timeoutError: (timeout) => new Error(`Rendering timeout after ${timeout}ms`),
});

export const renderInPool = (request: WorkerRequest, timeout: number): Promise<string> => pool.run(request, timeout);

// Exposed for tests and for a clean platform shutdown.
export const shutdownSafeEjsPool = () => pool.shutdown();
