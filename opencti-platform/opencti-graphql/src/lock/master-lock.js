import { fork } from 'child_process';
import * as crypto from 'crypto';
import { TYPE_LOCK_ERROR, UnsupportedError } from '../config/errors';
import conf, { booleanConf, logApp } from '../config/conf';
import { lockResource } from '../database/redis';
import { meterManager } from '../config/tracing';
import { captureCallerStack, rebuildChildLockError } from './child-lock-error';

// Global variable for the child process
const USE_CHILD_LOCK = booleanConf('app:child_locking_process:enabled', false);
const CHILD_PROCESS_MEMORY = conf.get('app:child_locking_process:max_memory') ?? '256';
const lockProcess = {
  forked: undefined,
  callbacks: new Map(), // [op, { lock: fn, unlock: fn }]
};

// Node.js --watch mode sends internal IPC messages (e.g. { 'watch:require': ... })
// to child processes. These are not application messages and should be silently ignored.
const isNodeInternalMessage = (msg) => {
  if (!msg || typeof msg !== 'object') return false;
  return Object.keys(msg).some((key) => key.startsWith('watch:'));
};

const extractMessageKey = (msg) => {
  if (!msg || typeof msg !== 'object') {
    return undefined;
  }
  const { operation, type } = msg;
  if (typeof operation !== 'string' || operation.length === 0 || typeof type !== 'string' || type.length === 0) {
    return undefined;
  }
  return `${operation}-${type}`;
};

// -- Start the control lock manager
export const initLockFork = () => {
  if (!USE_CHILD_LOCK) {
    return;
  }
  if (!lockProcess.forked) {
    lockProcess.forked = fork('./build/child-lock.manager.mjs', {
      execArgv: [`--max-old-space-size=${CHILD_PROCESS_MEMORY}`],
    }, { detached: false });
    lockProcess.forked.on('message', (msg) => {
      const messageKey = extractMessageKey(msg);
      if (!messageKey) {
        // Silently ignore Node.js --watch internal IPC messages
        if (isNodeInternalMessage(msg)) return;
        const shape = (msg && typeof msg === 'object')
          ? { keys: Object.keys(msg) }
          : { receivedType: typeof msg };
        logApp.warn('[LOCKING] Ignoring malformed message from child lock process', {
          type: msg && typeof msg === 'object' ? msg.type : undefined,
          ...shape,
        });
        return;
      }
      if (lockProcess.callbacks.has(messageKey)) {
        lockProcess.callbacks.get(messageKey)(msg);
      } else {
        logApp.warn('[LOCKING] Locking message with invalid operation', { key: messageKey });
      }
    });
    lockProcess.forked.on('exit', (code, signal) => {
      // If exit is detected, exit the parent process
      // It should not happen in standard situation
      if (code !== 0) {
        logApp.error('[LOCKING] Child locking process died, stopping the platform', { code, signal, max_memory: CHILD_PROCESS_MEMORY });
      }
      // The code is null when the child is killed by a signal, an out of memory for example
      process.exit(code ?? 1);
    });
    logApp.info('[LOCKING] Locking fork process started');
  } else {
    logApp.info('[LOCKING] Locking fork process already started');
  }
};

// Record lock acquisition telemetry. Must run in THIS (main) process: it holds the metric exporter.
// The measurement itself is done next to the redlock acquire (redis.ts lockResource), in whichever
// process performs it (direct or lock child), and travels back with the lock/IPC message.
const recordLockAcquire = (acquireWaitMs, acquireAttempts) => {
  if (acquireWaitMs === undefined) {
    return;
  }
  meterManager.lockWait(acquireWaitMs);
  if (acquireAttempts > 1) {
    meterManager.lockContention();
  }
};

const removeAllCallbacksForOperation = (operation) => {
  lockProcess.callbacks.delete(`${operation}-lock`);
  lockProcess.callbacks.delete(`${operation}-unlock`);
  lockProcess.callbacks.delete(`${operation}-abort`);
};

// Unlock definition
const childUnlockResources = async (operation) => {
  const callerStack = captureCallerStack();
  return new Promise((resolve, reject) => {
    // Set up the unlock callback
    lockProcess.callbacks.set(`${operation}-unlock`, (msg) => {
      // Cleanup the callback map
      removeAllCallbacksForOperation(operation);
      // Resolve or reject depending on the unlock result
      if (msg.success) {
        resolve(msg);
      } else {
        reject(rebuildChildLockError(msg.error, callerStack));
      }
    });
    // Send the unlock operation to the child process
    lockProcess.forked.send({ type: 'unlock', operation });
  });
};

// Lock resources definition
const childLockResources = async (ids, args = {}) => {
  if (!lockProcess.forked) {
    throw UnsupportedError('Lock child fork not initialize');
  }
  const operation = crypto.randomUUID(); // Use crypto to fast ramdom generation
  const callerStack = captureCallerStack();
  const controller = new AbortController();
  const { signal } = controller;
  return new Promise((resolve, reject) => {
    // Set up the abort callback
    lockProcess.callbacks.set(`${operation}-abort`, () => {
      controller.abort({ name: TYPE_LOCK_ERROR });
    });
    // Set up the lock callback
    lockProcess.callbacks.set(`${operation}-lock`, (msg) => {
      if (msg.success) {
        recordLockAcquire(msg.acquireWaitMs, msg.acquireAttempts);
        const unlock = () => childUnlockResources(msg.operation);
        resolve({ operation, signal, unlock, result: msg });
      } else {
        // Cleanup the callback map
        removeAllCallbacksForOperation(operation);
        reject(rebuildChildLockError(msg.error, callerStack));
      }
    });
    // Send the lock operation to the child process
    lockProcess.forked.send({ type: 'lock', operation, ids, args });
  });
};

// Lock resources, direct or child, depending
export const lockResources = async (ids, args = {}) => {
  if (USE_CHILD_LOCK) {
    return childLockResources(ids, args);
  }
  const lock = await lockResource(ids, args);
  recordLockAcquire(lock.acquireWaitMs, lock.acquireAttempts);
  return lock;
};
