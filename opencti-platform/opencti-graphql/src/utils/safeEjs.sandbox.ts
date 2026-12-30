import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { Data } from 'ejs';

// A sandbox is a V8 context of its own, with its own intrinsics and its own ejs instance.
// A write on Math, JSON, Array and friends stays inside the sandbox that made it.

export interface EjsSandbox {
  readGlobals: (names: string[]) => Record<string, unknown>;
  runInContext: (code: string) => unknown;
  generateProgram: (template: string, options: ProgramOptions) => GeneratedProgram;
  compile: (program: string, isAsync: boolean) => CompiledProgram;
  run: (render: CompiledProgram, data: Data, options: RunOptions) => string | Promise<string>;
}

export type CompiledProgram = (...args: unknown[]) => unknown;

export type GeneratedProgram = {
  source: string;
  // The template text EJS numbered its lines against
  text: string;
};

export type ProgramOptions = {
  delimiter: string;
  openDelimiter: string;
  closeDelimiter: string;
  rmWhitespace?: boolean | undefined;
};

export type RunOptions = {
  // The template source, quoted in the message of a runtime error
  template: string;
  include: (...args: unknown[]) => unknown;
  async?: boolean | undefined;
  escape?: ((markup: any) => string) | undefined;
};

type EjsModule = Record<string, unknown>;
type SandboxRequire = (name: string) => unknown;

// The sandbox evaluates ejs from its source. A bundle carries that source inlined by the builder,
// since production images ship without node_modules; unbundled code reads it from node_modules.
declare const __SAFE_EJS_SOURCES__: Record<string, string> | undefined;

const readEjsSource = (fileName: string) => {
  if (typeof __SAFE_EJS_SOURCES__ !== 'undefined') {
    return __SAFE_EJS_SOURCES__[fileName];
  }
  const ejsDirectory = path.dirname(createRequire(import.meta.url).resolve('ejs'));
  return fs.readFileSync(path.join(ejsDirectory, fileName), 'utf8');
};

// Extra parameters shadow globals for that module only
const compileModule = (fileName: string, shadowed = '') => new vm.Script(`(function (module, exports, require${shadowed}) {${readEjsSource(fileName)}\nreturn module.exports;})`);

const EJS_SCRIPTS: Record<string, vm.Script> = {
  ejs: compileModule('ejs.js', ', Function'),
  './utils.js': compileModule('utils.js'),
};

// ejs only reaches for fs and path to read template files from disk, which never happens here:
// templates arrive as strings. The stubs keep it from touching the real modules.
const NODE_STUBS: Record<string, unknown> = {
  fs: {},
  path: {
    join: (...parts: string[]) => parts.join('/'),
    dirname: (target: string) => target,
    resolve: (...parts: string[]) => parts.join('/'),
    extname: () => '',
  },
};

const loadEjsInSandbox = (context: vm.Context): EjsModule => {
  // ejs needs the global object as it loads
  const globalAccessor = vm.runInContext('(function () { return () => globalThis; })', context);
  const loaded: Record<string, unknown> = {};
  const sandboxRequire: SandboxRequire = (name) => {
    if (name in NODE_STUBS) {
      return NODE_STUBS[name];
    }
    if (name in loaded) {
      return loaded[name];
    }
    const script = EJS_SCRIPTS[name];
    if (!script) {
      throw new Error(`Module is not available to templates: ${name}`);
    }
    const module = { exports: {} };
    const factory = script.runInContext(context) as (m: typeof module, e: unknown, r: SandboxRequire, f: unknown) => unknown;
    loaded[name] = factory(module, module.exports, sandboxRequire, globalAccessor);
    return loaded[name];
  };
  return sandboxRequire('ejs') as EjsModule;
};

// Builds the program EJS compiles a template into, with its text chunks written as escaped literals
const PROGRAM_GENERATOR = `(ejs) => (template, options) => {
  const literal = (text) => JSON.stringify(text).replace(/[<>$\\x60'/*]/g, (c) => '\\\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  const program = new ejs.Template(template, { ...options, compileDebug: true });
  const append = (text) => { program.source += '; __append(' + literal(text) + ')\\n'; };
  program._addOutput = (line) => {
    const text = program.truncate ? line.replace(/^(?:\\r\\n|\\r|\\n)/, '') : line;
    program.truncate = false;
    if (text) {
      append(text);
    }
  };
  const { openDelimiter: open, closeDelimiter: close, delimiter } = program.opts;
  const scanLine = program.scanLine;
  program.scanLine = (line) => {
    const isLiteralOpen = line === open + delimiter + delimiter;
    if (isLiteralOpen || line === delimiter + delimiter + close) {
      program.mode = ejs.Template.modes.LITERAL;
      append(isLiteralOpen ? open + delimiter : delimiter + close);
      return;
    }
    scanLine.call(program, line);
  };
  program.generateSource();
  return { source: program.source, text: program.templateText };
}`;

// Wraps the program with its output buffer, its scope and the error report EJS gives
const programFrame = (program: string, isAsync: boolean) => `(${isAsync ? 'async ' : ''}function (__data, escapeFn, include, ____safe____template) {
var __line = 1;
var __output = '';
function __append(s) { if (s !== undefined && s !== null) __output += s; }
try {
with (__data) {
${program}
}
return __output;
} catch (__error) {
const __lines = ____safe____template.split('\\n');
const __start = __line > 3 ? __line - 3 : 0;
const __quoted = __lines.slice(__start, __line + 3)
  .map((text, index) => (index + __start + 1 === __line ? ' >> ' : '    ') + (index + __start + 1) + '| ' + text)
  .join('\\n');
__error.message = 'ejs:' + __line + '\\n' + __quoted + '\\n\\n' + __error.message;
throw __error;
}
})`;

// Templates cannot load modules. V8 refuses an escaped keyword but accepts it in names and strings, so compiling a copy is enough to tell them apart.
const assertNoModuleImports = (frame: string) => {
  if (frame.includes('import')) {
    new vm.Script(frame.replaceAll('import', 'impor\\u0074'));
  }
};

// Reports the syntax errors of a program before it is wrapped
const createProgramParser = () => {
  const context = vm.createContext(Object.create(null));
  const sync = vm.runInContext('(body) => { Function(body); }', context) as (body: string) => void;
  const async = vm.runInContext('(body) => { (async () => {}).constructor(body); }', context) as (body: string) => void;
  return (program: string, isAsync: boolean) => (isAsync ? async : sync)(program);
};

export type ErrorSource = { name?: string; message?: string; stack?: string };
export type RestoreError = (source: ErrorSource) => Error;

// An error raised inside the sandbox belongs to its realm, so `instanceof Error` is false for it
// in the host. Callers rely on that check, so rebuild a host error from it, letting the caller map
// a known error name back to its public type.
const toHostError = (error: unknown, restoreError?: RestoreError): Error => {
  if (error instanceof Error) {
    return error;
  }
  const source = (error ?? {}) as ErrorSource;
  if (restoreError) {
    return restoreError({ name: source.name, message: source.message ?? String(error), stack: source.stack });
  }
  const hostError = new Error(source.message ?? String(error));
  if (source.name) {
    hostError.name = source.name;
  }
  if (source.stack) {
    hostError.stack = source.stack;
  }
  return hostError;
};

// Runs a compiled program and settles with primitives only. The conversions happen in the sandbox:
// the host never reads, converts or awaits a value made by a template.
const PROGRAM_RUNNER = `(() => {
  const text = String;
  const read = (error, key) => {
    try {
      const value = error[key];
      return value === undefined || value === null ? undefined : text(value);
    } catch { return undefined; }
  };
  const report = (error, fail) => {
    let message = read(error, 'message');
    if (message === undefined) {
      try { message = text(error); } catch { message = ''; }
    }
    fail(read(error, 'name'), message, read(error, 'stack'));
  };
  return {
    sync: (render, data, escape, include, template, done, fail) => {
      let result;
      try { result = text(render(data, escape, include, template)); } catch (error) { report(error, fail); return; }
      done(result);
    },
    async: async (render, data, escape, include, template, done, fail) => {
      let result;
      try { result = text(await render(data, escape, include, template)); } catch (error) { report(error, fail); return; }
      done(result);
    },
  };
})()`;

type Settle = (render: CompiledProgram, data: Data, escape: unknown, include: unknown, template: string,
  done: (result: string) => void, fail: (name?: string, message?: string, stack?: string) => void) => unknown;

export const createEjsSandbox = (sandboxOptions?: { restoreError?: RestoreError }): EjsSandbox => {
  // Templates run in a context with a null-prototype global object
  const context = vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } });
  const ejsInSandbox = loadEjsInSandbox(context);
  const generate = (vm.runInContext(PROGRAM_GENERATOR, context) as (ejs: EjsModule) => EjsSandbox['generateProgram'])(ejsInSandbox);
  const restoreError = sandboxOptions?.restoreError;
  // Built outside the program, whose `var` declarations are hoisted over its whole frame
  const createScope = vm.runInContext('(data) => Object.assign(Object.create(null), data)', context) as (data: Data) => Data;
  const runner = vm.runInContext(PROGRAM_RUNNER, context) as { sync: Settle; async: Settle };
  const parseProgram = createProgramParser();
  return {
    // The globals handed to a template must be the sandbox's own, never the host's.
    readGlobals: (names) => vm.runInContext(`({${names.map((name) => `${JSON.stringify(name)}:${name}`).join(',')}})`, context),
    // Lets the caller build sandbox-realm values (a data clone, the guards) so nothing a template
    // reaches inherits from the host realm's shared prototypes.
    runInContext: (code) => vm.runInContext(code, context),
    generateProgram: (template, options) => {
      try {
        return generate(template, options);
      } catch (error) {
        throw toHostError(error, restoreError);
      }
    },
    compile: (program, isAsync) => {
      try {
        parseProgram(program, isAsync);
        const frame = programFrame(program, isAsync);
        assertNoModuleImports(frame);
        return vm.runInContext(frame, context) as CompiledProgram;
      } catch (error) {
        throw toHostError(error, restoreError);
      }
    },
    run: (render, data, { template, include, async: isAsync = false, escape }) => {
      const scope = createScope(data);
      const escapeFn = escape ?? ejsInSandbox.escapeXML;
      if (isAsync) {
        return new Promise<string>((resolve, reject) => {
          runner.async(render, scope, escapeFn, include, template, resolve, (name, message, stack) => reject(toHostError({ name, message, stack }, restoreError)));
        });
      }
      let output = '';
      let failure: Error | undefined;
      runner.sync(render, scope, escapeFn, include, template, (result) => {
        output = result;
      }, (name, message, stack) => {
        failure = toHostError({ name, message, stack }, restoreError);
      });
      if (failure) {
        throw failure;
      }
      return output;
    },
  };
};
