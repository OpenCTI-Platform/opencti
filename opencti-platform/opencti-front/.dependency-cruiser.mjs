// Circular dependency check, run in CI with `yarn check-circular`.
// Runtime cycles only: dynamic import() edges are dropped from the graph before cycle
// detection, so a static cycle cannot hide behind a shorter cycle through an import().
// Cycles through an import() are not checked.
// Cycles that already exist are listed in .dependency-cruiser-known-violations.json and
// ignored; only new ones fail.
// `yarn depcruise src --config .dependency-cruiser.mjs --no-ignore-known` lists them all. Regenerate that file with `yarn check-circular:baseline`
// after breaking a cycle, so it cannot come back.
/** @type {import('dependency-cruiser').IConfiguration} */
export default {
  forbidden: [
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Runtime import cycle: a module can read an undefined value from the other side. Move the shared code to a module that imports neither side.',
      from: {},
      to: { circular: true },
    },
  ],
  options: {
    // A dynamic import() (React.lazy routes) is evaluated later, so it cannot break module initialisation.
    exclude: { dynamic: true },
    doNotFollow: { path: 'node_modules' },
    // false: TypeScript is transpiled first, so imports used only as types drop out
    // and only runtime cycles are reported.
    tsPreCompilationDeps: false,
    // Carries the @common, @components and src/ path aliases.
    tsConfig: { fileName: 'tsconfig.front.json' },
  },
};
