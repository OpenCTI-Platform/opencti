// Module graph for the circular dependency check, run in CI with `yarn check-circular`:
// ../../scripts/ci/check-circular.mjs fails on circular imports missing from
// .dependency-cruiser-circular-edges.txt and on lines of it that are no longer circular.
// Regenerate that file with `yarn check-circular:baseline` after breaking a cycle, so it cannot come back.
// Runtime cycles only: dynamic import() edges are left out of the graph, so cycles through an import() are not checked.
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
