/**
 * Runtime import cycle gate. Reads `depcruise --output-type json` on stdin.
 *
 * Usage: node check-circular.mjs <srcDir> <baselineFile> [--update]
 *
 * The baseline is the sorted set of circular imports (`from -> to`): imports whose target leads back
 * to their source. That is a property of the graph alone, so it is computed here from the cruised modules.
 * dependency-cruiser's own answer depends on its search order: --ignore-known matches the one cycle path
 * it happens to find, and its `circular` flag misses some circular imports, so an unrelated import inside
 * a large cycle makes known cycles look new. Any new cycle contains at least one import that was not
 * circular before, so comparing imports misses none.
 *
 * Fails on circular imports missing from the baseline, on baseline imports no longer circular
 * (so a broken cycle cannot come back unnoticed), and when fewer than half the .ts/.tsx files
 * of <srcDir> were parsed (TypeScript did not load and the check would pass blind).
 * --update rewrites the baseline instead of comparing.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { text } from 'node:stream/consumers';

const [srcDir, baselineFile, mode] = process.argv.slice(2);
const { modules } = JSON.parse(await text(process.stdin));

const isTs = (file) => /\.tsx?$/.test(file) && !file.endsWith('.d.ts');
const onDisk = readdirSync(srcDir, { recursive: true }).filter(isTs).length;
const parsed = modules.filter((m) => isTs(m.source) && m.dependencies.length > 0).length;

const graph = new Map(modules.map((m) => [m.source, [...new Set(m.dependencies.map((d) => d.resolved))]]));

/**
 * Breadth-first search: every module reachable from `start`, mapped to the module it was first reached from.
 * Map.forEach also visits entries added during the iteration, which makes it the queue.
 */
const searchFrom = (start) => {
  const previous = new Map((graph.get(start) ?? []).map((next) => [next, start]));
  previous.forEach((_, module) => (graph.get(module) ?? [])
    .filter((next) => !previous.has(next))
    .forEach((next) => previous.set(next, module)));
  return previous;
};
const searches = new Map();
const search = (start) => searches.get(start) ?? searches.set(start, searchFrom(start)).get(start);

/** Keys drop the extension so that converting a file from JavaScript to TypeScript keeps its imports known. */
const withoutExtension = (path) => path.replace(/\.[cm]?[jt]sx?$/, '');
const circular = new Map([...graph].flatMap(([from, targets]) => targets
  .filter((to) => search(to).has(from))
  .map((to) => [`${withoutExtension(from)} -> ${withoutExtension(to)}`, [from, to]])));
const edges = [...circular.keys()].sort();

/** Shortest cycle through the import `from -> to`, for the report. */
const cycleOf = ([from, to]) => {
  const pathTo = (module) => (module === to ? [to] : [...pathTo(search(to).get(module)), module]);
  return [from, ...pathTo(from)].join(' -> ');
};

console.log(`depcruise parsed ${parsed} TypeScript modules with imports (${onDisk} .ts/.tsx files on disk), ${edges.length} circular imports.`);

if (parsed < onDisk / 2) {
  console.error('Too few TypeScript modules were parsed: check that the TypeScript compiler loads.');
  process.exit(1);
}

if (mode === '--update') {
  writeFileSync(baselineFile, `${edges.join('\n')}\n`);
  console.log(`Wrote ${baselineFile}.`);
  process.exit(0);
}

const known = new Set(readFileSync(baselineFile, 'utf8').split('\n').map((line) => line.trim()).filter(Boolean));
const added = edges.filter((edge) => !known.has(edge));
const stale = [...known].filter((edge) => !circular.has(edge)).sort();

if (added.length > 0) {
  console.error(`\n${added.length} new circular import(s), not in ${baselineFile}:`);
  console.error(added.map((edge) => `  ${edge}\n    cycle: ${cycleOf(circular.get(edge))}`).join('\n'));
  console.error('Break the cycle: move the shared code to a module that imports neither side.');
  console.error('If a file in a known cycle was only moved or renamed, run `yarn check-circular:baseline` and commit the result.');
}
if (stale.length > 0) {
  console.error(`\n${stale.length} import(s) in ${baselineFile} are no longer circular:`);
  console.error(stale.map((edge) => `  ${edge}`).join('\n'));
  console.error('Run `yarn check-circular:baseline` and commit the result, so these cycles cannot come back.');
}
process.exitCode = added.length + stale.length > 0 ? 1 : 0;
