import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import esbuild from 'esbuild';
import { copy } from 'esbuild-plugin-copy';
import importGlobPluginPkg from 'esbuild-plugin-import-glob';
import graphqlLoaderPluginPkg from '@luckycatfactory/esbuild-graphql-loader';
import nativeNodePlugin from './plugin/native.node.plugin.ts';
import nodeGypBuildShimPlugin from './plugin/node-gyp-build-shim.plugin.ts';
import { generateEsmPlugin } from './plugin/generate-esm-plugin.ts';
import { BUILD_ENTRY_POINTS, BUILD_INJECTED_MODULES } from './entry-points.ts';

// Both plugins are CommonJS. Their published types describe the factory as the
// module's default export, while the ESM interop wrapper puts it one level deeper.
const { default: importGlobPlugin } = importGlobPluginPkg as unknown as { default: typeof importGlobPluginPkg };
const { default: graphqlLoaderPlugin } = graphqlLoaderPluginPkg as unknown as { default: typeof graphqlLoaderPluginPkg };

const args = process.argv.slice(2).filter((a) => a !== '--watch');
const isWatch = process.argv.includes('--watch');
const arg = args.shift();
const isScript = arg === '--script';
const isDev = isScript || arg === '--development';
const scriptName = isScript ? args.shift() : undefined;

const gitRevision = () => {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
};
// Frozen in the bundle: a runtime environment variable must not contradict the code that actually runs
const buildCommit = process.env.BUILD_COMMIT || gitRevision();
// A release build is the one made from a tag
const buildIsRelease = process.env.TAG_VERSION ? 'true' : '';

const entryPoints: string[] = [];

if (scriptName) {
  entryPoints.push(scriptName);
} else {
  entryPoints.push(...BUILD_ENTRY_POINTS);
}

// safeEjs evaluates the ejs sources inside its sandbox; inline them so the bundle needs no node_modules.
const ejsDirectory = path.dirname(createRequire(import.meta.url).resolve('ejs'));
const safeEjsSources = Object.fromEntries(['ejs.js', 'utils.js'].map((file) => [file, fs.readFileSync(path.join(ejsDirectory, file), 'utf8')]));

const buildOptions = {
  logLevel: 'info',
  define: {
    'process.env.NODE_ENV': JSON.stringify(isDev ? 'development' : 'production'),
    'process.env.BUILD_COMMIT': JSON.stringify(buildCommit),
    'process.env.BUILD_IS_RELEASE': JSON.stringify(buildIsRelease),
    __SAFE_EJS_SOURCES__: JSON.stringify(safeEjsSources),
  },
  plugins: [
    generateEsmPlugin(),
    importGlobPlugin(),
    graphqlLoaderPlugin(),
    nativeNodePlugin(),
    nodeGypBuildShimPlugin(),
    copy({
      assets: {
        from: ['./node_modules/@datadog/pprof/prebuilds/**/*'],
        to: ['./prebuilds'],
      },
    }),
    copy({
      assets: {
        from: ['./node_modules/source-map/lib/mappings.wasm'],
        to: ['.'],
      },
    }),
  ],
  entryPoints,
  inject: BUILD_INJECTED_MODULES,
  entryNames: '[name]',
  bundle: true,
  platform: 'node',
  target: ['node22'],
  minifyWhitespace: !isDev,
  minifyIdentifiers: false,
  minifySyntax: !isDev,
  lineLimit: isDev ? undefined : 160,
  keepNames: true,
  sourcemap: true,
  outdir: 'build',
  external: [
    'apollo-server-errors', // required by graphql-constraint-directive in dead code when using Apollo 4+
  ],
} satisfies esbuild.BuildOptions;

if (isWatch) {
  let buildCount = 0;

  // Log rebuild events so the watch runner (builder/dev/watch.ts) can detect them
  const watchPlugin: esbuild.Plugin = {
    name: 'watch-plugin',
    setup(build) {
      let startTime = 0;
      build.onStart(() => {
        startTime = Date.now();
        buildCount += 1;
        if (buildCount > 1) {
          console.log('🔨 Rebuilding...');
        }
      });
      build.onEnd((result) => {
        const duration = Date.now() - startTime;
        if (result.errors.length > 0) {
          console.error(`❌ Build failed with ${result.errors.length} error(s)`);
          // Notify the parent so it can cancel any pending restart
          if (process.send && buildCount > 1) {
            process.send({ type: 'rebuild-failed' });
          }
        } else if (buildCount === 1) {
          console.log('✅ Initial build complete');
          // Signal the parent (builder/dev/watch.ts) via IPC that the initial
          // build is done so it can start the app process.
          if (process.send) {
            process.send({ type: 'initial-build-complete' });
          }
        } else {
          console.log(`✅ Rebuild complete in ${duration}ms`);
          // Signal the parent to restart the app process.
          if (process.send) {
            process.send({ type: 'rebuild-complete' });
          }
        }
      });
    },
  };

  const context = await esbuild.context({
    ...buildOptions,
    plugins: [...buildOptions.plugins, watchPlugin],
  });
  await context.watch();
  console.log('👀 Watching for changes...');
} else {
  await esbuild.build(buildOptions);
}
