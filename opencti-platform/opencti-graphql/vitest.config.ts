import { defineConfig } from 'vitest/config';
import graphql from '@rollup/plugin-graphql';

export const buildTestConfig = (include: string[]) => defineConfig({
  plugins: [graphql()],
  test: {
    dir: './tests',
    include,
    testTimeout: 300000,
    teardownTimeout: 5000,
    // Load graphql-ws through Vite like the sources: otherwise it imports another copy of graphql than they do,
    // and does not recognize their GraphQLError (the build bundles a single copy).
    server: { deps: { inline: ['graphql-ws'] } },
    coverage: {
      provider: 'v8',
      include: ['src/**/*.{ts,js}'],
      exclude: ['src/generated/**', 'src/migrations/**', 'src/stixpattern/**', 'src/python/**'],
      reporter: ['text', 'json', 'html'],
      clean: false,
    },
  },
});

export default buildTestConfig(['**/*-test.{ts,js}']);
