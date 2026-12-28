import { defineConfig, devices } from '@playwright/test';
import { FRONT_URL } from './tests_e2e/frontUrl';

const BASE_PATH = process.env.APP__BASE_PATH ?? '';
const BASE_URL = `${FRONT_URL}${BASE_PATH}`;

// https://playwright.dev/docs/browsers

/**
 * Read environment variables from file.
 * https://github.com/motdotla/dotenv
 */
// require('dotenv').config();

/**
 * See https://playwright.dev/docs/test-configuration.
 */
export default defineConfig({
  testDir: './tests_e2e',
  /* Run tests in files in parallel */
  fullyParallel: false,
  /* Fail the build on CI if you accidentally left test.only in the source code. */
  forbidOnly: !!process.env.CI,
  retries: 0,
  /* Opt out of parallel tests on CI: yarn's test:e2e script also hardcodes --workers=1 on the CLI
   * (which takes precedence over this value), so this only affects non-CI/local runs in practice.
   * See ci-test-end-to-end.yml for how the workflow e2e project is split across CI jobs instead. */
  workers: process.env.CI ? 1 : '25%',
  /* Reporter to use. See https://playwright.dev/docs/test-reporters */
  reporter: [
    ['list'],
    ['monocart-reporter', {
      name: 'OpenCTI Report',
      outputFile: './test-results/report.html',
      // global coverage report options
      coverage: {
        entryFilter: () => true,
        sourceFilter: (sourcePath: string) => sourcePath.startsWith('src'),
      },
    }],
  ],
  /* Shared settings for all the projects below. See https://playwright.dev/docs/api/class-testoptions. */
  use: {
    /* Base URL to use in actions like `await page.goto('/')`. */
    baseURL: BASE_URL,

    /* Collect trace when retrying the failed test. See https://playwright.dev/docs/trace-viewer */
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    ignoreHTTPSErrors: true,
  },
  expect: { timeout: 60000 },
  timeout: 200000,
  /* Configure projects for major browsers */
  projects: [
    {
      name: 'setup',
      testMatch: '**/*.setup.ts',
    },
    {
      name: 'init data',
      testMatch: 'dataForTesting/init.data.ts',
      use: {
        ...devices['Desktop Chrome'],
        storageState: 'tests_e2e/.setup/.auth/user.json',
      },
      dependencies: ['setup'],
    },
    {
      name: 'workflow setup',
      testMatch: 'workflow/threatAdvisoryWorkflowSetup.spec.ts',
      // Runs once every project depending on this one (form intake setup, workflow e2e) is done.
      teardown: 'workflow teardown',
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data'],
    },
    {
      name: 'workflow teardown',
      testMatch: 'workflow/threatAdvisoryTeardown.spec.ts',
      use: {
        ...devices['Desktop Chrome'],
        storageState: 'tests_e2e/.setup/.auth/user.json',
      },
    },
    {
      name: 'form intake setup',
      testMatch: 'formIntake/threatAdvisorySetup.spec.ts',
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data', 'workflow setup'],
    },
    {
      // Isolated from 'chromium' on purpose: these tests consume the workflow/form intake built by
      // 'workflow setup' and 'form intake setup'. Keeping that dependency chain out of 'chromium'
      // means CI can run this project alone (e.g. --project="workflow e2e (1)"), instead of the
      // setup projects being forced to re-run in every CI shard that filters 'chromium' tests by
      // --grep (Playwright always fully runs a project's dependencies, ignoring --grep/--grep-invert).
      //
      // Split in three so CI can run them as separate matrix jobs on separate runner VMs - real CPU
      // isolation, unlike raising Playwright's `workers` count within a single VM, whose CPU is
      // already mostly consumed by the ES/RabbitMQ/platform backend containers (measured ~7.6min of
      // shared setup cost is paid again per shard, but each shard then runs its slice of specs on
      // its own dedicated 4 vCPUs).
      // Balanced by measured duration: threatAdvisoryHappyFlow.spec.ts alone (~14min) is the longest
      // single file and can't be split further (its two tests share a `describe.serial` block), so
      // it gets its own shard; the remaining five specs are split ~evenly across the other two.
      name: 'workflow e2e (1)',
      testMatch: [
        'drafts/threatAdvisoryHappyFlow.spec.ts',
      ],
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data', 'workflow setup', 'form intake setup'],
    },
    {
      name: 'workflow e2e (2)',
      testMatch: [
        'drafts/threatAdvisoryOrgSharingRetry.spec.ts',
      ],
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data', 'workflow setup', 'form intake setup'],
    },
    {
      name: 'workflow e2e (3)',
      testMatch: [
        'drafts/threatAdvisoryRejectionByAnalystOrgC.spec.ts',
        'drafts/threatAdvisoryRejectionByManagerOrgA.spec.ts',
        'drafts/threatAdvisoryRejectionByManagerOrgC.spec.ts',
      ],
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data', 'workflow setup', 'form intake setup'],
    },
    {
      // Workflows on standard entity types (issue #20498): each spec sets, then deletes, the workflow
      // of an entity type no other spec runs a workflow on, so it needs no setup project. Kept out of
      // 'chromium' because a published workflow changes the status controls the chromium specs use;
      // CI runs it in the 'e2e workflow tests (2/3)' job, the lightest workflow job.
      name: 'workflow entities e2e',
      testMatch: [
        'workflow/groupingWorkflow.spec.ts',
        'workflow/caseIncidentClosingReason.spec.ts',
        'workflow/reportStatusMigration.spec.ts',
      ],
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data'],
    },
    {
      // Request access on the workflow (issue #20498, scenario 4) needs a platform organization, a
      // global setting that changes what every persona sees: alone in its project, and CI runs it with
      // --workers=1 ('e2e workflow tests (2/3)' job), so no other spec runs while the setting is on.
      // The spec restores the setting in afterAll and refuses to start with more than one worker, so
      // run it alone locally too:
      // npx playwright test --project="workflow request access e2e" --workers=1
      name: 'workflow request access e2e',
      testMatch: ['workflow/requestAccessWorkflow.spec.ts'],
      use: {
        ...devices['Desktop Chrome'],
        trace: 'retain-on-failure',
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      dependencies: ['init data'],
    },
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        storageState: 'tests_e2e/.setup/.auth/user.json',
        viewport: {
          width: 1920,
          height: 1080,
        },
      },
      testIgnore: [
        'workflow/threatAdvisoryWorkflowSetup.spec.ts',
        'workflow/threatAdvisoryTeardown.spec.ts',
        'formIntake/threatAdvisorySetup.spec.ts',
        'drafts/threatAdvisoryHappyFlow.spec.ts',
        'drafts/threatAdvisoryOrgSharingRetry.spec.ts',
        'drafts/threatAdvisoryRejectionByAnalystOrgC.spec.ts',
        'drafts/threatAdvisoryRejectionByManagerOrgA.spec.ts',
        'drafts/threatAdvisoryRejectionByManagerOrgC.spec.ts',
        'workflow/groupingWorkflow.spec.ts',
        'workflow/caseIncidentClosingReason.spec.ts',
        'workflow/reportStatusMigration.spec.ts',
        'workflow/requestAccessWorkflow.spec.ts',
      ],
      dependencies: ['init data'],
    },
    // {
    //   name: 'firefox',
    //   use: { ...devices['Desktop Firefox'] },
    // },
    //
    // {
    //   name: 'webkit',
    //   use: { ...devices['Desktop Safari']}
    // }

    /* Test against mobile viewports. */
    // {
    //   name: 'Mobile Chrome',
    //   use: { ...devices['Pixel 5'] },
    // },
    // {
    //   name: 'Mobile Safari',
    //   use: { ...devices['iPhone 12'] },
    // },

    /* Test against branded browsers. */
    // {
    //   name: 'Microsoft Edge',
    //   use: { ...devices['Desktop Edge'], channel: 'msedge' },
    // },
    // {
    //   name: 'Google Chrome',
    //   use: { ...devices['Desktop Chrome'], channel: 'chrome' },
    // },
  ],

  /* Run your local dev server before starting the tests */
  webServer: process.env.E2E_FRONT_URL ? undefined : {
    command: `APP__BASE_PATH=${BASE_PATH} yarn start`,
    url: BASE_URL,
    reuseExistingServer: !process.env.CI,
  },

});
