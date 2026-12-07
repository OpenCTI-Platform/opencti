import { Request } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { deleteInvestigation, seedInvestigationMatrix } from '../dataForTesting/investigationMatrix.data';

/*
 * The attack patterns matrix of an entity, on a real platform: what a mocked Relay environment cannot prove.
 * - The page sends the matrix query (every technique of the platform, the heaviest call of the page) only once,
 *   and searching does not send it again.
 * - A sub-technique is found through the search text the real backend builds, since the query no longer fetches
 *   sub-technique descriptions.
 */

const isMatrixQuery = (request: Request) => request.url().endsWith('/graphql')
  && request.method() === 'POST'
  && (request.postData() ?? '').includes('query AttackPatternsMatrixQuery');

test('Intrusion set attack patterns matrix loads the matrix query once and finds a sub-technique', { tag: ['@ce'] }, async ({ page, request }) => {
  // Intrusion set "E2E Matrix A" uses T9001 and T9002. T9003 has the sub-technique T9003.001. All sit in mitre-attack.
  const seed = await seedInvestigationMatrix(request);
  try {
    const matrixQueries: Request[] = [];
    page.on('request', (sent) => {
      if (isMatrixQuery(sent)) matrixQueries.push(sent);
    });

    await page.goto(`/dashboard/threats/intrusion_sets/${seed.intrusionSets.A}/knowledge/attack_patterns`);
    await page.getByRole('button', { name: 'matrix', exact: true }).click();
    await expect(page.getByText('E2E Alpha', { exact: true })).toBeVisible();
    await expect(page.getByText('E2E Gamma', { exact: true })).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(matrixQueries).toHaveLength(1);

    const search = page.getByPlaceholder('Search these results...');
    await search.fill('T9003.001');
    await search.press('Enter');
    await expect(page.getByText('E2E Alpha', { exact: true })).toBeHidden();
    await expect(page.getByText('E2E Gamma', { exact: true })).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(matrixQueries).toHaveLength(1);
  } finally {
    await deleteInvestigation(request, seed.investigationId);
  }
});
