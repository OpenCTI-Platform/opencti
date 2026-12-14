import { expect, test } from './fixtures/baseFixtures';
import TopMenuProfilePage from './model/menu/topMenuProfile.pageModel';
import LoginFormPageModel from './model/form/loginForm.pageModel';
import DashboardPage from './model/dashboard.pageModel';

test('test logout', { tag: ['@ce'] }, async ({ page }) => {
  const loginPage = new LoginFormPageModel(page);
  const topMenu = new TopMenuProfilePage(page);
  const dashboardPage = new DashboardPage(page);

  await page.goto('/');
  // A lost Logout click leaves the profile menu open on the dashboard and nothing replays it:
  // close the menu and log out again until the login page shows.
  await expect(async () => {
    if (await loginPage.getPage().isVisible()) return;
    await page.keyboard.press('Escape');
    await topMenu.logout();
    await expect(loginPage.getPage()).toBeVisible({ timeout: 10000 });
  }).toPass({ timeout: 60000 });

  await loginPage.login();
  await expect(dashboardPage.getPage()).toBeVisible();
});
