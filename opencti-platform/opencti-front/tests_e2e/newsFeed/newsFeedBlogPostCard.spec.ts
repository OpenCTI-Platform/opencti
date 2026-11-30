import { Locator, Page } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';

/**
 * The XTM Hub is not reachable from the CI environment, so the platform neither provisions blogposts nor
 * announces that they are available: the two queries of the blogposts tab are answered here instead, which
 * keeps the scenario deterministic. The layout is what is under test, and only a real browser computes it.
 */

const SHORT_TITLE = 'A short blogpost title';
const LONG_TITLE = 'A very long blogpost title that does not fit on a single line, so the design system clamps it on two lines';
const LONG_DESCRIPTION = 'A long description that goes on for several sentences, so the card has more content than its neighbours. '.repeat(6).trim();
const SHORT_DESCRIPTION = 'A short description.';

interface BlogPostFixture {
  title: string;
  description?: string;
}

// Three cards of the same grid row, whose content is of a different height.
const BLOG_POSTS: BlogPostFixture[] = [
  { title: SHORT_TITLE },
  { title: SHORT_TITLE, description: LONG_DESCRIPTION },
  { title: LONG_TITLE, description: SHORT_DESCRIPTION },
];

const buildBlogPostNode = ({ title, description }: BlogPostFixture, index: number) => ({
  __typename: 'NewsFeedItem',
  id: `e2e-blog-post-${index}`,
  title,
  tags: ['Threat Intelligence', 'Partnership'],
  creation_date: '2026-09-11T08:00:00.000Z',
  metadata: [
    { key: 'url_path', value: `/redirect/blog-post/${index}` },
    { key: 'author_names', value: '["Romain Guignard","Samuel Hassine"]' },
    { key: 'read_minutes', value: '7' },
    ...(description ? [{ key: 'description', value: description }] : []),
  ],
});

const mockBlogPosts = async (page: Page) => {
  await page.route('**/graphql', async (route) => {
    // Relay sends the text of the query, without its name as a separate field
    const operationName = /^\s*(?:query|mutation)\s+(\w+)/.exec(route.request().postDataJSON()?.query ?? '')?.[1];
    if (operationName === 'NewsFeedPageQuery') {
      // the real answer, but for the blogposts the XTM Hub would announce as available
      const response = await route.fetch();
      const body = await response.json();
      body.data.settings.xtm_hub_available_news_feed_types = ['BLOG_POST'];
      return route.fulfill({ response, json: body });
    }
    if (operationName === 'NewsFeedBlogPostsQuery') {
      return route.fulfill({
        json: { data: { myNewsFeeds: { edges: BLOG_POSTS.map((blogPost, index) => ({ node: buildBlogPostNode(blogPost, index) })) } } },
      });
    }
    return route.continue();
  });
};

interface Box {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface CardLayout {
  card: Box;
  footer: Box;
  title: Box;
}

// The footer is the closest part around the publication date that has a top hairline (the design system draws one).
// The measures are the ones of the browser, in the same frame, so they can be compared with each other.
const measureCard = (card: Locator): Promise<CardLayout> => card.evaluate((cardElement) => {
  const toBox = ({ x, y, width, height }: DOMRect): Box => ({ x, y, width, height });
  let footer: Element | null = cardElement.querySelector('time')?.parentElement ?? null;
  while (footer && footer !== cardElement && parseFloat(getComputedStyle(footer).borderTopWidth) === 0) {
    footer = footer.parentElement;
  }
  const title = cardElement.querySelector('h3');
  if (!footer || footer === cardElement || !title) {
    throw new Error('The card has no footer or no title.');
  }
  return { card: toBox(cardElement.getBoundingClientRect()), footer: toBox(footer.getBoundingClientRect()), title: toBox(title.getBoundingClientRect()) };
});

const bottomOf = ({ y, height }: Box) => y + height;

test.describe('News feed blogpost cards', () => {
  test('align the footers at the bottom of the row and stretch them over the whole card', async ({ page }) => {
    await mockBlogPosts(page);
    await page.goto('/dashboard/news-feed');
    await page.getByRole('tab', { name: /Blogpost/ }).click();

    // the cards are the children of the grid, which holds one per blogpost
    const cards = page.locator('div[style*="grid-template-columns"] > *');
    await expect(cards).toHaveCount(BLOG_POSTS.length);

    const layouts = await Promise.all((await cards.all()).map(measureCard));

    // the premise: the cards share a row, and their content is not of the same height (one title goes on two lines)
    layouts.forEach(({ card }) => expect(Math.abs(card.y - layouts[0].card.y)).toBeLessThanOrEqual(1));
    expect(layouts[2].title.height).toBeGreaterThan(layouts[0].title.height);

    layouts.forEach(({ card, footer }) => {
      // pinned to the bottom of the card, whatever the height of its content (a 1px border surrounds the card)
      expect(bottomOf(card) - bottomOf(footer)).toBeLessThanOrEqual(2);
      // full-bleed: no padding between the footer and the edges of the card
      expect(Math.abs(footer.x - card.x)).toBeLessThanOrEqual(2);
      expect(Math.abs(footer.width - card.width)).toBeLessThanOrEqual(2);
      // aligned with the footers of the other cards of the row
      expect(Math.abs(bottomOf(footer) - bottomOf(layouts[0].footer))).toBeLessThanOrEqual(1);
    });
  });
});
