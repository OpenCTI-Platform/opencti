import React from 'react';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import { TOP_BAR_HEIGHT_FALLBACK } from '../nav/topBarConstants';
import AskArianePanel from './AskArianePanel';

const banners = vi.hoisted(() => ({ settingsMessages: 0, top: 0 }));

vi.mock('@filigran/chatbot', () => ({
  ChatPanel: ({ topOffset }: { topOffset: number }) => <div data-testid="chat-panel" data-top-offset={topOffset} />,
}));

vi.mock('../settings/settings_messages/SettingsMessagesBanner', () => ({
  useSettingsMessagesBannerHeight: () => banners.settingsMessages,
}));

vi.mock('../../../utils/hooks/useTopBanner', () => ({
  __esModule: true,
  default: () => ({ height: banners.top }),
}));

const renderPanel = (bannerHeightNumber: number) => testRender(
  <AskArianePanel mode="sidebar" onClose={() => {}} onModeChange={() => {}} />,
  { userContext: createMockUserContext({ bannerSettings: { bannerHeightNumber } }) },
);

const topOffset = async () => Number((await screen.findByTestId('chat-panel')).dataset.topOffset);

describe('AskArianePanel - top offset', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(null, { status: 404 }))));
  });

  afterEach(() => {
    banners.settingsMessages = 0;
    banners.top = 0;
    vi.unstubAllGlobals();
  });

  // The docked sidebar must start where the top bar ends, not over its bottom edge
  it('should start the panel right under the top bar', async () => {
    renderPanel(0);
    expect(await topOffset()).toBe(TOP_BAR_HEIGHT_FALLBACK);
  });

  it('should add every banner above the top bar to the offset', async () => {
    banners.settingsMessages = 30;
    banners.top = 40;
    renderPanel(20);
    expect(await topOffset()).toBe(TOP_BAR_HEIGHT_FALLBACK + 20 + 30 + 40);
  });
});
