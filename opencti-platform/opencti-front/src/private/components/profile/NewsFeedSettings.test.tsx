import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../utils/tests/test-render';
import NewsFeedSettings from './NewsFeedSettings';

const ALL_TYPES = ['RESOURCE_CUSTOM_DASHBOARD', 'RESOURCE_PLAYBOOK', 'BLOG_POST', 'GITHUB_RELEASE', 'PRODUCT_RELEASE'];

const renderSettings = (props: Partial<React.ComponentProps<typeof NewsFeedSettings>> = {}) => {
  const onSubmitField = props.onSubmitField ?? vi.fn();
  const rendered = testRender(
    <NewsFeedSettings
      availableNewsFeedTypes={props.availableNewsFeedTypes}
      unsubscribedNewsFeedTypes={props.unsubscribedNewsFeedTypes}
      onSubmitField={onSubmitField}
    />,
  );
  return { ...rendered, onSubmitField };
};

const getSwitch = (name: string) => screen.getByRole('switch', { name });

describe('NewsFeedSettings', () => {
  it('renders the three groups with their switches, in the order of the design', () => {
    renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: [] });
    const names = [
      'Enable XTM Hub News Feed notifications',
      'Custom Dashboard',
      'Playbook',
      'Enable Last releases notifications',
      'Product release',
      'GitHub release',
      'Enable Blogposts notifications',
    ];
    expect(screen.getAllByRole('switch')).toEqual(names.map(getSwitch));
  });

  it('renders only the groups of the available types', () => {
    renderSettings({ availableNewsFeedTypes: ['GITHUB_RELEASE'], unsubscribedNewsFeedTypes: [] });
    expect(screen.queryByText('Enable XTM Hub News Feed notifications')).not.toBeInTheDocument();
    expect(screen.queryByText('Enable Blogposts notifications')).not.toBeInTheDocument();
    expect(getSwitch('Enable Last releases notifications')).toBeChecked();
    expect(getSwitch('GitHub release')).toBeChecked();
    expect(screen.queryByText('Product release')).not.toBeInTheDocument();
  });

  it('renders no switch when props are omitted', () => {
    testRender(<NewsFeedSettings onSubmitField={vi.fn()} />);
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
  });

  it('shows every group off, without their children, when the user is unsubscribed from everything', () => {
    renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['*'] });
    expect(screen.getAllByRole('switch')).toHaveLength(3);
    screen.getAllByRole('switch').forEach((element) => expect(element).not.toBeChecked());
  });

  it('keeps a group on while one of its types is subscribed', () => {
    renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['PRODUCT_RELEASE'] });
    expect(getSwitch('Enable Last releases notifications')).toBeChecked();
    expect(getSwitch('Product release')).not.toBeChecked();
    expect(getSwitch('GitHub release')).toBeChecked();
  });

  it('shows a group off, without its children, when all its types are unsubscribed', () => {
    renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['PRODUCT_RELEASE', 'GITHUB_RELEASE'] });
    expect(getSwitch('Enable Last releases notifications')).not.toBeChecked();
    expect(screen.queryByText('Product release')).not.toBeInTheDocument();
    expect(screen.queryByText('GitHub release')).not.toBeInTheDocument();
  });

  it('puts an unsupported type in the XTM Hub News Feed group, with a fallback label', () => {
    renderSettings({ availableNewsFeedTypes: ['RESOURCE_SOMETHING_NEW'], unsubscribedNewsFeedTypes: [] });
    expect(getSwitch('Enable XTM Hub News Feed notifications')).toBeChecked();
    expect(getSwitch('Unsupported type')).toBeChecked();
    expect(screen.queryByText('RESOURCE_SOMETHING_NEW')).not.toBeInTheDocument();
  });

  it('unsubscribes from every type of a group when its switch is turned off', async () => {
    const { user, onSubmitField } = renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['BLOG_POST'] });
    await user.click(getSwitch('Enable Last releases notifications'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['BLOG_POST', 'PRODUCT_RELEASE', 'GITHUB_RELEASE']);
  });

  it('resubscribes to every type of a group when its switch is turned on', async () => {
    const { user, onSubmitField } = renderSettings({
      availableNewsFeedTypes: ALL_TYPES,
      unsubscribedNewsFeedTypes: ['RESOURCE_CUSTOM_DASHBOARD', 'RESOURCE_PLAYBOOK', 'BLOG_POST'],
    });
    await user.click(getSwitch('Enable XTM Hub News Feed notifications'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['BLOG_POST']);
  });

  it('unsubscribes from the blogposts with their group switch', async () => {
    const { user, onSubmitField } = renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: [] });
    await user.click(getSwitch('Enable Blogposts notifications'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['BLOG_POST']);
  });

  it('unsubscribes from everything when the last subscribed group is turned off', async () => {
    const { user, onSubmitField } = renderSettings({
      availableNewsFeedTypes: ALL_TYPES,
      unsubscribedNewsFeedTypes: ['RESOURCE_CUSTOM_DASHBOARD', 'RESOURCE_PLAYBOOK', 'GITHUB_RELEASE', 'PRODUCT_RELEASE'],
    });
    await user.click(getSwitch('Enable Blogposts notifications'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['*']);
  });

  it('subscribes to a group only, when the user was unsubscribed from everything', async () => {
    const { user, onSubmitField } = renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['*'] });
    await user.click(getSwitch('Enable Last releases notifications'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['RESOURCE_CUSTOM_DASHBOARD', 'RESOURCE_PLAYBOOK', 'BLOG_POST']);
  });

  it('adds only the toggled type to the unsubscribed list when its switch is turned off', async () => {
    const { user, onSubmitField } = renderSettings({ availableNewsFeedTypes: ALL_TYPES, unsubscribedNewsFeedTypes: ['RESOURCE_PLAYBOOK'] });
    await user.click(getSwitch('Product release'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['RESOURCE_PLAYBOOK', 'PRODUCT_RELEASE']);
  });

  it('removes only the toggled type from the unsubscribed list when its switch is turned on', async () => {
    const { user, onSubmitField } = renderSettings({
      availableNewsFeedTypes: ALL_TYPES,
      unsubscribedNewsFeedTypes: ['GITHUB_RELEASE', 'RESOURCE_PLAYBOOK'],
    });
    await user.click(getSwitch('GitHub release'));
    expect(onSubmitField).toHaveBeenCalledWith('unsubscribed_news_feed_types', ['RESOURCE_PLAYBOOK']);
  });
});
