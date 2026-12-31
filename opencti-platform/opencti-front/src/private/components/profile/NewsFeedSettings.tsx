import { Separator, Switch, Text } from '@filigran/design-system';
import React, { useId } from 'react';
import { useFormatter } from 'src/components/i18n';
import { isKnownNewsFeedType, NEWS_FEED_BLOG_POST_TYPE, NEWS_FEED_RELEASE_TYPES } from 'src/utils/NewsFeed';

interface NewsFeedSettingsProps {
  availableNewsFeedTypes?: string[];
  unsubscribedNewsFeedTypes?: string[];
  onSubmitField: (name: string, value: string[]) => void;
}

interface NewsFeedSettingsGroup {
  key: string;
  label: string;
  types: string[];
  hasChildren: boolean;
}

const NewsFeedSettingsSwitch = ({ label, checked, onCheckedChange, isGroup }: {
  label: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  isGroup: boolean;
}) => {
  const labelId = useId();
  return (
    <div className="flex items-center justify-between gap-4">
      <Text
        id={labelId}
        as="span"
        variant={isGroup ? 'content-base-bold' : 'content-compact-medium'}
        className={isGroup ? 'text-default-primary' : 'text-default-secondary'}
      >
        {label}
      </Text>
      <Switch aria-labelledby={labelId} checked={checked} onCheckedChange={onCheckedChange} />
    </div>
  );
};

const NewsFeedSettings = ({
  availableNewsFeedTypes = [],
  unsubscribedNewsFeedTypes = [],
  onSubmitField,
}: NewsFeedSettingsProps) => {
  const { t_i18n } = useFormatter();
  const isAllUnsubscribed = unsubscribedNewsFeedTypes.includes('*');
  const isSubscribed = (type: string) => !isAllUnsubscribed && !unsubscribedNewsFeedTypes.includes(type);

  const groups: NewsFeedSettingsGroup[] = [
    {
      key: 'resources',
      label: t_i18n('Enable XTM Hub News Feed notifications'),
      types: availableNewsFeedTypes.filter((type) => type !== NEWS_FEED_BLOG_POST_TYPE && !NEWS_FEED_RELEASE_TYPES.includes(type)),
      hasChildren: true,
    },
    {
      key: 'releases',
      label: t_i18n('Enable Last releases notifications'),
      types: NEWS_FEED_RELEASE_TYPES.filter((type) => availableNewsFeedTypes.includes(type)),
      hasChildren: true,
    },
    {
      key: 'blog-posts',
      label: t_i18n('Enable Blogposts notifications'),
      types: availableNewsFeedTypes.filter((type) => type === NEWS_FEED_BLOG_POST_TYPE),
      hasChildren: false,
    },
  ].filter((group) => group.types.length > 0);

  const handleToggle = (types: string[]) => (value: boolean) => {
    const current = isAllUnsubscribed ? availableNewsFeedTypes : unsubscribedNewsFeedTypes;
    const next = value
      ? current.filter((type) => !types.includes(type))
      : [...current, ...types.filter((type) => !current.includes(type))];
    const isEverythingUnsubscribed = availableNewsFeedTypes.length > 0 && availableNewsFeedTypes.every((type) => next.includes(type));
    onSubmitField('unsubscribed_news_feed_types', isEverythingUnsubscribed ? ['*'] : next);
  };

  return (
    <div className="flex flex-col gap-4">
      {groups.map((group, index) => {
        const isGroupSubscribed = group.types.some(isSubscribed);
        return (
          <React.Fragment key={group.key}>
            {index > 0 && <Separator className="my-2" />}
            <NewsFeedSettingsSwitch
              label={group.label}
              checked={isGroupSubscribed}
              onCheckedChange={handleToggle(group.types)}
              isGroup
            />
            {group.hasChildren && isGroupSubscribed && (
              <div className="flex flex-col gap-4 px-4">
                {group.types.map((type) => (
                  <NewsFeedSettingsSwitch
                    key={type}
                    label={isKnownNewsFeedType(type) ? t_i18n(type) : t_i18n('Unsupported type')}
                    checked={isSubscribed(type)}
                    onCheckedChange={handleToggle([type])}
                    isGroup={false}
                  />
                ))}
              </div>
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
};

export default NewsFeedSettings;
