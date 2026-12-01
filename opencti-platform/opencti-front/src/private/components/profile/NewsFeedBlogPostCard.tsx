import { AvatarGroup, Card, CardDescription, CardFooter, CardHeader, CardMedia, CardTitle, Icon, Text } from '@filigran/design-system';
import React, { FunctionComponent, useId, useState } from 'react';
import { useFormatter } from '../../../components/i18n';
import { useXTMHubResourceLink } from '../../../utils/hooks/useXTMHubResourceLink';
import NewsFeedTags from './NewsFeedTags';
import { getNewsFeedMetadataValue, parseNewsFeedAuthorNames, parseNewsFeedReadMinutes } from '../../../utils/NewsFeed';
import { toSafeHttpUrl } from '../../../utils/url';

export interface NewsFeedBlogPostData {
  id: string;
  title: string;
  tags: readonly (string | null | undefined)[];
  metadata: readonly ({ readonly key: string; readonly value: string | null | undefined } | null | undefined)[];
  creation_date: string;
}

interface NewsFeedBlogPostCardProps {
  item: NewsFeedBlogPostData;
}

const NewsFeedBlogPostCard: FunctionComponent<NewsFeedBlogPostCardProps> = ({ item }) => {
  const { t_i18n, fsd } = useFormatter();
  const authorsId = useId();
  // The url of the image that failed to load: a corrected url sent later by the Hub gets a new chance.
  const [brokenImageUrl, setBrokenImageUrl] = useState<string | null>(null);

  // Every metadata but the url path is optional, and comes from an external source: nothing is trusted.
  const href = useXTMHubResourceLink(getNewsFeedMetadataValue(item.metadata, 'url_path'));
  const imageUrl = toSafeHttpUrl(getNewsFeedMetadataValue(item.metadata, 'image_url') ?? null);
  const isImageBroken = imageUrl !== null && imageUrl === brokenImageUrl;
  const imageAlt = getNewsFeedMetadataValue(item.metadata, 'image_alt') ?? '';
  const description = getNewsFeedMetadataValue(item.metadata, 'description');
  // The authors are the identity keys of the avatars: a name sent twice is displayed once.
  const authors = Array.from(new Set(parseNewsFeedAuthorNames(getNewsFeedMetadataValue(item.metadata, 'author_names'))));
  const readMinutes = parseNewsFeedReadMinutes(getNewsFeedMetadataValue(item.metadata, 'read_minutes'));
  const tags = item.tags.filter((tag): tag is string => !!tag);

  // FDS-WORKAROUND #99: the Card has no external link target. The article is on the Filigran blog: the card is a
  // button that opens it in a new tab, never in the platform.
  // The link is already restricted to a relative path on the configured Hub; the one that is opened must also be http(s).
  const articleUrl = toSafeHttpUrl(href ?? null);
  const openArticle = articleUrl ? () => window.open(articleUrl, '_blank', 'noopener,noreferrer') : undefined;

  return (
    <Card onClick={openArticle}>
      {imageUrl && !isImageBroken && (
        // FDS-WORKAROUND #100: CardMedia has no image error fallback, so the image is passed as a child to hide a
        // failing one. CardMedia puts its children above the title's stretched button: the click on the cover is
        // handled by the image itself. The keyboard goes through the title button, the image is not focusable.
        <CardMedia size="lg">
          {/* mouse only on purpose: the keyboard goes through the title button, the image is not focusable */}
          {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions */}
          <img
            src={imageUrl}
            alt={imageAlt}
            loading="lazy"
            onClick={openArticle}
            onError={() => setBrokenImageUrl(imageUrl)}
            style={{ display: 'block', width: '100%', height: '100%', objectFit: 'cover', cursor: openArticle ? 'pointer' : undefined }}
          />
        </CardMedia>
      )}
      <CardHeader>
        <CardTitle as="h3">{item.title}</CardTitle>
      </CardHeader>
      {/* the tags that do not fit are hidden behind a "+N" tag, with a tooltip */}
      <NewsFeedTags tags={tags} />
      {description && <CardDescription>{description}</CardDescription>}
      <CardFooter
        start={(
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flex: 1 }}>
            {authors.length > 0 && (
              <>
                {/* the names are written next to the avatars: they name the group */}
                {/* Known limitation, see library feedback entry 101: each avatar is focusable and takes the click. */}
                <AvatarGroup
                  aria-labelledby={authorsId}
                  items={authors.map((name) => ({ id: name, name }))}
                />
                <Text id={authorsId} variant="content-compact-bold" style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {authors.join(', ')}
                </Text>
              </>
            )}
            {readMinutes !== undefined && (
              <Text variant="content-compact-medium" className="text-default-secondary" style={{ whiteSpace: 'nowrap' }}>
                {t_i18n('{count} min read', { values: { count: readMinutes } })}
              </Text>
            )}
            <Text as="time" variant="content-compact" dateTime={item.creation_date} style={{ whiteSpace: 'nowrap' }}>{fsd(item.creation_date)}</Text>
          </div>
        )}
        // Decorative: the whole card is the link, this only tells it opens the blog in a new tab.
        end={<Icon name="external-link" size={16} className="text-filigran-brand-primary" />}
      />
    </Card>
  );
};

export default NewsFeedBlogPostCard;
