import { graphql, loadQuery, useFragment, usePreloadedQuery } from 'react-relay';
import ListItemText from '@mui/material/ListItemText';
import React from 'react';
import { styled } from '@mui/material/styles';
import Tag from '@common/tag/Tag';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItem from '@mui/material/ListItem';
import { Tooltip } from '@mui/material';
import { IconButton } from '@filigran/design-system';
import { ContentCopy, OpenInNew } from 'mdi-material-ui';
import Typography from '@mui/material/Typography';
import { environment } from '../../../../relay/environment';
import { PublicStreamLinesQuery } from './__generated__/PublicStreamLinesQuery.graphql';
import ListLines from '../../../../components/list_lines/ListLines';
import ListLinesContent from '../../../../components/list_lines/ListLinesContent';
import PublicStreamLineDummy from './PublicStreamLineDummy';
import { DataColumns } from '../../../../components/list_lines';
import { useFormatter } from '../../../../components/i18n';
import { PublicStreamLines_node$key } from './__generated__/PublicStreamLines_node.graphql';
import { copyToClipboard } from '../../../../utils/utils';
import ItemIcon from '../../../../components/ItemIcon';
import ListLineText from '../../../../components/list_lines/ListLineText';
import { selfClippedBodyItemStyle } from '../../../../components/list_lines/listLineStyles';

const BodyItem = styled('div')(selfClippedBodyItemStyle);

const publicStreamLinesFragment = graphql`
  fragment PublicStreamLines_node on StreamCollection {
    id
    name
    stream_live
    description
    stream_public
    filters
  }
`;

const publicStreamLinesQuery = graphql`
  query PublicStreamLinesQuery {
    streamCollections(
      filters: {
        mode: and
        filters: [{ key: "stream_public", values: ["true"] }]
        filterGroups: []
      }
    ) {
      edges {
        node {
          ...PublicStreamLines_node
        }
      }
    }
  }
`;

const queryRef = loadQuery<PublicStreamLinesQuery>(
  environment,
  publicStreamLinesQuery,
  {},
);
const dataColumns: DataColumns = {
  name: {
    label: 'Name',
    width: '25%',
    isSortable: false,
    render: (node) => <ListLineText text={node.name} />,
  },
  description: {
    label: 'Description',
    width: '35%',
    isSortable: false,
    render: (node) => <ListLineText text={node.description} />,
  },
  stream_live: {
    label: 'Status',
    width: '20%',
    isSortable: false,
    render: (node, { t }) => (
      <Tag
        maxWidth={120}
        severity={node.stream_live ? 'low' : 'critical'}
        label={t(node.stream_live ? 'Started' : 'Stopped')}
      />
    ),
  },
};

const PublicStreamLine = ({ node }: { node: PublicStreamLines_node$key }) => {
  const { t_i18n } = useFormatter();
  const stream = useFragment(publicStreamLinesFragment, node);
  const browseClick = () => {
    window.location.pathname = `/stream/${stream.id}`;
  };
  const copyClick = () => {
    copyToClipboard(t_i18n, window.location.origin);
  };
  return (
    <ListItem
      sx={{
        paddingLeft: '10px',
        height: 50,
      }}
      color="primary"
      divider={true}
      secondaryAction={(
        <>
          <Tooltip
            title={t_i18n(
              'Copy uri to clipboard for your OpenCTI synchronizer configuration',
            )}
          >
            <IconButton
              onClick={copyClick}
              variant="default"
              priority="tertiary"
              aria-label={t_i18n(
                'Copy uri to clipboard for your OpenCTI synchronizer configuration',
              )}
              icon={<ContentCopy />}
            />
          </Tooltip>
          <Tooltip title={t_i18n('Access stream directly in your browser')}>
            <IconButton
              onClick={browseClick}
              variant="default"
              priority="tertiary"
              aria-label={t_i18n('Access stream directly in your browser')}
              icon={<OpenInNew />}
            />
          </Tooltip>
        </>
      )}
    >
      <ListItemIcon>
        <ItemIcon type="streamcollection" />
      </ListItemIcon>
      <ListItemText
        primary={(
          <div>
            {Object.values(dataColumns).map((value) => (
              <BodyItem
                key={value.label}
                style={{ width: value.width }}
              >
                {value.render?.(stream, { t: t_i18n })}
              </BodyItem>
            ))}
          </div>
        )}
      />
    </ListItem>
  );
};

const PublicStreamLines = () => {
  const { streamCollections } = usePreloadedQuery<PublicStreamLinesQuery>(
    publicStreamLinesQuery,
    queryRef,
  );
  const { t_i18n } = useFormatter();
  return streamCollections && streamCollections.edges.length > 0 ? (
    <>
      <Typography variant="h2" gutterBottom={true}>
        {t_i18n('Public stream collections')}
      </Typography>
      <ListLines dataColumns={dataColumns} secondaryAction={true} iconExtension={true}>
        <ListLinesContent
          isLoading={() => {}}
          hasNext={() => {}}
          dataColumns={dataColumns}
          dataList={streamCollections.edges}
          LineComponent={PublicStreamLine}
          DummyLineComponent={PublicStreamLineDummy}
        />
      </ListLines>
    </>
  ) : (
    <>
      <Typography variant="h2" gutterBottom={true}>
        {t_i18n('Public stream collections')}
      </Typography>
      <Typography
        variant="h5"
        gutterBottom={true}
        color="error"
        style={{ marginTop: 20, marginBottom: 40 }}
      >
        {t_i18n('No available public stream on this platform')}
      </Typography>
    </>
  );
};

export default PublicStreamLines;
