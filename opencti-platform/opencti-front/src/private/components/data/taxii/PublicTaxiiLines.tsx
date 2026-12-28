import { graphql, loadQuery, useFragment, usePreloadedQuery } from 'react-relay';
import ListItemText from '@mui/material/ListItemText';
import React from 'react';
import { styled } from '@mui/material/styles';
import Tag from '@common/tag/Tag';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItem from '@mui/material/ListItem';
import { Tooltip } from '@mui/material';
import { IconButton } from '@filigran/design-system';
import { OpenInNew, ContentCopy } from 'mdi-material-ui';
import Typography from '@mui/material/Typography';
import { TaxiiLineDummy } from './TaxiiLine';
import { PublicTaxiiLinesQuery } from './__generated__/PublicTaxiiLinesQuery.graphql';
import { PublicTaxiiLines_node$key } from './__generated__/PublicTaxiiLines_node.graphql';
import { environment } from '../../../../relay/environment';
import ListLines from '../../../../components/list_lines/ListLines';
import ListLinesContent from '../../../../components/list_lines/ListLinesContent';
import { DataColumns } from '../../../../components/list_lines';
import { useFormatter } from '../../../../components/i18n';
import { copyToClipboard } from '../../../../utils/utils';
import ItemIcon from '../../../../components/ItemIcon';
import ListLineText from '../../../../components/list_lines/ListLineText';
import { selfClippedBodyItemStyle } from '../../../../components/list_lines/listLineStyles';

const BodyItem = styled('div')(selfClippedBodyItemStyle);

const publicTaxiiLinesFragment = graphql`
  fragment PublicTaxiiLines_node on TaxiiCollection {
    id
    name
    taxii_public
    description
    filters
  }
`;

const publicTaxiiLinesQuery = graphql`
  query PublicTaxiiLinesQuery {
    taxiiCollections(
      filters: {
        mode: and
        filters: [{ key: "taxii_public", values: ["true"] }]
        filterGroups: []
      }
    ) {
      edges {
        node {
          ...PublicTaxiiLines_node
        }
      }
    }
  }
`;

const queryRef = loadQuery<PublicTaxiiLinesQuery>(
  environment,
  publicTaxiiLinesQuery,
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
  taxii_live: {
    label: 'Status',
    width: '20%',
    isSortable: false,
    render: (node, { t }) => (
      <Tag
        maxWidth={120}
        severity="low"
        label={t('Started')}
      />
    ),
  },
};

const PublicTaxiiLine = ({ node }: { node: PublicTaxiiLines_node$key }) => {
  const { t_i18n } = useFormatter();
  const collection = useFragment(publicTaxiiLinesFragment, node);
  const browseClick = () => {
    window.location.pathname = `/taxii2/root/collections/${collection.id}`;
  };
  const copyClick = () => {
    copyToClipboard(
      t_i18n,
      `${window.location.origin}/taxii2/root/collections/${collection.id}`,
    );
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
          <Tooltip title={t_i18n('Copy uri to clipboard for your Taxii client')}>
            <IconButton
              onClick={copyClick}
              variant="default"
              priority="tertiary"
              aria-label={t_i18n('Copy uri to clipboard for your Taxii client')}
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
        <ItemIcon type="taxiicollection" />
      </ListItemIcon>
      <ListItemText
        primary={(
          <div>
            {Object.values(dataColumns).map((value) => (
              <BodyItem
                key={value.label}
                style={{ width: value.width }}
              >
                {value.render?.(collection, { t: t_i18n })}
              </BodyItem>
            ))}
          </div>
        )}
      />
    </ListItem>
  );
};

const PublicTaxiiLines = () => {
  const { taxiiCollections } = usePreloadedQuery<PublicTaxiiLinesQuery>(
    publicTaxiiLinesQuery,
    queryRef,
  );
  const { t_i18n } = useFormatter();
  return taxiiCollections && taxiiCollections.edges.length > 0 ? (
    <>
      <Typography variant="h2" gutterBottom={true}>
        {t_i18n('Public Taxii collections')}
      </Typography>
      <ListLines dataColumns={dataColumns} secondaryAction={true} iconExtension={true}>
        <ListLinesContent
          isLoading={() => {}}
          hasNext={() => {}}
          dataColumns={dataColumns}
          dataList={taxiiCollections.edges}
          LineComponent={PublicTaxiiLine}
          DummyLineComponent={<TaxiiLineDummy />}
        />
      </ListLines>
    </>
  ) : (
    <>
      <Typography variant="h2" gutterBottom={true}>
        {t_i18n('Public Taxii collections')}
      </Typography>
      <Typography
        variant="h5"
        gutterBottom={true}
        color="error"
        style={{ marginTop: 20, marginBottom: 40 }}
      >
        {t_i18n('No available public taxii collections on this platform')}
      </Typography>
    </>
  );
};

export default PublicTaxiiLines;
