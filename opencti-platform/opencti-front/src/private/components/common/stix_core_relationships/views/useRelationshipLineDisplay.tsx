import React from 'react';
import { AutoFix } from 'mdi-material-ui';
import { useTheme } from '@mui/material/styles';
import { Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../../components/common/tooltip/TooltipTrigger';
import StixCoreRelationshipPopover from '../StixCoreRelationshipPopover';
import { DataTableProps } from '../../../../../components/dataGrid/dataTableTypes';
import { defaultRender } from '../../../../../components/dataGrid/dataTableUtils';
import ItemIcon from '../../../../../components/ItemIcon';
import ItemEntityType from '../../../../../components/ItemEntityType';
import { getMainRepresentative } from '../../../../../utils/defaultRepresentatives';
import { getDraftModeColor } from '../../draft/DraftChip';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import { EntityStixCoreRelationshipsRelationshipsViewLine_node$data } from './__generated__/EntityStixCoreRelationshipsRelationshipsViewLine_node.graphql';

export type RelationshipLine = EntityStixCoreRelationshipsRelationshipsViewLine_node$data;
type RelationshipEnd = RelationshipLine['from'];
type DataColumn = DataTableProps['dataColumns'][string];

interface UseRelationshipLineDisplayOptions {
  // The entity whose relationships are listed
  entityId: string;
  // The page of the entity: a line opens the relationship under it
  entityLink: string;
  // The relationships go both ways: the direction of each line is read from its ends
  allDirections: boolean;
  // Only when not allDirections: the entity is the target of every relationship
  isRelationReversed?: boolean;
}

interface RelationshipLineActionsOptions {
  // The pagination options of the list, so that a deleted relationship leaves it
  paginationOptions: unknown;
  connectionKey?: string;
  isCoverage?: boolean;
}

/**
 * How a relationship of an entity is displayed in a DataTable: the line shows the entity at the other end,
 * an icon that tells the direction, a link to the relationship under the entity page,
 * and the inferred rule or the relationship menu.
 * Shared by the relationships view of the knowledge tabs and the "Latest created relationships" list of the overviews.
 */
const useRelationshipLineDisplay = ({
  entityId,
  entityLink,
  allDirections,
  isRelationReversed,
}: UseRelationshipLineDisplayOptions) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();

  // The line shows the entity at the other end of the relationship.
  const remoteEndOf = (node: RelationshipLine): RelationshipEnd => {
    if (allDirections) return node.from && node.from.id === entityId ? node.to : node.from;
    return isRelationReversed ? node.from : node.to;
  };
  const isRestricted = (node: RelationshipLine) => {
    if (allDirections) return node.from === null || node.to === null;
    return isRelationReversed ? node.from === null : node.to === null;
  };
  // Lines with a restricted end can't be opened, except when the entity is the
  // target: those lines stayed clickable in the list view and still are.
  const isLocked = (node: RelationshipLine) => isRestricted(node) && (allDirections || !isRelationReversed);

  const relationshipTypeColumn: DataColumn = {
    label: 'Relationship type',
    render: ({ relationship_type }: RelationshipLine) => (
      <ItemEntityType entityType={relationship_type} />
    ),
  };
  const entityTypeColumn: DataColumn = {
    label: 'Entity type',
    render: (node: RelationshipLine) => (
      <ItemEntityType
        entityType={remoteEndOf(node)?.entity_type ?? ''}
        isRestricted={isRestricted(node)}
        showIcon
      />
    ),
  };
  // The name, or the value for observables, of the entity at the other end
  const nameColumn = (isObservables: boolean): DataColumn => ({
    id: isObservables ? 'observable_value' : 'name',
    label: isObservables ? 'Value' : 'Name',
    isSortable: false,
    render: (node: RelationshipLine) => {
      const remote = remoteEndOf(node);
      const restricted = isRestricted(node);
      return defaultRender(restricted ? t_i18n('Restricted') : getMainRepresentative(remote), !!remote?.draftVersion);
    },
  });

  const getComputeLink = (node: RelationshipLine) => (isLocked(node) ? undefined : `${entityLink}/relations/${node.id}`);

  const icon = (node: RelationshipLine) => (
    <ItemIcon
      type={node.entity_type}
      isReversed={allDirections && !!node.from && node.from.id === entityId}
      color={node.draftVersion ? getDraftModeColor(theme) : undefined}
    />
  );

  const actions = ({ paginationOptions, connectionKey, isCoverage }: RelationshipLineActionsOptions) => {
    const RelationshipLineActions = (node: RelationshipLine) => {
      if (node.is_inferred) {
        return (
          <Tooltip>
            <TooltipTrigger asChild>
              <span style={{ display: 'inline-flex' }}>
                <AutoFix fontSize="small" />
              </span>
            </TooltipTrigger>
            <TooltipContent>
              {t_i18n('Inferred knowledge based on the rule ') + (node.x_opencti_inferences?.[0]?.rule.name ?? '')}
            </TooltipContent>
          </Tooltip>
        );
      }
      return (
        <StixCoreRelationshipPopover
          stixCoreRelationshipId={node.id}
          paginationOptions={paginationOptions}
          connectionKey={connectionKey}
          disabled={isLocked(node)}
          isCoverage={isCoverage}
        />
      );
    };
    return RelationshipLineActions;
  };

  return { relationshipTypeColumn, entityTypeColumn, nameColumn, getComputeLink, icon, actions };
};

export default useRelationshipLineDisplay;
