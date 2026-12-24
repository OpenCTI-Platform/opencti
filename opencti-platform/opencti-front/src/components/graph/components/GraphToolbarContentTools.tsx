import React, { useState } from 'react';
import { DeleteOutlined, LinkOutlined, VisibilityOutlined } from '@mui/icons-material';
import type { GraphQLTaggedNode } from 'relay-runtime';
import StixCoreRelationshipCreation from '@components/common/stix_core_relationships/StixCoreRelationshipCreation';
import StixNestedRefRelationshipCreationFromKnowledgeGraph from '@components/common/stix_nested_ref_relationships/StixNestedRefRelationshipCreationFromKnowledgeGraph';
import StixNestedRefRelationshipCreation from '@components/common/stix_nested_ref_relationships/StixNestedRefRelationshipCreation';
import StixSightingRelationshipCreation from '@components/events/stix_sighting_relationships/StixSightingRelationshipCreation';
import InvestigationAddStixCoreObjects from '@components/workspaces/investigations/InvestigationAddStixCoreObjects';
import GraphToolbarEditObject from './GraphToolbarEditObject';
import GraphToolbarItem from './GraphToolbarItem';
import { useFormatter } from '../../i18n';
import useGraphInteractions from '../utils/useGraphInteractions';
import { GraphEntity, GraphLink, GraphNode, isInferredLink, isInferredNode } from '../graph.types';
import { dateFormat, dayStartDate, minutesBefore, now } from '../../../utils/Time';
import { convertCreatedBy, convertMarkings } from '../../../utils/edition';
import { useGraphContext } from '../GraphContext';
import { ObjectToParse } from '../utils/useGraphParser';
import GraphToolbarRemoveConfirm, { GraphToolbarDeleteConfirmProps } from './GraphToolbarRemoveConfirm';
import ContainerAddStixCoreObjectsInLine from '../../../private/components/common/containers/ContainerAddStixCoreObjectsInLine';
import { getRelationshipMainRepresentative } from '../../../utils/defaultRepresentatives';
import InvestigationEnrichmentTool from '../../../private/components/workspaces/investigations/investigations_enrichment/InvestigationEnrichmentTool';
import Security from '../../../utils/Security';
import { KNOWLEDGE, KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/useGranted';
import { fetchQuery } from '../../../relay/environment';
import useKnowledgeLocked from '../utils/useKnowledgeLocked';
import { CreatedObject } from '../../../private/components/common/containers/useContainerObjects';
import type { DefaultValue } from '../../../private/components/settings/sub_types/entity_setting/entitySetting';

export interface GraphToolbarContentToolsProps {
  stixCoreObjectRefetchQuery?: GraphQLTaggedNode;
  relationshipRefetchQuery?: GraphQLTaggedNode;
  onAddRelation?: (rel: ObjectToParse, onCompleted: () => void) => void;
  entity?: GraphEntity;
  enableReferences?: boolean;
  onDeleteRelation?: GraphToolbarDeleteConfirmProps['onDeleteRelation'];
  onRemove?: GraphToolbarDeleteConfirmProps['onRemove'];
  onInvestigationExpand?: (newObjects: ObjectToParse[], signal?: AbortSignal) => Promise<void>;
}

const GraphToolbarContentTools = ({
  stixCoreObjectRefetchQuery,
  relationshipRefetchQuery,
  entity,
  enableReferences,
  onAddRelation,
  onDeleteRelation,
  onRemove,
  onInvestigationExpand,
}: GraphToolbarContentToolsProps) => {
  const { t_i18n } = useFormatter();

  const [relationReversed, setRelationReversed] = useState(false);

  const [addNestedOpen, setAddNestedOpen] = useState(false);
  const [hasNested, setHasNested] = useState(false);
  const [nestedReversed, setNestedReversed] = useState(false);

  const [addSightingOpen, setAddSightingOpen] = useState(false);
  const [sightingReversed, setSightingReversed] = useState(false);

  const [removeDialogOpen, setRemoveDialogOpen] = useState(false);

  const { setIsAddRelationOpen, setIsAddEntitiesOpen } = useGraphInteractions();
  // Creating a relationship or a sighting changes knowledge, also in an investigation.
  const knowledgeLocked = useKnowledgeLocked();

  const {
    graphData,
    context,
    rawObjects,
    readOnly,
    graphState: {
      selectedNodes: rawSelectedNodes,
      selectedLinks: rawSelectedLinks,
      isAddRelationOpen,
      isAddEntitiesOpen,
    },
  } = useGraphContext();

  const {
    addNode,
    removeNode,
    removeLink,
    addLink,
  } = useGraphInteractions();

  // if a link or node is a relationship, display correctly its representative
  const selectedLinks = rawSelectedLinks.map((o) => o.relationship_type
    ? {
        ...o,
        name: getRelationshipMainRepresentative(
          { label: (o.source as GraphNode).label },
          { label: (o.target as GraphNode).label },
          10),
      }
    : o);
  const selectedNodes = rawSelectedNodes.map((o) => o.relationship_type
    ? {
        ...o,
        name: o.label, // no source and target if the relationship is displayed as a node
      }
    : o);

  const head = selectedNodes.slice(0, 1);
  const tail = selectedNodes.slice(-1);
  const mid = selectedNodes.slice(1, -1);

  const fromEntityTypes = Array.from(new Set([...head, ...mid].map((n) => n.entity_type)));
  const toEntityTypes = Array.from(new Set([...mid, ...tail].map((n) => n.entity_type)));

  const relBetweenNodes = selectedNodes.length >= 2 && selectedLinks.length === 0;
  const relBetweenNodeAndLink = selectedNodes.length === 1 && selectedLinks.length === 1;

  const selectionContainsInferred = selectedNodes.some(isInferredNode) || selectedLinks.some(isInferredLink);
  const canDelete = !selectionContainsInferred && (selectedNodes.length > 0 || selectedLinks.length > 0);

  const isReversed = relationReversed || sightingReversed || nestedReversed;

  let objectsFrom: (GraphNode | GraphLink)[] = [];
  let objectsTo: (GraphNode | GraphLink)[] = [];
  if (relBetweenNodes && fromEntityTypes.length === 1) {
    objectsFrom = isReversed ? tail : [...head, ...mid];
    objectsTo = isReversed ? [...head, ...mid] : tail;
  } else if (relBetweenNodes && toEntityTypes.length === 1) {
    objectsFrom = isReversed ? [...mid, ...tail] : head;
    objectsTo = isReversed ? head : [...mid, ...tail];
  } else if (relBetweenNodeAndLink) {
    objectsFrom = isReversed ? [selectedNodes[0]] : [selectedLinks[0]];
    objectsTo = isReversed ? [selectedLinks[0]] : [selectedNodes[0]];
  }

  const canAddRelation = objectsFrom.length > 0 && objectsTo.length > 0;
  const linkDisabledReason = canAddRelation ? undefined : t_i18n('Select the entities to link first');
  let removeDisabledReason: string | undefined;
  if (selectionContainsInferred) removeDisabledReason = t_i18n('Inferred knowledge cannot be removed');
  else if (!canDelete) removeDisabledReason = t_i18n('Select the elements to remove first');

  const removeFromAddPanel = (node: { id: string }) => {
    // Remove links associated to removed node
    (graphData?.links ?? []).filter(({ source_id, target_id }) => {
      return source_id === node.id || target_id === node.id;
    }).forEach(({ id }) => removeLink(id));
    removeNode(node.id);
  };

  const addRelation = (rel: ObjectToParse) => {
    onAddRelation?.(rel, () => addLink(rel));
  };

  return (
    <>
      {entity && context !== 'investigation' && !readOnly && (
        <ContainerAddStixCoreObjectsInLine
          knowledgeGraph={context !== 'correlation'}
          containerId={entity.id}
          containerType={entity.entity_type}
          // A created object is added to the graph with the same data as the other nodes
          resolveObject={stixCoreObjectRefetchQuery
            ? (id) => fetchQuery(stixCoreObjectRefetchQuery, { id })
                .toPromise()
                .then((data) => (data as { stixCoreObject: ObjectToParse }).stixCoreObject as unknown as CreatedObject)
            : undefined}
          containerStixCoreObjects={rawObjects.map((o) => ({ node: o }))}
          // The graph's entity is a container: its author is an identity
          defaultCreatedBy={(entity.createdBy ?? null) as DefaultValue | null}
          defaultMarkingDefinitions={entity.objectMarking ?? []}
          targetStixCoreObjectTypes={['Stix-Domain-Object', 'Stix-Cyber-Observable']}
          onAdd={addNode as (node: { id: string }) => void}
          onDelete={removeFromAddPanel}
          confidence={entity.confidence ?? undefined}
          enableReferences={enableReferences}
          paginationOptions={{
            count: 0,
            cursor: undefined,
            filters: undefined,
            id: '',
            orderBy: undefined,
            orderMode: undefined,
            search: undefined,
            types: undefined,
          }}
        />
      )}
      {entity && context === 'investigation' && (
        <>
          {!readOnly && (
            <InvestigationAddStixCoreObjects
              workspaceId={entity.id}
              workspaceStixCoreObjects={rawObjects.map((o) => ({ node: o }))}
              targetStixCoreObjectTypes={['Stix-Domain-Object', 'Stix-Cyber-Observable']}
              onAdd={addNode}
              onDelete={removeFromAddPanel}
              open={isAddEntitiesOpen}
              onOpenChange={setIsAddEntitiesOpen}
            />
          )}

          <Security needs={[KNOWLEDGE]}>
            <InvestigationEnrichmentTool
              entity={entity}
              onExpand={onInvestigationExpand}
            />
          </Security>
        </>
      )}

      {stixCoreObjectRefetchQuery && relationshipRefetchQuery && (
        // The pencil edits the knowledge itself, not the graph: same right as on the entity's page.
        <Security needs={[KNOWLEDGE_KNUPDATE]}>
          <GraphToolbarEditObject
            stixCoreObjectRefetchQuery={stixCoreObjectRefetchQuery}
            relationshipRefetchQuery={relationshipRefetchQuery}
          />
        </Security>
      )}

      {onAddRelation && entity && !readOnly && !knowledgeLocked && (
        <>
          <GraphToolbarItem
            Icon={<LinkOutlined />}
            disabledReason={linkDisabledReason}
            color="primary"
            onClick={() => setIsAddRelationOpen(true)}
            title={t_i18n('Create a relationship')}
          />
          <StixCoreRelationshipCreation
            open={isAddRelationOpen}
            confidence={entity.confidence}
            defaultCreatedBy={convertCreatedBy(entity)}
            defaultMarkingDefinitions={convertMarkings(entity)}
            fromObjects={objectsFrom}
            toObjects={objectsTo}
            startTime={minutesBefore(1, now())}
            stopTime={now()}
            handleResult={addRelation}
            onReverseRelation={() => setRelationReversed((r) => !r)}
            onClose={() => {
              setRelationReversed(false);
              setIsAddRelationOpen(false);
            }}
          />
          <StixNestedRefRelationshipCreationFromKnowledgeGraph
            nestedRelationExist={hasNested}
            openCreateNested={addNestedOpen}
            nestedEnabled={canAddRelation}
            relationFromObjects={objectsFrom}
            relationToObjects={objectsTo}
            handleSetNestedRelationExist={setHasNested}
            handleOpenCreateNested={() => setAddNestedOpen(true)}
          />
          <StixNestedRefRelationshipCreation
            open={addNestedOpen}
            fromObjects={objectsFrom}
            toObjects={objectsTo}
            startTime={dateFormat(entity.published)}
            stopTime={dateFormat(entity.published)}
            confidence={entity.confidence}
            handleResult={addRelation}
            handleReverseRelation={() => setNestedReversed((r) => !r)}
            defaultMarkingDefinitions={entity.objectMarking ?? []}
            handleClose={() => {
              setNestedReversed(false);
              setAddNestedOpen(false);
            }}
          />
        </>
      )}

      {entity && !readOnly && !knowledgeLocked && (
        <>
          <GraphToolbarItem
            Icon={<VisibilityOutlined />}
            disabledReason={linkDisabledReason}
            color="primary"
            onClick={() => setAddSightingOpen(true)}
            title={t_i18n('Create a sighting')}
          />
          <StixSightingRelationshipCreation
            open={addSightingOpen}
            fromObjects={objectsFrom}
            toObjects={objectsTo}
            confidence={entity.confidence}
            firstSeen={dateFormat(entity.published) ?? dayStartDate()}
            lastSeen={dateFormat(entity.published) ?? dayStartDate()}
            defaultCreatedBy={convertCreatedBy(entity)}
            defaultMarkingDefinitions={convertMarkings(entity)}
            handleResult={addRelation}
            handleReverseSighting={() => setSightingReversed((r) => !r)}
            handleClose={() => {
              setSightingReversed(false);
              setAddSightingOpen(false);
            }}
          />
        </>
      )}

      {(onDeleteRelation || onRemove) && entity && !readOnly && (
        <>
          <GraphToolbarItem
            Icon={<DeleteOutlined />}
            disabledReason={removeDisabledReason}
            color="primary"
            onClick={() => setRemoveDialogOpen(true)}
            title={t_i18n('Remove selected items')}
          />
          <GraphToolbarRemoveConfirm
            open={removeDialogOpen}
            entityId={entity.id}
            enableReferences={enableReferences}
            onClose={() => setRemoveDialogOpen(false)}
            onDeleteRelation={onDeleteRelation}
            onRemove={onRemove}
          />
        </>
      )}
    </>
  );
};

export default GraphToolbarContentTools;
