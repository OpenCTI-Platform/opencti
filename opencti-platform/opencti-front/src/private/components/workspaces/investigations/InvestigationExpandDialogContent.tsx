import Box from '@mui/material/Box';
import { FormikHelpers } from 'formik/dist/types';
import { ReactNode, Suspense, useEffect, useMemo, useState } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery, useQueryLoader } from 'react-relay';
import { GraphLink, GraphNode } from '../../../../components/graph/graph.types';
import { useFormatter } from '../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import { FieldOption } from '../../../../utils/field';
import useAuth from '../../../../utils/hooks/useAuth';
import { InvestigationExpandFormRelDistributionQuery } from './__generated__/InvestigationExpandFormRelDistributionQuery.graphql';
import { InvestigationExpandFormTargetsDistributionFromQuery } from './__generated__/InvestigationExpandFormTargetsDistributionFromQuery.graphql';
import { InvestigationExpandFormTargetsDistributionToQuery } from './__generated__/InvestigationExpandFormTargetsDistributionToQuery.graphql';
import InvestigationExpandForm from './InvestigationExpandForm';

// The number of elements targeted by the given
// entities ids, sorted by type of entity.
const investigationExpandFormTargetsDistributionFromQuery = graphql`
  query InvestigationExpandFormTargetsDistributionFromQuery($ids: [String]) {
    stixRelationshipsDistribution(
      fromId: $ids
      isTo: true
      operation: count
      field: "entity_type"
      relationship_type: "stix-relationship"
      aggregateOnConnections: true
    ) {
      label
      value
    }
  }
`;

// The number of elements targeting the given
// entities ids, sorted by type of entity.
const investigationExpandFormTargetsDistributionToQuery = graphql`
  query InvestigationExpandFormTargetsDistributionToQuery($ids: [String]) {
    stixRelationshipsDistribution(
      toId: $ids
      isTo: false
      operation: count
      field: "entity_type"
      relationship_type: "stix-relationship"
      aggregateOnConnections: true
    ) {
      label
      value
    }
  }
`;

// The number of relationships linked by the given entities.
const investigationExpandFormRelDistributionQuery = graphql`
  query InvestigationExpandFormRelDistributionQuery($ids: [String]) {
    stixRelationshipsDistribution(
      fromOrToId: $ids
      operation: count
      field: "entity_type"
      relationship_type: "stix-relationship"
      aggregateOnConnections: false
    ) {
      label
      value
    }
  }
`;

type FormData = {
  entity_types: FieldOption[];
  relationship_types: FieldOption[];
  reset_filters: boolean;
};

export type InvestigationExpandDialogContentProps = {
  links: GraphLink[];
  selectedNodes: GraphNode[];
  onSubmit: (data: FormData, helpers: FormikHelpers<FormData>) => void;
  onReset: () => void;
};

export type InvestigationExpandTypeOptionsProps = {
  links: GraphLink[];
  selectedIds: string[];
  children: (targets: FieldOption[], relationships: FieldOption[]) => ReactNode;
};

// Refs of queries instantiated by the wrapper (bottom of the file).
type InvestigationExpandTypeOptionsComponentProps = InvestigationExpandTypeOptionsProps & {
  distributionRelQueryRef: PreloadedQuery<InvestigationExpandFormRelDistributionQuery>;
  distributionFromQueryRef: PreloadedQuery<InvestigationExpandFormTargetsDistributionFromQuery>;
  distributionToQueryRef: PreloadedQuery<InvestigationExpandFormTargetsDistributionToQuery>;
};

const InvestigationExpandTypeOptionsComponent = ({
  links,
  selectedIds,
  children,
  distributionRelQueryRef,
  distributionFromQueryRef,
  distributionToQueryRef,
}: InvestigationExpandTypeOptionsComponentProps) => {
  const { t_i18n } = useFormatter();
  const { schema } = useAuth();

  const distributionRel = usePreloadedQuery(
    investigationExpandFormRelDistributionQuery,
    distributionRelQueryRef,
  );
  const distributionFrom = usePreloadedQuery(
    investigationExpandFormTargetsDistributionFromQuery,
    distributionFromQueryRef,
  );
  const distributionTo = usePreloadedQuery(
    investigationExpandFormTargetsDistributionToQuery,
    distributionToQueryRef,
  );

  // List of items that are given to the Checkboxes component in the form.
  const [targets, setTargets] = useState<FieldOption[]>([]);
  const [relationships, setRelationships] = useState<FieldOption[]>([]);

  // Nodes and edges we have in our graph.
  // // Used to compute the difference between total count returned by
  // the query and what is already displayed.
  const [existingTargets, setExistingTargets] = useState<
    Map<string, Map<string, number>>
  >(new Map());
  const [existingRels, setExistingRels] = useState<
    Map<string, Map<string, string[]>>
  >(new Map());

  // How many entity types and rel types we already have in the graph.
  useEffect(() => {
    const countTargets = new Map<string, Map<string, number>>();
    const countRels = new Map<string, Map<string, string[]>>();

    links.forEach((link) => {
      if (typeof link.source === 'string' || typeof link.target === 'string') {
        return;
      }
      // toLowerCase() because relationship names are pascalized
      const relType = link.entity_type.toLowerCase();

      const from = link.source.id;
      const to = link.target.id;
      // Init Maps if required
      if (from && !countTargets.has(from)) {
        countTargets.set(from, new Map());
      }
      if (to && !countTargets.has(to)) {
        countTargets.set(to, new Map());
      }
      if (from && !countRels.has(from)) {
        countRels.set(from, new Map());
      }
      if (to && !countRels.has(to)) {
        countRels.set(to, new Map());
      }

      // toLowerCase() because relationship names are pascalized
      // in elAggregationRelationsCount().
      const typeFrom = (link.target.entity_type ?? '').toLowerCase();
      const targetFrom = countTargets.get(from);
      if (targetFrom) {
        const currentTarget = targetFrom?.get(typeFrom);
        if (currentTarget !== undefined) {
          targetFrom.set(typeFrom, currentTarget + 1);
        } else {
          targetFrom.set(typeFrom, 1);
        }
      }
      const relFrom = countRels.get(from);
      if (relFrom) {
        const currentRel = relFrom?.get(relType);
        if (currentRel !== undefined) {
          relFrom.set(relType, [...currentRel, link.id]);
        } else {
          relFrom.set(relType, [link.id]);
        }
      }

      // toLowerCase() because relationship names are pascalized
      // in elAggregationRelationsCount().
      const typeTo = (link.source.entity_type ?? '').toLowerCase();
      const targetTo = countTargets.get(to);
      if (targetTo) {
        const current = targetTo?.get(typeTo);
        if (current !== undefined) {
          targetTo.set(typeTo, current + 1);
        } else {
          targetTo.set(typeTo, 1);
        }
      }
      const relTo = countRels.get(to);
      if (relTo) {
        const currentRel = relTo?.get(relType);
        if (currentRel !== undefined) {
          relTo.set(relType, [...currentRel, link.id]);
        } else {
          relTo.set(relType, [link.id]);
        }
      }
    });

    setExistingTargets(countTargets);
    setExistingRels(countRels);
  }, [links, setExistingRels, setExistingTargets]);

  useEffect(() => {
    // A map where each key of the Map is a relationship type and
    // the associated value is a Set of ids of the elements in
    // relation with all selected nodes.
    //
    // Used to compute the difference between total count returned by
    // the query and what is already displayed in the graph.
    const existingRelsSelected = new Map<string, Set<string>>();
    selectedIds.forEach((id) => {
      const nodeRels = existingRels.get(id);
      if (nodeRels) {
        nodeRels.forEach((value, key) => {
          const current = existingRelsSelected.get(key);
          if (current !== undefined) {
            value.forEach((val) => current.add(val));
          } else {
            existingRelsSelected.set(key, new Set(value));
          }
        });
      }
    });

    // relations refs involving the user are not expandable
    const relationRefsWithUser = new Set(
      Array.from(schema.schemaRelationsRefTypesMapping.values())
        .flat()
        .filter((ref) => ref.toTypes.includes('User'))
        .map((ref) => ref.name.toLowerCase()),
    );

    const nonNullDistribution = (
      distributionRel.stixRelationshipsDistribution ?? []
    )
      // Use of flatMap() to do both filter() and map() in one step.
      .flatMap((rel) => (rel
        ? [
            {
              label: rel.label.toLowerCase(),
              // Decrease from the count of already displayed elements.
              // toLowerCase() because relationship names are pascalized
              // in elAggregationRelationsCount().
              value:
                (rel.value ?? 0)
                - (
                  existingRelsSelected.get(rel.label.toLowerCase())
                  ?? new Set()
                ).size,
            },
          ]
        : []))
      // Remove from the list relations with nothing to add and relations ref involving the user
      .filter(({ label, value }) => value > 0 && !relationRefsWithUser?.has(label.replace('-', '')))
      .sort((a, b) => (b.value ?? 0) - (a.value ?? 0));
    setRelationships(
      nonNullDistribution.map(({ label, value }) => ({
        label: `${t_i18n(`relationship_${label}`)} (${value})`,
        value: label,
      })),
    );
  }, [distributionRel, selectedIds, existingRels, setRelationships]);

  useEffect(() => {
    // A map where each key of the Map is a target type and
    // the associated value is the number of the elements in
    // relation with all selected nodes.
    //
    // Used to compute the difference between total count returned by
    // the query and what is already displayed in the graph.
    const existingTargetsSelected = new Map<string, number>();
    selectedIds.forEach((id) => {
      const nodeTargets = existingTargets.get(id);
      if (nodeTargets) {
        nodeTargets.forEach((value, key) => {
          const current = existingTargetsSelected.get(key);
          if (current !== undefined) {
            existingTargetsSelected.set(key, current + value);
          } else {
            existingTargetsSelected.set(key, value);
          }
        });
      }
    });

    // Merge both 'from' relationships and 'to' relationships.
    const distribution: { label: string; value: number }[] = [];
    [distributionFrom, distributionTo].forEach(
      ({ stixRelationshipsDistribution }) => {
        stixRelationshipsDistribution?.forEach((newTarget) => {
          if (newTarget) {
            const target = distribution.find(
              (item) => item.label === newTarget.label,
            );
            if (target) {
              target.value += newTarget.value ?? 0;
            } else {
              distribution.push({
                label: newTarget.label,
                value: newTarget.value ?? 0,
              });
            }
          }
        });
      },
    );

    const graphDistribution = distribution
      .map((target) => ({
        label: target.label,
        // Decrease from the count of already displayed elements.
        // toLowerCase() because relationship names are pascalized
        // in elAggregationRelationsCount().
        value:
          target.value
          - (existingTargetsSelected.get(target.label.toLowerCase()) ?? 0),
      }))
      // Remove from the list entities with nothing to add and entities that are not knowledge
      .filter(({ label, value }) => label !== 'User' && value > 0)
      .sort((a, b) => a.label.localeCompare(b.label));

    // Uses to determine which key of translation to use below.
    const relationshipsNames = schema.scrs.map(({ label }) => label);
    setTargets(
      graphDistribution.map(({ label, value }) => {
        const isRelationship = relationshipsNames.includes(label.toLowerCase());
        let translation = t_i18n(`entity_${label}`);
        if (isRelationship) {
          translation = `${t_i18n(`relationship_${label.toLowerCase()}`)} (${t_i18n('Relationship')})`;
        }
        return {
          label: `${translation} (${value})`,
          value: label,
        };
      }),
    );
  }, [
    distributionFrom,
    distributionTo,
    selectedIds,
    existingTargets,
    setTargets,
  ]);

  return children(targets, relationships);
};

// Wrapper component that prepares queries: the types of target and of relationship around the given ids, with their counts.
export const InvestigationExpandTypeOptions = (props: InvestigationExpandTypeOptionsProps) => {
  // Number of relations grouped by type of relation.
  const [distributionRelQueryRef, loadDistributionRelQuery] = useQueryLoader<InvestigationExpandFormRelDistributionQuery>(
    investigationExpandFormRelDistributionQuery,
  );

  // Number of targets source of a relation grouped by entity type.
  const [distributionFromQueryRef, loadDistributionFromQuery] = useQueryLoader<InvestigationExpandFormTargetsDistributionFromQuery>(
    investigationExpandFormTargetsDistributionFromQuery,
  );

  // Number of targets destination of a relation grouped by entity type.
  const [distributionToQueryRef, loadDistributionToQuery] = useQueryLoader<InvestigationExpandFormTargetsDistributionToQuery>(
    investigationExpandFormTargetsDistributionToQuery,
  );

  useEffect(() => {
    const ids = props.selectedIds;
    loadDistributionRelQuery({ ids });
    loadDistributionFromQuery({ ids });
    loadDistributionToQuery({ ids });
  }, [props.selectedIds]);

  const Fallback = (
    <Box
      sx={{
        minHeight: 200,
        minWidth: 200,
        display: 'flex',
        alignItems: 'center',
      }}
    >
      <Loader variant={LoaderVariant.inElement} />
    </Box>
  );

  return distributionRelQueryRef
    && distributionFromQueryRef
    && distributionToQueryRef ? (
        <Suspense fallback={Fallback}>
          <InvestigationExpandTypeOptionsComponent
            {...props}
            distributionRelQueryRef={distributionRelQueryRef}
            distributionFromQueryRef={distributionFromQueryRef}
            distributionToQueryRef={distributionToQueryRef}
          />
        </Suspense>
      ) : (
        Fallback
      );
};

const InvestigationExpandDialogContent = ({ links, selectedNodes, onSubmit, onReset }: InvestigationExpandDialogContentProps) => {
  const selectedIds = useMemo(() => selectedNodes.map((node) => node.id), [selectedNodes]);
  return (
    <InvestigationExpandTypeOptions links={links} selectedIds={selectedIds}>
      {(targets, relationships) => (
        <InvestigationExpandForm
          onReset={onReset}
          onSubmit={onSubmit}
          targets={targets}
          relationships={relationships}
        />
      )}
    </InvestigationExpandTypeOptions>
  );
};

export default InvestigationExpandDialogContent;
