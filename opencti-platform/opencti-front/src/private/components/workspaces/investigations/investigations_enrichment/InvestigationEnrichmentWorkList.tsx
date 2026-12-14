import { graphql } from 'react-relay';
import { Text } from '@filigran/design-system';
import ConnectorWorkList, { ConnectorWorkListItem } from '../../../common/work/ConnectorWorkList';
import { useFormatter } from '../../../../../components/i18n';
import { Accordion, AccordionSummary } from '../../../../../components/Accordion';
import { AccordionDetails, Stack } from '@mui/material';
import { Investigation, InvestigationEnrichmentWork } from './investigation-enrichment.types';
import { toRunOutcome } from './investigation-enrichment.utils';
import useInvestigationEnrichmentRights from './useInvestigationEnrichmentRights';
import { getMainRepresentative } from '../../../../../utils/defaultRepresentatives';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { InvestigationEnrichmentWorkListAskEnrichment } from './__generated__/InvestigationEnrichmentWorkListAskEnrichment.graphql';
import { ChevronRight, OpenWithOutlined } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import { useGraphContext } from '../../../../../components/graph/GraphContext';
import useOpenGraphExpand from './useOpenGraphExpand';

const askEnrichMutation = graphql`
  mutation InvestigationEnrichmentWorkListAskEnrichment($id: ID!, $connectorId: ID!, $investigationId: ID) {
    stixCoreObjectEdit(id: $id) {
      askEnrichment(connectorId: $connectorId, investigationId: $investigationId) {
        id
      }
    }
  }
`;

interface InvestigationEnrichmentWorkListProps {
  investigation: Investigation;
  works: Map<string, InvestigationEnrichmentWork[]>;
  worksType: 'ongoing' | 'done' | 'toreview';
  onWorkDeleted: () => void;
  onEnrichment: () => void;
  onDimiss: (workId: string) => void;
  onReview: (work: InvestigationEnrichmentWork) => void;
  onAddAll: (work: InvestigationEnrichmentWork) => void;
  onClose: () => void;
}

const InvestigationEnrichmentWorkList = ({
  investigation,
  works,
  worksType,
  onWorkDeleted,
  onEnrichment,
  onDimiss,
  onReview,
  onAddAll,
  onClose,
}: InvestigationEnrichmentWorkListProps) => {
  const { t_i18n } = useFormatter();
  const { canEdit } = useInvestigationEnrichmentRights(investigation.currentUserAccessRight);
  const { readOnly } = useGraphContext();
  const { isOnGraph, openGraphExpand } = useOpenGraphExpand();

  const [commitEnrichment] = useApiMutation<InvestigationEnrichmentWorkListAskEnrichment>(askEnrichMutation);
  const askEnrichment = (entityId: string, connectorId: string) => {
    commitEnrichment({
      variables: { id: entityId, connectorId, investigationId: investigation.id },
      onCompleted: () => onEnrichment(),
    });
  };

  const emptyTitle = {
    ongoing: t_i18n('No results in progress'),
    toreview: t_i18n('No results to review'),
    done: t_i18n('No results done'),
  };
  const emptyDescription = {
    ongoing: t_i18n('Enrichment results show here once the enrichment has started.'),
    toreview: t_i18n('Enrichment results show here once they are ready to review.'),
    done: t_i18n('Enrichment results show here once the enrichment is done.'), // TODO change description in mvp3
  };

  // Only the Done tab tells whether each run updated the enriched entity
  const withOutcome = (work: InvestigationEnrichmentWork) => {
    const outcome = worksType === 'done' ? toRunOutcome(work) : undefined;
    if (!outcome) {
      return work;
    }
    const message = outcome.entityUpdated ? t_i18n('Entity updated') : t_i18n('No change to the entity');
    return { ...work, outcome: { timestamp: outcome.timestamp, message } };
  };

  const workSize = [...works.values()].flat().length;
  if (workSize === 0) {
    return (
      <Stack
        spacing={1}
        sx={{
          height: 100,
          alignItems: 'center',
          justifyContent: 'center',
        }}
      >
        <Text variant="content-base-bold">
          {emptyTitle[worksType]}
        </Text>
        <Text variant="content-compact">
          {emptyDescription[worksType]}
        </Text>
      </Stack>
    );
  }

  return (
    <div>
      {works.keys().map((entityId, index) => {
        const entityWorks = works.get(entityId)!;
        const entityName = getMainRepresentative(entityWorks[0].eventSource);
        const sourceIds = entityWorks[0].eventSource?.id ? [entityWorks[0].eventSource.id] : [];
        const canExpand = worksType === 'done' && !readOnly && isOnGraph(sourceIds);

        const worksByConnector = entityWorks.map(withOutcome).reduce((acc: ConnectorWorkListItem[], work) => {
          const connector = acc.find((el) => el.connector.id === work.connector?.id);
          if (!connector) {
            acc.push({
              connector: work.connector!,
              works: [work],
            });
          } else {
            connector.works = [...connector.works, work];
          }
          return acc;
        }, []);

        const review = (workId: string) => {
          const work = entityWorks.find((w) => w.id === workId);
          onReview(work!);
        };

        const addAll = (workId: string) => {
          const work = entityWorks.find((w) => w.id === workId);
          onAddAll(work!);
        };

        return (
          <Accordion
            sx={{ mb: 2 }}
            key={entityId}
            defaultExpanded={index === 0}
          >
            {/* The icon sits next to the summary, not in it: a button cannot hold another button */}
            <span className="flex items-center">
              <AccordionSummary className="flex-1 min-w-0" expandIcon={<ChevronRight />}>
                {entityName}
              </AccordionSummary>
              {canExpand && (
                <IconButton
                  className="mr-2"
                  tooltip={t_i18n('Expand with knowledge')}
                  aria-label={t_i18n('Expand with knowledge')}
                  onClick={() => openGraphExpand(sourceIds, onClose)}
                >
                  <OpenWithOutlined fontSize="small" />
                </IconButton>
              )}
            </span>
            <AccordionDetails>
              <ConnectorWorkList
                items={worksByConnector}
                onRefresh={(connector) => askEnrichment(entityId, connector.id)}
                canRefresh={canEdit}
                onWorkDeleted={onWorkDeleted}
                onReviewDismiss={worksType === 'toreview' ? onDimiss : undefined}
                onReview={worksType === 'toreview' ? review : undefined}
                onReviewAddAll={worksType === 'toreview' ? addAll : undefined}
                canEditInvestigation={canEdit}
                canDelete={canEdit}
              />
            </AccordionDetails>
          </Accordion>
        );
      })}
    </div>
  );
};

export default InvestigationEnrichmentWorkList;
