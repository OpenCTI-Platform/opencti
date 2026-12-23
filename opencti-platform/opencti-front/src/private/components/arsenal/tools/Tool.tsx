import React from 'react';
import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import { useInitCreateRelationshipContext } from '@components/common/stix_core_relationships/CreateRelationshipContextProvider';
import ToolDetails from './ToolDetails';
import StixCoreObjectOrStixCoreRelationshipNotes from '../../analyses/notes/StixCoreObjectOrStixCoreRelationshipNotes';
import StixDomainObjectOverview from '../../common/stix_domain_objects/StixDomainObjectOverview';
import StixCoreObjectExternalReferences from '../../analyses/external_references/StixCoreObjectExternalReferences';
import StixCoreObjectLatestHistory from '../../common/stix_core_objects/StixCoreObjectLatestHistory';
import SimpleStixObjectOrStixRelationshipStixCoreRelationships from '../../common/stix_core_relationships/SimpleStixObjectOrStixRelationshipStixCoreRelationships';
import { Tool_tool$key } from './__generated__/Tool_tool.graphql';
import StixCoreObjectOrStixRelationshipLastContainers from '../../common/containers/StixCoreObjectOrStixRelationshipLastContainers';
import AbsorbedEntitiesCard from '../../common/stix_domain_objects/change_type/AbsorbedEntitiesCard';
import { ABSORBED_ENTITIES_WIDGET, withAbsorbedEntities } from '../../common/stix_domain_objects/change_type/absorbedEntitiesLayout';
import useOverviewLayoutCustomization from '../../../../utils/hooks/useOverviewLayoutCustomization';

const toolFragment = graphql`
  fragment Tool_tool on Tool {
    id
    standard_id
    entity_type
    x_opencti_stix_ids
    spec_version
    revoked
    confidence
    created
    modified
    created_at
    updated_at
    createdBy {
      ... on Identity {
        id
        name
        entity_type
        x_opencti_reliability
      }
    }
    creators {
      id
      name
    }
    objectMarking {
      id
      definition_type
      definition
      x_opencti_order
      x_opencti_color
    }
    objectLabel {
      id
      value
      color
    }
    name
    aliases
    status {
      id
      order
      template {
        name
        color
      }
    }
    workflowEnabled
    ...WorkflowStatusStixDomainObject_data
    ...ToolDetails_tool
  }
`;

interface ToolProps {
  toolData: Tool_tool$key;
}

const Tool: React.FC<ToolProps> = ({
  toolData,
}) => {
  useInitCreateRelationshipContext();

  const tool = useFragment(toolFragment, toolData);
  const overviewLayoutCustomization = useOverviewLayoutCustomization(tool.entity_type);

  return (
    <div data-testid="tool-overview">
      <Grid
        container={true}
        spacing={3}
        style={{ marginBottom: 20 }}
      >
        {
          withAbsorbedEntities(overviewLayoutCustomization).map(({ key, width }) => {
            switch (key) {
              case 'details':
                return (
                  <Grid key={key} size={width}>
                    <ToolDetails tools={tool} />
                  </Grid>
                );
              case 'basicInformation':
                return (
                  <Grid key={key} size={width}>
                    <StixDomainObjectOverview stixDomainObject={tool} />
                  </Grid>
                );
              case ABSORBED_ENTITIES_WIDGET:
                return <AbsorbedEntitiesCard key={key} entity={tool} />;
              case 'latestCreatedRelationships':
                return (
                  <Grid key={key} size={width}>
                    <SimpleStixObjectOrStixRelationshipStixCoreRelationships
                      stixObjectOrStixRelationshipId={tool.id}
                      stixObjectOrStixRelationshipLink={`/dashboard/arsenal/tools/${tool.id}/knowledge`}
                    />
                  </Grid>
                );
              case 'latestContainers':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectOrStixRelationshipLastContainers
                      stixCoreObjectOrStixRelationshipId={tool.id}
                    />
                  </Grid>
                );
              case 'externalReferences':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectExternalReferences
                      stixCoreObjectId={tool.id}
                    />
                  </Grid>
                );
              case 'mostRecentHistory':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectLatestHistory
                      stixCoreObjectId={tool.id}
                    />
                  </Grid>
                );
              case 'notes':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectOrStixCoreRelationshipNotes
                      stixCoreObjectOrStixCoreRelationshipId={tool.id}
                      defaultMarkings={tool.objectMarking ?? []}
                    />
                  </Grid>
                );
              default:
                return null;
            }
          })
        }
      </Grid>
    </div>
  );
};

export default Tool;
