import React from 'react';
import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import StixDomainObjectOverview from '../../common/stix_domain_objects/StixDomainObjectOverview';
import DataComponentDetails from './DataComponentDetails';
import SimpleStixObjectOrStixRelationshipStixCoreRelationships from '../../common/stix_core_relationships/SimpleStixObjectOrStixRelationshipStixCoreRelationships';
import StixCoreObjectExternalReferences from '../../analyses/external_references/StixCoreObjectExternalReferences';
import StixCoreObjectLatestHistory from '../../common/stix_core_objects/StixCoreObjectLatestHistory';
import StixCoreObjectOrStixCoreRelationshipNotes from '../../analyses/notes/StixCoreObjectOrStixCoreRelationshipNotes';
import { DataComponent_dataComponent$key } from './__generated__/DataComponent_dataComponent.graphql';
import StixCoreObjectOrStixRelationshipLastContainers from '../../common/containers/StixCoreObjectOrStixRelationshipLastContainers';
import useOverviewLayoutCustomization from '../../../../utils/hooks/useOverviewLayoutCustomization';

const DataComponentFragment = graphql`
  fragment DataComponent_dataComponent on DataComponent {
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
    ...DataComponentDetails_dataComponent
  }
`;

interface DataComponentProps {
  dataComponentData: DataComponent_dataComponent$key;
}

const DataComponent: React.FC<DataComponentProps> = ({ dataComponentData }) => {
  const dataComponent = useFragment<DataComponent_dataComponent$key>(DataComponentFragment, dataComponentData);
  const overviewLayoutCustomization = useOverviewLayoutCustomization(dataComponent.entity_type);

  return (
    <div data-testid="data-component-details-page">
      <Grid
        container={true}
        spacing={3}
        style={{ marginBottom: 20 }}
      >
        {
          overviewLayoutCustomization.map(({ key, width }) => {
            switch (key) {
              case 'details':
                return (
                  <Grid key={key} size={width}>
                    <DataComponentDetails dataComponent={dataComponent} />
                  </Grid>
                );
              case 'basicInformation':
                return (
                  <Grid key={key} size={width}>
                    <StixDomainObjectOverview stixDomainObject={dataComponent} />
                  </Grid>
                );
              case 'latestCreatedRelationships':
                return (
                  <Grid key={key} size={width}>
                    <SimpleStixObjectOrStixRelationshipStixCoreRelationships
                      stixObjectOrStixRelationshipId={dataComponent.id}
                      stixObjectOrStixRelationshipLink={`/dashboard/techniques/data_components/${dataComponent.id}/knowledge`}
                      hasAllRelationshipsTab={false}
                    />
                  </Grid>
                );
              case 'latestContainers':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectOrStixRelationshipLastContainers
                      stixCoreObjectOrStixRelationshipId={dataComponent.id}
                      hasAnalysesTab={false}
                    />
                  </Grid>
                );
              case 'externalReferences':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectExternalReferences
                      stixCoreObjectId={dataComponent.id}
                    />
                  </Grid>
                );
              case 'mostRecentHistory':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectLatestHistory
                      stixCoreObjectId={dataComponent.id}
                    />
                  </Grid>
                );
              case 'notes':
                return (
                  <Grid key={key} size={width}>
                    <StixCoreObjectOrStixCoreRelationshipNotes
                      stixCoreObjectOrStixCoreRelationshipId={dataComponent.id}
                      defaultMarkings={dataComponent.objectMarking ?? []}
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

export default DataComponent;
