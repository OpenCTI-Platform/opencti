import IconButton from '@common/button/IconButton';
import { Add } from '@mui/icons-material';
import { Stack } from '@mui/material';
import Alert from '@mui/material/Alert';
import CircularProgress from '@mui/material/CircularProgress';
import { styled } from '@mui/material/styles';
import * as R from 'ramda';
import { assoc, pipe, pluck } from 'ramda';
import { FormikHelpers } from 'formik';
import { useState } from 'react';
import { graphql } from 'react-relay';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import { useFormatter } from '../../../../components/i18n';
import { QueryRenderer } from '../../../../relay/environment';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { insertNode } from '../../../../utils/store';
import { dayStartDate, formatDate } from '../../../../utils/Time';
import Drawer from '../../common/drawer/Drawer';
import StixDomainObjectCreation from '../../common/stix_domain_objects/StixDomainObjectCreation';
import StixSightingRelationshipCreationForm from './StixSightingRelationshipCreationForm';
import StixSightingRelationshipCreationFromEntityStixDomainObjectsLines from './StixSightingRelationshipCreationFromEntityStixDomainObjectsLines';
import { FieldOption } from '../../../../utils/field';
import { EntityStixSightingRelationshipsLinesPaginationQuery$variables } from './__generated__/EntityStixSightingRelationshipsLinesPaginationQuery.graphql';
import { StixSightingRelationshipCreationFromEntityMutation } from './__generated__/StixSightingRelationshipCreationFromEntityMutation.graphql';
import { StixSightingRelationshipCreationFromEntityQuery$data } from './__generated__/StixSightingRelationshipCreationFromEntityQuery.graphql';
import {
  StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data,
} from './__generated__/StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node.graphql';

const CreateButton = styled(IconButton)({
  position: 'fixed',
  bottom: 30,
  right: 30,
  zIndex: 1001,
});

const stixSightingRelationshipCreationFromEntityQuery = graphql`
  query StixSightingRelationshipCreationFromEntityQuery($id: String!) {
    stixCoreObject(id: $id) {
      id
      entity_type
      parent_types
      ... on AttackPattern {
        name
      }
      ... on Campaign {
        name
      }
      ... on CourseOfAction {
        name
      }
      ... on Individual {
        name
      }
      ... on Organization {
        name
      }
      ... on Sector {
        name
      }
      ... on System {
        name
      }
      ... on SecurityPlatform {
        name
      }
      ... on Indicator {
        name
      }
      ... on Infrastructure {
        name
      }
      ... on IntrusionSet {
        name
      }
      ... on Position {
        name
      }
      ... on City {
        name
      }
      ... on AdministrativeArea {
        name
      }
      ... on Country {
        name
      }
      ... on Region {
        name
      }
      ... on Malware {
        name
      }
      ... on ThreatActor {
        name
      }
      ... on Tool {
        name
      }
      ... on Vulnerability {
        name
      }
      ... on Incident {
        name
      }
      ... on StixCyberObservable {
        observable_value
      }
    }
  }
`;

const stixSightingRelationshipCreationFromEntityMutation = graphql`
  mutation StixSightingRelationshipCreationFromEntityMutation(
    $input: StixSightingRelationshipAddInput!
  ) {
    stixSightingRelationshipAdd(input: $input) {
      ...EntityStixSightingRelationshipLine_node
    }
  }
`;

type TargetEntity = StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data;
type SourceEntity = NonNullable<StixSightingRelationshipCreationFromEntityQuery$data['stixCoreObject']>;

interface StixSightingRelationshipCreationFormValues {
  confidence: string | number;
  attribute_count: string | number;
  first_seen: Date | string | null;
  last_seen: Date | string | null;
  description: string;
  x_opencti_negative?: boolean;
  createdBy?: FieldOption;
  objectMarking: FieldOption[];
  externalReferences: FieldOption[];
}

interface StixSightingRelationshipCreationFromEntityProps {
  isTo: boolean;
  entityId: string;
  onCreate?: () => void;
  paginationOptions: EntityStixSightingRelationshipsLinesPaginationQuery$variables;
  stixCoreObjectTypes?: string[];
  variant?: 'controlledDial' | 'inLine';
  targetStixCyberObservableTypes?: string[];
  paddingRight?: number | null;
}

const StixSightingRelationshipCreationFromEntity = ({
  isTo,
  entityId,
  onCreate,
  paginationOptions,
  stixCoreObjectTypes,
  variant,
  targetStixCyberObservableTypes,
  paddingRight,
}: StixSightingRelationshipCreationFromEntityProps) => {
  const { t_i18n } = useFormatter();
  const [targetEntity, setTargetEntity] = useState<TargetEntity | null>(null);
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState(0);
  const [tableRootRef, setTableRootRef] = useState<HTMLDivElement | null>(null);
  const [commit] = useApiMutation<StixSightingRelationshipCreationFromEntityMutation>(
    stixSightingRelationshipCreationFromEntityMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Sighting')} ${t_i18n('successfully created')}` },
  );
  const stixDomainObjectsPaginationOptions = {
    search: '',
    types: stixCoreObjectTypes,
    orderBy: 'created_at',
    orderMode: 'desc',
  };

  const handleOpen = () => {
    setOpen(true);
  };

  const handleClose = () => {
    setStep(0);
    setTargetEntity(null);
    setOpen(false);
  };

  const onSubmit = (
    values: StixSightingRelationshipCreationFormValues,
    { setSubmitting, resetForm }: FormikHelpers<StixSightingRelationshipCreationFormValues>,
  ) => {
    if (!targetEntity) return;
    const fromEntityId = isTo ? targetEntity.id : entityId;
    const toEntityId = isTo ? entityId : targetEntity.id;
    const finalValues = pipe(
      assoc('confidence', parseInt(String(values.confidence), 10)),
      assoc('attribute_count', parseInt(String(values.attribute_count), 10)),
      assoc('fromId', fromEntityId),
      assoc('toId', toEntityId),
      assoc('first_seen', formatDate(values.first_seen)),
      assoc('last_seen', formatDate(values.last_seen)),
      assoc('createdBy', values.createdBy?.value),
      assoc('objectMarking', pluck('value', values.objectMarking)),
      assoc(
        'externalReferences',
        R.pluck('value', values.externalReferences),
      ),
    )(values);
    commit({
      variables: { input: finalValues },
      updater: (store) => {
        if (typeof onCreate !== 'function') {
          insertNode(store, 'Pagination_stixSightingRelationships', paginationOptions, 'stixSightingRelationshipAdd');
        }
      },
      onCompleted: () => {
        setSubmitting(false);
        resetForm();
        handleClose();
        if (typeof onCreate === 'function') {
          onCreate();
        }
      },
    });
  };

  const handleResetSelection = () => {
    setStep(0);
    setTargetEntity(null);
  };

  const handleSelectEntity = (stixDomainObject: TargetEntity) => {
    setStep(1);
    setTargetEntity(stixDomainObject);
  };

  const renderSearchResults = () => {
    const targetTypes = [
      ...(stixCoreObjectTypes ?? []),
      ...(targetStixCyberObservableTypes ?? []),
    ];
    if (targetTypes.length === 0) {
      return null;
    }

    return (
      <StixSightingRelationshipCreationFromEntityStixDomainObjectsLines
        handleSelect={handleSelectEntity}
        entityId={entityId}
        stixCoreObjectTypes={targetTypes}
        rootRef={tableRootRef ?? undefined}
      />
    );
  };

  const renderSelectEntity = () => {
    const hasObservableResults = (targetStixCyberObservableTypes?.length ?? 0) > 0;
    return (
      <Stack
        sx={{
          gap: 2,
          height: '100%',
        }}
      >
        {hasObservableResults && (
          <Alert
            severity="info"
            variant="outlined"
          >
            {t_i18n(
              'This panel shows by default the latest created entities, use the search to find more.',
            )}
          </Alert>
        )}
        <div ref={setTableRootRef} style={{ flex: 1, minHeight: 0 }}>
          {renderSearchResults()}
        </div>
      </Stack>
    );
  };

  const renderForm = (sourceEntity: SourceEntity) => {
    let fromEntity: SourceEntity | TargetEntity | null = sourceEntity;
    let toEntity: SourceEntity | TargetEntity | null = targetEntity;
    if (isTo) {
      fromEntity = targetEntity;
      toEntity = sourceEntity;
    }
    return (
      <StixSightingRelationshipCreationForm
        fromEntities={[fromEntity]}
        toEntities={[toEntity]}
        handleResetSelection={handleResetSelection}
        onSubmit={onSubmit}
        handleClose={handleClose}
        handleReverseRelation={undefined}
        defaultConfidence={undefined}
        defaultCreatedBy={undefined}
        defaultMarkingDefinitions={undefined}
        defaultFirstSeen={dayStartDate()}
        defaultLastSeen={dayStartDate()}
      />
    );
  };

  const renderLoader = () => {
    return (
      <div style={{ display: 'table', height: '100%', width: '100%' }}>
        <span
          style={{
            display: 'table-cell',
            verticalAlign: 'middle',
            textAlign: 'center',
          }}
        >
          <CircularProgress size={80} thickness={2} />
        </span>
      </div>
    );
  };

  const openElement = () => {
    switch (variant) {
      case 'controlledDial':
        return (
          <CreateEntityControlledDial entityType="Sighting" onOpen={handleOpen} />
        );
      case 'inLine':
        return (
          <IconButton
            color="secondary"
            aria-label="Label"
            onClick={handleOpen}
            style={{ float: 'left', margin: '-15px 0 0 -2px' }}
          >
            <Add fontSize="small" />
          </IconButton>
        );
      default:
        return (
          <CreateButton
            onClick={handleOpen}
            color="secondary"
            aria-label="Add"
            style={{ right: paddingRight || 30 }}
          >
            <Add />
          </CreateButton>
        );
    }
  };

  return (
    <div>
      {openElement()}
      <Drawer
        open={open}
        onClose={handleClose}
        title={t_i18n('Create a sighting')}
        containerStyle={{ overflowY: step === 0 ? 'hidden' : 'auto' }}
        header={step === 0 ? (
          <StixDomainObjectCreation
            display={open}
            inputValue=""
            paginationOptions={stixDomainObjectsPaginationOptions}
            stixDomainObjectTypes={stixCoreObjectTypes}
            controlledDialStyles={{ float: 'right' }}
          />
        ) : undefined}
      >
        <QueryRenderer
          query={stixSightingRelationshipCreationFromEntityQuery}
          variables={{ id: entityId }}
          render={({ props }: { props: StixSightingRelationshipCreationFromEntityQuery$data | null }) => {
            if (props && props.stixCoreObject) {
              return (
                <div style={{ height: '100%' }}>
                  {step === 0 ? renderSelectEntity() : ''}
                  {step === 1 ? renderForm(props.stixCoreObject) : ''}
                </div>
              );
            }
            return renderLoader();
          }}
        />
      </Drawer>
    </div>
  );
};

export default StixSightingRelationshipCreationFromEntity;
