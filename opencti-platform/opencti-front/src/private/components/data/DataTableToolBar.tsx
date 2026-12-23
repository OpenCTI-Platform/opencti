import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import Dialog from '@common/dialog/Dialog';
import {
  AddOutlined,
  AutoFixHighOutlined,
  BrushOutlined,
  CancelOutlined,
  CenterFocusStrong,
  CheckCircleOutlined,
  ClearOutlined,
  ContentCopyOutlined,
  DeleteOutlined,
  DeleteSweepOutlined,
  LanguageOutlined,
  LinkOffOutlined,
  LockOpenOutlined,
  MergeOutlined,
  MoveToInboxOutlined,
  PrecisionManufacturingOutlined,
  RestoreOutlined,
  TransformOutlined,
  UnpublishedOutlined,
} from '@mui/icons-material';
import Alert from '@mui/material/Alert';
import {
  Checkbox,
  Chip as FdsChip,
  Combobox,
  ComboboxChips,
  ComboboxClear,
  ComboboxContent,
  ComboboxControls,
  ComboboxField,
  ComboboxInput,
  ComboboxLabel,
  ComboboxTrigger,
  IconButton as FdsIconButton,
  Input,
  Radio,
  RadioGroup,
  Select,
  SelectContent,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
  Switch,
  Tooltip as FdsTooltip,
  TooltipContent,
  TooltipTrigger,
} from '@filigran/design-system';
import Avatar from '@mui/material/Avatar';
import DialogActions from '@mui/material/DialogActions';
import FormControl from '@mui/material/FormControl';
import Grid from '@mui/material/Grid';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import Typography from '@mui/material/Typography';
import { styled, useTheme } from '@mui/material/styles';
import DateTimePicker from '../../../components/common/input/picker/BaseDateTimePicker';
import { BankMinus, BankPlus, CloudRefreshOutline, LabelOutline } from 'mdi-material-ui';
import * as R from 'ramda';
import React, { ChangeEvent, ComponentProps, SyntheticEvent, useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import ItemIcon from '../../../components/ItemIcon';
import ItemMarkings from '../../../components/ItemMarkings';
import FormButtonContainer from '../../../components/common/form/FormButtonContainer';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import { fetchQuery } from '../../../relay/environment';
import { hexToRGB } from '../../../utils/Colors';
import Security from '../../../utils/Security';
import { EMPTY_VALUE, truncate } from '../../../utils/String';
import { getMainRepresentative } from '../../../utils/defaultRepresentatives';
import type { FilterGroup } from '../../../utils/filters/filtersHelpers-types';
import { getEntityTypeThreeFirstLevelsFilterValues, removeIdAndIncorrectKeysFromFilterGroupObject, serializeFilterGroupForBackend } from '../../../utils/filters/filtersUtils';
import useAuth from '../../../utils/hooks/useAuth';
import useHelper from '../../../utils/hooks/useHelper';
import useGranted, {
  AUTOMATION,
  AUTOMATION_AUTMANAGE,
  BYPASS,
  EXPLORE_EXUPDATE_EXDELETE,
  EXPLORE_EXUPDATE_PUBLISH,
  INVESTIGATION_INUPDATE,
  INVESTIGATION_INUPDATE_INDELETE,
  isBypassUser,
  KNOWLEDGE_KNUPDATE,
  KNOWLEDGE_KNUPDATE_KNDELETE,
  KNOWLEDGE_KNUPDATE_KNMERGE,
  KNOWLEDGE_KNUPDATE_KNORGARESTRICT,
  SETTINGS_SETACCESSES,
} from '../../../utils/hooks/useGranted';

import { externalReferencesQueriesSearchQuery } from '../analyses/external_references/ExternalReferencesQueries';
import Drawer from '../common/drawer/Drawer';
import EETooltip from '../common/entreprise_edition/EETooltip';
import { objectAssigneeFieldMembersSearchQuery } from '../common/form/ObjectAssigneeField';
import { objectMarkingFieldAllowedMarkingsQuery } from '../common/form/ObjectMarkingField';
import { objectParticipantFieldMembersSearchQuery } from '../common/form/ObjectParticipantField';
import { vocabularyQuery } from '../common/form/OpenVocabField';
import { statusFieldStatusesSearchQuery } from '../common/form/StatusField';
import { ItemStatusWorkflow } from '../common/workflow/WorkflowBypassStatus';
import StixDomainObjectsCrossTypeMergeDrawer, { type CrossTypeMergeEntity } from '../common/stix_domain_objects/change_type/StixDomainObjectsCrossTypeMergeDrawer';
import { DataTableToolBarChangeTypeTargetsQuery } from './__generated__/DataTableToolBarChangeTypeTargetsQuery.graphql';
import {
  buildTransitionOptions,
  buildWorkflowStatusOptions,
  buildWorkflowTransitionAction,
  isFieldOptionDisabled,
  canReplaceStatusDirectly,
  isTransitionInputValid,
  setTransitionInputs,
  WORKFLOW_TRANSITION_FIELD,
  withWorkflowBypassOptions,
} from '../common/workflow/workflowMassActions';
import type { MassTransitionInputs as MassTransitionInputsValue } from '../common/workflow/workflowMassActions';
import type { TransitionInputRequirements } from '../common/workflow/WorkflowTransitionInputs';
import MassTransitionInputs from '../common/workflow/MassTransitionInputs';
import { identitySearchIdentitiesSearchQuery } from '../common/identities/IdentitySearch';
import StixDomainObjectCreation from '../common/stix_domain_objects/StixDomainObjectCreation';
import { killChainPhasesSearchQuery } from '../settings/KillChainPhases';
import { labelsSearchQuery } from '../settings/LabelsQuery';
import UserEmailSend from '../settings/users/UserEmailSend';
import PromoteDrawer from './drawers/PromoteDrawer';
import { CustomFieldInput } from '../common/custom_fields/CustomFieldsInput';
import useCustomFieldDefinitions from '../common/custom_fields/useCustomFieldDefinitions';
import {
  customFieldValueToTaskValues,
  getCustomFieldDefinitionsOfTypes,
  getTaskTargetedTypes,
  isCustomFieldAttribute,
  taskValuesToCustomFieldValue,
} from '../../../utils/customFields';

import EnrollPlaybookDrawer from '@components/data/drawers/EnrollPlaybookDrawer';
import StartInvestigationFromSelection from '@components/workspaces/investigations/StartInvestigationFromSelection';
import { isInvestigableSelection } from '@components/workspaces/investigations/investigationFromSelection';
import BackgroundTaskLaunch from '../common/background_task/BackgroundTaskLaunch';
import { confirmsOnlyAboveLimit } from '../common/background_task/BackgroundTaskLaunch.utils';
import type { BackgroundTaskScope } from '../common/background_task/__generated__/BackgroundTaskLaunchQueryTaskAddMutation.graphql';
import toEnrichmentActionValues from './connectors/utils/toEnrichmentActionValues';
import type { EnrichmentConnector } from './connectors/EnrichmentConnectorSelection';
import type { DataTableToolBarWorkflowQuery } from './__generated__/DataTableToolBarWorkflowQuery.graphql';
import type { DataTableToolBarConnectorsQuery } from './__generated__/DataTableToolBarConnectorsQuery.graphql';
import type { DataTableToolBarContainersQuery } from './__generated__/DataTableToolBarContainersQuery.graphql';
import type { DataTableToolBarOrganizationsQuery } from './__generated__/DataTableToolBarOrganizationsQuery.graphql';
import type { DataTableToolBarGroupsQuery } from './__generated__/DataTableToolBarGroupsQuery.graphql';
import type { DataTableToolBarUsersLinesSearchQuery } from './__generated__/DataTableToolBarUsersLinesSearchQuery.graphql';
import type { ObjectMarkingFieldAllowedMarkingsQuery } from '../common/form/__generated__/ObjectMarkingFieldAllowedMarkingsQuery.graphql';
import type { LabelsQuerySearchQuery } from '../settings/__generated__/LabelsQuerySearchQuery.graphql';
import type { ExternalReferencesQueriesSearchQuery } from '../analyses/external_references/__generated__/ExternalReferencesQueriesSearchQuery.graphql';
import type { IdentitySearchIdentitiesSearchQuery } from '../common/identities/__generated__/IdentitySearchIdentitiesSearchQuery.graphql';
import type { StatusFieldStatusesSearchQuery } from '../common/form/__generated__/StatusFieldStatusesSearchQuery.graphql';
import type { OpenVocabFieldQuery } from '../common/form/__generated__/OpenVocabFieldQuery.graphql';
import type { ObjectParticipantFieldMembersSearchQuery } from '../common/form/__generated__/ObjectParticipantFieldMembersSearchQuery.graphql';
import type { ObjectAssigneeFieldMembersSearchQuery } from '../common/form/__generated__/ObjectAssigneeFieldMembersSearchQuery.graphql';
import type { KillChainPhasesSearchQuery } from '../settings/__generated__/KillChainPhasesSearchQuery.graphql';

const OptionIcon = styled('div')({
  paddingTop: 4,
  display: 'inline-block',
});

const OptionText = styled('div')({
  display: 'inline-block',
  flexGrow: 1,
  marginLeft: 10,
});

const EditButtons = styled('div')({
  display: 'flex',
  alignItems: 'center',
  gap: 4,
  '& > span': {
    display: 'inline-flex',
    alignItems: 'center',
  },
});

const Step = styled('div')(({ theme }) => ({
  position: 'relative',
  width: '100%',
  margin: '0 0 20px 0',
  padding: 15,
  verticalAlign: 'middle',
  border: `1px solid ${theme.palette.background.accent}`,
  borderRadius: 5,
  display: 'flex',
}));

const StepCloseButton = styled(IconButton)({
  position: 'absolute',
  top: 4,
  right: 4,
});

const notMergableTypes = ['Playbook', 'Indicator', 'Note', 'Opinion', 'Label', 'Case-Template', 'Task', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];
const notAddableTypes = ['Playbook', 'Label', 'Vocabulary', 'Case-Template', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];
const notUpdatableTypes = ['Playbook', 'Label', 'Vocabulary', 'Case-Template', 'Task', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];
const notScannableTypes = ['Playbook', 'Label', 'Vocabulary', 'Case-Template', 'Task', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];
const notEnrichableTypes = ['Playbook', 'Label', 'Vocabulary', 'Case-Template', 'Task', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];
const typesWithScore = [
  'Malware',
  'Stix-Cyber-Observable',
  'Indicator',
  'Autonomous-System',
  'Directory',
  'Domain-Name',
  'Email-Addr',
  'Email-Message',
  'Email-Mime-Part-Type',
  'StixFile',
  'X509-Certificate',
  'IPv4-Addr',
  'IPv6-Addr',
  'Mac-Addr',
  'Mutex',
  'Network-Traffic',
  'Process',
  'Software',
  'Url',
  'User-Account',
  'Windows-Registry-Key',
  'Windows-Registry-Value-Type',
  'Cryptographic-Key',
  'Cryptocurrency-Wallet',
  'Hostname',
  'Text',
  'Credential',
  'Tracking-Number',
  'User-Agent',
  'Bank-Account',
  'Phone-Number',
  'Payment-Card',
  'Media-Content',
  'Persona',
  'Threat-Actor-Group',
  'Intrusion-Set',
  'Event',
];
const typesWithSeverity = ['Case-Incident', 'Case-Rft', 'Case-Rfi'];
const typesWithPriority = ['Case-Incident', 'Case-Rft', 'Case-Rfi'];
// Types carrying both the object-assignee and object-participant references
const typesWithAssigneeAndParticipant = ['Case-Incident', 'Case-Rft', 'Case-Rfi', 'Report', 'Incident'];
const typesWithIncidentResponseType = ['Case-Incident'];
const typesWithRfiTypes = ['Case-Rfi'];
const typesWithRftTypes = ['Case-Rft'];
const typesWithDetection = ['Indicator'];
const typesWithKillChains = ['Indicator'];
const typesWithIndicatorTypes = ['Indicator'];
const typesWithReportTypes = ['Report'];
const typesWithPlatforms = ['Indicator'];
const typesWithTemporalRange = ['stix-core-relationship'];

const typesWithoutStatus = ['Stix-Core-Object', 'Stix-Domain-Object', 'Stix-Cyber-Observable', 'Artifact', 'ExternalReference'];
const notShareableTypes = ['Playbook', 'Label', 'Vocabulary', 'Case-Template', 'DeleteOperation', 'InternalFile', 'PublicDashboard', 'Workspace', 'DraftWorkspace', 'Notification'];

const toolBarWorkflowQuery = graphql`
  query DataTableToolBarWorkflowQuery(
    $entityType: String!
    $entityIds: [String!]
    $filters: String
    $search: String
    $excludedIds: [String!]
  ) {
    workflowDefinitionPublished(entityType: $entityType)
    workflowStatuses(entityType: $entityType) {
      id
      order
      template {
        name
        color
      }
    }
    workflowMassTransitions(
      entityType: $entityType
      entityIds: $entityIds
      filters: $filters
      search: $search
      excludedIds: $excludedIds
    ) {
      event
      toState
      toStatus {
        template {
          name
        }
      }
      comment
      closingReason
      requiresShareOrganizationInput
      requiresUnshareOrganizationInput
    }
  }
`;

const toolBarConnectorsQuery = graphql`
  query DataTableToolBarConnectorsQuery($type: String!) {
    enrichmentConnectors(type: $type) {
      id
      name
    }
  }
`;

export const maxNumberOfObservablesToCopy = 1000;

// Without a page size the backend returns 500 full containers, which can exhaust Elasticsearch memory.
const containersSearchFirst = 25;
const containersSearchDebounceMs = 300;

const toolBarContainersQuery = graphql`
  query DataTableToolBarContainersQuery($search: String, $first: Int) {
    containers(
      search: $search
      first: $first
      filters: {
        mode: and
        filters: [{ key: "entity_type", values: ["Container"] }]
        filterGroups: []
      }
    ) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

const toolBarOrganizationsQuery = graphql`
  query DataTableToolBarOrganizationsQuery($search: String) {
    organizations(search: $search) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

const toolbarGroupsQuery = graphql`
    query DataTableToolBarGroupsQuery($search: String) {
      groups(search: $search) {
        edges {
          node {
            id
            name
            entity_type
          }
        }
      }
    }
`;

export const toolBarUsersLinesSearchQuery = graphql`
    query  DataTableToolBarUsersLinesSearchQuery(
        $first: Int, $search: String,
        $orderBy: UsersOrdering
        $orderMode: OrderingMode
    ) {
        users(first: $first, search: $search, orderBy: $orderBy, orderMode: $orderMode) {
            edges {
                node {
                    id
                    entity_type
                    name
                    user_email
                }
            }
        }
    }
`;

const dataTableToolBarChangeTypeTargetsQuery = graphql`
  query DataTableToolBarChangeTypeTargetsQuery($entityType: String!) {
    stixDomainObjectChangeTypeTargets(entityType: $entityType)
  }
`;

type WorkflowStatus = DataTableToolBarWorkflowQuery['response']['workflowStatuses'][number];

// An option of the value pickers: an entity, a vocabulary, a status, a workflow transition...
interface ActionOption {
  label: string;
  value: string;
  type?: string;
  color?: string | null;
  order?: number;
  entity?: unknown;
  status?: WorkflowStatus;
  requirements?: TransitionInputRequirements;
}

// Options picked in a list, a typed text or number, a picked date, or a custom field value
type ActionValue = ActionOption | string | Date | null;

interface ActionInput {
  type?: string;
  field?: string;
  fieldType?: string;
  values?: ActionValue[];
  inputValue?: string;
  options?: { includeNeighbours?: boolean; applyTransitionActions?: boolean };
  transitionInputs?: MassTransitionInputsValue;
}

type TaskActions = ComponentProps<typeof BackgroundTaskLaunch>['actions'];

interface SelectedElement {
  id: string;
  entity_type?: string | null;
  name?: string | null;
  aliases?: readonly string[] | null;
  x_opencti_aliases?: readonly string[] | null;
  builtIn?: boolean | null;
  currentUserAccessRight?: string | null;
  description?: string | null;
  x_opencti_description?: string | null;
  kill_chain_name?: string | null;
  createdBy?: { name?: string | null } | null;
  objectMarking?: ComponentProps<typeof ItemMarkings>['markingDefinitions'];
  from?: { id?: string } | null;
  to?: { id?: string } | null;
}

interface FieldOption {
  label: string;
  value: string;
}

// The fields picked in a list of options only hold options
const selectedOptions = (input?: ActionInput) => input?.values as ActionOption[] | undefined;

const getUserStatusOptionList = (userStatuses: readonly { status: string }[]): ActionOption[] => userStatuses.map((userStatus) => ({
  label: userStatus.status,
  value: userStatus.status,
}));

const toSearch = (newValue?: string | null) => (newValue && newValue.length > 0 ? newValue : '');

interface DataTableToolBarProps {
  numberOfSelectedElements: number;
  selectedElements: Record<string, SelectedElement>;
  deSelectedElements?: Record<string, unknown>;
  selectAll: boolean;
  filters?: FilterGroup;
  search?: string;
  handleClearSelectedElements: () => void;
  variant?: string;
  // restrictRemoveToMembers: the list holds rows that are not members, "remove from the container" only targets members
  container?: { id: string; name?: string | null; restrictRemoveToMembers?: boolean } | null;
  type?: string;
  types?: string[];
  handleCopy?: () => void;
  warning?: boolean;
  warningMessage?: string;
  noAuthor?: boolean;
  noMarking?: boolean;
  noWarning?: boolean;
  deleteDisable?: boolean;
  mergeDisable?: boolean;
  trashOperationsEnabled?: boolean;
  disableBulkEnroll?: boolean;
  removeAuthMembersEnabled?: boolean;
  removeFromDraftEnabled?: boolean;
  markAsReadEnabled?: boolean;
  // Hidden in a draft the user cannot edit
  displayEditButtons?: boolean;
  taskScope?: string;
  knowledgeEntityId?: string;
}

const DataTableToolBar = ({
  numberOfSelectedElements,
  handleClearSelectedElements,
  selectedElements,
  deSelectedElements,
  selectAll,
  filters,
  search,
  container,
  type,
  types,
  handleCopy,
  noAuthor,
  noMarking,
  noWarning,
  deleteDisable,
  mergeDisable,
  trashOperationsEnabled,
  disableBulkEnroll,
  removeAuthMembersEnabled,
  removeFromDraftEnabled,
  markAsReadEnabled,
  warning,
  warningMessage,
  displayEditButtons = true,
  taskScope,
  knowledgeEntityId,
}: DataTableToolBarProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { schema, settings, me, platformModuleHelpers } = useAuth();
  const { isFeatureEnable } = useHelper();
  // The update entities drawer offers the custom fields: their definitions are loaded once elements are selected
  const customFieldDefinitions = useCustomFieldDefinitions(numberOfSelectedElements > 0);

  const [displayTask, setDisplayTask] = useState(false);
  const [displayUpdate, setDisplayUpdate] = useState(false);
  const [displayEnrichment, setDisplayEnrichment] = useState(false);
  const [displayRescan, setDisplayRescan] = useState(false);
  const [displayMerge, setDisplayMerge] = useState(false);
  const [displayCrossTypeMerge, setDisplayCrossTypeMerge] = useState(false);
  const [crossTypeMergeEntities, setCrossTypeMergeEntities] = useState<CrossTypeMergeEntity[]>([]);
  // null while the types of the group are loaded
  const [crossTypeCompatible, setCrossTypeCompatible] = useState<boolean | 'failed' | null>(null);
  const [displayAddInContainer, setDisplayAddInContainer] = useState(false);
  const [displayShare, setDisplayShare] = useState(false);
  const [displayUnshare, setDisplayUnshare] = useState(false);
  const [displayPromote, setDisplayPromote] = useState(false);
  const [displayEnrollPlaybook, setDisplayEnrollPlaybook] = useState(false);
  const [displaySendEmail, setDisplaySendEmail] = useState(false);
  const [containerCreation, setContainerCreation] = useState(false);
  const [organizationCreation, setOrganizationCreation] = useState(false);
  const [actions, setActions] = useState<TaskActions>([]);
  const [actionsInputs, setActionsInputs] = useState<ActionInput[]>([{}]);
  const [keptEntityId, setKeptEntityId] = useState<string | null>(null);
  const [mergingElement, setMergingElement] = useState<SelectedElement | null>(null);
  const [description, setDescription] = useState('');
  const [processing, setProcessing] = useState(false);
  const [markingDefinitions, setMarkingDefinitions] = useState<ActionOption[]>([]);
  const [labels, setLabels] = useState<ActionOption[]>([]);
  const [identities, setIdentities] = useState<ActionOption[]>([]);
  const [users, setUsers] = useState<ActionOption[]>([]);
  const [containers, setContainers] = useState<ActionOption[]>([]);
  const [organizations, setOrganizations] = useState<ActionOption[]>([]);
  const [statuses, setStatuses] = useState<ActionOption[]>([]);
  const [workflowPublished, setWorkflowPublished] = useState(false);
  const [workflowBypass, setWorkflowBypass] = useState(false);
  const [directStatusAllowed, setDirectStatusAllowed] = useState(true);
  const [workflowLoading, setWorkflowLoading] = useState(false);
  const [transitionOptions, setTransitionOptions] = useState<ActionOption[]>([]);
  const [workflowStatusOptions, setWorkflowStatusOptions] = useState<ActionOption[]>([]);
  const [externalReferences, setExternalReferences] = useState<ActionOption[]>([]);
  const [enrichConnectors, setEnrichConnectors] = useState<EnrichmentConnector[]>([]);
  const [enrichSelected, setEnrichSelected] = useState<string[]>([]);
  const [organizationInput, setOrganizationInput] = useState('');
  const [shareOrganizations, setShareOrganizations] = useState<ActionOption[]>([]);
  const [vocabularies, setVocabularies] = useState<Record<string, ActionOption[]>>({
    case_severity_ov: [],
    case_priority_ov: [],
    incident_response_types_ov: [],
    request_for_information_types_ov: [],
    request_for_takedown_types_ov: [],
    indicator_type_ov: [],
    report_types_ov: [],
    platforms_ov: [],
  });
  const [assignees, setAssignees] = useState<ActionOption[]>([]);
  const [participants, setParticipants] = useState<ActionOption[]>([]);
  const [killChainPhases, setKillChainPhases] = useState<ActionOption[]>([]);
  const [groups, setGroups] = useState<ActionOption[]>([]);
  const [promoteToContainer, setPromoteToContainer] = useState(false);

  // Only the response of the last query is kept, an older one is stale
  const workflowQueryId = useRef(0);
  const containersSearchId = useRef(0);
  const searchContainersTimeout = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => () => clearTimeout(searchContainersTimeout.current), []);

  // From the latest inputs, as a search or a creation can complete after other changes
  const updateActionInput = (i: number, update: (input: ActionInput) => ActionInput) => {
    setActionsInputs((currentInputs) => {
      const nextInputs = [...currentInputs];
      nextInputs[i] = update(currentInputs[i] || {});
      return nextInputs;
    });
  };

  const handleOpenTask = () => {
    setDisplayTask(true);
  };

  const handleCloseTask = () => {
    setDisplayTask(false);
    setActions([]);
    setKeptEntityId(null);
    setMergingElement(null);
    setProcessing(false);
    setDescription('');
  };

  const handleOpenUpdate = (
    workflowEntityType: string | null,
    canBypassWorkflow: boolean,
    workflowTarget: Omit<DataTableToolBarWorkflowQuery['variables'], 'entityType'>,
  ) => {
    workflowQueryId.current += 1;
    const queryId = workflowQueryId.current;
    setDisplayUpdate(true);
    setWorkflowPublished(false);
    setWorkflowBypass(false);
    // The workflow entity type is only set with the workflow enabled, for a single type, outside a draft
    setDirectStatusAllowed(canReplaceStatusDirectly({ workflowEnabled: !!workflowEntityType, canBypassWorkflow }));
    setWorkflowLoading(!!workflowEntityType);
    setTransitionOptions([]);
    setWorkflowStatusOptions([]);
    if (workflowEntityType) {
      fetchQuery<DataTableToolBarWorkflowQuery>(toolBarWorkflowQuery, { entityType: workflowEntityType, ...workflowTarget })
        .toPromise()
        .then((data) => {
          if (queryId !== workflowQueryId.current) return;
          const published = data?.workflowDefinitionPublished === true;
          setWorkflowPublished(published);
          setWorkflowBypass(canBypassWorkflow && published);
          // Without a published workflow the status keeps its free change, whatever the user's bypass right
          setDirectStatusAllowed(canReplaceStatusDirectly({ workflowEnabled: published, canBypassWorkflow }));
          setWorkflowLoading(false);
          // The transitions offered for all the entities always lead to a state
          setTransitionOptions(buildTransitionOptions((data?.workflowMassTransitions ?? []) as Parameters<typeof buildTransitionOptions>[0]));
          setWorkflowStatusOptions(buildWorkflowStatusOptions(data?.workflowStatuses ?? []));
        })
        .catch(() => {
          if (queryId === workflowQueryId.current) setWorkflowLoading(false);
        });
    }
  };

  const handleOpenRescan = () => {
    setDisplayRescan(true);
  };

  const handleCloseRescan = () => {
    setDisplayRescan(false);
  };

  const handleCloseUpdate = () => {
    setDisplayUpdate(false);
    setActionsInputs([{}]);
  };

  const handleOpenMerge = () => {
    setDisplayMerge(true);
  };

  const handleOpenAddInContainer = () => {
    setDisplayAddInContainer(true);
  };

  const handleOpenShare = () => {
    setDisplayShare(true);
  };

  const handleCloseShare = () => {
    setDisplayShare(false);
  };

  const handleOpenUnshare = () => {
    setDisplayUnshare(true);
  };

  const handleCloseUnshare = () => {
    setDisplayUnshare(false);
  };

  const handleCloseSendEmail = () => {
    setDisplaySendEmail(false);
  };

  const handleOpenPromote = () => {
    setDisplayPromote(true);
  };

  const handleClosePromote = () => {
    setDisplayPromote(false);
  };

  const handleOpenEnrollPlaybook = () => {
    setDisplayEnrollPlaybook(true);
  };

  const handleCloseEnrollPlaybook = () => {
    setDisplayEnrollPlaybook(false);
  };

  const handleLaunchEnrollPlaybook = (playbookId: string, playbookName: string) => {
    const playbook = { id: playbookId, name: playbookName };
    setActions([{
      type: 'ENROLL_PLAYBOOK',
      context: { values: [playbook] },
    }]);
    setDescription(`ENROLL IN PLAYBOOK ${playbookName}`);
    handleCloseEnrollPlaybook();
    handleOpenTask();
  };

  const handleOpenEnrichment = (stixCyberObservableSubTypes: string[], stixDomainObjectSubTypes: string[]) => {
    // Get enrich type
    let enrichType;
    const entityTypeFilterValues = getEntityTypeThreeFirstLevelsFilterValues(filters, stixCyberObservableSubTypes, stixDomainObjectSubTypes);
    if (selectAll) {
      enrichType = type ?? R.head(entityTypeFilterValues);
    } else {
      const selectedElementsList = Object.values(selectedElements || {});
      const selectedTypes = R.uniq(selectedElementsList
        .map((o) => o.entity_type)
        .filter((entity_type): entity_type is string => entity_type !== undefined && entity_type !== null));
      enrichType = R.head(selectedTypes);
    }
    // The enrichment is only enabled for a single type
    if (!enrichType) return;
    // Get available connectors
    fetchQuery<DataTableToolBarConnectorsQuery>(toolBarConnectorsQuery, { type: enrichType })
      .toPromise()
      .then((data) => {
        setDisplayEnrichment(true);
        setEnrichConnectors((data?.enrichmentConnectors ?? []).filter((connector): connector is EnrichmentConnector => !!connector));
        setEnrichSelected([]);
      });
  };

  const handleCloseEnrichment = () => {
    setDisplayEnrichment(false);
  };

  const handleCloseMerge = () => {
    setDisplayMerge(false);
  };

  const handleCloseCrossTypeMerge = () => {
    setDisplayCrossTypeMerge(false);
    setCrossTypeMergeEntities([]);
  };

  const handleAddStep = () => {
    setActionsInputs((currentInputs) => [...currentInputs, {}]);
  };

  const handleRemoveStep = (i: number) => {
    setActionsInputs((currentInputs) => currentInputs.filter((_, index) => index !== i));
  };

  const handleLaunchUpdate = (inputs: ActionInput[] = actionsInputs) => {
    const categoryAttributeMapping: Record<string, string> = {
      case_severity_ov: 'severity',
      case_priority_ov: 'priority',
      incident_response_types_ov: 'response_types',
      request_for_information_types_ov: 'information_types',
      request_for_takedown_types_ov: 'takedown_types',
      indicator_type_ov: 'indicator_types',
      report_types_ov: 'report_types',
      platforms_ov: 'x_mitre_platforms',
    };

    const updateActions = inputs.map((n) => {
      if (n.field === WORKFLOW_TRANSITION_FIELD) {
        return buildWorkflowTransitionAction(n as Parameters<typeof buildWorkflowTransitionAction>[0]);
      }
      if (n.field && categoryAttributeMapping[n.field]) {
        return ({
          type: n.type,
          context: {
            field: categoryAttributeMapping[n.field],
            type: n.fieldType,
            values: (selectedOptions(n) ?? []).map((value) => value.label),
            options: n.options,
          },
        });
      }
      return {
        type: n.type,
        context: {
          field: n.field,
          type: n.fieldType,
          values: n.values,
          options: n.field === 'x_opencti_workflow_id' && workflowBypass ? withWorkflowBypassOptions(n.options) : n.options,
        },
      };
    });
    // The task launcher normalizes the values (options, texts and dates) it sends
    setActions(updateActions as TaskActions);
    handleCloseUpdate();
    handleOpenTask();
  };

  const handleChangeActionInput = (i: number, key: 'type' | 'field', value: string) => {
    updateActionInput(i, (currentActionInput) => {
      let actionInput: ActionInput = { ...currentActionInput, [key]: value };
      if (key === 'field') {
        const customFieldDefinition = (customFieldDefinitions ?? []).find((d) => d.name === value);
        if (customFieldDefinition?.field_type === 'boolean' && actionInput.type !== 'REMOVE') {
          actionInput = { ...actionInput, values: ['false'] };
        } else if (value === 'x_opencti_detection') {
          actionInput = { ...actionInput, values: ['false'] };
        } else if (value === 'password_valid_until') {
          actionInput = { ...actionInput, values: [new Date().toISOString()] };
        } else if (['start_time', 'stop_time'].includes(value) && actionInput.type === 'REMOVE') {
          actionInput = { ...actionInput, values: [''] };
        } else {
          actionInput = { ...actionInput, values: [] };
        }
        if (
          value === 'object-marking'
          || value === 'object-label'
          || value === 'created-by'
          || value === 'external-reference'
          || value === 'object-assignee'
          || value === 'object-participant'
        ) {
          actionInput = { ...actionInput, fieldType: 'RELATION' };
        } else {
          actionInput = { ...actionInput, fieldType: 'ATTRIBUTE' };
        }
      }
      return actionInput;
    });
  };

  // Event last and optional: the library reports it on ComboboxChangeMeta.
  const handleChangeActionInputValues = (i: number, value: ActionValue | ActionValue[], event?: SyntheticEvent | null) => {
    if (event) {
      event.stopPropagation();
      event.preventDefault();
    }
    updateActionInput(i, (actionInput) => ({
      ...actionInput,
      values: Array.isArray(value) ? value : [value],
    }));
  };

  const handleChangeActionInputOptions = (i: number, key: 'includeNeighbours' | 'applyTransitionActions', checked: unknown) => {
    updateActionInput(i, (actionInput) => ({
      ...actionInput,
      options: { ...actionInput.options, [key]: checked === true },
    }));
  };

  const handleChangeActionInputTransitionInputs = (i: number, inputs: MassTransitionInputsValue) => {
    updateActionInput(i, (actionInput) => setTransitionInputs(actionInput, inputs));
  };

  const handleChangeActionInputValuesReplace = (i: number, event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    const { value } = event.target;
    updateActionInput(i, (actionInput) => ({ ...actionInput, values: [value] }));
  };

  const handleChangeSwitchInput = (i: number, checked: boolean) => {
    updateActionInput(i, (actionInput) => ({ ...actionInput, values: [String(checked)] }));
  };

  const launchTask = (taskActions: TaskActions) => {
    setActions(taskActions);
    handleOpenTask();
  };

  const handleLaunchRead = (read: boolean) => {
    // The launcher sends the whole context, its type only omits the field type (ATTRIBUTE)
    launchTask([{
      type: 'REPLACE',
      context: {
        field: 'is_read',
        type: 'ATTRIBUTE',
        values: [read ? 'true' : 'false'],
      },
    } as TaskActions[number]]);
  };

  const handleLaunchDelete = () => {
    launchTask([{ type: 'DELETE' }]);
  };

  const handleLaunchRemoveAuthMembers = () => {
    launchTask([{ type: 'REMOVE_AUTH_MEMBERS' }]);
  };

  const handleLaunchRemoveFromDraft = () => {
    launchTask([{ type: 'REMOVE_FROM_DRAFT' }]);
  };

  const handleLaunchRemove = () => {
    launchTask([
      {
        type: 'REMOVE',
        context: { field: 'container-object', values: container ? [container] : [] },
      },
    ]);
  };

  const handleLaunchCompleteDelete = () => {
    launchTask([{ type: 'COMPLETE_DELETE' }]);
  };

  const handleLaunchRestore = () => {
    launchTask([{ type: 'RESTORE' }]);
  };

  const handleChangeKeptEntityId = (entityId: string) => {
    setKeptEntityId(entityId);
  };

  const handleChangeEnrichSelected = (connectorId: string) => {
    if (enrichSelected.includes(connectorId)) {
      setEnrichSelected(enrichSelected.filter((e) => e !== connectorId));
    } else {
      setEnrichSelected([...enrichSelected, connectorId]);
    }
  };

  const handleLaunchRescan = () => {
    setActions([{ type: 'RULE_ELEMENT_RESCAN' }]);
    handleCloseRescan();
    handleOpenTask();
  };

  const handleLaunchPromote = () => {
    setActions([{ type: 'PROMOTE' }]);
    handleClosePromote();
    handleOpenTask();
  };

  const handleLaunchEnrichment = () => {
    setActions([
      {
        type: 'ENRICHMENT',
        context: { values: toEnrichmentActionValues(enrichConnectors, enrichSelected) },
      },
    ]);
    handleCloseEnrichment();
    handleOpenTask();
  };

  const handleLaunchMerge = () => {
    const selectedElementsList = R.values(selectedElements);
    const keptElement = keptEntityId
      ? selectedElementsList.find((n) => n.id === keptEntityId)
      : selectedElementsList[0];
    const filteredStixDomainObjects = keptEntityId
      ? selectedElementsList.filter((n) => n.id !== keptEntityId)
      : R.tail(selectedElementsList);
    setActions([
      {
        type: 'MERGE',
        context: { values: filteredStixDomainObjects },
      },
    ]);
    setMergingElement(keptElement ?? null);
    handleCloseMerge();
    handleOpenTask();
  };

  const getTitleCopy = () => {
    if (numberOfSelectedElements > maxNumberOfObservablesToCopy) {
      return `${
        t_i18n(
          'Copy disabled: too many selected elements (maximum number of elements for a copy: ',
        ) + maxNumberOfObservablesToCopy
      })`;
    }
    return t_i18n('Copy to clipboard');
  };

  const handleLaunch = () => {
    setProcessing(true);
  };

  const handleCompleted = () => {
    handleClearSelectedElements();
    setProcessing(false);
    handleCloseTask();
  };

  const setActionInputValue = (i: number, newValue?: string | null) => {
    updateActionInput(i, (actionInput) => ({ ...actionInput, inputValue: toSearch(newValue) }));
  };

  const fetchContainers = (searchValue: string, searchId: number) => {
    fetchQuery<DataTableToolBarContainersQuery>(toolBarContainersQuery, { search: searchValue, first: containersSearchFirst })
      .toPromise()
      .then((data) => {
        // The input changed while this search was running: drop the stale results.
        if (searchId !== containersSearchId.current) return;
        const elements = (data?.containers?.edges ?? []).flatMap((e) => (e?.node ? [e.node] : []));
        const containerOptions = elements
          .map((n) => ({
            label: n.representative.main,
            type: n.entity_type,
            value: n.id,
          }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.type.localeCompare(b.type));
        setContainers(containerOptions);
      });
  };

  const searchContainers = (i: number, newValue: string) => {
    const searchValue = toSearch(newValue);
    setActionInputValue(i, searchValue);
    // Any running search is stale as soon as the input changes, even before the new query is sent.
    containersSearchId.current += 1;
    const searchId = containersSearchId.current;
    // Send one query once the user stops typing, instead of one per keystroke.
    clearTimeout(searchContainersTimeout.current);
    searchContainersTimeout.current = setTimeout(() => fetchContainers(searchValue, searchId), containersSearchDebounceMs);
  };

  const fetchOrganizations = (newValue: string) => {
    fetchQuery<DataTableToolBarOrganizationsQuery>(toolBarOrganizationsQuery, {
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const elements = (data?.organizations?.edges ?? []).flatMap((e) => (e?.node ? [e.node] : []));
        const organizationOptions = elements
          .map((n) => ({
            label: n.representative.main,
            type: n.entity_type,
            value: n.id,
          }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.type.localeCompare(b.type));
        setOrganizations(organizationOptions);
      });
  };

  const searchGroups = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<DataTableToolBarGroupsQuery>(toolbarGroupsQuery, {
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const elements = (data?.groups?.edges ?? []).flatMap((e) => (e?.node ? [e.node] : []));
        const groupOptions = elements.map((element) => ({
          label: element.name,
          type: element.entity_type,
          value: element.id,
        }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.type.localeCompare(b.type));
        setGroups(groupOptions);
      });
  };

  const searchActionInputOrganizations = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchOrganizations(newValue);
  };

  const searchOrganizations = (newValue: string) => {
    setOrganizationInput(toSearch(newValue));
    fetchOrganizations(newValue);
  };

  const searchMarkingDefinitions = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<ObjectMarkingFieldAllowedMarkingsQuery>(objectMarkingFieldAllowedMarkingsQuery)
      .toPromise()
      .then((data) => {
        const markingOptions = (data?.me?.allowed_marking ?? [])
          .map((n) => ({
            label: n.definition ?? '',
            value: n.id,
            color: n.x_opencti_color,
          }))
          .sort((a, b) => a.label.localeCompare(b.label));
        setMarkingDefinitions(markingOptions);
      });
  };

  const searchLabels = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<LabelsQuerySearchQuery>(labelsSearchQuery, {
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const labelOptions = (data?.labels?.edges ?? [])
          .map((n) => ({
            label: n.node.value ?? '',
            value: n.node.id,
            color: n.node.color,
          }))
          .sort((a, b) => a.label.localeCompare(b.label));
        setLabels((currentLabels) => R.union(currentLabels, labelOptions));
      });
  };

  const searchExternalReferences = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<ExternalReferencesQueriesSearchQuery>(externalReferencesQueriesSearchQuery, {
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const externalReferenceOptions = (data?.externalReferences?.edges ?? [])
          .map((n) => ({
            label: `[${n.node.source_name}] ${truncate(
              n.node.description || n.node.external_id,
              150,
            )} ${n.node.url && `(${n.node.url})`}`,
            value: n.node.id,
          }))
          .sort((a, b) => a.label.localeCompare(b.label));
        setExternalReferences((currentExternalReferences) => R.union(currentExternalReferences, externalReferenceOptions));
      });
  };

  const searchIdentities = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<IdentitySearchIdentitiesSearchQuery>(identitySearchIdentitiesSearchQuery, {
      types: ['Individual', 'Organization', 'System'],
      search: toSearch(newValue),
      first: 100,
    })
      .toPromise()
      .then((data) => {
        const identityOptions = (data?.identities?.edges ?? [])
          .flatMap((n) => (n ? [n] : []))
          .map((n) => ({
            label: n.node.name,
            value: n.node.id,
            type: n.node.entity_type,
          }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.type.localeCompare(b.type));
        setIdentities((currentIdentities) => R.union(currentIdentities, identityOptions));
      });
  };

  const searchAccountStatus = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
  };

  const searchStatuses = (i: number, selectedTypes: string[], newValue: string) => {
    let selectedType;
    if (selectedTypes.length === 1) {
      [selectedType] = selectedTypes;
    } else {
      throw Error('It is not possible to bulk edit statuses if more than one entity type is selected.');
    }
    setActionInputValue(i, newValue);
    fetchQuery<StatusFieldStatusesSearchQuery>(statusFieldStatusesSearchQuery, {
      first: 100,
      filters: {
        mode: 'and',
        filterGroups: [],
        filters: [{ key: ['type'], values: [selectedType] }],
      },
      orderBy: 'order',
      orderMode: 'asc',
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const statusOptions = (data?.statuses?.edges ?? [])
          .map((n) => ({
            label: n.node.template?.name ?? '',
            value: n.node.id,
            order: n.node.order,
            color: n.node.template?.color,
          }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.order - b.order);
        setStatuses((currentStatuses) => R.union(currentStatuses, statusOptions));
      });
  };

  const searchVocabulary = (i: number, category: string, newValue: string) => {
    setActionInputValue(i, newValue);
    // The field is the vocabulary category
    fetchQuery<OpenVocabFieldQuery>(vocabularyQuery, {
      filters: {
        mode: 'and',
        filterGroups: [],
        filters: [{ key: ['category'], values: [category] }],
      },
      orderBy: 'name',
      orderMode: 'asc',
    })
      .toPromise()
      .then((data) => {
        const vocabularyOptions = (data?.vocabularies?.edges ?? []).map((n) => ({
          label: n.node.name,
          value: n.node.id,
        }));
        setVocabularies((currentVocabularies) => ({
          ...currentVocabularies,
          [category]: R.union(currentVocabularies[category] || [], vocabularyOptions),
        }));
      });
  };

  const searchParticipants = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<ObjectParticipantFieldMembersSearchQuery>(objectParticipantFieldMembersSearchQuery, {
      search: toSearch(newValue),
      entityTypes: ['User'],
      first: 10,
    })
      .toPromise()
      .then((data) => {
        const participantOptions = (data?.members?.edges ?? []).map((n) => ({
          label: n.node.name,
          value: n.node.id,
          type: n.node.entity_type,
        })).sort((a, b) => a.label.localeCompare(b.label));
        setParticipants((currentParticipants) => R.union(currentParticipants, participantOptions));
      });
  };

  const searchAssignees = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<ObjectAssigneeFieldMembersSearchQuery>(objectAssigneeFieldMembersSearchQuery, {
      search: toSearch(newValue),
      entityTypes: ['User'],
      first: 10,
    })
      .toPromise()
      .then((data) => {
        const assigneeOptions = (data?.members?.edges ?? []).map((n) => ({
          label: n.node.name,
          value: n.node.id,
          type: n.node.entity_type,
          entity: n.node,
        }));
        setAssignees((currentAssignees) => R.union(currentAssignees, assigneeOptions));
      });
  };

  const searchUsers = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<DataTableToolBarUsersLinesSearchQuery>(toolBarUsersLinesSearchQuery, {
      search: toSearch(newValue),
      first: 100,
    })
      .toPromise()
      .then((data) => {
        const userOptions = (data?.users?.edges ?? [])
          .map((n) => ({
            label: n.node.name,
            value: n.node.id,
            type: n.node.entity_type,
          }))
          .sort((a, b) => a.label.localeCompare(b.label))
          .sort((a, b) => a.type.localeCompare(b.type));
        setUsers((currentUsers) => R.union(currentUsers, userOptions));
      });
  };

  const searchKillChains = (i: number, newValue: string) => {
    setActionInputValue(i, newValue);
    fetchQuery<KillChainPhasesSearchQuery>(killChainPhasesSearchQuery, {
      search: toSearch(newValue),
    })
      .toPromise()
      .then((data) => {
        const killChainPhaseOptions = R.sortWith([R.ascend((n) => n.node.x_opencti_order ?? 0)], data?.killChainPhases?.edges ?? [])
          .map((n) => ({
            label: `[${n.node.kill_chain_name}] ${n.node.phase_name}`,
            value: n.node.id,
          }));
        setKillChainPhases((currentKillChainPhases) => R.union(currentKillChainPhases, killChainPhaseOptions));
      });
  };

  const isRemovingTemporalRange = (actionInput?: ActionInput) => actionInput?.type === 'REMOVE'
    && ['start_time', 'stop_time'].includes(actionInput?.field ?? '');

  const handleChangeDate = (i: number, newValue: unknown) => {
    if (isRemovingTemporalRange(actionsInputs[i])) {
      return;
    }
    // The picker gives a date, not a text: the input value is emptied, as it always was
    setActionInputValue(i, typeof newValue === 'string' ? newValue : '');
  };

  const handleAcceptDate = (i: number, newValue: Date | null) => {
    if (isRemovingTemporalRange(actionsInputs[i])) {
      return;
    }
    // A typed date that does not exist (2023-02-30) is accepted as an invalid date. It empties
    // the step, so the update stays disabled rather than sending the last valid date typed.
    const isInvalidDate = newValue instanceof Date && Number.isNaN(newValue.getTime());
    updateActionInput(i, (actionInput) => ({ ...actionInput, values: isInvalidDate ? [] : [newValue] }));
  };

  const renderFieldOptions = (
    i: number,
    selectedTypes: string[],
    entityTypeFilterValues: string[],
    isAdmin: boolean,
    customFieldDefinitionsOfTypes: typeof customFieldDefinitions = [],
  ) => {
    const isUserDatatable = taskScope === 'USER';
    const disabled = actionsInputs[i]?.type == null || actionsInputs[i]?.type === '';
    const checkTypes = (typesList: string[]) => selectedTypes.every((selectedType) => typesList.includes(selectedType))
      && entityTypeFilterValues.every((entityType) => typesList.includes(entityType));
    const hasTemporalRangeField = entityTypeFilterValues.some((entityType) => typesWithTemporalRange.includes(entityType))
      || (types ?? []).some((listType) => typesWithTemporalRange.includes(listType))
      || (!!type && typesWithTemporalRange.includes(type))
      || checkTypes(typesWithTemporalRange);

    let options: FieldOption[] = [];
    if (isUserDatatable) {
      if (['ADD', 'REMOVE'].includes(actionsInputs[i]?.type ?? '')) {
        options = [
          { label: t_i18n('Organizations'), value: 'organizations' },
          { label: t_i18n('Groups'), value: 'groups' },
        ];
      }
      if (actionsInputs[i]?.type === 'REPLACE') {
        options = [
          ...options,
          { label: t_i18n('Account status'), value: 'account_status' },
          { label: t_i18n('Account expiration date'), value: 'account_lock_after_date' },
          { label: t_i18n('Force password change date'), value: 'password_valid_until' },
        ];
      }
    } else {
      const hasAssigneeAndParticipant = checkTypes(typesWithAssigneeAndParticipant);
      const candidateOptions: (FieldOption | false)[] = [
        { label: t_i18n('Marking definitions'), value: 'object-marking' },
        { label: t_i18n('Labels'), value: 'object-label' },
        hasAssigneeAndParticipant && { label: t_i18n('Assignees'), value: 'object-assignee' },
        hasAssigneeAndParticipant && { label: t_i18n('Participant'), value: 'object-participant' },
        ((actionsInputs[i]?.type === 'ADD' && isAdmin) || (actionsInputs[i]?.type === 'REPLACE' && isAdmin)) && {
          label: t_i18n('Creator'),
          value: 'creator_id',
        },
        (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('External references'),
          value: 'external-reference',
        },
        checkTypes(typesWithKillChains) && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Kill chains'),
          value: 'killChainPhases',
        },
        checkTypes(typesWithIndicatorTypes) && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Indicator types'),
          value: 'indicator_type_ov',
        },
        checkTypes(typesWithReportTypes) && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Report types'),
          value: 'report_types_ov',
        },
        checkTypes(typesWithPlatforms) && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Platforms'),
          value: 'platforms_ov',
        },
        hasTemporalRangeField && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Start time'),
          value: 'start_time',
        },
        hasTemporalRangeField && (actionsInputs[i]?.type === 'ADD' || actionsInputs[i]?.type === 'REPLACE' || actionsInputs[i]?.type === 'REMOVE') && {
          label: t_i18n('Stop time'),
          value: 'stop_time',
        },
        ...(actionsInputs[i]?.type === 'REPLACE' ? [
          { label: t_i18n('Author'), value: 'created-by' },
          { label: t_i18n('Confidence'), value: 'confidence' },
          { label: t_i18n('Description'), value: 'description' },
          checkTypes(typesWithSeverity) && { label: t_i18n('Severity'), value: 'case_severity_ov' },
          checkTypes(typesWithPriority) && { label: t_i18n('Priority'), value: 'case_priority_ov' },
          checkTypes(typesWithIncidentResponseType) && {
            label: t_i18n('Incident response type'),
            value: 'incident_response_types_ov',
          },
          checkTypes(typesWithRfiTypes) && {
            label: t_i18n('Request for information types'),
            value: 'request_for_information_types_ov',
          },
          checkTypes(typesWithRftTypes) && {
            label: t_i18n('Request for takedown types'),
            value: 'request_for_takedown_types_ov',
          },
          checkTypes(typesWithScore) && { label: t_i18n('Score'), value: 'x_opencti_score' },
          checkTypes(typesWithDetection) && { label: t_i18n('Detection'), value: 'x_opencti_detection' },
          selectedTypes.length === 1 && !typesWithoutStatus.includes(selectedTypes[0]) && directStatusAllowed && {
            label: t_i18n('Status'),
            value: 'x_opencti_workflow_id',
          },
          workflowPublished && {
            label: t_i18n('Workflow transition'),
            value: WORKFLOW_TRANSITION_FIELD,
          },
        ] : []),
      ];
      options = candidateOptions.filter((option): option is FieldOption => Boolean(option));
      // As other attributes, a single value custom field is set by replace, a multi_select also accepts add
      const customFieldOptions = customFieldDefinitionsOfTypes
        .filter((d) => actionsInputs[i]?.type !== 'ADD' || d.field_type === 'multi_select')
        .map((d) => ({ label: d.label, value: d.name }));
      options = [...options, ...customFieldOptions];
    }

    const sortedOptions = options.sort((a, b) => a.label.localeCompare(b.label));

    return (
      <Select
        disabled={disabled}
        value={actionsInputs[i]?.field ?? ''}
        onValueChange={(value) => handleChangeActionInput(i, 'field', value)}
      >
        <SelectLabel>{t_i18n('Field')}</SelectLabel>
        <SelectTrigger className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n('Field')}>
          {sortedOptions.length > 0 ? (
            sortedOptions.map(
              (n) => {
              // disable some fields to prevent making several actions on the same key if one of them is a replace
                const disableField = isFieldOptionDisabled(actionsInputs, i, n.value);
                return (
                  <SelectItem
                    key={n.value}
                    value={n.value}
                    disabled={disableField}
                  >
                    {n.label}
                  </SelectItem>
                );
              },
            )
          ) : (
            <SelectItem value="none">{t_i18n('None')}</SelectItem>
          )}
        </SelectContent>
      </Select>
    );
  };

  const handleContainerCreated = (i: number, data: { id: string; name: string; entity_type: string }) => {
    const element = {
      label: data.name,
      value: data.id,
      type: data.entity_type,
    };
    setContainers((currentContainers) => [...(currentContainers ?? []), element]);
    updateActionInput(i, (actionInput) => ({
      ...actionInput,
      values: [...(actionInput.values ?? []), element],
    }));
  };

  // A switch is lower than the other inputs: centred on their height, it lines up with them.
  const alignedWithInputs = (input: React.ReactNode) => (
    <div style={{ display: 'flex', alignItems: 'center', minHeight: 36 }}>{input}</div>
  );

  const renderValuesOptions = (i: number, selectedTypes: string[], userStatuses: readonly { status: string }[]) => {
    const selectedField = actionsInputs[i]?.field;
    const disabled = selectedField == null || selectedField === '';

    if (isCustomFieldAttribute(selectedField)) {
      const definition = (customFieldDefinitions ?? []).find((d) => d.name === selectedField);
      // Removing a single value clears it, only a multi_select takes the options to remove
      if (!definition || (actionsInputs[i]?.type === 'REMOVE' && definition.field_type !== 'multi_select')) {
        return null;
      }
      const input = (
        <CustomFieldInput
          definition={definition}
          mandatory={false}
          value={taskValuesToCustomFieldValue(definition.field_type, actionsInputs[i]?.values as string[] | undefined)}
          onChange={(value) => {
            const values = customFieldValueToTaskValues(value);
            updateActionInput(i, (actionInput) => ({ ...actionInput, values }));
          }}
        />
      );
      return definition.field_type === 'boolean' ? alignedWithInputs(input) : input;
    }

    switch (selectedField) {
      case 'container-object':
        return (
          <>
            <StixDomainObjectCreation
              inputValue={actionsInputs[i]?.inputValue || ''}
              open={containerCreation}
              display={true}
              speeddial={true}
              stixDomainObjectTypes={['Container']}
              handleClose={() => setContainerCreation(false)}
              creationCallback={(data: { id: string; name: string; entity_type: string }) => handleContainerCreated(i, data)}
              confidence={undefined}
              defaultCreatedBy={undefined}
              defaultMarkingDefinitions={undefined}
              isFromBulkRelation={undefined}
              onCompleted={undefined}
              paginationKey={undefined}
              paginationOptions={undefined}
            />
            <Combobox
              disabled={disabled}
              selectOnFocus={true}
              getOptionLabel={(option) => option.label ?? ''}
              value={selectedOptions(actionsInputs[i]) || []}
              multiple={true}
              closeOnSelect
              options={containers}
              inputValue={actionsInputs[i]?.inputValue || ''}
              onInputChange={(newValue, meta) => {
                if (meta.cause === 'type') searchContainers(i, newValue);
              }}
              onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
              renderOption={(option) => (
                <>
                  <OptionIcon>
                    <ItemIcon type={option.type} />
                  </OptionIcon>
                  <OptionText>{option.label}</OptionText>
                </>
              )}
            >
              <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
              {/* The create control is interactive, so it takes the host-owned `adornment` slot. */}
              <ComboboxField adornment={(
                <FdsTooltip>
                  <TooltipTrigger asChild>
                    <FdsIconButton
                      size="sm"
                      priority="tertiary"
                      aria-label={t_i18n('Create')}
                      onClick={() => setContainerCreation(true)}
                      icon={<AddOutlined fontSize="small" />}
                    />
                  </TooltipTrigger>
                  <TooltipContent>{t_i18n('Create')}</TooltipContent>
                </FdsTooltip>
              )}
              >
                <ComboboxChips aria-label={t_i18n('Values')} />
                <ComboboxInput onFocus={() => searchContainers(i, '')} />
                <ComboboxControls>
                  <ComboboxClear />
                  <ComboboxTrigger />
                </ComboboxControls>
              </ComboboxField>
              <ComboboxContent
                emptyMessage={t_i18n('No available options')}
                listAriaLabel={t_i18n('Values')}
              />
            </Combobox>
          </>
        );
      case 'object-marking':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={markingDefinitions}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchMarkingDefinitions(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon style={{ color: option.color ?? undefined }}>
                  <CenterFocusStrong />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchMarkingDefinitions(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'object-label':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={labels}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchLabels(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon style={{ color: option.color ?? undefined }}>
                  <LabelOutline />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchLabels(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'created-by':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            options={identities}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchIdentities(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput onFocus={() => searchIdentities(i, '')} />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'x_opencti_workflow_id':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            // With a published workflow, only its statuses can be set, as in the single entity status change
            options={workflowPublished ? workflowStatusOptions : statuses}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type' && !workflowPublished) searchStatuses(i, selectedTypes, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (option.status ? <ItemStatusWorkflow status={option.status} /> : (
              <>
                <OptionIcon>
                  <Avatar
                    variant="square"
                    style={{
                      color: option.color ?? undefined,
                      borderColor: option.color ?? undefined,
                      backgroundColor: hexToRGB(option.color ?? undefined),
                    }}
                  >
                    {option.order}
                  </Avatar>
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            ))}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput onFocus={() => !workflowPublished && searchStatuses(i, selectedTypes, '')} />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case WORKFLOW_TRANSITION_FIELD:
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            options={transitionOptions}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No transition available for all selected entities')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'external-reference':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={externalReferences}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchExternalReferences(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon style={{ color: option.color ?? undefined }}>
                  <LanguageOutlined />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchExternalReferences(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'object-assignee':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={assignees}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchAssignees(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchAssignees(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'object-participant':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={participants}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchParticipants(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchParticipants(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'case_severity_ov':
      case 'case_priority_ov':
      case 'incident_response_types_ov':
      case 'request_for_information_types_ov':
      case 'request_for_takedown_types_ov':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            options={vocabularies[selectedField] || []}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchVocabulary(i, selectedField, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Select Value')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput onFocus={() => searchVocabulary(i, selectedField, '')} />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Select Value')}
            />
          </Combobox>
        );
      case 'indicator_type_ov':
      case 'report_types_ov':
      case 'platforms_ov':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || null}
            multiple={true}
            closeOnSelect
            options={vocabularies[selectedField] || []}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchVocabulary(i, selectedField, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Select Value')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Select Value')} />
              <ComboboxInput onFocus={() => searchVocabulary(i, selectedField, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Select Value')}
            />
          </Combobox>
        );
      case 'creator_id':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            options={users}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchUsers(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput onFocus={() => searchUsers(i, '')} />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'x_opencti_score':
      case 'confidence':
        return (
          <Input
            disabled={disabled}
            label={t_i18n('Values')}
            type="number"
            onChange={(event) => handleChangeActionInputValuesReplace(i, event)}
          />
        );
      case 'killChainPhases':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={killChainPhases}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchKillChains(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon style={{ color: option.color ?? undefined }}>
                  <ItemIcon type="Kill-Chain-Phase" />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchKillChains(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'x_opencti_detection':
        return alignedWithInputs(
          <Switch
            onCheckedChange={(checked) => handleChangeSwitchInput(i, checked)}
            name={`actions-${i}-value`}
            label={t_i18n('Value')}
          />,
        );
      case 'organizations':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={organizations}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchActionInputOrganizations(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchActionInputOrganizations(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'groups':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i]) || []}
            multiple={true}
            closeOnSelect
            options={groups}
            inputValue={actionsInputs[i]?.inputValue || ''}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchGroups(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionIcon>
                  <ItemIcon type={option.type} />
                </OptionIcon>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxChips aria-label={t_i18n('Values')} />
              <ComboboxInput onFocus={() => searchGroups(i, '')} />
              <ComboboxControls>
                <ComboboxClear />
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'account_status':
        return (
          <Combobox
            disabled={disabled}
            selectOnFocus={true}
            getOptionLabel={(option) => (option.label ? option.label : '')}
            value={selectedOptions(actionsInputs[i])?.[0] || null}
            options={getUserStatusOptionList(userStatuses)}
            onInputChange={(newValue, meta) => {
              if (meta.cause === 'type') searchAccountStatus(i, newValue);
            }}
            onValueChange={(next, meta) => handleChangeActionInputValues(i, next, meta.event)}
            renderOption={(option) => (
              <>
                <OptionText>{option.label}</OptionText>
              </>
            )}
          >
            <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
            <ComboboxField>
              <ComboboxInput />
              <ComboboxControls>
                <ComboboxTrigger />
              </ComboboxControls>
            </ComboboxField>
            <ComboboxContent
              emptyMessage={t_i18n('No available options')}
              listAriaLabel={t_i18n('Values')}
            />
          </Combobox>
        );
      case 'account_lock_after_date':
        return (
          <DateTimePicker
            disabled={disabled}
            onChange={(value) => handleChangeDate(i, value)}
            onAccept={(value) => handleAcceptDate(i, value)}
            views={['year', 'month', 'day', 'hours', 'minutes', 'seconds']}
          />
        );
      case 'start_time':
      case 'stop_time':
        return (
          <DateTimePicker
            disabled={disabled || isRemovingTemporalRange(actionsInputs[i])}
            onChange={(value) => handleChangeDate(i, value)}
            onAccept={(value) => handleAcceptDate(i, value)}
            views={['year', 'month', 'day', 'hours', 'minutes', 'seconds']}
          />
        );
      case 'password_valid_until':
        return (
          <>
            <DateTimePicker
              onChange={(value) => handleChangeDate(i, value)}
              onAccept={(value) => handleAcceptDate(i, value)}
              views={['year', 'month', 'day', 'hours', 'minutes', 'seconds']}
            />
          </>
        );
      default:
        return (
          <Input
            disabled={disabled}
            label={t_i18n('Values')}
            onChange={(event) => handleChangeActionInputValuesReplace(i, event)}
          />
        );
    }
  };

  const areStepValid = () => {
    // The update mode of the workflow fields depends on the workflow query
    if (workflowLoading) {
      return false;
    }
    for (const n of actionsInputs) {
      // Removing a custom field without value clears it
      const isCustomFieldClear = n?.type === 'REMOVE' && isCustomFieldAttribute(n.field) && Array.isArray(n.values);
      if (!n || !n.type || !n.field || !n.values || (n.values.length === 0 && !isCustomFieldClear)) {
        return false;
      }
      const isWorkflowField = n.field === WORKFLOW_TRANSITION_FIELD || (n.field === 'x_opencti_workflow_id' && workflowBypass);
      if (isWorkflowField && !n.values[0]) {
        return false;
      }
      if (n.field === WORKFLOW_TRANSITION_FIELD && !isTransitionInputValid(n as Parameters<typeof isTransitionInputValid>[0])) {
        return false;
      }
    }
    return true;
  };

  const togglePromoteToContainer = () => {
    setPromoteToContainer((currentPromoteToContainer) => !currentPromoteToContainer);
  };

  const getSelectedTypes = (observableTypes: string[], domainObjectTypes: string[]) => {
    const entityTypeFilterValues = getEntityTypeThreeFirstLevelsFilterValues(filters, observableTypes, domainObjectTypes);
    const selectedElementsList = Object.values(selectedElements || {});
    const selectedTypes = R.uniq([...selectedElementsList.map((o) => o.entity_type), ...entityTypeFilterValues]
      .filter((entity_type): entity_type is string => entity_type !== undefined && entity_type !== null));
    return { entityTypeFilterValues, selectedElementsList, selectedTypes };
  };

  const handleSubmitEmailTemplate = (emailTemplate: { id: string }) => {
    handleCloseSendEmail();
    launchTask([
      {
        type: 'SEND_EMAIL',
        context: { values: [emailTemplate.id] },
      },
    ]);
  };

  const isUserDatatable = taskScope === 'USER';

  let deleteCapability = KNOWLEDGE_KNUPDATE_KNDELETE;
  if (taskScope === 'DASHBOARD') deleteCapability = EXPLORE_EXUPDATE_EXDELETE;
  if (taskScope === 'PUBLIC_DASHBOARD') deleteCapability = EXPLORE_EXUPDATE_PUBLISH;
  if (taskScope === 'INVESTIGATION') deleteCapability = INVESTIGATION_INUPDATE_INDELETE;
  if (taskScope === 'PLAYBOOK') deleteCapability = AUTOMATION_AUTMANAGE;

  const isAdmin = me.capabilities.map((o) => o.name).filter((o) => [SETTINGS_SETACCESSES, BYPASS].includes(o)).length > 0;
  const isInDraft = me.draftContext;

  const stixCyberObservableSubTypes = schema.scos.map((sco) => sco.id);
  const stixDomainObjectSubTypes = schema.sdos.map((sdo) => sdo.id);
  const { entityTypeFilterValues, selectedElementsList, selectedTypes } = getSelectedTypes(stixCyberObservableSubTypes, stixDomainObjectSubTypes);
  // Some filter types are high level, we do not want to check them as "Different"
  // We might need to add some other types here before refactoring the toolbar
  const elementsTypes = selectedElementsList.length > 0
    ? R.uniq(selectedElementsList.map((e) => e.entity_type))
    : selectedTypes;
  const typesAreDifferent = elementsTypes.filter((elementType) => !['Stix-Core-Object', 'Stix-Domain-Object', 'stix-core-relationship', 'Stix-Cyber-Observable'].includes(elementType ?? '')).length > 1;
  const preventMerge = selectedTypes.at(0) === 'Vocabulary'
    && Object.values(selectedElements).some(({ builtIn }) => Boolean(builtIn));
  // Mass workflow operations are refused by the backend in drafts
  const workflowEntityType = selectedTypes.length === 1 && !typesWithoutStatus.includes(selectedTypes[0])
    && !me.draftContext ? selectedTypes[0] : null;
  // region update
  const typesAreNotUpdatable = notUpdatableTypes.includes(selectedTypes[0])
    || (entityTypeFilterValues.length === 1
      && notUpdatableTypes.includes(entityTypeFilterValues[0]));
  // endregion
  // region rules
  const typesAreNotScannable = notScannableTypes.includes(selectedTypes[0])
    || (entityTypeFilterValues.length === 1
      && notScannableTypes.includes(entityTypeFilterValues[0]));
  const isRuleEngineEnabled = platformModuleHelpers.isRuleEngineEnable();
  // endregion
  // region enrich
  const isManualEnrichSelect = !selectAll && (selectedTypes.filter((st) => !['Stix-Cyber-Observable', 'Stix-Domain-Object'].includes(st))).length === 1;
  const isAllEnrichSelect = selectAll
    && entityTypeFilterValues.length === 1
    && entityTypeFilterValues[0] !== 'Stix-Cyber-Observable'
    && entityTypeFilterValues[0] !== 'Stix-Domain-Object';
  const enrichDisable = notEnrichableTypes.includes(selectedTypes[0])
    || (entityTypeFilterValues.length === 1
      && notEnrichableTypes.includes(entityTypeFilterValues[0]))
    || (!isManualEnrichSelect && !isAllEnrichSelect);
  // endregion
  // region orgaSharing
  const isShareableType = !notShareableTypes.includes(selectedTypes[0]);
  // endregion
  // region investigation
  const canStartInvestigation = isFeatureEnable('INVESTIGATION_FROM_SELECTION')
    && (!taskScope || taskScope === 'KNOWLEDGE')
    && !trashOperationsEnabled
    && !removeAuthMembersEnabled
    && isInvestigableSelection(selectedTypes, [
      ...stixCyberObservableSubTypes,
      ...stixDomainObjectSubTypes,
      ...schema.scrs.map((scr) => scr.label),
    ]);
  // endregion
  // region merge
  const canMerge = useGranted([KNOWLEDGE_KNUPDATE_KNMERGE]);
  const crossTypeMergeEnabled = isFeatureEnable('CROSS_TYPE_MERGE') && canMerge;
  const typesAreNotMergable = notMergableTypes.includes(selectedTypes[0]);
  const enableMerge = !typesAreNotMergable && !mergeDisable;
  const isCrossTypeSelection = crossTypeMergeEnabled && typesAreDifferent && !selectAll;
  const crossTypeFirstType = isCrossTypeSelection && numberOfSelectedElements === 2 ? (selectedElementsList[0]?.entity_type ?? '') : '';
  const crossTypeSecondType = isCrossTypeSelection && numberOfSelectedElements === 2 ? (selectedElementsList[1]?.entity_type ?? '') : '';

  useEffect(() => {
    if (!crossTypeFirstType || !crossTypeSecondType || isInDraft) {
      setCrossTypeCompatible(null);
      return undefined;
    }
    let cancelled = false;
    setCrossTypeCompatible(null);
    fetchQuery(dataTableToolBarChangeTypeTargetsQuery, { entityType: crossTypeFirstType }, { fetchPolicy: 'store-or-network' })
      .toPromise()
      .then((data) => {
        if (cancelled) return;
        const targets = (data as DataTableToolBarChangeTypeTargetsQuery['response'] | null)?.stixDomainObjectChangeTypeTargets ?? [];
        setCrossTypeCompatible(targets.includes(crossTypeSecondType));
      })
      .catch(() => {
        if (!cancelled) setCrossTypeCompatible('failed');
      });
    return () => {
      cancelled = true;
    };
  }, [crossTypeFirstType, crossTypeSecondType, isInDraft]);

  const canCrossTypeMerge = isCrossTypeSelection && numberOfSelectedElements === 2 && crossTypeCompatible === true;
  const mergeTooltip = (() => {
    if (isCrossTypeSelection && numberOfSelectedElements > 2) {
      return t_i18n('Only two entities can be merged when their types differ');
    }
    if (isCrossTypeSelection && numberOfSelectedElements === 2 && crossTypeCompatible === false) {
      return t_i18n('Types from different groups can\'t be merged');
    }
    if (isCrossTypeSelection && crossTypeCompatible === 'failed') {
      return t_i18n('The types this entity can change into could not be loaded');
    }
    return t_i18n('Merge');
  })();
  const mergeDisabled = isCrossTypeSelection
    ? !canCrossTypeMerge || preventMerge || processing
    : typesAreDifferent
      || numberOfSelectedElements < 2
      || numberOfSelectedElements > 4
      || preventMerge
      || selectAll
      || processing;
  const handleOpenSelectedMerge = () => {
    if (canCrossTypeMerge) {
      setCrossTypeMergeEntities(
        selectedElementsList.map((element) => ({
          id: element.id,
          entity_type: element.entity_type ?? '',
          name: getMainRepresentative(element),
          description: element.description,
          x_opencti_description: element.x_opencti_description,
          aliases: element.aliases,
          x_opencti_aliases: element.x_opencti_aliases,
          createdBy: element.createdBy,
          objectMarking: element.objectMarking,
        })),
      );
      setDisplayCrossTypeMerge(true);
      return;
    }
    handleOpenMerge();
  };
  const typesAreNotAddableInContainer = notAddableTypes.includes(selectedTypes[0])
    || (entityTypeFilterValues.length === 1
      && notScannableTypes.includes(entityTypeFilterValues[0]));
  const titleCopy = getTitleCopy();
  let keptElement: SelectedElement | null | undefined = null;
  let newAliases: string[] = [];
  if (!typesAreNotMergable && !typesAreDifferent) {
    keptElement = keptEntityId
      ? selectedElementsList.find((o) => o.id === keptEntityId)
      : selectedElementsList[0];
    if (keptElement) {
      const keptName = keptElement.name;
      const names = selectedElementsList
        .map((el) => el.name)
        .filter((name) => name !== keptName);
      const aliases = keptElement.aliases !== null
        ? selectedElementsList
            .map((el) => el.aliases ?? [])
            .flat()
            .filter((alias) => alias !== null && alias !== undefined)
        : selectedElementsList
            .map((el) => el.x_opencti_aliases ?? [])
            .flat()
            .filter((alias) => alias !== null && alias !== undefined);

      newAliases = [...names, ...aliases].filter((o): o is string => !!o && o.length > 0);
    }
  }
  // endregion
  // region EE
  const isEnterpriseEdition = settings.platform_enterprise_edition.license_validated;
  // endregion
  // region promote filters
  const stixCyberObservableTypes = schema.scos.map((sco) => sco.id).concat('Stix-Cyber-Observable');
  const promotionTypes = stixCyberObservableTypes.concat(['Indicator']);

  const isOnlyStixCyberObservablesTypes = entityTypeFilterValues.length > 0
    && entityTypeFilterValues.every((id) => stixCyberObservableTypes.includes(id));

  const promotionTypesFiltered = entityTypeFilterValues.length > 0
    && entityTypeFilterValues.every((id) => promotionTypes.includes(id));

  const cleanedSelectedTypes = selectedTypes.filter((selectedType) => selectedType !== 'Stix-Domain-Object' && selectedType !== 'Stix-Core-Object');

  const isManualPromoteSelect = !selectAll
    && cleanedSelectedTypes.length > 0
    && cleanedSelectedTypes.every((selectedType) => promotionTypes.includes(selectedType));

  const promoteEnabled = isManualPromoteSelect || promotionTypesFiltered;

  const entityTypes = selectedTypes.length > 0 ? selectedTypes : [type ?? 'Stix-Core-Object'];
  // Only the custom fields carried by every targeted type are offered
  const customFieldDefinitionsOfTypes = getCustomFieldDefinitionsOfTypes(
    customFieldDefinitions ?? [],
    getTaskTargetedTypes(selectAll, selectedElementsList, entityTypeFilterValues, types),
    (entityType) => schema.scrs.some((scr) => scr.label === entityType),
  );
  const filterKeysMap = new Map();
  entityTypes.forEach((entityType) => {
    const currentMap = schema.filterKeysSchema.get(entityType);
    currentMap?.forEach((value, key) => filterKeysMap.set(key, value));
  });
  const availableFilterKeys = Array.from(filterKeysMap.keys()).concat(['entity_type']);
  // Same targets as the task, so the transitions offered can run on every entity
  const workflowTarget = selectAll
    ? {
        filters: serializeFilterGroupForBackend(removeIdAndIncorrectKeysFromFilterGroupObject(filters, availableFilterKeys)),
        search,
        excludedIds: Object.keys(deSelectedElements || {}),
      }
    : { entityIds: Object.keys(selectedElements || {}) };
  const isContainer = !!container?.id;
  // endregion

  const launchShareTask = (shareType: 'SHARE_MULTIPLE' | 'UNSHARE_MULTIPLE', descriptionPrefix: string) => {
    const orgaNames = shareOrganizations.map((o) => o.label).join('|');
    setDescription(`${descriptionPrefix} with organizations ${orgaNames}`);
    launchTask([
      { type: shareType, context: { values: shareOrganizations } },
    ]);
  };

  return (
    <>
      <div style={{ position: 'relative', minHeight: 40, display: 'flex', justifyContent: 'space-between', height: '100%', paddingRight: 12, paddingLeft: 8, alignItems: 'center' }} data-testid="opencti-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
          <Typography
            variant="subtitle1"
            sx={{
              color: 'inherit',
              flex: '1 1 100%',
              fontSize: '12px',
              marginBottom: '1px',
            }}
          >
            <strong>{numberOfSelectedElements}</strong> {t_i18n('selected')}{' '}
          </Typography>
          <IconButton
            aria-label="clear"
            disabled={
              numberOfSelectedElements === 0 || processing
            }
            onClick={handleClearSelectedElements}
          >
            <ClearOutlined />
          </IconButton>
        </div>
        {displayEditButtons && (
          <EditButtons>
            {markAsReadEnabled && (
              <>
                <IconButton
                  tooltip={t_i18n('Mark as read')}
                  aria-label={t_i18n('Mark as read')}
                  disabled={numberOfSelectedElements === 0 || processing}
                  onClick={() => handleLaunchRead(true)}
                  size="small"
                >
                  <CheckCircleOutlined fontSize="small" color="success" />
                </IconButton>
                <IconButton
                  tooltip={t_i18n('Mark as unread')}
                  aria-label={t_i18n('Mark as unread')}
                  disabled={numberOfSelectedElements === 0 || processing}
                  onClick={() => handleLaunchRead(false)}
                  size="small"
                >
                  <UnpublishedOutlined fontSize="small" color="error" />
                </IconButton>
              </>
            )}
            {removeAuthMembersEnabled && (
              <Security needs={[BYPASS]}>
                <IconButton
                  tooltip={t_i18n('Remove access restriction')}
                  color="primary"
                  data-testid="remove-auth-members-button"
                  onClick={handleLaunchRemoveAuthMembers}
                  size="small"
                  disabled={
                    numberOfSelectedElements === 0
                    || processing
                  }
                >
                  <LockOpenOutlined />
                </IconButton>
              </Security>
            )}
            <Security needs={[KNOWLEDGE_KNUPDATE]}>
              <>
                {!typesAreNotUpdatable && !removeAuthMembersEnabled && (
                  <IconButton
                    tooltip={t_i18n('Update')}
                    aria-label="update"
                    disabled={
                      numberOfSelectedElements === 0
                      || processing
                    }
                    onClick={() => handleOpenUpdate(workflowEntityType, isBypassUser(me), workflowTarget)}
                    size="small"
                  >
                    <BrushOutlined />
                  </IconButton>
                )}
                {isUserDatatable && isEnterpriseEdition && (
                  <UserEmailSend
                    // Unused: the chosen template is sent to every selected user by the task
                    userId=""
                    isOpen={displaySendEmail}
                    onClose={handleCloseSendEmail}
                    onSubmit={handleSubmitEmailTemplate}
                  />
                )}
                {!removeAuthMembersEnabled && !removeFromDraftEnabled && !isInDraft && !isUserDatatable && !typesAreNotScannable && (
                  <IconButton
                    tooltip={t_i18n(isRuleEngineEnabled ? 'Rule rescan' : 'Rule rescan (engine is disabled)')}
                    disabled={
                      !isRuleEngineEnabled
                      || numberOfSelectedElements === 0
                      || processing
                    }
                    onClick={handleOpenRescan}
                    size="small"
                  >
                    <AutoFixHighOutlined />
                  </IconButton>
                )}
                {handleCopy && (
                  <IconButton
                    tooltip={titleCopy}
                    aria-label="copy"
                    disabled={
                      numberOfSelectedElements
                      > maxNumberOfObservablesToCopy
                    }
                    onClick={handleCopy}
                    size="small"
                  >
                    <ContentCopyOutlined />
                  </IconButton>
                )}
                {!removeAuthMembersEnabled && !isUserDatatable && (
                  <IconButton
                    tooltip={t_i18n('Enrichment')}
                    aria-label="enrichment"
                    disabled={processing || enrichDisable}
                    onClick={() => handleOpenEnrichment(stixCyberObservableSubTypes, stixDomainObjectSubTypes)}
                    size="small"
                  >
                    <CloudRefreshOutline fontSize="small" />
                  </IconButton>
                )}
                {promoteEnabled && (
                  <IconButton
                    tooltip={t_i18n('Indicators/observables generation')}
                    aria-label="promote"
                    disabled={processing}
                    onClick={handleOpenPromote}
                    size="small"
                  >
                    <TransformOutlined fontSize="small" />
                  </IconButton>
                )}
              </>
            </Security>
            <Security needs={[KNOWLEDGE_KNUPDATE_KNMERGE]}>
              <>
                {enableMerge && !removeAuthMembersEnabled && !removeFromDraftEnabled && !isInDraft && !isUserDatatable && (
                  <IconButton
                    tooltip={mergeTooltip}
                    aria-label="merge"
                    disabled={mergeDisabled}
                    onClick={handleOpenSelectedMerge}
                    size="small"
                  >
                    <MergeOutlined fontSize="small" />
                  </IconButton>
                )}
              </>
            </Security>
            {!typesAreNotAddableInContainer && !removeAuthMembersEnabled && !isUserDatatable && (
              <Security needs={[KNOWLEDGE_KNUPDATE]}>
                <IconButton
                  tooltip={t_i18n('Add in container')}
                  disabled={
                    numberOfSelectedElements === 0
                    || processing
                  }
                  onClick={handleOpenAddInContainer}
                  size="small"
                >
                  <MoveToInboxOutlined fontSize="small" />
                </IconButton>
              </Security>
            )}
            {container && (
              <Security needs={[KNOWLEDGE_KNUPDATE]}>
                <IconButton
                  tooltip={t_i18n('Remove from the container')}
                  aria-label="remove"
                  disabled={
                    numberOfSelectedElements === 0
                    || processing
                  }
                  onClick={handleLaunchRemove}
                  size="small"
                >
                  <LinkOffOutlined fontSize="small" />
                </IconButton>
              </Security>
            )}
            {!trashOperationsEnabled && isShareableType && !removeAuthMembersEnabled && !isUserDatatable && (
              <>
                <Security needs={[KNOWLEDGE_KNUPDATE_KNORGARESTRICT]}>
                  <EETooltip title={t_i18n('Share with organizations')}>
                    <IconButton
                      aria-label="input"
                      onClick={isEnterpriseEdition ? handleOpenShare : undefined}
                      size="small"
                      disabled={
                        numberOfSelectedElements === 0
                        || processing
                      }
                    >
                      <BankPlus fontSize="small" color={isEnterpriseEdition ? 'primary' : 'disabled'} />
                    </IconButton>
                  </EETooltip>
                </Security>
                <Security needs={[KNOWLEDGE_KNUPDATE_KNORGARESTRICT]}>
                  <EETooltip title={t_i18n('Unshare with organizations')}>
                    <IconButton
                      aria-label="input"
                      onClick={isEnterpriseEdition ? handleOpenUnshare : undefined}
                      size="small"
                      disabled={
                        numberOfSelectedElements === 0
                        || processing
                      }
                    >
                      <BankMinus fontSize="small" color={isEnterpriseEdition ? 'primary' : 'disabled'} />
                    </IconButton>
                  </EETooltip>
                </Security>
              </>
            )}
            {canStartInvestigation && (
              <Security needs={[INVESTIGATION_INUPDATE]}>
                <StartInvestigationFromSelection
                  selectedElements={selectedElements}
                  deSelectedElements={deSelectedElements}
                  selectAll={selectAll}
                  numberOfSelectedElements={numberOfSelectedElements}
                  maxNumberOfElements={maxNumberOfObservablesToCopy}
                  filters={filters}
                  search={search}
                  knowledgeEntityId={knowledgeEntityId}
                  disabled={processing}
                />
              </Security>
            )}
            {!isInDraft
              && (!taskScope || taskScope === 'KNOWLEDGE')
              && !disableBulkEnroll
              && (
                <Security needs={[AUTOMATION]}>
                  <IconButton
                    tooltip={t_i18n('Enroll in playbook')}
                    aria-label="enroll-playbook"
                    disabled={numberOfSelectedElements === 0 || processing}
                    onClick={handleOpenEnrollPlaybook}
                    size="small"
                  >
                    <PrecisionManufacturingOutlined fontSize="small" />
                  </IconButton>
                </Security>
              )}
            {deleteDisable !== true && !removeAuthMembersEnabled && !removeFromDraftEnabled && !isUserDatatable && (
              <Security needs={[deleteCapability]}>
                <IconButton
                  tooltip={warningMessage || t_i18n('Delete')}
                  aria-label="delete"
                  disabled={
                    numberOfSelectedElements === 0
                    || processing
                    || selectedElementsList.some((element) => element.currentUserAccessRight === 'view')
                  }
                  onClick={handleLaunchDelete}
                  color={warning ? 'error' : 'primary'}
                  size="small"
                >
                  <DeleteOutlined fontSize="small" />
                </IconButton>
              </Security>
            )}
            {removeFromDraftEnabled && (
              <Security needs={[KNOWLEDGE_KNUPDATE]}>
                <IconButton
                  tooltip={t_i18n('Remove from draft')}
                  color="primary"
                  onClick={handleLaunchRemoveFromDraft}
                  size="small"
                  disabled={
                    numberOfSelectedElements === 0
                    || processing
                  }
                >
                  <DeleteSweepOutlined fontSize="small" color="primary" />
                </IconButton>
              </Security>
            )}
            {trashOperationsEnabled && (
              <Security needs={[KNOWLEDGE_KNUPDATE_KNDELETE]}>
                <>
                  <IconButton
                    tooltip={warningMessage || t_i18n('Restore')}
                    aria-label="restore"
                    disabled={
                      numberOfSelectedElements === 0
                      || processing
                    }
                    onClick={handleLaunchRestore}
                    color={warning ? 'error' : 'primary'}
                    size="small"
                    keepMui
                  >
                    <RestoreOutlined fontSize="small" />
                  </IconButton>
                  <IconButton
                    tooltip={warningMessage || t_i18n('Confirm delete')}
                    aria-label="completeDelete"
                    disabled={
                      numberOfSelectedElements === 0
                      || processing
                    }
                    onClick={handleLaunchCompleteDelete}
                    color={warning ? 'error' : 'primary'}
                    size="small"
                    keepMui
                  >
                    <DeleteOutlined fontSize="small" />
                  </IconButton>
                </>
              </Security>
            )}
          </EditButtons>
        )}
      </div>
      <BackgroundTaskLaunch
        display={displayTask}
        search={search}
        filters={filters}
        onClose={handleCloseTask}
        onLaunch={handleLaunch}
        onCompleted={handleCompleted}
        selectAll={selectAll}
        numberOfSelectedElements={numberOfSelectedElements}
        entityTypes={entityTypes}
        processing={processing}
        mergingElement={mergingElement ?? undefined}
        selectedElements={selectedElements}
        // A missing scope is a knowledge task
        taskScope={taskScope as BackgroundTaskScope}
        containerId={container?.id}
        restrictRemoveToContainerMembers={container?.restrictRemoveToMembers}
        promoteToContainer={promoteToContainer}
        excludedIds={Object.keys(deSelectedElements || {})}
        description={description}
        actions={actions}
        customFieldDefinitions={customFieldDefinitions}
        confirmOnlyAboveLimit={confirmsOnlyAboveLimit(actions)}
      />
      <Drawer
        title={t_i18n('Update entities')}
        open={displayUpdate}
        onClose={handleCloseUpdate}
      >
        <div>
          {actionsInputs.map((_, i) => (
            <Step key={i}>
              <StepCloseButton
                disabled={actionsInputs.length === 1}
                aria-label="Delete"
                onClick={() => handleRemoveStep(i)}
                size="small"
              >
                <CancelOutlined fontSize="small" />
              </StepCloseButton>
              <Grid container={true} spacing={3} sx={{ flex: 1 }}>
                <Grid size={3}>
                  <FormControl sx={{ width: '100%' }}>
                    <Select
                      value={actionsInputs[i]?.type ?? ''}
                      onValueChange={(value) => handleChangeActionInput(i, 'type', value)}
                    >
                      <SelectLabel>{t_i18n('Action type')}</SelectLabel>
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent aria-label={t_i18n('Action type')}>
                        <SelectItem value="ADD">{t_i18n('Add')}</SelectItem>
                        <SelectItem value="REPLACE">
                          {t_i18n('Replace')}
                        </SelectItem>
                        <SelectItem value="REMOVE">{t_i18n('Remove')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </FormControl>
                </Grid>
                <Grid size={3}>
                  <FormControl sx={{ width: '100%' }}>
                    {renderFieldOptions(i, selectedTypes, entityTypeFilterValues, isAdmin, customFieldDefinitionsOfTypes)}
                  </FormControl>
                </Grid>
                <Grid style={{ display: 'flex', flexDirection: 'column-reverse' }} size={6}>
                  {renderValuesOptions(i, selectedTypes, settings.platform_user_statuses)}
                </Grid>
                {['start_time', 'stop_time'].includes(actionsInputs[i]?.field ?? '') && actionsInputs[i]?.type !== 'REMOVE' && (
                  <Grid size={12}>
                    <Alert
                      severity="info"
                      variant="outlined"
                    >
                      {t_i18n('The "start time" must be earlier than the "stop time".')}
                    </Alert>
                  </Grid>
                )}
                {actionsInputs[i]?.field === WORKFLOW_TRANSITION_FIELD && selectedOptions(actionsInputs[i])?.[0]?.requirements && (
                  <Grid size={12}>
                    <MassTransitionInputs
                      key={selectedOptions(actionsInputs[i])?.[0]?.value}
                      requirements={selectedOptions(actionsInputs[i])?.[0]?.requirements as TransitionInputRequirements}
                      onChange={(inputs) => handleChangeActionInputTransitionInputs(i, inputs)}
                    />
                  </Grid>
                )}
                {actionsInputs[i]?.field === 'x_opencti_workflow_id' && workflowBypass && (
                  <Grid size={12}>
                    <Switch
                      checked={actionsInputs[i]?.options?.applyTransitionActions ?? true}
                      label={t_i18n('Apply transition actions')}
                      onCheckedChange={(checked) => handleChangeActionInputOptions(i, 'applyTransitionActions', checked)}
                    />
                  </Grid>
                )}
              </Grid>
            </Step>
          ))}
          <div>
            <IconButton
              aria-label={t_i18n('Add step')}
              disabled={!areStepValid()}
              variant="secondary"
              size="small"
              onClick={handleAddStep}
              sx={{ width: '100%', height: 36 }}
            >
              <AddOutlined fontSize="small" />
            </IconButton>
          </div>
          <FormButtonContainer>
            <Button
              disabled={!areStepValid()}
              onClick={() => handleLaunchUpdate()}
              sx={{ marginLeft: theme.spacing(2) }}
            >
              {t_i18n('Update')}
            </Button>
          </FormButtonContainer>
        </div>
      </Drawer>
      <StixDomainObjectsCrossTypeMergeDrawer
        open={displayCrossTypeMerge}
        onClose={handleCloseCrossTypeMerge}
        entities={crossTypeMergeEntities}
        onCompleted={handleClearSelectedElements}
      />
      <Drawer
        title={t_i18n('Merge entities')}
        open={displayMerge}
        onClose={handleCloseMerge}
      >
        <div>
          <Typography
            variant="h4"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Selected entities')}
          </Typography>
          <RadioGroup
            aria-label={t_i18n('Merged entity')}
            value={keptEntityId ?? selectedElementsList[0]?.id ?? ''}
            onValueChange={handleChangeKeptEntityId}
          >
            <List>
              {selectedElementsList.map((element) => (
                <ListItem
                  key={element.id}
                  dense={true}
                  divider={true}
                  secondaryAction={(
                    <Radio
                      value={element.id}
                      aria-label={getMainRepresentative(element)}
                    />
                  )}
                >
                  <ListItemIcon>
                    <ItemIcon type={element.entity_type} />
                  </ListItemIcon>
                  <ListItemText
                    sx={{
                      '.MuiListItemText-primary': {
                        overflowX: 'hidden',
                        textOverflow: 'ellipsis',
                      },
                    }}
                    primary={getMainRepresentative(element)}
                    secondary={truncate(
                      element.description
                      || element.x_opencti_description
                      // Kill chain phases sharing a phase name only differ by their kill chain
                      || element.kill_chain_name
                      || '',
                      60,
                    )}
                  />
                  <div style={{ marginRight: 50 }}>
                    {element.createdBy?.name ?? EMPTY_VALUE}
                  </div>
                  <div style={{ marginRight: 50 }}>
                    <ItemMarkings
                      markingDefinitions={element.objectMarking ?? []}
                    />
                  </div>
                </ListItem>
              ))}
            </List>
          </RadioGroup>
          <Typography
            variant="h4"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Merged entity')}
          </Typography>
          <Typography
            variant="h3"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Name')}
          </Typography>
          <div style={{ overflowX: 'hidden', textOverflow: 'ellipsis' }}>
            {getMainRepresentative(keptElement)}
          </div>
          <Typography
            variant="h3"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Aliases')}
          </Typography>
          {newAliases.map((label) => (label.length > 0 ? (
            <FdsChip key={label} label={label} />
          ) : (
            ''
          )))}
          {noAuthor !== true && (
            <>
              <Typography
                variant="h3"
                gutterBottom={true}
                style={{ marginTop: 20 }}
              >
                {t_i18n('Author')}
              </Typography>
              {keptElement?.createdBy?.name ?? EMPTY_VALUE}
            </>
          )}
          {noMarking !== true && (
            <>
              <Typography
                variant="h3"
                gutterBottom={true}
                style={{ marginTop: 20 }}
              >
                {t_i18n('Marking')}
              </Typography>
              <ItemMarkings
                markingDefinitions={keptElement?.objectMarking || []}
              />
            </>
          )}
          {noWarning !== true && (
            <>
              <Alert severity="warning" style={{ marginTop: 20 }}>
                {t_i18n(
                  'The relations attached to selected entities will be copied to the merged entity.',
                )}
              </Alert>
            </>
          )}
          <FormButtonContainer>
            <Button
              onClick={handleLaunchMerge}
            >
              {t_i18n('Merge')}
            </Button>
          </FormButtonContainer>
        </div>
      </Drawer>
      <Drawer
        title={t_i18n('Entity enrichment')}
        open={displayEnrichment}
        onClose={handleCloseEnrichment}
      >
        <div>
          <Typography
            variant="h4"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Selected connectors')}
          </Typography>
          <List>
            {enrichConnectors.length === 0 && (
              <Alert severity="warning">
                {t_i18n('No connector available for the selected entities.')}
              </Alert>
            )}
            {enrichConnectors.map((connector) => (
              <ListItem
                key={connector.id}
                dense={true}
                divider={true}
                secondaryAction={(
                  <Switch
                    checked={enrichSelected.includes(
                      connector.id,
                    )}
                    onCheckedChange={() => handleChangeEnrichSelected(connector.id)}
                    aria-label={connector.name}
                  />
                )}
              >
                <ListItemIcon>
                  <CloudRefreshOutline />
                </ListItemIcon>
                <ListItemText primary={connector.name} />
              </ListItem>
            ))}
          </List>
          <FormButtonContainer>
            <Button
              disabled={
                enrichConnectors.length === 0
                || enrichSelected.length === 0
              }
              onClick={handleLaunchEnrichment}
            >
              {t_i18n('Enrich')}
            </Button>
          </FormButtonContainer>
        </div>
      </Drawer>
      <PromoteDrawer
        isOpen={displayPromote}
        onClose={handleClosePromote}
        isOnlyStixCyberObservablesTypes={isOnlyStixCyberObservablesTypes}
        onSubmit={handleLaunchPromote}
        isContainer={isContainer}
        promoteToContainer={promoteToContainer}
        togglePromoteToContainer={togglePromoteToContainer}
      />
      <Drawer
        title={t_i18n('Rule entity rescan')}
        open={displayRescan}
        onClose={handleCloseRescan}
      >
        <div>
          <Typography
            variant="h4"
            gutterBottom={true}
            style={{ marginTop: 20 }}
          >
            {t_i18n('Selected rules')}
          </Typography>
          <Alert severity="warning" style={{ marginTop: 20 }}>
            {t_i18n(
              'Element will be rescan with all compatible activated rules',
            )}
          </Alert>
          <FormButtonContainer>
            <Button
              onClick={handleLaunchRescan}
            >
              {t_i18n('Rescan')}
            </Button>
          </FormButtonContainer>
        </div>
      </Drawer>
      <Dialog
        open={displayAddInContainer}
        onClose={() => setDisplayAddInContainer(false)}
        title={t_i18n('Add in container')}
      >
        <StixDomainObjectCreation
          inputValue={actionsInputs[0]?.inputValue || ''}
          open={containerCreation}
          display={true}
          speeddial={true}
          stixDomainObjectTypes={['Container']}
          handleClose={() => setContainerCreation(false)}
          creationCallback={(data: { id: string; name: string; entity_type: string }) => handleContainerCreated(0, data)}
          confidence={undefined}
          defaultCreatedBy={undefined}
          defaultMarkingDefinitions={undefined}
          isFromBulkRelation={undefined}
          onCompleted={undefined}
          paginationKey={undefined}
          paginationOptions={undefined}
        />
        <Combobox
          selectOnFocus={true}
          getOptionLabel={(option) => (option.label ? option.label : '')}
          value={selectedOptions(actionsInputs[0]) || []}
          multiple={true}
          closeOnSelect
          options={containers}
          inputValue={actionsInputs[0]?.inputValue || ''}
          onInputChange={(newValue, meta) => {
            if (meta.cause === 'type') searchContainers(0, newValue);
          }}
          onValueChange={(next, meta) => handleChangeActionInputValues(0, next, meta.event)}
          renderOption={(option) => (
            <>
              <OptionIcon>
                <ItemIcon type={option.type} />
              </OptionIcon>
              <OptionText>{option.label}</OptionText>
            </>
          )}
        >
          <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
          {/* The create control is interactive, so it takes the host-owned `adornment` slot. */}
          <ComboboxField adornment={(
            <FdsTooltip>
              <TooltipTrigger asChild>
                <FdsIconButton
                  size="sm"
                  priority="tertiary"
                  aria-label={t_i18n('Create container')}
                  onClick={() => setContainerCreation(true)}
                  icon={<AddOutlined fontSize="small" />}
                />
              </TooltipTrigger>
              <TooltipContent>{t_i18n('Create container')}</TooltipContent>
            </FdsTooltip>
          )}
          >
            <ComboboxChips aria-label={t_i18n('Values')} />
            <ComboboxInput onFocus={() => searchContainers(0, '')} />
            <ComboboxControls>
              <ComboboxClear />
              <ComboboxTrigger />
            </ComboboxControls>
          </ComboboxField>
          <ComboboxContent
            emptyMessage={t_i18n('No available options')}
            listAriaLabel={t_i18n('Values')}
          />
        </Combobox>
        <div style={{ marginTop: 20 }}>
          <Checkbox
            checked={
              actionsInputs[0]?.options?.includeNeighbours || false
            }
            onCheckedChange={(checked) => handleChangeActionInputOptions(0, 'includeNeighbours', checked)}
            label={t_i18n('Also include first neighbours')}
          />
        </div>
        <DialogActions>
          <Button
            variant="secondary"
            onClick={() => setDisplayAddInContainer(false)}
          >
            {t_i18n('Cancel')}
          </Button>
          <Button
            onClick={() => {
              setDisplayAddInContainer(false);
              handleLaunchUpdate([
                {
                  ...actionsInputs[0],
                  type: 'ADD',
                  fieldType: 'ATTRIBUTE',
                  field: 'container-object',
                },
              ]);
            }}
          >
            {t_i18n('Add')}
          </Button>
        </DialogActions>
      </Dialog>
      <Dialog
        open={displayShare}
        onClose={() => setDisplayShare(false)}
        title={t_i18n('Share with organizations')}
      >
        <StixDomainObjectCreation
          inputValue={organizationInput}
          open={organizationCreation}
          display={true}
          speeddial={true}
          stixDomainObjectTypes={['Organization']}
          handleClose={() => setOrganizationCreation(false)}
          creationCallback={(data: { id: string; name: string; entity_type: string }) => {
            const element = {
              label: data.name,
              value: data.id,
              type: data.entity_type,
            };
            setOrganizations((currentOrganizations) => [...(currentOrganizations ?? []), element]);
            setShareOrganizations((currentShareOrganizations) => [...currentShareOrganizations, element]);
          }}
          confidence={undefined}
          defaultCreatedBy={undefined}
          defaultMarkingDefinitions={undefined}
          isFromBulkRelation={undefined}
          onCompleted={undefined}
          paginationKey={undefined}
          paginationOptions={undefined}
        />
        <Combobox
          selectOnFocus={true}
          getOptionLabel={(option) => (option.label ? option.label : '')}
          value={shareOrganizations}
          multiple={true}
          closeOnSelect
          options={organizations}
          inputValue={organizationInput}
          onInputChange={(newValue, meta) => {
            if (meta.cause === 'type') searchOrganizations(newValue);
          }}
          onValueChange={(next) => setShareOrganizations(next as ActionOption[])}
          renderOption={(option) => (
            <>
              <OptionIcon>
                <ItemIcon type={option.type} />
              </OptionIcon>
              <OptionText>{option.label}</OptionText>
            </>
          )}
        >
          <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
          {/* The create control is interactive, so it takes the host-owned `adornment` slot. */}
          <ComboboxField adornment={(
            <FdsTooltip>
              <TooltipTrigger asChild>
                <FdsIconButton
                  size="sm"
                  priority="tertiary"
                  aria-label={t_i18n('Create organization')}
                  onClick={() => setOrganizationCreation(true)}
                  icon={<AddOutlined fontSize="small" />}
                />
              </TooltipTrigger>
              <TooltipContent>{t_i18n('Create organization')}</TooltipContent>
            </FdsTooltip>
          )}
          >
            <ComboboxChips aria-label={t_i18n('Values')} />
            <ComboboxInput onFocus={() => searchOrganizations('')} />
            <ComboboxControls>
              <ComboboxClear />
              <ComboboxTrigger />
            </ComboboxControls>
          </ComboboxField>
          <ComboboxContent
            emptyMessage={t_i18n('No available options')}
            listAriaLabel={t_i18n('Values')}
          />
        </Combobox>
        <DialogActions>
          <Button
            variant="secondary"
            onClick={handleCloseShare}
          >
            {t_i18n('Cancel')}
          </Button>
          <Button
            onClick={() => {
              handleCloseShare();
              launchShareTask('SHARE_MULTIPLE', 'SHARE');
            }}
          >
            {t_i18n('Share')}
          </Button>
        </DialogActions>
      </Dialog>
      <Dialog
        open={displayUnshare}
        onClose={() => setDisplayUnshare(false)}
        title={t_i18n('Unshare with organizations')}
      >
        <Combobox
          selectOnFocus={true}
          getOptionLabel={(option) => (option.label ? option.label : '')}
          value={shareOrganizations}
          multiple={true}
          closeOnSelect
          options={organizations}
          inputValue={organizationInput}
          onInputChange={(newValue, meta) => {
            if (meta.cause === 'type') searchOrganizations(newValue);
          }}
          onValueChange={(next) => setShareOrganizations(next as ActionOption[])}
          renderOption={(option) => (
            <>
              <OptionIcon>
                <ItemIcon type={option.type} />
              </OptionIcon>
              <OptionText>{option.label}</OptionText>
            </>
          )}
        >
          <ComboboxLabel>{t_i18n('Values')}</ComboboxLabel>
          <ComboboxField>
            <ComboboxChips aria-label={t_i18n('Values')} />
            <ComboboxInput onFocus={() => searchOrganizations('')} />
            <ComboboxControls>
              <ComboboxClear />
              <ComboboxTrigger />
            </ComboboxControls>
          </ComboboxField>
          <ComboboxContent
            emptyMessage={t_i18n('No available options')}
            listAriaLabel={t_i18n('Values')}
          />
        </Combobox>
        <DialogActions>
          <Button
            variant="secondary"
            onClick={handleCloseUnshare}
          >
            {t_i18n('Cancel')}
          </Button>
          <Button
            color="secondary"
            onClick={() => {
              handleCloseUnshare();
              launchShareTask('UNSHARE_MULTIPLE', 'UNSHARE');
            }}
          >
            {t_i18n('Unshare')}
          </Button>
        </DialogActions>
      </Dialog>
      <EnrollPlaybookDrawer
        open={displayEnrollPlaybook}
        onClose={handleCloseEnrollPlaybook}
        onLaunch={handleLaunchEnrollPlaybook}
        entityIds={selectAll ? undefined : Object.keys(selectedElements || {})}
        isSelectAll={selectAll}
        filters={selectAll ? filters : undefined}
        search={selectAll ? search : undefined}
        excludedIds={selectAll ? Object.keys(deSelectedElements || {}) : undefined}
      />
    </>
  );
};

export default DataTableToolBar;
