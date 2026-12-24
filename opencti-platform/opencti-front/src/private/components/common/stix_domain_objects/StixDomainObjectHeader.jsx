import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import Dialog from '@common/dialog/Dialog';
import HeaderMainEntityLayout from '@common/header/HeaderMainEntityLayout';
import Tag from '@common/tag/Tag';
import { Add, Close, Delete } from '@mui/icons-material';
import { Box } from '@mui/material';
import DialogActions from '@mui/material/DialogActions';
import FormControl from '@mui/material/FormControl';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemText from '@mui/material/ListItemText';
import MenuItem from '@mui/material/MenuItem';
import { Select, SelectContent, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import { Field, Form, Formik } from 'formik';
import * as R from 'ramda';
import React, { useRef, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { useNavigate } from 'react-router';
import * as Yup from 'yup';
import PopoverMenu from '../../../../components/PopoverMenu';
import TextField from '../../../../components/TextField';
import TagsOverflow from '../../../../components/common/tag/TagsOverflow';
import { useFormatter } from '../../../../components/i18n';
import { commitMutation, MESSAGING$ } from '../../../../relay/environment';
import { resolveLink } from '../../../../utils/Entity';
import Security from '../../../../utils/Security';
import { authorizedMembersToOptions, CAN_USE_ENTITY_TYPES, useGetCurrentUserAccessRight } from '../../../../utils/authorizedMembers';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import useHelper from '../../../../utils/hooks/useHelper';
import { useIsEnforceReference } from '../../../../utils/hooks/useEntitySettings';
import useGranted, {
  AUTOMATION,
  BYPASS,
  KNOWLEDGE_KNENRICHMENT,
  KNOWLEDGE_KNGETEXPORT_KNASKEXPORT,
  KNOWLEDGE_KNUPDATE,
  KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE,
  KNOWLEDGE_KNUPDATE_KNDELETE,
  KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS,
  KNOWLEDGE_KNUPDATE_KNMERGE,
  KNOWLEDGE_KNUPDATE_KNORGARESTRICT,
} from '../../../../utils/hooks/useGranted';
import { DraftChip } from '../draft/DraftChip';
import CommitMessage from '../form/CommitMessage';
import FormAuthorizedMembersDialog from '../form/FormAuthorizedMembersDialog';
import StixCoreObjectContainer from '../stix_core_objects/StixCoreObjectContainer';
import StixCoreObjectEnrichment from '../stix_core_objects/StixCoreObjectEnrichment';
import HuntButton from '../../hunts/HuntButton';
import StixCoreObjectEnrollPlaybook from '../stix_core_objects/StixCoreObjectEnrollPlaybook';
import StixCoreObjectFileExport from '../stix_core_objects/StixCoreObjectFileExport';
import StixCoreObjectFileExportButton from '../stix_core_objects/StixCoreObjectFileExportButton';
import StixCoreObjectMenuItemUnderEE from '../stix_core_objects/StixCoreObjectMenuItemUnderEE';
import StixCoreObjectQuickSubscription from '../stix_core_objects/StixCoreObjectQuickSubscription';
import StixCoreObjectSharing from '../stix_core_objects/StixCoreObjectSharing';
import StixCoreObjectSharingList from '../stix_core_objects/StixCoreObjectSharingList';
import StixDomainObjectChangeTypeDrawer from './change_type/StixDomainObjectChangeTypeDrawer';
import { XtmEmblem } from '../xtm/counterpart/core/XtmEmblem';
import { xtmProductsFor } from '../xtm/counterpart/core/xtmProducts';
import { stixCoreObjectQuickSubscriptionContentQuery } from '../stix_core_objects/stixCoreObjectTriggersUtils';

export const stixDomainObjectMutation = graphql`
  mutation StixDomainObjectHeaderFieldMutation(
    $id: ID!
    $input: [EditInput]!
    $commitMessage: String
    $references: [String]
  ) {
    stixDomainObjectEdit(id: $id) {
      fieldPatch(
        input: $input
        commitMessage: $commitMessage
        references: $references
      ) {
        x_opencti_stix_ids
        ... on AttackPattern {
          aliases
        }
        ... on Campaign {
          aliases
        }
        ... on CourseOfAction {
          x_opencti_aliases
        }
        ... on Individual {
          x_opencti_aliases
        }
        ... on Organization {
          x_opencti_aliases
          currentUserAccessRight
          authorized_members {
            id
            member_id
            name
            entity_type
            access_right
            groups_restriction {
              id
              name
            }
          }
        }
        ... on Sector {
          x_opencti_aliases
        }
        ... on System {
          x_opencti_aliases
        }
        ... on Infrastructure {
          aliases
        }
        ... on IntrusionSet {
          aliases
        }
        ... on Position {
          x_opencti_aliases
        }
        ... on City {
          x_opencti_aliases
        }
        ... on AdministrativeArea {
          x_opencti_aliases
        }
        ... on Country {
          x_opencti_aliases
        }
        ... on Region {
          x_opencti_aliases
        }
        ... on Malware {
          aliases
        }
        ... on ThreatActor {
          aliases
        }
        ... on Tool {
          aliases
        }
        ... on Channel {
          aliases
        }
        ... on Event {
          aliases
        }
        ... on Narrative {
          aliases
        }
        ... on Language {
          aliases
        }
        ... on Incident {
          aliases
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on Vulnerability {
          x_opencti_aliases
        }
        ... on DataComponent {
          aliases
        }
        ... on DataSource {
          aliases
        }
        ... on Report {
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on MalwareAnalysis {
          objectAssignee {
            id
            name
            entity_type
          }
        }
        ... on CaseIncident {
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on CaseRfi {
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on CaseRft {
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on Task {
          objectAssignee {
            id
            name
            entity_type
          }
          objectParticipant {
            id
            name
            entity_type
          }
        }
        ... on Feedback {
          objectAssignee {
            id
            name
            entity_type
          }
        }
      }
    }
  }
`;

const aliasValidation = (t) => Yup.object().shape({
  references: Yup.array().required(t('This field is required')),
});

const stixDomainObjectHeaderEditAuthorizedMembersMutation = graphql`
  mutation  StixDomainObjectHeaderEditAuthorizedMembersMutation(
    $id: ID!
    $input: [MemberAccessInput!]
  ) {
    stixDomainObjectEdit(id: $id) {
      editAuthorizedMembers(input: $input) {
        ... on Organization {
          authorized_members {
              id
              member_id
              name
              entity_type
              access_right
              groups_restriction {
                  id
                  name
              }
          }
        }
      }
    }
  }
`;

const StixDomainObjectHeader = (props) => {
  const theme = useTheme();
  const { t_i18n } = useFormatter();
  const {
    stixDomainObject,
    isOpenctiAlias,
    EditComponent,
    DeleteComponent,
    RelateComponent,
    viewAs,
    onViewAs,
    disableSharing,
    noAliases,
    entityType, // Should migrate all the parent component to call the useIsEnforceReference as the top
    enableQuickSubscription,
    enableEnricher,
    enableHunt,
    enableEnrollPlaybook,
    enableAuthorizedMembers,
    enableChangeType,
    redirectToContent,
    // id of an object the other XTM products can also hold: one icon-only emblem per product that
    // holds this entity type (xtmProductsFor), the server reads its key and answers per product
    xtmCounterpartId,
  } = props;
  const currentAccessRight = useGetCurrentUserAccessRight(stixDomainObject.currentUserAccessRight);
  const enableManageAuthorizedMembers = currentAccessRight.canManage && enableAuthorizedMembers;
  const isSharingGranted = useGranted([KNOWLEDGE_KNUPDATE_KNORGARESTRICT]);
  const isEnrichPlaybookGranted = useGranted([AUTOMATION]);

  // Remove CRUD button in Draft context without the minimal right access "canEdit"
  const draftContext = useDraftContext();
  const currentDraftAccessRight = useGetCurrentUserAccessRight(draftContext?.currentUserAccessRight);
  const canEdit = currentAccessRight.canEdit && (!draftContext || currentDraftAccessRight.canEdit);

  const [openAlias, setOpenAlias] = useState(false);
  const [openAliases, setOpenAliases] = useState(false);
  const newAliasInputRef = useRef(null);
  const [openCommitCreate, setOpenCommitCreate] = useState(false);
  const [openCommitDelete, setOpenCommitDelete] = useState(false);
  const [openAccessRestriction, setOpenAccessRestriction] = useState(false);
  const [newAlias, setNewAlias] = useState('');
  const [aliasToDelete, setAliasToDelete] = useState(null);
  const isKnowledgeUpdater = useGranted([KNOWLEDGE_KNUPDATE]) && canEdit;
  const isKnowledgeEnricher = useGranted([KNOWLEDGE_KNENRICHMENT]) && canEdit;
  const isKnowledgeDeleter = useGranted([KNOWLEDGE_KNUPDATE_KNDELETE]) && canEdit;
  const isBypassEnforcedRef = useGranted([BYPASS, KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE]);
  // Change of type (opencti#3571): for the types of a conversion group, behind its feature flag, not in a draft
  const { isFeatureEnable } = useHelper();
  const isMerger = useGranted([KNOWLEDGE_KNUPDATE_KNMERGE]) && canEdit;
  const displayChangeType = enableChangeType && isFeatureEnable('CROSS_TYPE_MERGE') && isMerger && !draftContext;
  const [isChangeTypeOpen, setIsChangeTypeOpen] = useState(false);

  const [isEnrollPlaybookOpen, setEnrollPlaybookOpen] = useState(false);
  const [isSharingOpen, setIsSharingOpen] = useState(false);
  const [isEnrichmentOpen, setIsEnrichmentOpen] = useState(false);
  const navigate = useNavigate();

  const handleExportCompleted = (fileName) => {
    // navigate with fileName in query params to select the created file
    const fileParams = { currentFileId: fileName, contentSelected: false };
    const urlParams = new URLSearchParams(fileParams).toString();
    const entityLink = `${resolveLink(entityType)}/${stixDomainObject.id}`;
    const targetTab = redirectToContent ? 'content' : 'files';
    navigate(`${entityLink}/${targetTab}?${urlParams}`);
  };
  const [openDelete, setOpenDelete] = useState(false);

  const handleOpenDelete = () => setOpenDelete(true);

  const handleCloseDelete = () => setOpenDelete(false);

  const handleCloseEnrollPlaybook = () => setEnrollPlaybookOpen(false);

  const handleCloseSharing = () => setIsSharingOpen(false);

  const handleOpenEnrichment = () => setIsEnrichmentOpen(true);

  const handleCloseEnrichment = () => setIsEnrichmentOpen(false);

  const handleToggleOpenAliases = () => setOpenAliases(!openAliases);

  const handleOpenCommitCreate = () => setOpenCommitCreate(true);

  const handleCloseCommitCreate = () => setOpenCommitCreate(false);

  const handleOpenCommitDelete = (label) => {
    setOpenCommitDelete(true);
    setAliasToDelete(label);
  };

  const handleCloseCommitDelete = () => setOpenCommitDelete(false);

  const handleCloseAccessRestriction = () => {
    setOpenAccessRestriction(false);
  };

  const handleChangeNewAlias = (_, value) => setNewAlias(value);

  const getCurrentAliases = () => {
    return isOpenctiAlias
      ? stixDomainObject.x_opencti_aliases
      : stixDomainObject.aliases;
  };

  const onSubmitCreateAlias = (values, { resetForm, setSubmitting }) => {
    const currentAliases = getCurrentAliases();
    const normalizeNameEntity = (stixDomainObject.name).toLowerCase().trim();
    const normalizeNewAlias = newAlias.toLowerCase().trim();
    if (normalizeNameEntity === normalizeNewAlias) {
      setOpenAlias(false);
      setOpenCommitCreate(false);
      setNewAlias('');
      resetForm();
      MESSAGING$.notifyError(t_i18n('You can\'t add the same alias as the name'));
      return;
    }
    if (
      (currentAliases === null || !currentAliases.includes(newAlias))
      && newAlias !== ''
    ) {
      commitMutation({
        mutation: stixDomainObjectMutation,
        variables: {
          id: stixDomainObject.id,
          input: {
            key: isOpenctiAlias ? 'x_opencti_aliases' : 'aliases',
            value: R.append(newAlias, currentAliases),
          },
          commitMessage: values.message,
          references: R.pluck('value', values.references || []),
        },
        setSubmitting,
        onCompleted: () => MESSAGING$.notifySuccess(t_i18n('The alias has been added')),
      });
    }
    setOpenAlias(false);
    setOpenCommitCreate(false);
    setNewAlias('');
    resetForm();
  };

  // The field's Enter and the Add button both submit the form. With references
  // enforced, that first opens the commit dialog, whose own buttons submit again.
  const onSubmitAliasForm = (values, formikHelpers) => {
    if (enableReferences && !openCommitCreate) {
      formikHelpers.setSubmitting(false);
      handleOpenCommitCreate();
      return;
    }
    onSubmitCreateAlias(values, formikHelpers);
  };

  const deleteAlias = (alias, data = {}) => {
    const currentAliases = getCurrentAliases();
    const aliases = R.filter((a) => a !== alias, currentAliases);
    commitMutation({
      mutation: stixDomainObjectMutation,
      variables: {
        id: stixDomainObject.id,
        input: {
          key: isOpenctiAlias ? 'x_opencti_aliases' : 'aliases',
          value: aliases,
        },
        commitMessage: data.message,
        references: R.pluck('value', data.references || []),
      },
      onCompleted: () => MESSAGING$.notifySuccess(t_i18n('The alias has been removed')),
    });
    setOpenCommitDelete(false);
  };

  const onSubmitDeleteAlias = (data, { resetForm }) => {
    deleteAlias(aliasToDelete, data);
    setOpenCommitDelete(false);
    setAliasToDelete(null);
    resetForm();
  };

  const aliases = R.propOr(
    [],
    isOpenctiAlias ? 'x_opencti_aliases' : 'aliases',
    stixDomainObject,
  );
  const enableReferences = useIsEnforceReference(entityType);

  const triggersPaginationOptions = {
    includeAuthorities: true,
    filters: {
      mode: 'and',
      filterGroups: [],
      filters: [
        {
          key: ['filters'],
          values: [stixDomainObject.id],
          operator: 'match',
          mode: 'or',
        },
        {
          key: ['instance_trigger'],
          values: ['true'],
          operator: 'eq',
          mode: 'or',
        },
      ],
    },
  };
  const triggerData = useLazyLoadQuery(stixCoreObjectQuickSubscriptionContentQuery, { first: 20, ...triggersPaginationOptions });

  let initialNumberOfButtons = 1 + (isKnowledgeUpdater ? 1 : 0) + (enableQuickSubscription ? 1 : 0);
  const displayEnrollPlaybookButton = enableEnrollPlaybook && initialNumberOfButtons < 3;
  if (displayEnrollPlaybookButton) initialNumberOfButtons += 1;
  const displaySharingButton = disableSharing !== true && initialNumberOfButtons < 3;
  const displayPopoverMenu = (disableSharing !== true && !displaySharingButton && isSharingGranted)
    || (enableEnrollPlaybook && !displayEnrollPlaybookButton && isEnrichPlaybookGranted)
    || (enableEnricher && isKnowledgeEnricher)
    || displayChangeType
    || isKnowledgeDeleter;

  const title = getMainRepresentative(stixDomainObject);

  return (
    <React.Suspense fallback={<span />}>
      <HeaderMainEntityLayout
        title={title}
        titleRight={
          typeof onViewAs === 'function' && (
            <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(0.5) }}>
              <FormControl
                variant="outlined"
                sx={{
                  flexDirection: 'row',
                  alignItems: 'center',
                  gap: 1,
                  '&& > *': { marginBottom: 0, whiteSpace: 'nowrap', flexShrink: 0 },
                }}
              >
                <Select
                  name="view-as"
                  value={viewAs}
                  onValueChange={onViewAs}
                >
                  <SelectLabel>{t_i18n('Display as')}</SelectLabel>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent aria-label={t_i18n('Display as')}>
                    <SelectItem value="knowledge">{t_i18n('Knowledge entity')}</SelectItem>
                    <SelectItem value="author">{t_i18n('Author')}</SelectItem>
                  </SelectContent>
                </Select>
              </FormControl>
            </div>
          )
        }
        rightActions={(
          <>
            {xtmCounterpartId && (
              <XtmEmblem products={xtmProductsFor(stixDomainObject.entity_type ?? entityType)} objectId={xtmCounterpartId} />
            )}
            {disableSharing !== true && (
              <StixCoreObjectSharing
                elementId={stixDomainObject.id}
                open={isSharingOpen}
                variant="header"
                handleClose={displaySharingButton ? undefined : handleCloseSharing}
              />
            )}
            <Security needs={[KNOWLEDGE_KNGETEXPORT_KNASKEXPORT]}>
              <StixCoreObjectFileExport
                scoId={stixDomainObject.id}
                scoEntityType={entityType}
                OpenFormComponent={StixCoreObjectFileExportButton}
                onExportCompleted={handleExportCompleted}
              />
            </Security>
            {isKnowledgeUpdater && (
              <StixCoreObjectContainer elementId={stixDomainObject.id} />
            )}
            {enableQuickSubscription && (
              <StixCoreObjectQuickSubscription
                title={title}
                instanceId={stixDomainObject.id}
                instanceName={getMainRepresentative(stixDomainObject)}
                paginationOptions={triggersPaginationOptions}
                triggerData={triggerData}
              />
            )}
            {/* Hunt sits with Enrichment: both act on this object with outside tools. */}
            {enableHunt && <HuntButton entityId={stixDomainObject.id} />}
            {(enableEnricher && isKnowledgeEnricher) && (
              <StixCoreObjectEnrichment
                onClose={handleCloseEnrichment}
                isOpen={isEnrichmentOpen}
                stixCoreObjectId={stixDomainObject.id}
              />
            )}
            {enableEnrollPlaybook && (
              <StixCoreObjectEnrollPlaybook
                open={isEnrollPlaybookOpen}
                handleClose={displayEnrollPlaybookButton ? undefined : handleCloseEnrollPlaybook}
                stixCoreObjectId={stixDomainObject.id}
              />
            )}
            {enableManageAuthorizedMembers && (
              <FormAuthorizedMembersDialog
                id={stixDomainObject.id}
                owner={stixDomainObject.creators?.[0]}
                authorizedMembers={authorizedMembersToOptions(
                  stixDomainObject.authorized_members,
                )}
                mutation={stixDomainObjectHeaderEditAuthorizedMembersMutation}
                open={openAccessRestriction}
                handleClose={handleCloseAccessRestriction}
                customAccessRights={CAN_USE_ENTITY_TYPES.includes(stixDomainObject.entity_type) ? ['view', 'use', 'edit', 'admin'] : undefined}
                canDeactivate={true}
              />
            )}
            {displayPopoverMenu ? (
              <PopoverMenu>
                {({ closeMenu }) => (
                  <Box>
                    {disableSharing !== true && !displaySharingButton && (
                      <StixCoreObjectMenuItemUnderEE
                        setOpen={setIsSharingOpen}
                        title={t_i18n('Share with an organization')}
                        handleCloseMenu={closeMenu}
                        needs={[KNOWLEDGE_KNUPDATE_KNORGARESTRICT]}
                        allowInDraft={true}
                      />
                    )}
                    {enableManageAuthorizedMembers && (
                      <StixCoreObjectMenuItemUnderEE
                        setOpen={setOpenAccessRestriction}
                        title={t_i18n('Manage access restriction')}
                        handleCloseMenu={closeMenu}
                        isDisabled={!enableManageAuthorizedMembers}
                        needs={[KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS]}
                      />
                    )}
                    {(enableEnricher && isKnowledgeEnricher) && (
                      <MenuItem onClick={() => {
                        handleOpenEnrichment();
                        closeMenu();
                      }}
                      >
                        {t_i18n('Enrichment')}
                      </MenuItem>
                    )}
                    {enableEnrollPlaybook && !displayEnrollPlaybookButton && (
                      <StixCoreObjectMenuItemUnderEE
                        title={t_i18n('Enroll in playbook')}
                        setOpen={setEnrollPlaybookOpen}
                        handleCloseMenu={closeMenu}
                        needs={[AUTOMATION]}
                        matchAll
                      />
                    )}
                    {displayChangeType && (
                      <MenuItem onClick={() => {
                        setIsChangeTypeOpen(true);
                        closeMenu();
                      }}
                      >
                        {t_i18n('Change type')}
                      </MenuItem>
                    )}
                    {isKnowledgeDeleter && (
                      <MenuItem onClick={() => {
                        handleOpenDelete();
                        closeMenu();
                      }}
                      >
                        {t_i18n('Delete')}
                      </MenuItem>
                    )}
                  </Box>
                )}
              </PopoverMenu>
            ) : null}
            {RelateComponent}
            {EditComponent}
            <DeleteComponent isOpen={openDelete} onClose={handleCloseDelete} />
          </>
        )}
        leftTags={(
          <>
            {stixDomainObject.draftVersion && (
              <DraftChip />
            )}

            {!noAliases && (
              <TagsOverflow
                items={aliases || []}
                getKey={(label) => label}
                getLabel={(label) => label}
                onTagCounterClick={handleToggleOpenAliases}
                renderTag={(label) => (isKnowledgeUpdater ? (
                  <Tag
                    key={label}
                    label={label}
                    onDelete={
                      enableReferences
                        ? () => handleOpenCommitDelete(label)
                        : () => deleteAlias(label)
                    }
                    maxWidth={150}
                  />
                ) : (
                  <Tag key={label} label={label} />
                ))}
              >
                {isKnowledgeUpdater && (
                  <Button
                    color="primary"
                    aria-label="Alias"
                    onClick={handleToggleOpenAliases}
                    size="small"
                    variant="tertiary"
                    startIcon={openAlias ? <Close sx={{ fontSize: 16 }} /> : <Add sx={{ fontSize: 16 }} />}
                  >
                    {t_i18n('add alias')}
                  </Button>
                )}
              </TagsOverflow>
            )}
          </>
        )}
        rightTags={
          disableSharing !== true && (
            <StixCoreObjectSharingList data={stixDomainObject} />
          )
        }
      />

      {!noAliases && (
        <Dialog
          open={openAliases}
          onClose={handleToggleOpenAliases}
          title={t_i18n('Entity aliases')}
          size="small"
          slotProps={{
            // Focus the field once the dialog has fully entered (only action
            // of this dialog, replacing autoFocus).
            transition: { onEntered: () => newAliasInputRef.current?.focus() },
          }}
        >
          {isKnowledgeUpdater && (
            <Formik
              initialValues={{ new_alias: '' }}
              onSubmit={onSubmitAliasForm}
              // References are only asked for in the commit dialog, so they are
              // only required once it is open.
              validationSchema={enableReferences && !isBypassEnforcedRef && openCommitCreate ? aliasValidation(t_i18n) : null}
            >
              {({ submitForm, isSubmitting, setFieldValue, values }) => (
                <Form>
                  <label className="sr-only" htmlFor="dialog-new-alias-input">{t_i18n('New alias')}</label>
                  <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1 }}>
                    <Box sx={{ flex: 1 }}>
                      <Field
                        id="dialog-new-alias-input"
                        component={TextField}
                        variant="outlined"
                        name="new_alias"
                        fullWidth={true}
                        innerRef={(node) => {
                          newAliasInputRef.current = node;
                        }}
                        placeholder={t_i18n('New alias')}
                        onChange={handleChangeNewAlias}
                        value={newAlias}
                      />
                    </Box>
                    {/* Not disabled while empty (an empty submit is a no-op): the
                        field is cleared on submit, which would disable the focused
                        button and drop the focus to <body>. */}
                    <Button type="submit">
                      {t_i18n('Add')}
                    </Button>
                  </Box>
                  {enableReferences && (
                    <CommitMessage
                      handleClose={handleCloseCommitCreate}
                      open={openCommitCreate}
                      submitForm={submitForm}
                      disabled={isSubmitting}
                      setFieldValue={setFieldValue}
                      values={values.references}
                      id={stixDomainObject.id}
                    />
                  )}
                </Form>
              )}
            </Formik>
          )}

          <List>
            {R.propOr(
              [],
              isOpenctiAlias ? 'x_opencti_aliases' : 'aliases',
              stixDomainObject,
            ).map(
              (label) => label.length > 0 && (
                <ListItem
                  key={label}
                  disableGutters={true}
                  dense={true}
                  secondaryAction={isKnowledgeUpdater && (
                    <IconButton
                      edge="end"
                      aria-label="delete"
                      onClick={
                        enableReferences
                          ? () => handleOpenCommitDelete(label)
                          : () => deleteAlias(label)
                      }
                    >
                      <Delete />
                    </IconButton>
                  )}
                >
                  <ListItemText primary={label} />
                </ListItem>
              ),
            )}
          </List>
          <DialogActions>
            <Button onClick={handleToggleOpenAliases}>
              {t_i18n('Close')}
            </Button>
          </DialogActions>
        </Dialog>
      )}
      {enableReferences && (
        <Formik
          initialValues={{}}
          onSubmit={onSubmitDeleteAlias}
          validationSchema={!isBypassEnforcedRef && aliasValidation(t_i18n)}
        >
          {({ submitForm, isSubmitting, setFieldValue, values }) => (
            <Form style={{ float: 'right' }}>
              <CommitMessage
                handleClose={handleCloseCommitDelete}
                open={openCommitDelete}
                submitForm={submitForm}
                disabled={isSubmitting}
                setFieldValue={setFieldValue}
                values={values.references}
                id={stixDomainObject.id}
              />
            </Form>
          )}
        </Formik>
      )}
      {displayChangeType && (
        <StixDomainObjectChangeTypeDrawer
          open={isChangeTypeOpen}
          onClose={() => setIsChangeTypeOpen(false)}
          entity={{ id: stixDomainObject.id, entity_type: stixDomainObject.entity_type ?? entityType, name: title }}
        />
      )}
      {disableSharing !== true && (
        <StixCoreObjectSharing
          open={isSharingOpen}
          handleClose={handleCloseSharing}
          elementId={stixDomainObject.id}
          variant="header"
        />
      )}
    </React.Suspense>
  );
};

export default StixDomainObjectHeader;
