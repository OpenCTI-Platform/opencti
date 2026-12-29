// FDS-WORKAROUND #44: kept on MUI Select — converting made
// `tests_e2e/dashboardRestriction` intermittent, cause unidentified. See
// fds-migration/LIBRARY-FEEDBACK.md #44 and fds-migration/MIGRATION-DECISIONS.md#authorized-members-select
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { Field } from 'formik';
import MenuItem from '@mui/material/MenuItem';
import { Delete, InfoOutlined } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import { IconButton as LibIconButton, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import React from 'react';
import { useTheme } from '@mui/material/styles';
import { isGenericOption } from '@components/common/form/AuthorizedMembersField';
import SelectField from '../../../../components/fields/SelectField';
import ItemIcon from '../../../../components/ItemIcon';
import useAuth from '../../../../utils/hooks/useAuth';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import { AccessRight, AuthorizedMemberOption } from '../../../../utils/authorizedMembers';

// Common style applied in JSX.
const smallText = {
  opacity: 0.6,
  fontStyle: 'italic',
};

interface AuthorizedMembersFieldListItemProps {
  authorizedMember: AuthorizedMemberOption;
  name: string;
  accessRights: { label: string; value: string }[];
  onRemove?: () => void;
  onChange?: (val: AccessRight) => void;
  ownerId?: string;
  disabled?: boolean;
}

const AuthorizedMembersFieldListItem = ({
  authorizedMember,
  name,
  accessRights,
  onRemove,
  onChange,
  ownerId,
  disabled,
}: AuthorizedMembersFieldListItemProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { me } = useAuth();
  // Used for artificial rows for ALL and CREATOR if they have
  // no access.
  const noAccess = { label: t_i18n('no access'), value: 'none' };
  const groupsLabel = (authorizedMember.groupsRestriction ?? []).map((n) => n.label);

  // Construct the list of available access levels based on
  // if generic option or not.
  const getAccessList = (memberId: string) => {
    return isGenericOption(memberId)
      ? [noAccess, ...accessRights]
      : accessRights;
  };

  return (
    <ListItem
      dense={true}
      divider={false}
      sx={{
        p: 0,
        height: '40px',
        '.MuiInputBase-root': {
          mt: '8px',
        },
      }}
    >
      <ListItemIcon>
        <ItemIcon type={authorizedMember.type} />
      </ListItemIcon>

      <ListItemText
        primary={(
          <>
            {authorizedMember.label && authorizedMember.type ? (
              authorizedMember.label
            ) : (
              <span style={smallText}>
                {t_i18n('Deleted or restricted member')}
              </span>
            )}
            {authorizedMember.value === me.id && (
              <span style={smallText}>
                {' '}({t_i18n('you')})
              </span>
            )}
            {authorizedMember.value === ownerId && (
              <span style={smallText}>
                {' '}({t_i18n('Creator')})
              </span>
            )}
            {authorizedMember.groupsRestriction && authorizedMember.groupsRestriction.length > 0 && (
              <>
                {' '}
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: theme.spacing(1) }}>
                  <span style={smallText}>
                    ({t_i18n('Groups restriction')})
                  </span>
                  <Tooltip>
                    {/* The library IconButton, not the local wrapper: `asChild` needs a trigger that forwards its ref. */}
                    <TooltipTrigger asChild>
                      <LibIconButton
                        type="button"
                        variant="default"
                        priority="tertiary"
                        size="sm"
                        aria-label={t_i18n('Information')}
                        icon={<InfoOutlined fontSize="small" />}
                      />
                    </TooltipTrigger>
                    <TooltipContent>{`${t_i18n('Groups restriction')}: ${groupsLabel.join(', ')}`}</TooltipContent>
                  </Tooltip>
                </span>
              </>
            )}
          </>
        )}
      />

      <Field
        component={SelectField}
        name={name}
        // Above the widest option (`can manage`, 122px), so every row matches.
        sx={{ m: 1, minWidth: 124 }}
        inputProps={{ 'aria-label': 'Without label' }}
        disabled={
          disabled || authorizedMember.value === me.id || !authorizedMember.label
        }
        size="small"
        disableUnderline
        onChange={(_: string, val: AccessRight) => onChange?.(val)}
      >
        {getAccessList(authorizedMember.value).map((accessRight) => (
          <MenuItem
            value={accessRight.value}
            key={accessRight.value}
          >
            {accessRight.label}
          </MenuItem>
        ))}
      </Field>

      {(
        authorizedMember.value !== me.id
        && !isGenericOption(authorizedMember.value)
      )
        ? (
            <IconButton
              color="error"
              aria-label={t_i18n('Delete')}
              onClick={() => onRemove?.()}
              disabled={disabled}
            >
              <Delete fontSize="small" />
            </IconButton>
          )
        : <div style={{ width: 24 }}></div>
      }
    </ListItem>
  );
};

export default AuthorizedMembersFieldListItem;
