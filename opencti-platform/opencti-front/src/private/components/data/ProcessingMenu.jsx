import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import Drawer from '@mui/material/Drawer';
import MenuList from '@mui/material/MenuList';
import MenuItem from '@mui/material/MenuItem';
import ListItemText from '@mui/material/ListItemText';
import makeStyles from '@mui/styles/makeStyles';
import EEMenu from '../common/entreprise_edition/EEMenu';
import { useFormatter } from '../../../components/i18n';
import useAuth from '../../../utils/hooks/useAuth';
import { useSettingsMessagesBannerHeight } from '../settings/settings_messages/SettingsMessagesBanner';
import useGranted, { CSVMAPPERS, KNOWLEDGE_KNUPDATE, AUTOMATION_AUTMANAGE } from '../../../utils/hooks/useGranted';
import { useTheme } from '@mui/styles';

// Deprecated - https://mui.com/system/styles/basics/
// Do not use it for new code.
const useStyles = makeStyles((theme) => ({
  drawer: {
    minHeight: '100vh',
    width: 200,
    position: 'fixed',
    overflow: 'auto',
    padding: 0,
  },
  toolbar: theme.mixins.toolbar,
}));

const ProcessingMenu = () => {
  const theme = useTheme();
  const location = useLocation();
  const classes = useStyles();
  const { t_i18n } = useFormatter();
  const { bannerSettings: { bannerHeightNumber } } = useAuth();
  const settingsMessagesBannerHeight = useSettingsMessagesBannerHeight();
  const isAutomationManager = useGranted([AUTOMATION_AUTMANAGE]);
  // Playbook mass deletions are launched with AUTOMATION_AUTMANAGE only
  const isTaskViewer = useGranted([KNOWLEDGE_KNUPDATE, AUTOMATION_AUTMANAGE]);
  const isMapperUpdater = useGranted([CSVMAPPERS]);

  return (
    <Drawer
      variant="permanent"
      anchor="right"
      sx={{
        '& .MuiDrawer-paper': {
          zIndex: theme.zIndex.appBar - 1,
        },
      }}
      classes={{ paper: classes.drawer }}
    >
      <div className={classes.toolbar} />
      <MenuList
        component="nav"
        style={{ marginTop: bannerHeightNumber + settingsMessagesBannerHeight }}
        sx={{ marginBottom: bannerHeightNumber }}
      >
        {isAutomationManager && (
          <MenuItem
            component={Link}
            to="/dashboard/data/processing/automation"
            selected={location.pathname.includes(
              '/dashboard/data/processing/automation',
            )}
            dense={false}
          >
            <ListItemText primary={<EEMenu>{t_i18n('Automation')}</EEMenu>} />
          </MenuItem>
        )}
        {isTaskViewer && (
          <MenuItem
            component={Link}
            to="/dashboard/data/processing/tasks"
            selected={location.pathname === '/dashboard/data/processing/tasks'}
            dense={false}
          >
            <ListItemText primary={t_i18n('Tasks')} />
          </MenuItem>
        )}
        {isMapperUpdater && (
          <MenuItem
            component={Link}
            to="/dashboard/data/processing/csv_mapper"
            selected={location.pathname.includes(
              '/dashboard/data/processing/csv_mapper',
            )}
            dense={false}
          >
            <ListItemText primary={t_i18n('CSV Mappers')} />
          </MenuItem>
        )}
        {isMapperUpdater && (
          <MenuItem
            component={Link}
            to="/dashboard/data/processing/json_mapper"
            selected={location.pathname.includes(
              '/dashboard/data/processing/json_mapper',
            )}
            dense={false}
          >
            <ListItemText primary={t_i18n('JSON Mappers')} />
          </MenuItem>
        )}
      </MenuList>
    </Drawer>
  );
};

export default ProcessingMenu;
