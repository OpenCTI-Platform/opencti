import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { useIntl } from 'react-intl';
import { ChatPanel, ChatMode } from '@filigran/chatbot';
import { useLocation, useNavigate } from 'react-router';
import { useTheme } from '@mui/material/styles';
import { LogoXtmOneIcon } from 'filigran-icon';
import type { Theme } from '../../../components/Theme';
import { useFormatter } from '../../../components/i18n';
import useAuth from '../../../utils/hooks/useAuth';
import { APP_BASE_PATH, MESSAGING$ } from '../../../relay/environment';
import { useSettingsMessagesBannerHeight } from '../settings/settings_messages/SettingsMessagesBanner';
import useTopBanner from '../../../utils/hooks/useTopBanner';
import FiligranIcon from '@components/common/FiligranIcon';
import { TOP_BAR_HEIGHT_FALLBACK } from '../nav/topBarConstants';

interface AskArianePanelProps {
  mode: ChatMode;
  onClose: () => void;
  onModeChange: (mode: ChatMode) => void;
  onWidthChange?: (width: number) => void;
  onResizeStart?: () => void;
  onResizeEnd?: () => void;
}

const AskArianePanel: React.FC<AskArianePanelProps> = ({
  mode,
  onClose,
  onModeChange,
  onWidthChange,
  onResizeStart,
  onResizeEnd,
}) => {
  const navigate = useNavigate();
  const location = useLocation();
  const theme = useTheme<Theme>();
  const { t_i18n } = useFormatter();
  const intl = useIntl();

  // The widget's `t` is a lookup: it must return the sentence with its
  // `{placeholder}` slots intact, because the panel splices the values in
  // itself. `t_i18n` would ICU-format it and throw on an unfilled slot.
  const tChatbot = useCallback((key: string) => {
    const message = intl.messages[key];
    return typeof message === 'string' ? message : key;
  }, [intl]);
  // The full tag, region included: it picks the date format and the
  // read-aloud voice. Canonical case (`en-us` -> `en-US`) is how browsers
  // report their voices.
  const chatbotLocale = useMemo(() => {
    try {
      return Intl.getCanonicalLocales(intl.locale)[0];
    } catch {
      return undefined;
    }
  }, [intl.locale]);
  const { me, bannerSettings: { bannerHeightNumber } } = useAuth();
  const settingsMessagesBannerHeight = useSettingsMessagesBannerHeight();
  const { height: topBannerHeight } = useTopBanner();
  const [container, setContainer] = useState<HTMLDivElement | null>(null);
  const [xtmOneUrl, setXtmOneUrl] = useState<string | null>(null);

  // Stack all the floating banners that sit above the top bar so the chatbot
  // panel sticks right under the actual top bar in every configuration.
  // See `TopBar.tsx` which uses the same sum to offset its toolbar.
  // `topOffset` is a number of pixels, so the bar height is the shared pixel
  // value rather than the `TOP_BAR_HEIGHT` CSS expression.
  const topOffset = TOP_BAR_HEIGHT_FALLBACK
    + bannerHeightNumber
    + topBannerHeight
    + settingsMessagesBannerHeight;

  const firstName = me.user_email?.split('@')[0] ?? 'User';

  const accentColor = theme.palette.ai?.main ?? '#7b5cff';

  const logoIcon = (
    <FiligranIcon
      icon={LogoXtmOneIcon}
      size="small"
      style={{ color: 'inherit' }}
    />
  );

  const isDarkMode = theme.palette.mode === 'dark';

  const promptSuggestions = [
    t_i18n('What are the latest threats?'),
    t_i18n('Show me recent reports'),
    t_i18n('Analyze this indicator'),
  ];

  const draftId = me.draftContext?.id;
  const requestHeaders = draftId ? { 'opencti-draft-id': draftId } : undefined;
  const draftBorderColor = draftId
    ? theme.palette.designSystem.alert.warning.primary
    : undefined;

  // Forward the user's current in-app location so the agent is always aware
  // of the page (URI) the question is being asked from. The router uses
  // `basename={APP_BASE_PATH}`, so `location.pathname` is already
  // app-relative (e.g. `/dashboard/analyses/reports/<id>/overview`). Only the
  // pathname is sent — the query string is intentionally omitted because
  // OpenCTI encodes UI state (filters, view settings, …) there, which would
  // bloat the payload and could leak more than the agent needs. The shape is
  // extensible — more context (page title, selected entity, etc.) can be
  // added here later.
  const pageContext = { url: location.pathname };

  const handleRelativeLinkClick = (href: string) => {
    const normalizedHref = APP_BASE_PATH && href.startsWith(APP_BASE_PATH)
      ? href.slice(APP_BASE_PATH.length) || '/'
      : href;
    navigate(normalizedHref);
  };

  useEffect(() => {
    fetch(`${APP_BASE_PATH}/chatbot/config`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data?.xtm_one_url) setXtmOneUrl(data.xtm_one_url);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const div = document.createElement('div');
    div.id = 'ask-ariane-portal';
    div.className = isDarkMode ? 'dark' : '';
    document.body.appendChild(div);
    setContainer(div);

    return () => {
      document.body.removeChild(div);
    };
  }, []);

  useEffect(() => {
    if (container) {
      container.className = isDarkMode ? 'dark' : '';
      // The design system controls inside the panel (icon highlight, Button,
      // Chip focus ring) paint from the host's brand family, which is the
      // OpenCTI blue. Ask Ariane is an AI surface: its brand family is the AI
      // purple, as in XTM One mode. Declared on the portal itself because the
      // `dark` class re-declares the family on this element. The dark hover
      // step lightens (purple-200) to keep AA under the dark label (F18).
      container.style.setProperty('--color-filigran-brand-primary', accentColor);
      container.style.setProperty('--color-filigran-brand-secondary', 'var(--color-filigran-ia-secondary)');
      container.style.setProperty(
        '--color-filigran-brand-tertiary',
        isDarkMode ? 'var(--purple-200)' : 'var(--color-filigran-ia-tertiary)',
      );
      container.style.setProperty('--icon-highlight', accentColor);
    }
  }, [isDarkMode, accentColor, container]);

  if (!container) {
    return null;
  }

  return createPortal(
    <ChatPanel
      mode={mode}
      onClose={onClose}
      onModeChange={onModeChange}
      topOffset={topOffset}
      backendType="rest"
      apiBaseUrl={`${APP_BASE_PATH}/chatbot`}
      apiEndpoints={{
        agents: '/agents',
        messages: '/messages',
        // The platform proxy does not support detached-turn event streams.
        events: null,
        // Mid-run steering — must be set explicitly because the chatbot
        // default ('/chat/messages/steer') assumes XTM One-style paths,
        // while the OpenCTI proxy exposes '/messages/steer'.
        steer: '/messages/steer',
        // Stop asks XTM One to end the turn, and the widget advertises
        // `supports_cancel`: a turn then goes on when the tab is hidden or its
        // connection drops.
        cancel: '/messages/cancel',
        // Human-in-the-loop tool approval. Setting `approve` is what makes the
        // widget advertise `supports_tool_approval`, and that flag is a promise
        // to answer — XTM One pauses the turn and waits indefinitely — so it
        // must name a route the OpenCTI proxy actually serves
        // (`httpPlatform.js`), never XTM One's own path.
        approve: '/messages/approve',
        // Reload recovery: `approval_required` arrives once on the SSE stream,
        // so a refresh loses the prompt (and the `tool_call_id`s a decision has
        // to name) while the turn goes on waiting. Read as
        // `{apiBaseUrl}/conversations/{conversation_id}/pending-approvals`.
        pendingApprovals: '/conversations',
        // The conversation's event stream, read as
        // `{apiBaseUrl}/conversations/{conversation_id}/events?client_id=<id>`.
        // Naming it lets the panel hand a turn whose own stream went half-open
        // (a background tab) over to it, and replay a turn after a reload;
        // the sends then carry `X-Chat-Client-Id`, which the proxy forwards.
        events: '/conversations',
        sessions: '/sessions',
        upload: '/upload',
        download: '/files',
        // Composer prompt picker and quota indicator. The chatbot defaults
        // ('/chat/prompts', '/chat/quota') are XTM One-style paths the proxy
        // does not serve, which left both affordances hidden.
        prompts: '/prompts',
        quota: '/quota',
        // Persisted thumbs rating of an answer, sent as POST / DELETE
        // `{apiBaseUrl}/conversations/{conversation_id}/messages/{message_id}/feedback`.
        feedback: '/conversations',
        // The decks, reports and videos an answer made. Their cards download
        // one as `POST {apiBaseUrl}/artifacts/{kind}/{id}/download` and follow
        // a video still rendering with `GET {apiBaseUrl}/artifacts/{kind}/{id}`;
        // unset, they only link to XTM One.
        artifacts: '/artifacts',
      }}
      locale={chatbotLocale}
      user={{ firstName }}
      disableFileManagement={false}
      t={tChatbot}
      accentColor={accentColor}
      logoIcon={logoIcon}
      agentDashboardUrl={xtmOneUrl || undefined}
      promptSuggestions={promptSuggestions}
      draftBorderColor={draftBorderColor}
      resizable={mode === 'sidebar'}
      onWidthChange={onWidthChange}
      onResizeStart={onResizeStart}
      onResizeEnd={onResizeEnd}
      requestHeaders={requestHeaders}
      pageContext={pageContext}
      onRelativeLinkClick={handleRelativeLinkClick}
      onTaskComplete={(_title, body) => MESSAGING$.notifySuccess(body)}
    />,
    container,
  );
};

export default AskArianePanel;
