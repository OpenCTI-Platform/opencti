/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import useAuth from './useAuth';
import { useChatbot } from '@components/chatbox/ChatbotContext';

const useAI = (): {
  configured: boolean;
  enabled: boolean;
  fullyActive: boolean;
} => {
  const { settings } = useAuth();
  let xtmOneConfigured;

  try {
    const chatbot = useChatbot();
    xtmOneConfigured = chatbot.xtmOneConfigured === true;
  } catch (_) {
    // Graceful fallback if used outside of ChatbotProvider
    xtmOneConfigured = false;
  }

  if (xtmOneConfigured) {
    const isChatbotEnabled = settings.filigran_chatbot_ai_cgu_status === 'enabled';
    const isChatbotDisabled = settings.filigran_chatbot_ai_cgu_status === 'disabled';
    return {
      enabled: !isChatbotDisabled,
      configured: true,
      fullyActive: isChatbotEnabled,
    };
  }

  return {
    enabled: settings.platform_ai_enabled,
    configured: settings.platform_ai_has_token,
    fullyActive: settings.platform_ai_enabled && settings.platform_ai_has_token,
  };
};

export default useAI;
