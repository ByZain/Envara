import React, { createContext, useContext, useEffect } from 'react';
import { translate } from './i18n.mjs';

const LANGUAGE = 'zh-CN';
const t = (text, vars) => translate(text, LANGUAGE, vars);
const fixed = Object.freeze({ language: LANGUAGE, phase: 'ready', saving: false, error: null, t });
const I18nContext = createContext(fixed);

// The interface is Simplified Chinese only; there is no language choice.
export function I18nProvider({ children }) {
  useEffect(() => { document.documentElement.lang = LANGUAGE; }, []);
  return <I18nContext.Provider value={fixed}>{children}</I18nContext.Provider>;
}

export const useI18n = () => useContext(I18nContext);
