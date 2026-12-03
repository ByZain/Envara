// Envara's interface is Simplified Chinese only.
export const INTERFACE_LANGUAGE = 'zh-CN';
export const languageOptions = Object.freeze([Object.freeze({ code: 'zh-CN', nativeName: '简体中文', englishName: 'Simplified Chinese' })]);
export const languages = Object.freeze(['zh-CN']);
// Older versions saved other interface languages; they are accepted and ignored.
const legacyLanguages = new Set(['zh-CN', 'zh-TW', 'en', 'ja', 'ko', 'es', 'fr', 'de', 'pt-BR']);
export const isInterfaceLanguage = value => typeof value === 'string' && legacyLanguages.has(value);
export const localeForInterfaceLanguage = () => 'zh-CN';
export const recommendInterfaceLanguage = () => 'zh-CN';
