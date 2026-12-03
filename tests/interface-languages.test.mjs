import test from 'node:test';
import assert from 'node:assert/strict';
import { INTERFACE_LANGUAGE, languageOptions, languages, isInterfaceLanguage, localeForInterfaceLanguage, recommendInterfaceLanguage } from '../shared/interface-languages.mjs';

test('the interface offers only Simplified Chinese with a frozen single option', () => {
  assert.deepEqual([...languages], ['zh-CN']);
  assert.equal(INTERFACE_LANGUAGE, 'zh-CN');
  assert.equal(languageOptions.length, 1);
  assert.deepEqual({ ...languageOptions[0] }, { code: 'zh-CN', nativeName: '简体中文', englishName: 'Simplified Chinese' });
  assert.ok(Object.isFrozen(languageOptions) && Object.isFrozen(languageOptions[0]));
  assert.equal(isInterfaceLanguage('zh-CN'), true);
});

test('legacy saved interface languages remain valid so old settings still load', () => {
  for (const value of ['zh-TW', 'en', 'ja', 'ko', 'es', 'fr', 'de', 'pt-BR']) assert.equal(isInterfaceLanguage(value), true, value);
  for (const value of [null, {}, ['en'], '__proto__', 'en-US', 'ar', '']) assert.equal(isInterfaceLanguage(value), false, String(value));
});

test('system recommendations and document locales always resolve to Simplified Chinese', () => {
  for (const value of [undefined, null, {}, [], [12, 'not_a_locale!'], ['ar-SA'], ['zh-TW'], ['en-US'], ['ja_JP'], ['de-DE', 'fr-FR']]) {
    assert.equal(recommendInterfaceLanguage(value), 'zh-CN', String(value));
  }
  for (const value of ['en', 'zh-CN', 'zh-TW', 'pt-BR', 'not-a-language']) assert.equal(localeForInterfaceLanguage(value), 'zh-CN', value);
});
