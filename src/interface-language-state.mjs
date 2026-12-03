// A settings notification can arrive before the initial snapshot request finishes.
// Only a complete snapshot is evidence about whether first-run setup is needed.
export function isSettingsSnapshot(value) {
  return !!value && Array.isArray(value.profiles) && Array.isArray(value.proxies)
    && !!value.system && typeof value.system === 'object' && !Array.isArray(value.system)
    && typeof value.system.platform === 'string' && !!value.system.platform
    && typeof value.system.appVersion === 'string' && !!value.system.appVersion
    && !!value.settings && typeof value.settings === 'object' && !Array.isArray(value.settings);
}
