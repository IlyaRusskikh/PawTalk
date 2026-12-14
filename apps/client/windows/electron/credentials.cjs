const { t } = require('../../../../shared/i18n.cjs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { createHash } = require('node:crypto');
const protectedFriendsOrigin = origin => origin.startsWith('pawtalk:friends:') ||
  origin.startsWith('pawtalk:paw-lock-registered:v1:');
// One OS-encrypted secret per normalized server origin. Never put passwords in renderer storage.
class CredentialStore {
  constructor(directory, encryption, { encryptionFor } = {}) {
    if (encryptionFor !== undefined && typeof encryptionFor !== 'function') throw new TypeError('Invalid credential protection selector');
    this.directory = directory; this.encryption = encryption; this.encryptionFor = encryptionFor;
    this.queue = Promise.resolve();
  }
  provider(origin, existing) { return this.encryptionFor?.(origin, existing) ?? this.encryption; }
  file(origin) { return path.join(this.directory, createHash('sha256').update(origin).digest('hex') + '.secret'); }
  async load(origin, options) {
    return (await this.loadMany([origin], options))[0];
  }
  loadMany(origins, { required = false } = {}) {
    const operation = this.queue.catch(() => {}).then(async () => {
      return Promise.all(origins.map(async origin => {
        const provider = this.provider(origin);
        if (!await provider.isEncryptionAvailable()) {
          if (required) throw Object.assign(new Error('SECURE_STORAGE_UNAVAILABLE'), { code: 'SECURE_STORAGE_UNAVAILABLE' });
          return null;
        }
        try { return await provider.decryptString(await fs.readFile(this.file(origin))); }
        catch (error) {
          if (error.code === 'ENOENT') return null;
          if (origin.startsWith('pawtalk:friends:') &&
              (error.code?.startsWith('FRIENDS_DPAPI_') || error.code === 'FRIENDS_LEGACY_UNAVAILABLE')) throw error;
          const failure = new Error(t("Не удалось прочитать сохранённый пароль"));
          if (origin.startsWith('pawtalk:paw-lock-registered:v1:')) {
            failure.code = 'PAW_LOCK_MARKER_UNAVAILABLE';
            failure.reason = typeof error?.code === 'string' && /^[A-Z0-9_]{1,64}$/.test(error.code)
              ? error.code : 'PROVIDER_DECRYPT_FAILED';
          }
          throw failure;
        }
      }));
    });
    this.queue = operation.catch(() => {});
    return operation;
  }
  save(origin, password, { requireCurrent } = {}) {
    return this.#save([[origin,password]], requireCurrent);
  }
  saveMany(entries) {
    return this.#save(entries);
  }
  #save(entries, requireCurrent) {
    function requireScope() {
      if (requireCurrent !== undefined && requireCurrent() !== true) {
        throw Object.assign(new Error('Secure storage publication retired'), { code: 'SECURE_STORAGE_SCOPE_RETIRED' });
      }
    }
    const operation = this.queue.catch(() => {}).then(async () => {
      requireScope();
      const prepared = [];
      // Encrypt the whole pair before publishing either member. Reads share
      // this queue, so preview/login cannot observe a password without its key.
      for (const [origin,password] of entries) {
        let existing;
        if (password !== null && this.encryptionFor && protectedFriendsOrigin(origin)) {
          try { existing = await fs.readFile(this.file(origin)); }
          catch (error) { if (error.code !== 'ENOENT') throw error; existing = null; }
        }
        const provider = this.provider(origin, existing);
        if (existing && protectedFriendsOrigin(origin)) await provider.decryptString(existing);
        if (password !== null && !await provider.isEncryptionAvailable()) throw new Error(t("Защищённое сохранение пароля недоступно"));
        prepared.push([this.file(origin), password === null ? null : await provider.encryptString(password)]);
      }
      for (const [target,encrypted] of prepared) {
        requireScope();
        if (encrypted === null) { await fs.rm(target,{force:true}); continue; }
        await fs.mkdir(this.directory,{recursive:true});
        const temporary=target+'.tmp';
        try {
          await fs.writeFile(temporary,encrypted,{mode:0o600,flush:true});
          requireScope();
          await fs.rename(temporary,target);
        } catch (error) {
          if (requireCurrent !== undefined) await fs.rm(temporary,{force:true});
          throw error;
        }
      }
    });
    this.queue = operation.catch(() => {});
    return operation;
  }
}
module.exports = { CredentialStore };
