const { t } = require('../../../../shared/i18n.cjs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { createHash } = require('node:crypto');
// One OS-encrypted secret per normalized server origin. Never put passwords in renderer storage.
class CredentialStore {
  constructor(directory, encryption) { this.directory = directory; this.encryption = encryption; this.queue = Promise.resolve(); }
  file(origin) { return path.join(this.directory, createHash('sha256').update(origin).digest('hex') + '.secret'); }
  async load(origin, options) {
    return (await this.loadMany([origin], options))[0];
  }
  loadMany(origins, { required = false } = {}) {
    const operation = this.queue.catch(() => {}).then(async () => {
      if (!await this.encryption.isEncryptionAvailable()) {
        if (required) throw Object.assign(new Error('SECURE_STORAGE_UNAVAILABLE'), { code: 'SECURE_STORAGE_UNAVAILABLE' });
        return origins.map(() => null);
      }
      return Promise.all(origins.map(async origin => {
        try { return await this.encryption.decryptString(await fs.readFile(this.file(origin))); }
        catch (error) { if (error.code === 'ENOENT') return null; throw new Error(t("Не удалось прочитать сохранённый пароль")); }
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
        if (password !== null && !await this.encryption.isEncryptionAvailable()) throw new Error(t("Защищённое сохранение пароля недоступно"));
        prepared.push([this.file(origin), password === null ? null : await this.encryption.encryptString(password)]);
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
