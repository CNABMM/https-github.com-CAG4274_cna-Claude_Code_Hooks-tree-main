// Secrets access (SEC-03, SEC-12, SEC-18). Tenable keys live only in CNA's secrets manager.
//
// Provider contract:  { getTenableKeys(): Promise<{accessKey, secretKey}>,
//                       rotateTenableKeys(): Promise<void> }   // creates new keys and stores them in the secret
// Register the CNA secrets-manager integration with registerSecretsProvider('name', impl) and set SECRETS_PROVIDER=name.
// The 'env' provider is for local development only and is refused in production (see config.validateConfig).
// Keys are never logged, returned by any API, or readable by the platform-admin role (SEC-18).
import { cfg } from './config.js';
import { mockKeys, mockRotateKeys } from './tenable/mock.js';

const providers = {
  env: {
    async getTenableKeys() {
      if (cfg.tenable.mode === 'mock') return { ...mockKeys() };
      const accessKey = process.env.TENABLE_ACCESS_KEY; const secretKey = process.env.TENABLE_SECRET_KEY;
      if (!accessKey || !secretKey) throw new Error('TENABLE_ACCESS_KEY / TENABLE_SECRET_KEY not set');
      return { accessKey, secretKey };
    },
    async rotateTenableKeys() { if (cfg.tenable.mode === 'mock') return mockRotateKeys(); throw new Error('The env secrets provider cannot rotate keys. Register a secrets-manager provider.'); },
  },
};

export const registerSecretsProvider = (name, impl) => { providers[name] = impl; };
export function secrets() {
  const p = providers[cfg.secrets.provider];
  if (!p) throw new Error(`Secrets provider "${cfg.secrets.provider}" is not registered`);
  return p;
}
