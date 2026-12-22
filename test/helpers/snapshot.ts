import { InMemoryKeyDirectory, InMemoryKeyStore } from '../../src/index.js';
import type { DeviceKeys, LocalIdentity, UserProfile } from '../../src/index.js';

/** Copies a device's key store to JSON and back, for the recorded messages. */
export interface DeviceSnapshot {
  identity: LocalIdentity;
  secrets: Record<string, string>;
}

type Inside = { secrets: Map<string, Map<string, Uint8Array>> };

export async function saveDevice(keyStore: InMemoryKeyStore, userId: string): Promise<DeviceSnapshot> {
  const secrets = (keyStore as unknown as Inside).secrets.get(userId)!;
  return {
    identity: (await keyStore.load(userId))!,
    secrets: Object.fromEntries([...secrets].map(([name, value]) => [name, Buffer.from(value).toString('utf8')])),
  };
}

export async function loadDevice({ identity, secrets }: DeviceSnapshot): Promise<InMemoryKeyStore> {
  const keyStore = new InMemoryKeyStore();
  await keyStore.save(identity);
  for (const [name, value] of Object.entries(secrets)) {
    await keyStore.saveSecret(identity.userId, name, new TextEncoder().encode(value));
  }
  return keyStore;
}

export async function directoryOf(keys: DeviceKeys[]): Promise<InMemoryKeyDirectory> {
  const directory = new InMemoryKeyDirectory();
  for (const deviceKeys of keys) await directory.putDeviceKeys(deviceKeys);
  return directory;
}

export type Users = Record<'alice' | 'bob', UserProfile>;
