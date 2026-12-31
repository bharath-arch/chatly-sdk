import {
  ChatSDK,
  EVENTS,
  InMemoryGroupStore,
  InMemoryKeyDirectory,
  InMemoryKeyStore,
  InMemoryMessageStore,
  InMemoryUserStore,
  LogLevel,
} from '../../src/index.js';
import type { ChatSDKConfig, StorageProvider, UserProfile } from '../../src/index.js';

/** What the server holds: shared by every device in a test. */
export function newServer() {
  return {
    userStore: new InMemoryUserStore(),
    keyDirectory: new InMemoryKeyDirectory(),
    messageStore: new InMemoryMessageStore(),
    groupStore: new InMemoryGroupStore(),
  };
}
export type Server = ReturnType<typeof newServer>;

export function newDevice(server: Server, options: Partial<ChatSDKConfig> = {}) {
  const keyStore = new InMemoryKeyStore();
  const start = () => {
    const sdk = new ChatSDK({ ...server, keyStore, logLevel: LogLevel.NONE, ...options });
    sdk.on(EVENTS.ERROR, () => {});
    return sdk;
  };
  return { sdk: start(), keyStore, restart: start };
}

/** A user on their own device. */
export async function newUser(server: Server, name: string, options: Partial<ChatSDKConfig> = {}) {
  const device = newDevice(server, options);
  const profile = await device.sdk.createUser(name);
  await device.sdk.setCurrentUser(profile);
  return { ...device, profile };
}

/** The user loses their device and sets up a new one with the same account. */
export async function reinstall(server: Server, profile: UserProfile, old: InMemoryKeyStore, options: Partial<ChatSDKConfig> = {}) {
  const device = newDevice(server, options);
  await device.keyStore.save((await old.load(profile.id))!);
  await device.sdk.setCurrentUser(profile);
  await device.sdk.publishKeys({ replaceIdentity: true });
  return { ...device, profile };
}

export function memoryStorage() {
  const files = new Map<string, { data: string; mimeType: string }>();
  const provider: StorageProvider = {
    name: 'local',
    upload: async (data, filename, mimeType) => {
      files.set(filename, { data: String(data), mimeType });
      return { storageKey: filename, url: `memory://${filename}` };
    },
    download: async (key) => files.get(key)!.data,
    delete: async (key) => void files.delete(key),
  };
  return { files, provider };
}
