import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

// React Native generates the native interfaces from this file
export interface Spec extends TurboModule {
  /** A folder for the key store with this name, which backups leave out */
  directory(name: string): Promise<string>;
  /**
   * The key of the key store with this name, 32 bytes in base64. Without one, makes it if
   * `create` is set, and returns `null` otherwise. Fails if there is one that cannot be read.
   */
  loadKey(name: string, create: boolean): Promise<string | null>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('ChatlyKeys');
