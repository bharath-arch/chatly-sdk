// First, because it lets the bindings below find the native library
import '@ubjs/react-native';
import { setNativeCrypto } from 'chatly-sdk/native';
import * as bindings from './generated/chatly_crypto';
import { createKeyStoreClass } from './keyStore';
import NativeChatlyKeys from './NativeChatlyKeys';
import { createNativeCrypto } from './nativeCrypto';

if (!('uniffi' in globalThis)) {
  throw new Error(
    'The native part of chatly-sdk-react-native is missing. Add @ubjs/react-native to the dependencies of your app, and build the app again. Expo Go cannot run it.'
  );
}
// Fails here, not at the first message, if the native library is not from this version
bindings.default.initialize();
setNativeCrypto(createNativeCrypto(bindings));

export const ReactNativeKeyStore = createKeyStoreClass(bindings, NativeChatlyKeys);
export type ReactNativeKeyStore = InstanceType<typeof ReactNativeKeyStore>;
