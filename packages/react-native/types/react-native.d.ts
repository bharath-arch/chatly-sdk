// The part of react-native that src/ uses, so that type checking does not need to install it
declare module 'react-native' {
  export type TurboModule = object;
  export const TurboModuleRegistry: { getEnforcing<T extends TurboModule>(name: string): T };
}
