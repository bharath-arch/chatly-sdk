package com.chatlysdk.reactnative;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import com.facebook.react.BaseReactPackage;
import com.facebook.react.bridge.NativeModule;
import com.facebook.react.bridge.ReactApplicationContext;
import com.facebook.react.module.model.ReactModuleInfo;
import com.facebook.react.module.model.ReactModuleInfoProvider;
import java.util.Collections;

/** Only the key storage. The encryption is loaded by @ubjs/react-native. */
public class ChatlySdkReactNativePackage extends BaseReactPackage {
  @Nullable
  @Override
  public NativeModule getModule(@NonNull String name, @NonNull ReactApplicationContext context) {
    return name.equals(ChatlyKeysModule.NAME) ? new ChatlyKeysModule(context) : null;
  }

  @NonNull
  @Override
  public ReactModuleInfoProvider getReactModuleInfoProvider() {
    return () ->
        Collections.singletonMap(
            ChatlyKeysModule.NAME,
            new ReactModuleInfo(
                ChatlyKeysModule.NAME, ChatlyKeysModule.NAME, false, false, false, true));
  }
}
