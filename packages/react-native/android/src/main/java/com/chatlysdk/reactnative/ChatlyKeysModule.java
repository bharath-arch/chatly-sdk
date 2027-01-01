package com.chatlysdk.reactnative;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Base64;
import androidx.annotation.NonNull;
import com.facebook.react.bridge.Promise;
import com.facebook.react.bridge.ReactApplicationContext;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Holds the key of a key store. Android Keystore does not give its keys out, not even to this
 * app, so it encrypts a random key, and that one encrypts the records.
 */
public class ChatlyKeysModule extends NativeChatlyKeysSpec {
  public static final String NAME = "ChatlyKeys";

  private static final String PROVIDER = "AndroidKeyStore";
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int KEY_BYTES = 32;
  private static final int IV_BYTES = 12;
  private static final int TAG_BITS = 128;

  /** One thread for all instances, so that two calls cannot both make a key */
  private static final ExecutorService THREAD = Executors.newSingleThreadExecutor();

  public ChatlyKeysModule(ReactApplicationContext context) {
    super(context);
  }

  @NonNull
  @Override
  public String getName() {
    return NAME;
  }

  @Override
  public void directory(String name, Promise promise) {
    run(promise, () -> new File(folder(name), "records").getPath());
  }

  @Override
  public void loadKey(String name, boolean create, Promise promise) {
    run(
        promise,
        () -> {
          byte[] key = load(name);
          if (key == null && create) key = create(name);
          if (key == null) return null;
          String text = Base64.encodeToString(key, Base64.NO_WRAP);
          Arrays.fill(key, (byte) 0);
          return text;
        });
  }

  private interface Work {
    Object run() throws GeneralSecurityException, IOException;
  }

  private static void run(Promise promise, Work work) {
    THREAD.execute(
        () -> {
          try {
            promise.resolve(work.run());
          } catch (Exception error) {
            // Only the kind of error: the text can contain paths
            promise.reject("CHATLY_KEYS", error.getClass().getSimpleName());
          }
        });
  }

  /** Android leaves this folder out of backups and transfers to a new phone. */
  private File folder(String name) throws IOException {
    File folder = new File(getReactApplicationContext().getNoBackupFilesDir(), "chatly-sdk/" + name);
    if (!folder.isDirectory() && !folder.mkdirs()) throw new IOException();
    return folder;
  }

  private File keyFile(String name) throws IOException {
    return new File(folder(name), "key");
  }

  private static String alias(String name) {
    return "chatly-sdk." + name;
  }

  /** Returns null if there is no key, also if Android lost the one that protects it. */
  private byte[] load(String name) throws GeneralSecurityException, IOException {
    AtomicFile file = new AtomicFile(keyFile(name));
    byte[] stored;
    try {
      stored = file.readFully();
    } catch (java.io.FileNotFoundException error) {
      if (file.getBaseFile().exists()) throw error;
      return null;
    }
    KeyStore keyStore = KeyStore.getInstance(PROVIDER);
    keyStore.load(null);
    SecretKey wrapping = (SecretKey) keyStore.getKey(alias(name), null);
    if (wrapping == null) return null;
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(
        Cipher.DECRYPT_MODE, wrapping, new GCMParameterSpec(TAG_BITS, stored, 0, IV_BYTES));
    cipher.updateAAD(alias(name).getBytes("UTF-8"));
    try {
      return cipher.doFinal(stored, IV_BYTES, stored.length - IV_BYTES);
    } catch (AEADBadTagException error) {
      return null;
    }
  }

  private byte[] create(String name) throws GeneralSecurityException, IOException {
    KeyGenerator generator =
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
    generator.init(
        new KeyGenParameterSpec.Builder(
                alias(name), KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
    SecretKey wrapping = generator.generateKey();

    byte[] key = new byte[KEY_BYTES];
    new SecureRandom().nextBytes(key);
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(Cipher.ENCRYPT_MODE, wrapping);
    cipher.updateAAD(alias(name).getBytes("UTF-8"));
    ByteArrayOutputStream stored = new ByteArrayOutputStream();
    stored.write(cipher.getIV());
    stored.write(cipher.doFinal(key));

    // Before the key is used: records under a key that was not saved are lost
    AtomicFile file = new AtomicFile(keyFile(name));
    FileOutputStream out = file.startWrite();
    try {
      out.write(stored.toByteArray());
      out.getFD().sync();
      file.finishWrite(out);
    } catch (IOException error) {
      file.failWrite(out);
      throw error;
    }
    // finishWrite() only logs when it fails
    if (!Arrays.equals(key, load(name))) throw new IOException();
    return key;
  }
}
