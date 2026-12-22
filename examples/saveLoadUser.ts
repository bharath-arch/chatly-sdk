import {
  ChatSDK,
  InMemoryKeyDirectory,
  InMemoryUserStore,
  InMemoryMessageStore,
  InMemoryGroupStore,
} from "../src/index.js";
import { EncryptedFileKeyStore } from "../src/node.js";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Example: Keep a user's private key on the device across restarts
 *
 * The public profile goes to the user store (usually your server). The private
 * key goes to an encrypted file on this device.
 */
async function main() {
  const directory = await mkdtemp(join(tmpdir(), "chatly-keys-"));
  const passphrase = "example only: ask the user, or read it from a secret manager";
  const userStore = new InMemoryUserStore();
  const keyDirectory = new InMemoryKeyDirectory();

  const createSdk = () =>
    new ChatSDK({
      userStore,
      keyDirectory,
      keyStore: new EncryptedFileKeyStore({ directory, passphrase }),
      messageStore: new InMemoryMessageStore(),
      groupStore: new InMemoryGroupStore(),
    });

  try {
    console.log("Creating users...");
    const sdk = createSdk();
    const john = await sdk.createUser("john_doe");
    const jane = await sdk.createUser("jane_doe");
    console.log(`User store holds: ${Object.keys((await userStore.findById(john.id))!).join(", ")}`);

    await sdk.setCurrentUser(john);
    const message = await sdk.sendMessage(await sdk.startSession(john, jane), "Still readable?");

    console.log("\nRestarting with a new SDK instance...");
    const restarted = createSdk();
    console.log(`Decrypted: "${await restarted.decryptMessage(message, jane)}"`);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

main().catch(console.error);
