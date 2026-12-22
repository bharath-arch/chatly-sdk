/* tslint:disable */
/* eslint-disable */

/**
 * A user's long-term identity plus their one-time keys.
 */
export class WasmAccount {
    free(): void;
    [Symbol.dispose](): void;
    createInboundSession(identity_key: string, message_type: number, ciphertext: Uint8Array | number[]): WasmInboundSession;
    createOutboundSession(identity_key: string, one_time_key: string): WasmSession;
    exportSecretState(): Uint8Array;
    static fromSecretState(state: Uint8Array | number[]): WasmAccount;
    /**
     * Replace the fallback key. The previous one is kept until the next call, so
     * that messages already on their way can still be read.
     */
    generateFallbackKey(): string | undefined;
    generateOneTimeKeys(count: number): void;
    markKeysAsPublished(): void;
    constructor();
    sign(message: Uint8Array | number[]): string;
    /**
     * One-time keys that have not been marked as published.
     */
    unpublishedOneTimeKeys(): string[];
    readonly identityKey: string;
    readonly maxOneTimeKeys: number;
    readonly signingKey: string;
}

/**
 * A decrypted Megolm message.
 */
export class WasmGroupPlaintext {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly messageIndex: number;
    readonly plaintext: Uint8Array;
}

/**
 * The receiving side of a Megolm group session.
 */
export class WasmInboundGroupSession {
    free(): void;
    [Symbol.dispose](): void;
    decrypt(ciphertext: Uint8Array | number[]): WasmGroupPlaintext;
    exportSecretState(): Uint8Array;
    static fromSecretState(state: Uint8Array | number[]): WasmInboundGroupSession;
    constructor(session_key: string);
    readonly firstKnownIndex: number;
    readonly id: string;
}

/**
 * The result of accepting a pre-key message.
 */
export class WasmInboundSession {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Moves the session out. Returns `undefined` the second time.
     */
    takeSession(): WasmSession | undefined;
    readonly plaintext: Uint8Array;
}

/**
 * An encrypted Olm message.
 */
export class WasmOlmMessage {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly ciphertext: Uint8Array;
    readonly messageType: number;
}

/**
 * The sending side of a Megolm group session.
 */
export class WasmOutboundGroupSession {
    free(): void;
    [Symbol.dispose](): void;
    encrypt(plaintext: Uint8Array | number[]): Uint8Array;
    exportSecretState(): Uint8Array;
    static fromSecretState(state: Uint8Array | number[]): WasmOutboundGroupSession;
    constructor();
    /**
     * Secret: whoever holds this can read every message from here on.
     */
    sessionKey(): string;
    readonly id: string;
    readonly messageIndex: number;
}

/**
 * A 1:1 Olm session (Double Ratchet).
 */
export class WasmSession {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    decrypt(message_type: number, ciphertext: Uint8Array | number[]): Uint8Array;
    encrypt(plaintext: Uint8Array | number[]): WasmOlmMessage;
    exportSecretState(): Uint8Array;
    static fromSecretState(state: Uint8Array | number[]): WasmSession;
    readonly id: string;
}

/**
 * Verify an Ed25519 signature. Errors if it is not valid.
 */
export function verifySignature(public_key: string, message: Uint8Array | number[], signature: string): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmaccount_free: (a: number, b: number) => void;
    readonly __wbg_wasmgroupplaintext_free: (a: number, b: number) => void;
    readonly __wbg_wasminboundgroupsession_free: (a: number, b: number) => void;
    readonly __wbg_wasminboundsession_free: (a: number, b: number) => void;
    readonly __wbg_wasmolmmessage_free: (a: number, b: number) => void;
    readonly __wbg_wasmoutboundgroupsession_free: (a: number, b: number) => void;
    readonly __wbg_wasmsession_free: (a: number, b: number) => void;
    readonly verifySignature: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmaccount_createInboundSession: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly wasmaccount_createOutboundSession: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmaccount_exportSecretState: (a: number) => [number, number, number, number];
    readonly wasmaccount_fromSecretState: (a: number, b: number) => [number, number, number];
    readonly wasmaccount_generateFallbackKey: (a: number) => [number, number];
    readonly wasmaccount_generateOneTimeKeys: (a: number, b: number) => void;
    readonly wasmaccount_identityKey: (a: number) => [number, number];
    readonly wasmaccount_markKeysAsPublished: (a: number) => void;
    readonly wasmaccount_maxOneTimeKeys: (a: number) => number;
    readonly wasmaccount_new: () => number;
    readonly wasmaccount_sign: (a: number, b: number, c: number) => [number, number];
    readonly wasmaccount_signingKey: (a: number) => [number, number];
    readonly wasmaccount_unpublishedOneTimeKeys: (a: number) => [number, number];
    readonly wasmgroupplaintext_messageIndex: (a: number) => number;
    readonly wasmgroupplaintext_plaintext: (a: number) => [number, number];
    readonly wasminboundgroupsession_decrypt: (a: number, b: number, c: number) => [number, number, number];
    readonly wasminboundgroupsession_exportSecretState: (a: number) => [number, number, number, number];
    readonly wasminboundgroupsession_firstKnownIndex: (a: number) => number;
    readonly wasminboundgroupsession_fromSecretState: (a: number, b: number) => [number, number, number];
    readonly wasminboundgroupsession_id: (a: number) => [number, number];
    readonly wasminboundgroupsession_new: (a: number, b: number) => [number, number, number];
    readonly wasminboundsession_plaintext: (a: number) => [number, number];
    readonly wasminboundsession_takeSession: (a: number) => number;
    readonly wasmolmmessage_ciphertext: (a: number) => [number, number];
    readonly wasmolmmessage_messageType: (a: number) => number;
    readonly wasmoutboundgroupsession_encrypt: (a: number, b: number, c: number) => [number, number];
    readonly wasmoutboundgroupsession_exportSecretState: (a: number) => [number, number, number, number];
    readonly wasmoutboundgroupsession_fromSecretState: (a: number, b: number) => [number, number, number];
    readonly wasmoutboundgroupsession_id: (a: number) => [number, number];
    readonly wasmoutboundgroupsession_messageIndex: (a: number) => number;
    readonly wasmoutboundgroupsession_new: () => number;
    readonly wasmoutboundgroupsession_sessionKey: (a: number) => [number, number];
    readonly wasmsession_decrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly wasmsession_encrypt: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmsession_exportSecretState: (a: number) => [number, number, number, number];
    readonly wasmsession_fromSecretState: (a: number, b: number) => [number, number, number];
    readonly wasmsession_id: (a: number) => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
