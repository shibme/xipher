/** What the classic scripts share with everything on the page: `xipher.js`, `datastore.js`, `passkey.js` and `provider.js`. */

interface Identity {
  name: string;
  id: { type: string; value: string } | null;
  /** The address of a credential provider, `passkey`, or the host of this app. */
  provider: string;
  managed: boolean;
  nameLocked: boolean;
}

interface Transfer {
  start(): Promise<void>;
  cancel(): Promise<void>;
  isEnded(): boolean;
}
type TransferStatus = 'PROCESSING' | 'COMPLETED' | 'FAILED' | 'CANCELLING' | 'CANCELLED';
type TransferReport = (size: number, status: TransferStatus) => void;

/* xipher.js */
declare function loadXipherWASM(): Promise<void>;
declare function genXipherSecretKey(): Promise<string>;
declare function isValidSecretKey(secret: string): Promise<boolean>;
declare function encryptStr(key: string, text: string): Promise<string>;
declare function decryptStr(key: string, ciphertext: string): Promise<string>;
declare const FileEncrypter: new (key: string, file: File, output: WritableStream, compress: boolean, report: TransferReport) => Transfer;
declare const FileDecrypter: new (key: string, file: File, output: WritableStream, report: TransferReport) => Transfer;

/* datastore.js */
declare function getIdentity(): Identity;
declare function hasXipherSession(): Promise<boolean>;
/** Creates a random key if there is none. Only call it when there is one. */
declare function getXipherSecret(): Promise<string>;
declare function getExistingXipherSecret(): Promise<string | null>;
/** Creates a random key if there is none. Only call it when there is one. */
declare function getPublicKey(): Promise<string>;
declare function setXipherSecret(secret: string, milliseconds?: number): Promise<void>;
declare function getCredentialTimeout(): Promise<number | null>;
declare function setCredentialTimeout(milliseconds: number): Promise<boolean>;
declare function enforceCredentialTimeout(): Promise<false | 'expired' | 'suspicious'>;
declare function isQuantumSafe(): boolean;
declare function setQuantumSafe(isOn: boolean): boolean;
declare function setSelfName(name: string): boolean;
declare function getLastProviderUrl(): string | null;
declare function clearLastProviderUrl(): void;
declare function addTrustedProviderHost(host: string): void;

/* passkey.js */
declare function isPlatformAuthenticatorAvailable(): Promise<boolean>;
declare function hasPasskeyConfigured(): boolean;
declare function setupPasskey(name: string | null): Promise<string>;
/** The passkey that this browser knows. */
declare function getStoredPasskey(): PublicKeyCredentialDescriptor | null;
/** Unlocks this passkey. Without one, the browser asks which one to take. */
declare function unlockWithPasskey(passkey: PublicKeyCredentialDescriptor | null): Promise<string>;
declare function authenticatePasskey(passkey: PublicKeyCredentialDescriptor | null): Promise<ArrayBuffer>;
declare function seedKeyFromPrf(output: ArrayBuffer): Promise<string>;

/* provider.js */
declare function handleProviderFlow(): Promise<'redirecting' | 'return-failed' | null>;
declare function initiateProviderFlow(address: string, forceEcc: boolean, autoReauth?: boolean, priorProviderUrl?: string | null, trustAlreadyConfirmed?: boolean): Promise<'redirecting' | null>;
declare function normalizeProviderUrl(value: string): { url: string; error?: undefined } | { url?: undefined; error: 'invalid' | 'insecure' };
declare function isSameOriginProvider(address: string): boolean;
declare function configuredSameOriginProviderUrl(): string | null;
declare function askProviderConsent(options: object): Promise<{ confirmed: boolean; checked?: boolean; value?: string }>;

/** The build puts these in: addresses below the start of the site. */
declare const WORKER: string;
declare const WASM_LOADER: string;
declare const WASM_MODULE: string;
declare const VERSION: string;
declare const LASTING: string[];
declare const CHANGING: string[];
declare function buryXipherSecret(secret: string, milliseconds: number): Promise<void>;
