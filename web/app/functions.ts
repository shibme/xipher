/** The functions of the WebAssembly module that the app needs. The page can call these in the worker, and nothing else. */
export const FUNCTIONS = [
  'xipherNewSecretKey',
  'xipherSecretKeyFromSeed',
  'xipherGetPublicKey',
  'xipherEncryptStr',
  'xipherDecryptStr',
  'xipherNewEncryptingTransformer',
  'xipherEncryptThroughTransformer',
  'xipherCloseEncryptingTransformer',
  'xipherNewDecryptingTransformer',
  'xipherDecryptThroughTransformer',
  'xipherCloseDecryptingTransformer',
] as const;
