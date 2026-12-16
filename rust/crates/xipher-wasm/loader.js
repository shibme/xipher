
// Xipher WASM loader: initializes the Rust module and exposes the stable global
// API used by the web app and documented embeds (same {result}/{error} shape).
(function () {
    let initPromise = null;
    window.initXipherWasm = function initXipherWasm() {
        if (initPromise) return initPromise;
        const wasmPath = window.XIPHER_WASM_PATH || 'wasm/xipher.wasm';
        initPromise = wasm_bindgen(wasmPath).then(function (wasm) {
            window.xipherNewSecretKey = wasm.xipherNewSecretKey;
            window.xipherSecretKeyFromSeed = wasm.xipherSecretKeyFromSeed;
            window.xipherGetPublicKey = wasm.xipherGetPublicKey;
            window.xipherEncryptStr = wasm.xipherEncryptStr;
            window.xipherDecryptStr = wasm.xipherDecryptStr;
            window.xipherNewEncryptingTransformer = wasm.xipherNewEncryptingTransformer;
            window.xipherEncryptThroughTransformer = wasm.xipherEncryptThroughTransformer;
            window.xipherCloseEncryptingTransformer = wasm.xipherCloseEncryptingTransformer;
            window.xipherNewDecryptingTransformer = wasm.xipherNewDecryptingTransformer;
            window.xipherDecryptThroughTransformer = wasm.xipherDecryptThroughTransformer;
            window.xipherCloseDecryptingTransformer = wasm.xipherCloseDecryptingTransformer;
            window.xipherWasmReady = true;
            return wasm;
        });
        return initPromise;
    };
})();
