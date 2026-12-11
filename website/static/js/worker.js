importScripts('/js/wasm_exec.js');

let url;
let go;
let ready;

function load() {
  go = new Go();
  ready = fetch(url).then(function (resp) {
    if (!resp.ok) {
      throw new Error(`Failed to download the WebAssembly module: ${resp.status}.`);
    }
    return WebAssembly.instantiateStreaming(resp, go.importObject);
  }).then(function (result) {
    go.run(result.instance);
  });
  ready.catch(function () {
    ready = undefined;
  });
}

onmessage = async function (e) {
  if (e.data.url) {
    url = e.data.url;
    load();
    return;
  }
  const id = e.data.id;
  try {
    if (!ready || go.exited) {
      load();
    }
    await ready;
    const resp = JSON.parse(self.jwkset[e.data.fn](JSON.stringify(e.data.data)));
    postMessage({id: id, status: resp.status, data: resp.data});
  } catch (err) {
    postMessage({id: id, status: 500, data: {message: `${err.message ?? err}`}});
  }
};
