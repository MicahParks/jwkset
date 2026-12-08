function hide(j) {
  j.addClass('hidden');
}

function unhide(j) {
  j.removeClass('hidden');
}

$(function () {
  let mobileMenuButton = $('#mobile-menu-button');
  let mobileMenuIcon = $('#mobile-menu-icon');
  let mobileMenu = $('#mobile-menu');
  mobileMenuButton.on('click', function () {
    mobileMenuIcon.toggleClass('fa-bars fa-x');
    mobileMenu.toggleClass('hidden');
  });
});

// https://stackoverflow.com/a/6677069/14797322
function scroll(e) {
  $([document.documentElement, document.body]).animate({
    scrollTop: e.offset().top
  }, 500);
}

let toolWorker;
let toolCallID = 0;
const toolCalls = new Map();

function toolStart() {
  if (toolWorker) {
    return;
  }
  toolWorker = new Worker('/js/worker.js');
  toolWorker.onmessage = function (e) {
    const done = toolCalls.get(e.data.id);
    toolCalls.delete(e.data.id);
    done(e.data.status, e.data.data);
  };
  toolWorker.onerror = function () {
    toolWorker.terminate();
    toolWorker = undefined;
    for (const done of toolCalls.values()) {
      done(500, {message: 'The browser failed to start the tools.'});
    }
    toolCalls.clear();
  };
  toolWorker.postMessage({url: wasmURL});
}

function callTool(fn, data, complete, button) {
  toolStart();
  let icon = button.find('i');
  let iconClass = icon.attr('class');
  button.prop('disabled', true);
  icon.attr('class', 'fa-solid fa-spinner fa-spin fa-lg');
  const id = ++toolCallID;
  toolCalls.set(id, function (status, data) {
    button.prop('disabled', false);
    icon.attr('class', iconClass);
    complete({status: status, responseJSON: {data: data}});
  });
  toolWorker.postMessage({id: id, fn: fn, data: data});
}

function onCopy(button, text) {
  button.on('click', function () {
    navigator.clipboard.writeText(text);
  });
}

function asJWKSet(jwk) {
  return JSON.stringify({keys: [JSON.parse(jwk)]}, null, 2);
}

function keepMaterial(el, material) {
  el.find('[data-material]').filter(function () {
    return $(this).data('material') !== material;
  }).remove();
}

function renderKey(key) {
  let el = $($('#key-template').html());
  keepMaterial(el, key.material);
  el.find('[data-field="thumbprint"]').text(key.thumbprint);

  let jwkCard = el.find('[data-card="jwk"]');
  jwkCard.find('[data-field="jwk"]').text(key.jwk);
  onCopy(jwkCard.find('[data-copy]'), key.jwk);
  if (key.material === 'public') {
    onCopy(jwkCard.find('[data-copy-set]'), asJWKSet(key.jwk));
  }

  let publicCard = el.find('[data-card="publicJWK"]');
  if (key.material === 'private') {
    publicCard.find('[data-field="publicJWK"]').text(key.publicJWK);
    onCopy(publicCard.find('[data-copy]'), key.publicJWK);
    onCopy(publicCard.find('[data-copy-set]'), asJWKSet(key.publicJWK));
  } else {
    publicCard.remove();
  }

  for (const field of ['pkix', 'pkcs8']) {
    let card = el.find(`[data-card="${field}"]`);
    if (key[field]) {
      card.find(`[data-field="${field}"]`).text(key[field]);
      onCopy(card.find('[data-copy]'), key[field]);
    } else {
      card.remove();
    }
  }
  return el;
}

function keySummary(jwk) {
  let m = JSON.parse(jwk);
  let parts = [];
  if (m.kid) {
    parts.push(`kid "${m.kid}"`);
  }
  parts.push(m.crv ? `${m.kty} ${m.crv}` : m.kty);
  if (m.alg) {
    parts.push(m.alg);
  }
  return parts.join(' · ');
}

function renderSetKey(key, index) {
  let el = $($('#set-key-template').html());
  el.find('[data-field="index"]').text(`Key ${index + 1}`);
  if (key.error) {
    keepMaterial(el, 'invalid');
    el.find('[data-field="error"]').text(key.error);
    el.find('[data-field="thumbprint"], [data-field="key"], .fa-chevron-right').remove();
    return el;
  }
  keepMaterial(el, key.material);
  el.find('[data-field="error"]').remove();
  el.find('[data-field="summary"]').text(keySummary(key.jwk));
  el.find('[data-field="thumbprint"]').text(key.thumbprint);
  el.find('[data-field="key"]').append(renderKey(key));
  return el;
}

function showResult(button, valid) {
  button.toggleClass('bg-green-600', valid).toggleClass('bg-red-600', !valid);
  button.contents().filter(function () {
    return this.nodeType === 3;
  }).first().replaceWith(valid ? 'Valid' : 'Invalid');
  button.find('i').toggleClass('fa-circle-check', valid).toggleClass('fa-circle-xmark', !valid);
}
